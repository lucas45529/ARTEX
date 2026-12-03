import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";
import ts from "typescript";

const compile = (file) =>
  ts.transpileModule(readFileSync(new URL(file, import.meta.url), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
  }).outputText;

const privateSessionCode = compile("../src/lib/private-session.ts");
const httpHrefCode = compile("../src/lib/http-href.ts");
const markdownCode = compile("../src/components/markdown.tsx");
const overlayCode = compile("../src/components/private-disconnect-overlay.tsx");
const sidebarCode = compile("../src/components/ui/sidebar.tsx");
const themeBootCode = compile("../src/scripts/theme-boot.tsx");
const loginPageCode = compile("../src/app/(auth)/login/page.tsx");

function loadModule(code, context, requires = {}) {
  const exports = {};
  const fn = vm.runInContext(`(function(exports, require) {\n${code}\n})`, context);
  fn(exports, (name) => {
    if (name in requires) return requires[name];
    throw new Error(`Unexpected import: ${name}`);
  });
  return exports;
}

const jsxRuntime = {
  jsx(type, props) {
    return { type, props: props ?? {} };
  },
  jsxs(type, props) {
    return { type, props: props ?? {} };
  },
  Fragment: Symbol.for("react.fragment"),
};

test("markdown suppresses remote images when storage is suppressed and adds no-referrer otherwise", () => {
  const ctx = vm.createContext({ URL, process: { env: { NODE_ENV: "test" } } });
  const privateSession = loadModule(privateSessionCode, ctx);
  const httpHref = loadModule(httpHrefCode, ctx);

  let capturedComponents;
  const markdownMod = loadModule(markdownCode, ctx, {
    "react/jsx-runtime": jsxRuntime,
    "react-markdown": {
      default(props) {
        capturedComponents = props.components;
        return null;
      },
    },
    "remark-gfm": { default: function remarkGfm() {} },
    "@/lib/http-href": httpHref,
    "@/lib/private-session": privateSession,
  });

  // 1. Unknown/suppressed state (default): remote http(s) and protocol-relative images must NEVER render <img>.
  privateSession.resetPrivateSessionRuntime();
  const el = markdownMod.Markdown({ text: "![tracker](https://evil.test/px.png)" });
  capturedComponents = el.props.children.props.components;

  const remoteHttps = capturedComponents.img({ src: "https://evil.test/px.png", alt: "tracker" });
  assert.equal(remoteHttps.type, "a");
  assert.equal(remoteHttps.props.href, "https://evil.test/px.png");
  assert.equal(remoteHttps.props.target, "_blank");
  assert.equal(remoteHttps.props.rel, "noopener noreferrer");

  const protocolRelative = capturedComponents.img({ src: "//evil.test/px.png", alt: "proto" });
  assert.equal(protocolRelative.type, "span");
  assert.equal(protocolRelative.props.children, "proto");

  // Inline data: and relative /logo.png remain allowed with referrerPolicy="no-referrer".
  const inlineImg = capturedComponents.img({ src: "data:image/png;base64,AAA", alt: "inline" });
  assert.equal(inlineImg.type, "img");
  assert.equal(inlineImg.props.referrerPolicy, "no-referrer");

  const localImg = capturedComponents.img({ src: "/logo.png", alt: "logo" });
  assert.equal(localImg.type, "img");
  assert.equal(localImg.props.referrerPolicy, "no-referrer");

  // Default <a> enforces target="_blank" and rel="noopener noreferrer" after spreading {...p}.
  const link = capturedComponents.a({ href: "https://example.com", target: "_self", rel: "opener", children: "go" });
  assert.equal(link.props.target, "_blank");
  assert.equal(link.props.rel, "noopener noreferrer");

  // 2. Confirmed work mode allows remote <img> with referrerPolicy="no-referrer".
  privateSession.setPrivateSessionRuntime({
    privateMode: false,
    sessionId: null,
    statusKnown: true,
    disconnected: false,
  });
  const allowedRemote = capturedComponents.img({ src: "https://example.com/a.png", alt: "ok" });
  assert.equal(allowedRemote.type, "img");
  assert.equal(allowedRemote.props.referrerPolicy, "no-referrer");

  // 3. Confirmed private mode suppresses remote <img> again.
  privateSession.setPrivateSessionRuntime({
    privateMode: true,
    sessionId: "sess-1",
    statusKnown: true,
    disconnected: false,
  });
  const blockedPrivate = capturedComponents.img({ src: "https://example.com/a.png", alt: "priv" });
  assert.equal(blockedPrivate.type, "a");
});

test("PrivateDisconnectOverlay portals into document.body with max z-index and keeps SSR fallback", () => {
  const ctx = vm.createContext({ process: { env: { NODE_ENV: "test" } } });
  const privateSession = loadModule(privateSessionCode, ctx);
  const portalCalls = [];

  const commonRequires = {
    "react/jsx-runtime": jsxRuntime,
    "react-dom": {
      createPortal(node, target) {
        portalCalls.push({ node, target });
        return { type: "portal", node, target };
      },
    },
    "lucide-react": { ShieldAlert: "ShieldAlert" },
    "@/lib/private-session": privateSession,
  };

  // SSR (no document): returns inline element without calling createPortal.
  const ssrMod = loadModule(overlayCode, ctx, commonRequires);
  const ssrTree = ssrMod.PrivateDisconnectOverlay({});
  assert.equal(portalCalls.length, 0);
  assert.equal(ssrTree.props["data-testid"], "private-disconnect-overlay");
  assert.match(ssrTree.props.className, /fixed inset-0 z-\[2147483647\]/);

  // Browser (document.body present): portals into document.body.
  const fakeBody = { nodeName: "BODY" };
  const browserCtx = vm.createContext({
    document: { body: fakeBody },
    process: { env: { NODE_ENV: "test" } },
  });
  const browserMod = loadModule(overlayCode, browserCtx, commonRequires);
  const res = browserMod.PrivateDisconnectOverlay({});
  assert.equal(portalCalls.length, 1);
  assert.equal(portalCalls[0].target, fakeBody);
  assert.equal(res.type, "portal");
  assert.equal(portalCalls[0].node.props["data-testid"], "private-disconnect-overlay");
});

test("SidebarProvider suppresses sidebar_state cookie writes in private/unknown state and ThemeBootScript never writes storage", () => {
  const cookieWrites = [];
  const localWrites = [];
  const attrs = new Map();
  const classTokens = new Set();

  const ctx = vm.createContext({
    document: {
      cookie: "",
      documentElement: {
        style: {},
        classList: {
          toggle(name, force) {
            if (force) classTokens.add(name);
            else classTokens.delete(name);
          },
        },
        setAttribute(k, v) {
          attrs.set(k, v);
        },
      },
    },
    window: {
      localStorage: {
        getItem: (k) => (k === "theme_mode" ? "dark" : null),
        setItem: (k, v) => localWrites.push([k, v]),
      },
      matchMedia: () => ({ matches: false }),
      addEventListener() {},
      removeEventListener() {},
    },
    console,
    process: { env: { NODE_ENV: "test" } },
  });
  Object.defineProperty(ctx.document, "cookie", {
    get: () => "theme_preset=default",
    set: (v) => cookieWrites.push(v),
  });

  const privateSession = loadModule(privateSessionCode, ctx);

  // Stub React hooks to capture SidebarProvider's setOpen callback.
  let capturedSetOpen;
  const mockReact = {
    createContext: (def) => ({ Provider: (p) => p.children, _def: def }),
    useContext: () => ({}),
    useState: (init) => [typeof init === "function" ? init() : init, () => {}],
    useCallback: (fn) => fn,
    useEffect: () => {},
    useMemo: (fn) => {
      const val = fn();
      if (val && typeof val.setOpen === "function") capturedSetOpen = val.setOpen;
      return val;
    },
  };

  const sidebarMod = loadModule(sidebarCode, ctx, {
    react: mockReact,
    "react/jsx-runtime": jsxRuntime,
    "class-variance-authority": { cva: () => () => "" },
    "radix-ui": { Slot: { Root: "div" } },
    "lucide-react": { PanelLeftIcon: "PanelLeftIcon" },
    "@/hooks/use-mobile": { useIsMobile: () => false },
    "@/lib/private-session": privateSession,
    "@/lib/utils": { cn: (...xs) => xs.filter(Boolean).join(" ") },
    "@/i18n": { t: (k) => k },
    "@/components/ui/button": { Button: "button" },
    "@/components/ui/input": { Input: "input" },
    "@/components/ui/separator": { Separator: "hr" },
    "@/components/ui/sheet": { Sheet: "div", SheetContent: "div", SheetDescription: "p", SheetHeader: "div", SheetTitle: "h2" },
    "@/components/ui/skeleton": { Skeleton: "div" },
    "@/components/ui/tooltip": { Tooltip: "div", TooltipContent: "div", TooltipTrigger: "div" },
  });

  // Suppresses cookie write in initial unknown state.
  privateSession.resetPrivateSessionRuntime();
  sidebarMod.SidebarProvider({ children: null });
  capturedSetOpen(false);
  assert.equal(cookieWrites.length, 0);

  // Allows cookie write in confirmed work mode.
  privateSession.setPrivateSessionRuntime({ privateMode: false, sessionId: null, statusKnown: true, disconnected: false });
  sidebarMod.SidebarProvider({ children: null });
  capturedSetOpen(false);
  assert.equal(cookieWrites.length, 1);
  assert.match(cookieWrites[0], /^sidebar_state=false;/);

  // Suppresses cookie write in private mode.
  privateSession.setPrivateSessionRuntime({ privateMode: true, sessionId: "priv", statusKnown: true, disconnected: false });
  sidebarMod.SidebarProvider({ children: null });
  capturedSetOpen(true);
  assert.equal(cookieWrites.length, 1);

  // ThemeBootScript executes cleanly without writing localStorage or document.cookie.
  const themeBootMod = loadModule(themeBootCode, ctx, {
    "react/jsx-runtime": jsxRuntime,
    "@/lib/preferences/preferences-config": {
      PREFERENCE_DEFAULTS: {
        theme_mode: "light",
        theme_preset: "default",
        font: "inter",
        content_layout: "centered",
        navbar_style: "sticky",
        sidebar_variant: "inset",
        sidebar_collapsible: "icon",
      },
      PREFERENCE_PERSISTENCE: {
        theme_mode: "localStorage",
        theme_preset: "client-cookie",
        font: "client-cookie",
        content_layout: "client-cookie",
        navbar_style: "client-cookie",
        sidebar_variant: "client-cookie",
        sidebar_collapsible: "client-cookie",
      },
    },
  });
  const scriptEl = themeBootMod.ThemeBootScript();
  vm.runInContext(scriptEl.props.dangerouslySetInnerHTML.__html, ctx);
  assert.equal(attrs.get("data-theme-mode"), "dark");
  assert.equal(classTokens.has("dark"), true);
  assert.equal(localWrites.length, 0);
  assert.equal(cookieWrites.length, 1);
});

test("LoginPage gates private_mode behind OpenCodePrivat UA check with conscious override", async () => {
  function findNodes(node, predicate, out = []) {
    if (!node || typeof node !== "object") return out;
    if (Array.isArray(node)) {
      for (const item of node) findNodes(item, predicate, out);
      return out;
    }
    if (predicate(node)) out.push(node);
    if (node.props && node.props.children !== undefined) {
      findNodes(node.props.children, predicate, out);
    }
    return out;
  }

  async function renderLogin({ userAgent, privateMode }) {
    const states = [];
    const effects = [];
    let stateIdx = 0;
    let effectIdx = 0;

    const ctx = vm.createContext({
      navigator: { userAgent },
      window: { location: { replace() {} } },
      process: { env: { NODE_ENV: "test" } },
    });
    const privateSession = loadModule(privateSessionCode, ctx);

    const mockReact = {
      useState(init) {
        const idx = stateIdx++;
        if (!(idx in states)) states[idx] = typeof init === "function" ? init() : init;
        return [
          states[idx],
          (val) => {
            states[idx] = typeof val === "function" ? val(states[idx]) : val;
          },
        ];
      },
      useRef(init) {
        return { current: init };
      },
      useEffect(fn, deps) {
        const idx = effectIdx++;
        const prev = effects[idx];
        const changed = !prev || !deps || deps.some((d, i) => !Object.is(d, prev.deps?.[i]));
        effects[idx] = { fn, deps, run: changed };
      },
    };

    const loginMod = loadModule(loginPageCode, ctx, {
      react: mockReact,
      "react/jsx-runtime": jsxRuntime,
      "next/navigation": { useRouter: () => ({ replace() {} }) },
      "lucide-react": { AlertTriangle: "AlertTriangle", ShieldCheck: "ShieldCheck" },
      "@/components/ui/button": { Button: "button" },
      "@/components/ui/checkbox": { Checkbox: "input" },
      "@/components/ui/dialog": {
        Dialog: "div",
        DialogClose: "div",
        DialogContent: "div",
        DialogFooter: "div",
        DialogHeader: "div",
        DialogTitle: "h2",
      },
      "@/components/ui/input": { Input: "input" },
      "@/components/ui/label": { Label: "label" },
      "@/i18n": { t: (k) => k },
      "@/lib/api": {
        api: {
          authStatus: async () => ({ initialized: true, private_mode: privateMode, session_id: privateMode ? "sess-1" : undefined }),
          health: async () => null,
          login: async () => ({ token: "tok" }),
        },
      },
      "@/lib/auth": {
        auth: {
          getToken: () => null,
          resumeSession: async () => "rejected",
          clearClientStorage() {},
          setToken() {},
        },
      },
      "@/lib/private-session": privateSession,
    });

    const render = () => {
      stateIdx = 0;
      effectIdx = 0;
      const tree = loginMod.default();
      for (const eff of effects) {
        if (eff.run) {
          eff.run = false;
          eff.fn();
        }
      }
      return tree;
    };

    render();
    for (let i = 0; i < 20; i++) await Promise.resolve();
    return { tree: render(), render };
  }

  // 1. Normal browser + private_mode: warning & override button shown, password form hidden until override clicked.
  const normalBrowser = await renderLogin({
    userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    privateMode: true,
  });
  assert.equal(findNodes(normalBrowser.tree, (n) => n.props?.["data-testid"] === "private-mode-browser-warning").length, 1);
  const overrideBtns = findNodes(normalBrowser.tree, (n) => n.props?.["data-testid"] === "private-mode-browser-override");
  assert.equal(overrideBtns.length, 1);
  assert.equal(findNodes(normalBrowser.tree, (n) => n.type === "form").length, 0);
  assert.equal(findNodes(normalBrowser.tree, (n) => n.props?.id === "password").length, 0);

  // Clicking explicit override reveals the form.
  overrideBtns[0].props.onClick();
  const afterOverride = normalBrowser.render();
  assert.equal(findNodes(afterOverride, (n) => n.type === "form").length, 1);
  assert.equal(findNodes(afterOverride, (n) => n.props?.id === "password").length, 1);
  assert.equal(findNodes(afterOverride, (n) => n.props?.["data-testid"] === "private-mode-browser-override").length, 0);

  // 2. OpenCodePrivat/2.9 WebView + private_mode: no browser gate, password form rendered directly.
  const appWebView = await renderLogin({
    userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 OpenCodePrivat/2.9",
    privateMode: true,
  });
  assert.equal(findNodes(appWebView.tree, (n) => n.props?.["data-testid"] === "private-mode-browser-warning").length, 0);
  assert.equal(findNodes(appWebView.tree, (n) => n.props?.["data-testid"] === "private-mode-browser-override").length, 0);
  assert.equal(findNodes(appWebView.tree, (n) => n.type === "form").length, 1);
  assert.equal(findNodes(appWebView.tree, (n) => n.props?.id === "password").length, 1);

  // 3. Normal browser + work mode (private_mode: false): no browser gate, password form rendered directly.
  const workMode = await renderLogin({
    userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    privateMode: false,
  });
  assert.equal(findNodes(workMode.tree, (n) => n.props?.["data-testid"] === "private-mode-browser-warning").length, 0);
  assert.equal(findNodes(workMode.tree, (n) => n.type === "form").length, 1);
});
