import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";
import ts from "typescript";

const compile = (file) =>
  ts.transpileModule(readFileSync(new URL(file, import.meta.url), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
  }).outputText;

const privateSessionCode = compile("../src/lib/private-session.ts");
const localStorageCode = compile("../src/lib/local-storage.client.ts");
const cookieCode = compile("../src/lib/cookie.client.ts");
const studioTextCode = compile("../src/lib/studio-text.ts");
const recordHistoryCode = compile("../src/hooks/use-record-history.ts");

function loadModule(code, context, requires = {}) {
  const exports = {};
  const fn = vm.runInContext(`(function(exports, require) {\n${code}\n})`, context);
  fn(exports, (name) => {
    if (name in requires) return requires[name];
    throw new Error(`Unexpected import: ${name}`);
  });
  return exports;
}

function makeEnv() {
  const localMap = new Map();
  const sessionMap = new Map();
  const cookieWrites = [];
  let localWrites = 0;
  let sessionWrites = 0;
  const g = { __artexPrivateMode: false, __artexStorageSuppressed: false };
  const window = {
    localStorage: {
      getItem: (k) => localMap.get(k) ?? null,
      setItem: (k, v) => {
        localWrites++;
        localMap.set(k, String(v));
      },
      removeItem: (k) => localMap.delete(k),
      get length() {
        return localMap.size;
      },
      key: (i) => Array.from(localMap.keys())[i] ?? null,
    },
    sessionStorage: {
      getItem: (k) => sessionMap.get(k) ?? null,
      setItem: (k, v) => {
        sessionWrites++;
        sessionMap.set(k, String(v));
      },
      removeItem: (k) => sessionMap.delete(k),
      get length() {
        return sessionMap.size;
      },
      key: (i) => Array.from(sessionMap.keys())[i] ?? null,
    },
  };
  const document = {
    _cookie: "",
    get cookie() {
      return this._cookie;
    },
    set cookie(v) {
      cookieWrites.push(v);
      this._cookie = v;
    },
  };
  const sharedContext = vm.createContext({
    __artexPrivateMode: false,
    __artexStorageSuppressed: false,
    window,
    document,
    sessionStorage: window.sessionStorage,
    localStorage: window.localStorage,
    TextEncoder,
    process: { env: { NODE_ENV: "test" } },
  });
  const privateSession = loadModule(privateSessionCode, sharedContext);
  const localStorageMod = loadModule(localStorageCode, sharedContext, {
    "@/lib/private-session": privateSession,
  });
  const cookieMod = loadModule(cookieCode, sharedContext, {
    "@/lib/private-session": privateSession,
  });
  const studioTextMod = loadModule(studioTextCode, sharedContext);
  return {
    g: sharedContext,
    localMap,
    sessionMap,
    cookieWrites,
    get localWrites() {
      return localWrites;
    },
    get sessionWrites() {
      return sessionWrites;
    },
    window,
    document,
    privateSession,
    localStorageMod,
    cookieMod,
    studioTextMod,
  };
}

test("localStorage, cookies, and studio sessionStorage are completely suppressed when status is unknown or in private mode", () => {
  const env = makeEnv();
  env.localMap.set("artex_task_list_filters", '{"status":"running"}');
  env.sessionMap.set("artex_studio_text_profile:42", "7");
  env.document._cookie = "theme_mode=dark";

  // Initial unknown state (statusKnown=false): must suppress reads and writes.
  env.privateSession.resetPrivateSessionRuntime();
  assert.equal(env.localStorageMod.getLocalStorageValue("artex_task_list_filters"), null);
  env.localStorageMod.setLocalStorageValue("artex_task_list_filters", '{"status":"all"}');
  assert.equal(env.localWrites, 0);
  assert.equal(env.cookieMod.getClientCookie("theme_mode"), undefined);
  env.cookieMod.setClientCookie("theme_mode", "light");
  assert.equal(env.cookieWrites.length, 0);
  assert.equal(env.studioTextMod.getStudioSelection(42), null);
  env.studioTextMod.setStudioSelection(42, 9);
  assert.equal(env.sessionWrites, 0);

  // Confirmed work mode: reads and writes succeed.
  env.privateSession.setPrivateSessionRuntime({
    privateMode: false,
    sessionId: null,
    statusKnown: true,
    disconnected: false,
  });
  assert.equal(env.localStorageMod.getLocalStorageValue("artex_task_list_filters"), '{"status":"running"}');
  env.localStorageMod.setLocalStorageValue("artex_task_list_filters", '{"status":"done"}');
  assert.equal(env.localWrites, 1);
  assert.equal(env.cookieMod.getClientCookie("theme_mode"), "dark");
  env.cookieMod.setClientCookie("theme_mode", "light");
  assert.equal(env.cookieWrites.length, 1);
  assert.equal(env.studioTextMod.getStudioSelection(42), 7);
  env.studioTextMod.setStudioSelection(42, 9);
  assert.equal(env.sessionWrites, 1);

  // Private mode: zero writes and zero reads; studio selection clears cleanly.
  env.privateSession.setPrivateSessionRuntime({
    privateMode: true,
    sessionId: "sess-priv",
    statusKnown: true,
    disconnected: false,
  });
  assert.equal(env.localStorageMod.getLocalStorageValue("artex_task_list_filters"), null);
  env.localStorageMod.setLocalStorageValue("artex.chat.last-conversation", "99");
  assert.equal(env.localWrites, 1);
  assert.equal(env.cookieMod.getClientCookie("theme_mode"), undefined);
  env.cookieMod.setClientCookie("sidebar_state", "false");
  assert.equal(env.cookieWrites.length, 1);
  assert.equal(env.studioTextMod.getStudioSelection(42), null);
  env.studioTextMod.setStudioSelection(99, 12);
  assert.equal(env.sessionWrites, 1);

  // clearStudioSelections wipes studio profile keys without dropping unrelated auth flags.
  env.sessionMap.set("artex_logged_out", "1");
  env.studioTextMod.clearStudioSelections();
  assert.equal(env.sessionMap.has("artex_studio_text_profile:42"), false);
  assert.equal(env.sessionMap.get("artex_logged_out"), "1");

  // Fail-closed: if __artexStorageSuppressed is undefined (never initialized), studioTextMod still suppresses.
  env.g.__artexPrivateMode = false;
  env.g.__artexStorageSuppressed = undefined;
  env.sessionMap.set("artex_studio_text_profile:77", "5");
  assert.equal(env.studioTextMod.getStudioSelection(77), null);
  env.studioTextMod.setStudioSelection(77, 8);
  assert.equal(env.sessionWrites, 1);
});

test("useRecordHistory uses zero Web Storage and clears cached records on unauthorized or disconnect", () => {
  const unauthorizedCallbacks = new Set();
  let currentPrivacy = { privateMode: true, sessionId: "sess-1", statusKnown: true, disconnected: false };
  let currentQueryId = "";
  let localStorageTouched = 0;
  let sessionStorageTouched = 0;
  const effectCleanups = [];

  const mockReact = {
    useEffect(fn) {
      const cleanup = fn();
      if (typeof cleanup === "function") effectCleanups.push(cleanup);
    },
    useRef(init) {
      return { current: init };
    },
    useCallback(fn) {
      return fn;
    },
  };

  const privateSession = loadModule(privateSessionCode, vm.createContext({}));
  const mod = loadModule(
    recordHistoryCode,
    vm.createContext({
      window: {},
      localStorage: new Proxy({}, { get() { localStorageTouched++; return () => null; } }),
      sessionStorage: new Proxy({}, { get() { sessionStorageTouched++; return () => null; } }),
    }),
    {
      react: mockReact,
      "next/navigation": { usePathname: () => "/function/traffic" },
      "@/hooks/use-query-state": {
        useQueryState: () => [
          currentQueryId,
          (v) => {
            currentQueryId = v;
          },
        ],
      },
      "@/lib/api": {
        onUnauthorized(cb) {
          unauthorizedCallbacks.add(cb);
          return () => unauthorizedCallbacks.delete(cb);
        },
      },
      "@/lib/private-session": privateSession,
      "@/lib/private-session-context": {
        usePrivateSession: () => currentPrivacy,
      },
    },
  );

  const row1 = { id: "ex-1", secret: "Bearer top-secret" };
  let [selected, select] = mod.useRecordHistory("exchange", [row1]);
  assert.equal(selected, null);
  select(row1);
  assert.equal(currentQueryId, "ex-1");

  // Cached in RAM during active connected private session even if paginated out of rows.
  [selected] = mod.useRecordHistory("exchange", []);
  assert.deepEqual(selected, row1);

  // Disconnecting in private mode clears cache and returns null.
  currentPrivacy = { privateMode: true, sessionId: "sess-1", statusKnown: true, disconnected: true };
  [selected] = mod.useRecordHistory("exchange", []);
  assert.equal(selected, null);

  // Reconnecting does not resurrect cleared cache.
  currentPrivacy = { privateMode: true, sessionId: "sess-1", statusKnown: true, disconnected: false };
  [selected] = mod.useRecordHistory("exchange", []);
  assert.equal(selected, null);

  // Re-select then fire onUnauthorized: cache is cleared immediately.
  select(row1);
  [selected] = mod.useRecordHistory("exchange", []);
  assert.deepEqual(selected, row1);
  for (const cb of unauthorizedCallbacks) cb();
  [selected] = mod.useRecordHistory("exchange", []);
  assert.equal(selected, null);

  assert.equal(localStorageTouched, 0);
  assert.equal(sessionStorageTouched, 0);
  for (const c of effectCleanups) c();
});
