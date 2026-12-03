import ts from "typescript";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const compile = (file) =>
  ts.transpileModule(readFileSync(new URL(file, import.meta.url), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
const authOutput = compile("../src/lib/auth.ts");
const apiOutput = compile("../src/lib/api.ts");

// A browser stand-in. The session cookie is HttpOnly and belongs to the server:
// every write to document.cookie is recorded, and the tests assert there is none.
function browser({ protocol = "http:", fetch } = {}) {
  const storage = new Map();
  const sessionMap = new Map();
  const cookieWrites = [];
  const fetches = [];
  const listeners = new Map();
  const window = {
    location: {
      protocol,
      href: "",
      replaced: "",
      replace(url) {
        this.href = url;
        this.replaced = url;
      },
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    dispatchEvent(event) {
      for (const fn of listeners.get(event.type) ?? []) fn(event);
    },
  };
  const document = {
    get cookie() {
      return "";
    },
    set cookie(value) {
      cookieWrites.push(value);
    },
  };
  const localStorage = {
    getItem: (k) => storage.get(k) ?? null,
    setItem: (k, v) => storage.set(k, v),
    removeItem: (k) => storage.delete(k),
    get length() {
      return storage.size;
    },
    key: (i) => Array.from(storage.keys())[i] ?? null,
  };
  const sessionStorage = {
    getItem: (k) => sessionMap.get(k) ?? null,
    setItem: (k, v) => sessionMap.set(k, v),
    removeItem: (k) => sessionMap.delete(k),
    get length() {
      return sessionMap.size;
    },
    key: (i) => Array.from(sessionMap.keys())[i] ?? null,
  };
  const fetchStub = async (url, init) => {
    fetches.push({ url, init, hrefAtCall: window.location.href });
    return fetch ? fetch(url, init) : { ok: true, status: 200, json: async () => ({}) };
  };
  return { storage, sessionMap, cookieWrites, fetches, window, document, localStorage, sessionStorage, fetch: fetchStub };
}

function loadAuth(b, { env = {}, withSessionStorage = true, privateMode = false } = {}) {
  const exports = {};
  vm.runInNewContext(authOutput, {
    exports,
    process: { env },
    document: b.document,
    window: b.window,
    localStorage: b.localStorage,
    ...(withSessionStorage ? { sessionStorage: b.sessionStorage } : {}),
    fetch: b.fetch,
    AbortSignal,
    Event,
    __artexPrivateMode: privateMode,
  });
  return exports.auth;
}

function loadApi(b, { onSSE, privateMode = false } = {}) {
  const exports = {};
  vm.runInNewContext(apiOutput, {
    exports,
    process: { env: {} },
    document: b.document,
    window: b.window,
    localStorage: b.localStorage,
    sessionStorage: b.sessionStorage,
    fetch: b.fetch,
    AbortSignal,
    URLSearchParams,
    __artexPrivateMode: privateMode,
    FormData: class {
      append() {
        // Test stub.
      }
    },
    require(name) {
      if (name === "@/lib/mock/enabled") return { MOCK: false };
      if (name === "@/lib/mock/handler") return { mockHandle: () => assert.fail("unexpected mock request") };
      if (name === "@/lib/sse") {
        return {
          SSEStream: class {
            constructor(url, getToken, unauthorized) {
              this.closed = false;
              this.close = () => {
                this.closed = true;
              };
              onSSE?.(this, { url, getToken, unauthorized });
            }
          },
        };
      }
      if (name === "@/i18n") return { t: (key) => key };
      throw new Error(`Unexpected import: ${name}`);
    },
  });
  return exports;
}

const logouts = (b) => b.fetches.filter((f) => f.url === "/api/auth/logout");
const urls = (b) => b.fetches.map((f) => f.url);
const networkDown = async () => {
  throw new TypeError("network down");
};
// A request the server never answers: like fetch, it ends only when its signal aborts.
const unanswered = (_url, init) =>
  new Promise((_resolve, reject) => {
    init?.signal?.addEventListener("abort", () => reject(init.signal.reason));
  });
// Lets every promise that can settle do so.
const flush = () => new Promise((resolve) => setImmediate(resolve));

test("setToken keeps the token in localStorage and writes no cookie", () => {
  for (const protocol of ["https:", "http:"]) {
    const b = browser({ protocol });
    const auth = loadAuth(b);
    auth.setToken("synthetic-session");
    assert.equal(b.storage.get("artex_token"), "synthetic-session");
    assert.equal(auth.getToken(), "synthetic-session");
    // The server sets the HttpOnly cookie with the token; a script must not
    // write the token into document.cookie, where any script could read it.
    assert.deepEqual(b.cookieWrites, []);
    assert.equal(b.fetches.length, 0);
  }
});

test("clearToken removes the token and has the server expire the cookie", async () => {
  const b = browser();
  const auth = loadAuth(b);
  auth.setToken("synthetic-session");
  await auth.clearToken();
  assert.equal(auth.getToken(), null);
  assert.deepEqual(b.cookieWrites, []);
  assert.equal(logouts(b).length, 1);
  assert.equal(logouts(b)[0].init.method, "POST");
});

test("clearToken settles when the server cannot be reached", async () => {
  const b = browser({
    fetch: async () => {
      throw new TypeError("network down");
    },
  });
  const auth = loadAuth(b);
  auth.setToken("synthetic-session");
  await auth.clearToken();
  assert.equal(auth.getToken(), null);
  assert.deepEqual(b.cookieWrites, []);
});

test("clearToken gives up after 3 s on a logout the server never answers", async (t) => {
  t.mock.timers.enable({ apis: ["AbortSignal.timeout"] });
  const b = browser({ fetch: unanswered });
  const auth = loadAuth(b);
  auth.setToken("synthetic-session");
  let settled = false;
  void auth.clearToken().then(() => {
    settled = true;
  });
  await flush();
  assert.equal(auth.getToken(), null, "the token is gone before the server answers");
  assert.equal(logouts(b).length, 1);
  t.mock.timers.tick(2999);
  await flush();
  assert.equal(settled, false, "still waiting before the 3 s are over");
  t.mock.timers.tick(1);
  await flush();
  assert.equal(settled, true, "the caller goes on (to the login page) once the request was given up");
  assert.equal(logouts(b).length, 1);
  assert.deepEqual(b.cookieWrites, []);
});

test("syncSession asks the server to set the cookie for the stored bearer token", async () => {
  const b = browser();
  const auth = loadAuth(b);
  await auth.syncSession();
  assert.equal(b.fetches.length, 0, "no stored token, no request");
  auth.setToken("synthetic-session");
  await auth.syncSession();
  assert.equal(b.fetches.length, 1);
  assert.equal(b.fetches[0].url, "/api/auth/session");
  assert.equal(b.fetches[0].init.method, "POST");
  assert.equal(b.fetches[0].init.headers.Authorization, "Bearer synthetic-session");
  assert.deepEqual(b.cookieWrites, []);
  assert.equal(auth.getToken(), "synthetic-session", "a refusal does not end the session on its own");
});

test("syncSession settles when the server cannot be reached", async () => {
  const b = browser({
    fetch: async () => {
      throw new TypeError("network down");
    },
  });
  const auth = loadAuth(b);
  auth.setToken("synthetic-session");
  await auth.syncSession();
});

test("syncSession reports the server's answer and leaves the token alone", async () => {
  const answers = [
    [async () => ({ ok: true, status: 200 }), "ok"],
    [async () => ({ ok: false, status: 401 }), "rejected"],
    [async () => ({ ok: false, status: 403 }), "unreachable"],
    [async () => ({ ok: false, status: 500 }), "unreachable"],
    [networkDown, "unreachable"],
  ];
  for (const [fetch, expected] of answers) {
    const b = browser({ fetch });
    const auth = loadAuth(b);
    auth.setToken("synthetic-session");
    assert.equal(await auth.syncSession(), expected);
    assert.equal(b.storage.get("artex_token"), "synthetic-session", `${expected}: the token stays`);
    assert.deepEqual(urls(b), ["/api/auth/session"], `${expected}: one request, no logout`);
    assert.equal(b.window.location.href, "");
    assert.deepEqual(b.cookieWrites, []);
  }
  const b = browser();
  assert.equal(await loadAuth(b).syncSession(), "rejected", "no stored token is no session");
  assert.equal(b.fetches.length, 0);
});

test("syncSession and resumeSession give up after 3 s and keep the token", async (t) => {
  t.mock.timers.enable({ apis: ["AbortSignal.timeout"] });
  for (const method of ["syncSession", "resumeSession"]) {
    const b = browser({ fetch: unanswered });
    const auth = loadAuth(b);
    auth.setToken("synthetic-session");
    let result;
    void auth[method]().then((r) => {
      result = r;
    });
    await flush();
    t.mock.timers.tick(2999);
    await flush();
    assert.equal(result, undefined, `${method}: still waiting before the 3 s are over`);
    t.mock.timers.tick(1);
    await flush();
    assert.equal(result, "unreachable", method);
    assert.equal(b.storage.get("artex_token"), "synthetic-session", `${method}: a silent server signs nobody out`);
    assert.deepEqual(urls(b), ["/api/auth/session"], `${method}: one request, no logout`);
    assert.equal(b.window.location.href, "");
  }
});

test("resumeSession forgets a token the server refuses and leaves the page where it is", async () => {
  const b = browser({
    fetch: async (url) => (url === "/api/auth/session" ? { ok: false, status: 401 } : { ok: true, status: 200 }),
  });
  const auth = loadAuth(b);
  auth.setToken("synthetic-session");
  assert.equal(await auth.resumeSession(), "rejected");
  assert.equal(b.storage.has("artex_token"), false);
  assert.equal(auth.getToken(), null, "nothing left for the login page to resume, so it cannot loop");
  // Asked once, signed out once: exactly one request of each, in this order.
  assert.deepEqual(urls(b), ["/api/auth/session", "/api/auth/logout"]);
  assert.equal(b.fetches[0].init.headers.Authorization, "Bearer synthetic-session");
  assert.equal(b.window.location.href, "", "the caller decides where to go; nothing redirects here");
  assert.deepEqual(b.cookieWrites, []);
});

test("resumeSession keeps a token the server could not be asked about", async () => {
  for (const fetch of [networkDown, async () => ({ ok: false, status: 500 })]) {
    const b = browser({ fetch });
    const auth = loadAuth(b);
    auth.setToken("synthetic-session");
    assert.equal(await auth.resumeSession(), "unreachable");
    assert.equal(b.storage.get("artex_token"), "synthetic-session", "a network error signs nobody out");
    assert.deepEqual(urls(b), ["/api/auth/session"], "one request, no logout");
    assert.equal(b.window.location.href, "");
    assert.deepEqual(b.cookieWrites, []);
  }
});

test("resumeSession asks the server exactly once for a session it accepts", async () => {
  const b = browser();
  const auth = loadAuth(b);
  auth.setToken("synthetic-session");
  assert.equal(await auth.resumeSession(), "ok");
  assert.equal(b.storage.get("artex_token"), "synthetic-session");
  assert.deepEqual(urls(b), ["/api/auth/session"]);
  assert.equal(b.fetches[0].init.method, "POST");
  assert.equal(b.fetches[0].init.headers.Authorization, "Bearer synthetic-session");
  assert.equal(b.window.location.href, "");
});

test("the mock demo has no server session to sync", async () => {
  const b = browser({ fetch: async () => ({ ok: false, status: 401 }) });
  const auth = loadAuth(b, { env: { NEXT_PUBLIC_MOCK: "1" } });
  assert.equal(await auth.resumeSession(), "ok");
  assert.equal(auth.getToken(), "mock-demo");
  assert.equal(b.fetches.length, 0);
});

test("a 401 from the API ends the session through the server, not through document.cookie", async () => {
  const b = browser({
    fetch: async (url) =>
      url === "/api/auth/logout" ? { ok: true, status: 200 } : { ok: false, status: 401, json: async () => ({}) },
  });
  const { http } = loadApi(b);
  b.storage.set("artex_token", "synthetic-session");
  await assert.rejects(http("/tasks"), /Unauthorized/);
  assert.equal(b.storage.has("artex_token"), false);
  assert.deepEqual(b.cookieWrites, []);
  assert.equal(logouts(b).length, 1);
  assert.equal(b.window.location.href, "/login");
  assert.equal(logouts(b)[0].hrefAtCall, "", "the page leaves only after the cookie was expired");
});

test("a 401 still leads to the login page when the logout request is never answered", async (t) => {
  t.mock.timers.enable({ apis: ["AbortSignal.timeout"] });
  const b = browser({
    fetch: (url, init) =>
      url === "/api/auth/logout" ? unanswered(url, init) : { ok: false, status: 401, json: async () => ({}) },
  });
  const { http } = loadApi(b);
  b.storage.set("artex_token", "synthetic-session");
  let outcome;
  void http("/tasks").then(
    () => {
      outcome = "resolved";
    },
    (err) => {
      outcome = err.message;
    },
  );
  await flush();
  assert.equal(b.storage.has("artex_token"), false);
  assert.equal(logouts(b).length, 1);
  t.mock.timers.tick(2999);
  await flush();
  assert.equal(outcome, undefined, "still waiting before the 3 s are over");
  assert.equal(b.window.location.href, "");
  t.mock.timers.tick(1);
  await flush();
  assert.equal(outcome, "Unauthorized", "http() settles once the logout request was given up");
  assert.equal(b.window.location.href, "/login");
  assert.equal(logouts(b).length, 1);
  assert.deepEqual(b.cookieWrites, []);
});

test("a failed request other than 401 leaves the session alone", async () => {
  const b = browser({ fetch: async () => ({ ok: false, status: 500, json: async () => ({ error: "boom" }) }) });
  const { http } = loadApi(b);
  b.storage.set("artex_token", "synthetic-session");
  await assert.rejects(http("/tasks"), /boom/);
  assert.equal(b.storage.get("artex_token"), "synthetic-session");
  assert.equal(logouts(b).length, 0);
  assert.equal(b.window.location.href, "");
  assert.deepEqual(b.cookieWrites, []);
});

test("a 401 on the HAR download ends the session through the server", async () => {
  const b = browser({
    fetch: async (url) => (url === "/api/auth/logout" ? { ok: true, status: 200 } : { ok: false, status: 401 }),
  });
  const { api } = loadApi(b);
  b.storage.set("artex_token", "synthetic-session");
  await assert.rejects(api.trafficExportHAR(), /Unauthorized/);
  assert.equal(b.storage.has("artex_token"), false);
  assert.deepEqual(b.cookieWrites, []);
  assert.equal(logouts(b).length, 1);
  assert.equal(b.window.location.href, "/login");
});

test("an unauthorized event stream ends the session through the server", async () => {
  let stream;
  const b = browser();
  const { openSSE } = loadApi(b, { onSSE: (_instance, s) => (stream = s) });
  b.storage.set("artex_token", "synthetic-session");
  openSSE("/api/exploration/activity/stream");
  assert.equal(stream.getToken(), "synthetic-session");
  stream.unauthorized();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(b.storage.has("artex_token"), false);
  assert.deepEqual(b.cookieWrites, []);
  assert.equal(logouts(b).length, 1);
  assert.equal(b.window.location.href, "/login");
});

test("clearToken sets artex_logged_out and non-explicit setToken preserves it", async () => {
  const b = browser();
  const auth = loadAuth(b);
  auth.setToken("synthetic-session");
  await auth.clearToken();
  assert.equal(b.sessionMap.get("artex_logged_out"), "1");

  // Non-explicit setToken (e.g. WKWebView auto-script) must not clear artex_logged_out.
  auth.setToken("auto-injected");
  assert.equal(b.sessionMap.get("artex_logged_out"), "1");

  // Explicit interactive login clears artex_logged_out.
  auth.setToken("interactive-session", { explicit: true });
  assert.equal(b.sessionMap.has("artex_logged_out"), false);

  // Also safe when sessionStorage is absent.
  const authNoSessionStorage = loadAuth(browser(), { withSessionStorage: false });
  authNoSessionStorage.setToken("x", { explicit: true });
  await authNoSessionStorage.clearToken();
});

test("getAuthStatus returns private_mode and session_id or null on failure", async () => {
  const okBrowser = browser({
    fetch: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ initialized: true, private_mode: true, session_id: "sess-xyz" }),
    }),
  });
  const okAuth = loadAuth(okBrowser);
  okAuth.setToken("tok");
  assert.deepEqual(await okAuth.getAuthStatus(), {
    initialized: true,
    private_mode: true,
    session_id: "sess-xyz",
  });
  assert.equal(okBrowser.fetches[0].url, "/api/auth/status");
  assert.equal(okBrowser.fetches[0].init.headers.Authorization, "Bearer tok");

  const errBrowser = browser({ fetch: async () => ({ ok: false, status: 503 }) });
  assert.equal(await loadAuth(errBrowser).getAuthStatus(), null);
  assert.equal(await loadAuth(browser({ fetch: networkDown })).getAuthStatus(), null);
});

test("401 invokes onUnauthorized synchronously before logout finishes and throws ApiError(401)", async () => {
  let wipedBeforeLogout = false;
  const b = browser({
    fetch: async (url) => {
      if (url === "/api/auth/logout") {
        assert.equal(wipedBeforeLogout, true);
        return { ok: true, status: 200 };
      }
      return { ok: false, status: 401, json: async () => ({}) };
    },
  });
  const { http, onUnauthorized } = loadApi(b);
  onUnauthorized(() => {
    wipedBeforeLogout = true;
  });
  b.storage.set("artex_token", "synthetic-session");
  await assert.rejects(http("/conversations"), (err) => err.status === 401 && /Unauthorized/.test(err.message));
  assert.equal(wipedBeforeLogout, true);
  assert.equal(b.sessionMap.get("artex_logged_out"), "1");
});

test("deleteChatUpload sends DELETE /api/chat/upload with scope, id, and name", async () => {
  const b = browser({
    fetch: async () => ({ ok: true, status: 200, json: async () => ({ deleted: true }) }),
  });
  const { api } = loadApi(b);
  b.storage.set("artex_token", "synthetic-session");
  await api.deleteChatUpload("session", "conv-42", "notes 1.txt");
  assert.equal(b.fetches.length, 1);
  assert.equal(b.fetches[0].url, "/api/chat/upload?scope=session&id=conv-42&name=notes+1.txt");
  assert.equal(b.fetches[0].init.method, "DELETE");
  assert.equal(b.fetches[0].init.headers.Authorization, "Bearer synthetic-session");
});

test("clearToken and endSession wipe sensitive localStorage/sessionStorage keys and use location.replace", async () => {
  const b = browser({
    fetch: async (url) => (url === "/api/auth/logout" ? { ok: true, status: 200 } : { ok: false, status: 401 }),
  });
  const auth = loadAuth(b);
  const { api, onUnauthorized } = loadApi(b);
  let unauthorizedCount = 0;
  onUnauthorized(() => {
    unauthorizedCount++;
  });

  const sensitiveKeys = [
    "artex.chat.last-conversation",
    "artex.chat.collapsed-agents",
    "artex-active-company",
    "artex_task_list_filters",
    "artex_finding_list_preferences",
    "artex_task_list_sort",
    "artex_task_findings_sort",
    "traffic-sort",
    "artex-update-dismissed",
  ];
  for (const key of sensitiveKeys) b.storage.set(key, "sensitive");
  b.storage.set("artex.locale", "zh-CN");
  b.sessionMap.set("artex_studio_text_profile:1", "4");
  b.sessionMap.set("artex_studio_text_profile:2", "9");
  auth.setToken("tok-1");

  await auth.clearToken();
  assert.equal(unauthorizedCount, 1);
  for (const key of sensitiveKeys) assert.equal(b.storage.has(key), false, `${key} should be cleared`);
  assert.equal(b.storage.get("artex.locale"), "zh-CN", "locale preference stays across normal logout");
  assert.equal(b.sessionMap.has("artex_studio_text_profile:1"), false);
  assert.equal(b.sessionMap.has("artex_studio_text_profile:2"), false);
  assert.equal(b.sessionMap.get("artex_logged_out"), "1");

  // Direct 401 via API wipes keys and uses location.replace('/login').
  b.storage.set("artex-active-company", "secret-co");
  b.sessionMap.set("artex_studio_text_profile:7", "3");
  auth.setToken("tok-2", { explicit: true });
  await assert.rejects(api.report("t-1"), /Unauthorized/);
  assert.equal(b.storage.has("artex-active-company"), false);
  assert.equal(b.sessionMap.has("artex_studio_text_profile:7"), false);
  assert.equal(b.window.location.replaced, "/login");
});

test("getAuthStatus throws 401 and clears session on HTTP 401", async () => {
  const b = browser({
    fetch: async (url) => (url === "/api/auth/logout" ? { ok: true, status: 200 } : { ok: false, status: 401 }),
  });
  const auth = loadAuth(b);
  auth.setToken("tok");
  b.storage.set("artex.chat.last-conversation", "12");
  await assert.rejects(auth.getAuthStatus(), (err) => err.status === 401);
  assert.equal(auth.getToken(), null);
  assert.equal(b.storage.has("artex.chat.last-conversation"), false);
});

test("all direct fetch endpoints end the session on HTTP 401", async () => {
  const calls = [
    (api) => api.workspaceUpload("", [{ name: "a.txt" }]),
    (api) => api.workspaceDownload("a.txt"),
    (api) => api.exportFindings({ format: "json", scope: "all" }),
    (api) => api.downloadFindingTrafficBody("f1", "b1", "request"),
    (api) => api.trafficBlob("deadbeef"),
    (api) => api.report("t-1"),
    (api) => api.chatUpload("task", "t-1", [{ name: "a.txt", size: 10 }]),
    (api) => api.uploadSkill({ name: "s.zip" }),
    (api) => api.interceptGetToolConfig(),
    (api) => api.interceptSetToolConfig(["bash"]),
    (api) => api.logsHistory(0, 50),
  ];
  for (const invoke of calls) {
    const b = browser({
      fetch: async (url) =>
        url === "/api/auth/logout" ? { ok: true, status: 200 } : { ok: false, status: 401, json: async () => ({}) },
    });
    const { api, onUnauthorized } = loadApi(b);
    let wiped = false;
    onUnauthorized(() => {
      wiped = true;
    });
    b.storage.set("artex_token", "synthetic-session");
    b.storage.set("artex.chat.last-conversation", "99");
    await assert.rejects(invoke(api), /Unauthorized/);
    assert.equal(wiped, true);
    assert.equal(b.storage.has("artex_token"), false);
    assert.equal(b.storage.has("artex.chat.last-conversation"), false);
    assert.equal(b.window.location.replaced, "/login");
  }
});

test("private mode keeps tokens in RAM only, absorbs injected storage, and skips artex_logged_out", async () => {
  // 1. Pre-injected localStorage["artex_token"] (e.g. OpenCode Privat.app WebView) is absorbed
  // into RAM and removed from localStorage as soon as private_mode=true is confirmed.
  const b = browser({
    fetch: async (url) => {
      if (url === "/api/auth/status") {
        return { ok: true, status: 200, json: async () => ({ initialized: true, private_mode: true, session_id: "priv-1" }) };
      }
      return { ok: true, status: 200, json: async () => ({}) };
    },
  });
  b.storage.set("artex_token", "injected-priv-token");
  const auth = loadAuth(b);
  const status = await auth.getAuthStatus();
  assert.equal(status.private_mode, true);
  assert.equal(b.storage.has("artex_token"), false, "artex_token must be removed from localStorage in private mode");
  assert.equal(auth.getToken(), "injected-priv-token", "token remains accessible from RAM");

  // 2. setToken in private mode stores in RAM only and never writes localStorage or sessionStorage.
  auth.setToken("new-priv-token", { explicit: true });
  assert.equal(b.storage.has("artex_token"), false);
  assert.equal(auth.getToken(), "new-priv-token");

  // 3. clearToken in private mode wipes RAM token and skips writing artex_logged_out.
  await auth.clearToken();
  assert.equal(auth.getToken(), null);
  assert.equal(b.sessionMap.has("artex_logged_out"), false);

  // 4. endSession in private mode also skips writing artex_logged_out and single-flights concurrent 401s.
  const b401 = browser({
    fetch: async (url) => (url === "/api/auth/logout" ? { ok: true, status: 200 } : { ok: false, status: 401, json: async () => ({}) }),
  });
  const instances = [];
  const { http, openSSE } = loadApi(b401, {
    privateMode: true,
    onSSE: (instance) => instances.push(instance),
  });
  b401.storage.set("artex_token", "priv-tok-2");
  const s1 = openSSE("/api/logs/stream");
  const s2 = openSSE("/api/logs/stream");
  s2.close();
  assert.equal(s2.closed, true);
  await Promise.all([
    assert.rejects(http("/tasks"), /Unauthorized/),
    assert.rejects(http("/conversations"), /Unauthorized/),
  ]);
  assert.equal(s1.closed, true, "open SSE stream must auto-close on 401");
  assert.equal(logouts(b401).length, 1, "concurrent 401s must single-flight /api/auth/logout");
  assert.equal(b401.storage.has("artex_token"), false);
  assert.equal(b401.sessionMap.has("artex_logged_out"), false);
});
