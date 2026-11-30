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
  const cookieWrites = [];
  const fetches = [];
  const window = { location: { protocol, href: "" } };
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
  };
  const fetchStub = async (url, init) => {
    fetches.push({ url, init, hrefAtCall: window.location.href });
    return fetch ? fetch(url, init) : { ok: true, status: 200, json: async () => ({}) };
  };
  return { storage, cookieWrites, fetches, window, document, localStorage, fetch: fetchStub };
}

function loadAuth(b, { env = {} } = {}) {
  const exports = {};
  vm.runInNewContext(authOutput, {
    exports,
    process: { env },
    document: b.document,
    window: b.window,
    localStorage: b.localStorage,
    fetch: b.fetch,
    AbortSignal,
  });
  return exports.auth;
}

function loadApi(b, { onSSE } = {}) {
  const exports = {};
  vm.runInNewContext(apiOutput, {
    exports,
    process: { env: {} },
    document: b.document,
    window: b.window,
    localStorage: b.localStorage,
    fetch: b.fetch,
    AbortSignal,
    URLSearchParams,
    require(name) {
      if (name === "@/lib/mock/enabled") return { MOCK: false };
      if (name === "@/lib/mock/handler") return { mockHandle: () => assert.fail("unexpected mock request") };
      if (name === "@/lib/sse") {
        return {
          SSEStream: class {
            constructor(url, getToken, unauthorized) {
              onSSE?.({ url, getToken, unauthorized });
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
  const { openSSE } = loadApi(b, { onSSE: (s) => (stream = s) });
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
