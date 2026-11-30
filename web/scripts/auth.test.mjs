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

function loadAuth(b) {
  const exports = {};
  vm.runInNewContext(authOutput, {
    exports,
    process: { env: {} },
    document: b.document,
    window: b.window,
    localStorage: b.localStorage,
    fetch: b.fetch,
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
