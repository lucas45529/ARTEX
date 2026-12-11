import * as jsx from "react/jsx-runtime";

import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { setImmediate } from "node:timers/promises";
import vm from "node:vm";

function compile(path) {
  const file = new URL(`../src/app/(main)/${path}.tsx`, import.meta.url);
  return ts.transpileModule(readFileSync(file, "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, target: ts.ScriptTarget.ES2022 },
  }).outputText;
}

const dashboard = compile("dashboard/page");
const header = compile("_components/main-content");
const partial = "Some dashboard data could not be refreshed.";
const failed = () => Promise.reject(new Error("synthetic failure"));

// Run the actual TSX with synthetic responses and a manually driven clock.
// Capture state and effects without a browser. Check the rendered text after each simulated response.
function mount(code, overrides = {}) {
  const api = {
    tasks: async () => ({ tasks: [] }),
    findings: async () => [],
    stats: async () => ({ llm_configured: true }),
    settings: async () => ({ traffic_capture: true }),
    interceptPending: async () => [{ id: 1 }],
    activity: async () => ({ items: [] }),
    tokenStats: async () => ({}),
    conversationTokens: async () => [],
    traffic: async () => ({ exchanges: [] }),
    assetCounts: async () => ({}),
    agents: async () => [],
    mcpServers: async () => [],
    skills: async () => [],
    tools: async () => [],
    llmProfiles: async () => [],
    usageStats: async () => ({}),
    ...overrides,
  };
  // Keep the API functions stable when a test changes the next response.
  const methods = Object.fromEntries(Object.keys(api).map((name) => [name, (...args) => api[name](...args)]));
  const state = [];
  const effects = [];
  const timers = new Set();
  let index = 0;
  let writes = 0;
  function useState(initial) {
    const pos = index++;
    if (!(pos in state)) state[pos] = typeof initial === "function" ? initial() : initial;
    return [
      state[pos],
      (value) => {
        writes++;
        state[pos] = typeof value === "function" ? value(state[pos]) : value;
      },
    ];
  }
  const modules = {
    react: {
      useState,
      useRef: (initial) => useState({ current: initial })[0],
      useMemo: (fn) => fn(),
      useCallback: (fn) => fn,
      useEffect: (fn) => effects.push(fn),
    },
    "react/jsx-runtime": jsx,
    "next/navigation": { usePathname: () => "/dashboard/" },
    "@/lib/api": { api: methods },
    "@/lib/utils": { cn: () => "" },
    "@/lib/format": { formatTokens: String },
    "@/i18n": { t: (key, vars) => key.replace(/\{(\w+)\}/g, (_, name) => vars[name]) },
    "@/lib/private-session-context": { usePrivateSession: () => ({ statusKnown: true }) },
    "@/stores/company/company-store": { useActiveCompany: () => undefined },
    "@/hooks/use-current-user": { useCurrentUser: () => ({}) },
    "@/lib/local-storage.client": { getLocalStorageValue: () => null, setLocalStorageValue: () => undefined },
    "@/lib/polling": {
      setVisibleInterval: (fn) => {
        timers.add(fn);
        return () => timers.delete(fn);
      },
    },
  };
  const passthrough = ({ children }) => children ?? null;
  const presentation = new Proxy({}, { get: () => passthrough });
  const exports = {};
  vm.runInNewContext(code, { exports, require: (id) => modules[id] ?? presentation });
  const component = exports.default ?? exports.MainContent;
  const render = () => {
    index = 0;
    return component({});
  };
  const text = () => renderToStaticMarkup(render()).replace(/<[^>]+>/g, "");
  const first = text();
  modules.react.useEffect = () => undefined;
  const cleanup = effects.map((fn) => fn());
  return {
    api,
    first,
    text,
    timers,
    render,
    writes: () => writes,
    async tick() {
      for (const fn of timers) void fn();
      await setImmediate();
    },
    unmount() {
      for (const stop of cleanup) stop?.();
    },
  };
}

test("unresolved data is not a negative result, even in the upper card", () => {
  const view = mount(dashboard);
  assert.match(view.first, /LLM configLoading…Traffic captureLoading…/);
  assert.doesNotMatch(view.first, /Capture is off|No pending interception approvals/);
  view.unmount();
});

test("a failed counter does not hide other results; valid false and empty values recover", async () => {
  const view = mount(dashboard, { tokenStats: failed });
  await setImmediate();
  assert.match(view.text(), /LLM configConfiguredTraffic captureOn.*Pending approvals \(1\)/);
  assert.ok(view.text().includes(partial));
  view.api.settings = async () => ({ traffic_capture: false });
  view.api.stats = async () => ({ llm_configured: false });
  view.api.interceptPending = async () => [];
  await view.tick();
  assert.match(view.text(), /LLM configNot configuredTraffic captureOff.*No pending interception approvals/);
  view.api.tokenStats = async () => ({});
  await view.tick();
  assert.ok(!view.text().includes(partial));
  view.unmount();
});

test("invalid or failed status replaces stale values in both cards; unrelated rows still load", async () => {
  const view = mount(dashboard);
  await setImmediate();
  assert.match(view.text(), /Recording/);
  view.api.settings = failed;
  view.api.stats = async () => ({});
  await view.tick();
  assert.match(view.text(), /LLM configFailed to loadTraffic captureFailed to load.*Pending approvals \(1\)/);
  assert.doesNotMatch(view.text(), /Recording|Capture is off/);
  view.api.interceptPending = failed;
  view.api.settings = async () => ({ traffic_capture: true });
  await view.tick();
  assert.match(view.text(), /Traffic captureOn.*Failed to load/);
  assert.doesNotMatch(view.text(), /Pending approvals \(1\)|No pending interception approvals/);
  view.unmount();
});

test("a stalled response does not block later updates, overlap or write after unmount", async () => {
  const late = Promise.withResolvers();
  let calls = 0;
  const view = mount(dashboard, {
    settings: () => {
      calls++;
      return late.promise;
    },
  });
  await setImmediate();
  assert.match(view.text(), /LLM configConfiguredTraffic captureLoading…/);
  view.api.stats = async () => ({ llm_configured: false });
  await view.tick();
  assert.match(view.text(), /LLM configNot configuredTraffic captureLoading…/);
  assert.equal(calls, 1);
  view.unmount();
  const writes = view.writes();
  late.resolve({ traffic_capture: true });
  await setImmediate();
  assert.equal(view.writes(), writes);
  assert.equal(view.timers.size, 0);
});

test("partial-data warning only clears after all failed groups recover", async () => {
  const view = mount(dashboard, { tasks: failed, assetCounts: failed });
  await setImmediate();
  assert.ok(view.text().includes(partial));
  view.api.tasks = async () => ({ tasks: [] });
  await view.tick();
  assert.ok(view.text().includes(partial));
  view.api.assetCounts = async () => ({});
  await view.tick();
  assert.ok(!view.text().includes(partial));
  view.unmount();
});

test("an open header updates its version and preserves warnings across a health failure", async () => {
  const view = mount(header, { health: async () => ({ version: "v1.0", isolation: { mode: "degraded" } }) });
  await setImmediate();
  assert.match(view.text(), /Version · 1\.0/);
  view.api.health = failed;
  await view.tick();
  assert.match(view.text(), /Agent isolation is degraded.*Version · Failed to load/);
  view.api.health = async () => ({ build: { version: "v2.0" } });
  await view.tick();
  assert.match(view.text(), /Version · 2\.0/);
  view.api.health = async () => ({ version: "dev", build: { commit: "1234567890" } });
  await view.tick();
  assert.match(view.text(), /Version · dev \(1234567\)/);
  view.api.health = async () => ({});
  await view.tick();
  assert.match(view.text(), /Version · Failed to load/);
  view.unmount();
});

test("initial version load and refresh cannot overlap or update an unmounted header", async () => {
  const late = Promise.withResolvers();
  let calls = 0;
  const view = mount(header, {
    health: () => {
      calls++;
      return late.promise;
    },
  });
  await view.tick();
  assert.equal(calls, 1);
  assert.match(view.text(), /Version · Loading…/);
  view.unmount();
  const writes = view.writes();
  late.resolve({ version: "v1.0" });
  await setImmediate();
  assert.equal(view.writes(), writes);
  assert.equal(view.timers.size, 0);
});

test("version refreshes in place, dismissed notices stay closed until the next release", async () => {
  const view = mount(header, { health: async () => ({ version: "v1", latest_version: "2" }) });
  await setImmediate();
  assert.match(view.text(), /ARTEX 2 is available/);
  function dismiss(tree) {
    if (Array.isArray(tree)) return tree.some(dismiss);
    if (!tree?.props) return false;
    if (tree.props["aria-label"] === "Dismiss update notice") {
      tree.props.onClick();
      return true;
    }
    return dismiss(tree.props.children);
  }
  assert.equal(dismiss(view.render()), true);
  view.api.health = async () => ({ version: "v1.1", latest_version: "2" });
  await view.tick();
  assert.match(view.text(), /Version · 1\.1/);
  assert.doesNotMatch(view.text(), /ARTEX 2 is available/);
  view.api.health = async () => ({ version: "v2", latest_version: "3" });
  await view.tick();
  assert.match(view.text(), /ARTEX 3 is available/);
  view.unmount();
});

test("a missing version cannot suppress a newly returned warning", async () => {
  const view = mount(header, { health: async () => ({ isolation: { mode: "degraded", reason: "example" } }) });
  await setImmediate();
  assert.match(view.text(), /Agent isolation is degraded.*Version · Failed to load/);
  view.unmount();
});

test("a later stalled poll cannot display a previously confirmed status as current forever", async () => {
  const view = mount(dashboard);
  await setImmediate();
  assert.match(view.text(), /Recording/);
  const next = Promise.withResolvers();
  let calls = 0;
  view.api.settings = () => {
    calls++;
    return next.promise;
  };
  await view.tick();
  await view.tick();
  assert.match(view.text(), /Traffic captureLoading…/);
  assert.doesNotMatch(view.text(), /Recording|Capture is off/);
  assert.equal(calls, 1);
  next.resolve({ traffic_capture: false });
  await setImmediate();
  assert.match(view.text(), /Traffic captureOff/);
  view.unmount();
});

test("a stuck update marks the previous version as unconfirmed until it resolves", async () => {
  const view = mount(header, { health: async () => ({ version: "v1" }) });
  await setImmediate();
  assert.match(view.text(), /Version · 1/);
  const next = Promise.withResolvers();
  let calls = 0;
  view.api.health = () => {
    calls++;
    return next.promise;
  };
  await view.tick();
  await view.tick();
  assert.match(view.text(), /Version · Loading…/);
  assert.equal(calls, 1);
  next.resolve({ version: "v2" });
  await setImmediate();
  assert.match(view.text(), /Version · 2/);
  view.unmount();
});

test("a missed refresh flags old data without issuing another request to the same group", async () => {
  for (const [field, value] of [
    ["tasks", { tasks: [] }],
    ["tokenStats", {}],
    ["assetCounts", {}],
  ]) {
    const view = mount(dashboard);
    await setImmediate();
    const next = Promise.withResolvers();
    let calls = 0;
    view.api[field] = () => {
      calls++;
      return next.promise;
    };
    await view.tick();
    await view.tick();
    assert.ok(view.text().includes(partial), field);
    assert.equal(calls, 1);
    next.resolve(value);
    await setImmediate();
    assert.ok(!view.text().includes(partial));
    view.unmount();
  }
});
