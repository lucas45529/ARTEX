import * as jsx from "react/jsx-runtime";

import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { setImmediate } from "node:timers/promises";
import vm from "node:vm";

function compile(path) {
  const file = new URL(path, import.meta.url);
  return ts.transpileModule(readFileSync(file, "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, target: ts.ScriptTarget.ES2022 },
  }).outputText;
}

const dashboard = compile("../src/app/(main)/dashboard/page.tsx");
const header = compile("../src/app/(main)/_components/main-content.tsx");
const status = compile("../src/lib/status.ts");
const statusBadge = compile("../src/components/status-badge.tsx");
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
  const calls = Object.fromEntries(Object.keys(api).map((name) => [name, 0]));
  const methods = Object.fromEntries(
    Object.keys(api).map((name) => [
      name,
      (...args) => {
        calls[name]++;
        return api[name](...args);
      },
    ]),
  );
  const state = [];
  const effects = [];
  const timers = new Map();
  let index = 0;
  const writes = [];
  function useState(initial) {
    const pos = index++;
    if (!(pos in state)) state[pos] = typeof initial === "function" ? initial() : initial;
    return [
      state[pos],
      (value) => {
        writes.push(state[pos]);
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
    "@/components/ui/progress": { Progress: "progress" },
    "@/lib/utils": { cn: () => "" },
    "@/lib/format": { formatTokens: String },
    "@/i18n": { t: (key, vars) => key.replace(/\{(\w+)\}/g, (_, name) => vars[name]) },
    "@/lib/private-session-context": { usePrivateSession: () => ({ statusKnown: true }) },
    "@/stores/company/company-store": { useActiveCompany: () => undefined },
    "@/hooks/use-current-user": { useCurrentUser: () => ({}) },
    "@/lib/local-storage.client": { getLocalStorageValue: () => null, setLocalStorageValue: () => undefined },
    "@/lib/polling": {
      setVisibleInterval: (fn, interval) => {
        timers.set(fn, interval);
        return () => timers.delete(fn);
      },
    },
  };
  const passthrough = ({ children }) => children ?? null;
  const presentation = new Proxy({}, { get: () => passthrough });
  const load = (source) => {
    const exports = {};
    vm.runInNewContext(source, { exports, require: (id) => modules[id] ?? presentation });
    return exports;
  };
  modules["@/lib/status"] = load(status);
  modules["@/components/status-badge"] = load(statusBadge);
  const exports = load(code);
  const component = exports.default ?? exports.MainContent;
  const render = () => {
    index = 0;
    return component({});
  };
  const markup = () => renderToStaticMarkup(render());
  const text = () => markup().replace(/<[^>]+>/g, "");
  const first = text();
  modules.react.useEffect = () => undefined;
  const cleanup = effects.map((fn) => fn());
  return {
    api,
    calls,
    first,
    text,
    markup,
    timers,
    render,
    state: () => [...state],
    writes: () => writes.length,
    writesFrom: (value) => writes.filter((previous) => previous === value).length,
    async tick(interval) {
      for (const [fn, delay] of timers) {
        if (interval === undefined || delay === interval) void fn();
      }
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
  const view = mount(dashboard, { conversationTokens: failed });
  await setImmediate();
  assert.match(view.text(), /LLM configConfiguredTraffic captureOn.*Pending approvals \(1\)/);
  assert.ok(view.text().includes(partial));
  view.api.settings = async () => ({ traffic_capture: false });
  view.api.stats = async () => ({ llm_configured: false });
  view.api.interceptPending = async () => [];
  await view.tick();
  assert.match(view.text(), /LLM configNot configuredTraffic captureOff.*No pending interception approvals/);
  view.api.conversationTokens = async () => [];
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
    ["conversationTokens", []],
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

test("dashboard polls only consumed sources once at their original intervals, including failures", async () => {
  const fast = ["tasks", "findings", "stats", "settings", "interceptPending", "activity", "conversationTokens"];
  const slow = ["traffic", "assetCounts", "llmProfiles", "usageStats"];
  const unused = ["tokenStats", "agents", "mcpServers", "skills", "tools"];
  for (const rejectConsumed of [false, true]) {
    const overrides = Object.fromEntries(
      [...unused, ...(rejectConsumed ? [...fast, ...slow] : [])].map((name) => [name, failed]),
    );
    const view = mount(dashboard, overrides);
    try {
      const expected = (fastCount, slowCount) =>
        Object.fromEntries([
          ...fast.map((name) => [name, fastCount]),
          ...slow.map((name) => [name, slowCount]),
          ...unused.map((name) => [name, 0]),
        ]);
      await setImmediate();
      assert.deepEqual(
        [...view.timers.values()].sort((a, b) => a - b),
        [5000, 5000, 15000],
      );
      assert.deepEqual(view.calls, expected(1, 1));
      await view.tick(5000);
      assert.deepEqual(view.calls, expected(2, 1));
      await view.tick(15000);
      assert.deepEqual(view.calls, expected(2, 2));
      assert.equal(view.text().includes(partial), rejectConsumed);
      assert.match(
        view.text(),
        rejectConsumed
          ? /LLM configFailed to loadTraffic captureFailed to load/
          : /LLM configConfiguredTraffic captureOn.*Pending approvals \(1\)/,
      );
    } finally {
      view.unmount();
    }
  }
});

test("equal status responses retain state identity but changed values become visible", async () => {
  const view = mount(dashboard, { interceptPending: async () => [] });
  const statuses = () => view.state().filter((value) => value?.state === "ready");
  try {
    await setImmediate();
    const initial = statuses();
    assert.equal(initial.length, 3);
    assert.match(view.text(), /LLM configConfiguredTraffic captureOn.*No pending interception approvals/);
    await view.tick(5000);
    const unchanged = statuses();
    assert.equal(unchanged.length, 3);
    unchanged.forEach((value, index) => {
      assert.equal(value, initial[index]);
      assert.equal(view.writesFrom(initial[index]), 0);
    });
    view.api.stats = async () => ({ llm_configured: false });
    view.api.settings = async () => ({ traffic_capture: false });
    view.api.interceptPending = async () => [{ id: 1 }];
    await view.tick(5000);
    assert.match(view.text(), /LLM configNot configuredTraffic captureOff.*Pending approvals \(1\)/);
    const changed = statuses();
    assert.equal(changed.length, 3);
    changed.forEach((value, index) => {
      assert.notEqual(value, initial[index]);
      assert.equal(view.writesFrom(initial[index]), 1);
    });
    view.api.interceptPending = async () => [{ id: 1, tool_name: "updated label" }];
    await view.tick(5000);
    assert.match(view.text(), /Pending approvals \(1\).*updated label/);
  } finally {
    view.unmount();
  }
});

test("visible token usage combines tasks and conversations after a failed conversation refresh recovers", async () => {
  const created_at = new Date().toISOString();
  const view = mount(dashboard, {
    tasks: async () => ({
      tasks: [
        {
          id: "synthetic-a",
          status: "done",
          description: "Synthetic A",
          created_at,
          tokens: { input_tokens: 100, output_tokens: 10, cache_read_tokens: 40, cache_write_tokens: 7 },
        },
        {
          id: "synthetic-b",
          status: "done",
          description: "Synthetic B",
          created_at,
          tokens: { input_tokens: 200, output_tokens: 20, cache_read_tokens: 50, cache_write_tokens: 11 },
        },
      ],
    }),
    conversationTokens: failed,
  });
  try {
    await setImmediate();
    assert.ok(view.text().includes(partial));
    assert.match(view.text(), /Token usage330In 300 \(incl\. cache 90\) · Out 30/);
    view.api.conversationTokens = async () => [
      { created_at, input_tokens: 300, output_tokens: 30, cache_read_tokens: 60, cache_write_tokens: 13 },
    ];
    await view.tick(5000);
    const text = view.text();
    assert.ok(!text.includes(partial));
    assert.match(text, /Token usage660In 600 \(incl\. cache 150\) · Out 60/);
    assert.match(text, /Total \(input\+output\)6602 tasks/);
    assert.match(text, /Input \(uncached\)450Cache hits150Output60Cache hit rate25%/);
  } finally {
    view.unmount();
  }
});

function syntheticTask(id, overrides = {}) {
  return {
    id,
    description: `Synthetic ${id}`,
    status: "done",
    created_at: "2026-12-01T12:00:00Z",
    ...overrides,
  };
}

function taskOverview(text) {
  const start = text.indexOf("Active tasks");
  const end = text.indexOf("Confirmed findings", start);
  assert.ok(start >= 0 && end > start, "task overview is rendered");
  return text.slice(start, end);
}

function taskRows(view) {
  const body = view.markup().match(/<tbody\b[^>]*>([\s\S]*?)<\/tbody>/)?.[1];
  assert.notEqual(body, undefined, "task table is rendered");
  return [...body.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/g)].map((row) =>
    [...row[1].matchAll(/<td\b[^>]*>([\s\S]*?)<\/td>/g)].map((cell) => cell[1].replace(/<[^>]+>/g, "")),
  );
}

test("task overview counts all seven statuses, including a failed singleton, without hiding failures", async () => {
  const statuses = ["created", "queued", "running", "paused", "done", "failed", "timeout"];
  const labels = ["Created", "Queued", "Running", "Paused", "Completed", "Failed", "Timed out"];
  const tasks = statuses.flatMap((status, index) =>
    Array.from({ length: index + 1 }, (_, n) =>
      syntheticTask(`${status}-${n}`, { status, goals_total: 3, goals_met: 3 }),
    ),
  );
  const view = mount(dashboard, { tasks: async () => ({ tasks }) });
  try {
    await setImmediate();
    const overview = taskOverview(view.text());
    for (const [index, label] of labels.entries()) assert.ok(overview.includes(`${label} ${index + 1}`), label);
    assert.match(overview, /3\s*\/\s*28/);
    assert.doesNotMatch(overview, /No tasks|Goals incomplete|Outcome unverified/);

    view.api.tasks = async () => ({ tasks: [syntheticTask("failure", { status: "failed" })] });
    await view.tick(5000);
    assert.match(taskOverview(view.text()), /Failed 1/);
    assert.doesNotMatch(taskOverview(view.text()), /Completed|No tasks/);
    assert.equal(taskRows(view)[0][1], "Failed");
  } finally {
    view.unmount();
  }
});

test("loading and failed task reads cannot invent an empty list; confirmed empty and nonempty reads recover", async () => {
  const pending = Promise.withResolvers();
  const view = mount(dashboard, { tasks: () => pending.promise });
  try {
    assert.match(taskOverview(view.first), /Loading…/);
    assert.doesNotMatch(taskOverview(view.first), /No tasks|0\s*\/\s*0/);
    assert.deepEqual(taskRows(view), [["Loading…"]]);

    pending.reject(new Error("synthetic task read failure"));
    await setImmediate();
    assert.match(taskOverview(view.text()), /Failed to load/);
    assert.doesNotMatch(taskOverview(view.text()), /No tasks|0\s*\/\s*0/);
    assert.deepEqual(taskRows(view), [["Failed to load"]]);

    view.api.tasks = async () => ({ tasks: [] });
    await view.tick(5000);
    assert.match(taskOverview(view.text()), /No tasks/);
    assert.deepEqual(taskRows(view), [["No tasks"]]);

    view.api.tasks = async () => ({ tasks: [syntheticTask("recovered", { status: "queued" })] });
    await view.tick(5000);
    assert.match(taskOverview(view.text()), /Queued 1/);
    assert.doesNotMatch(taskOverview(view.text()), /No tasks|Failed to load/);
    assert.equal(taskRows(view)[0][1], "Queued");

    view.api.tasks = failed;
    await view.tick(5000);
    assert.match(taskOverview(view.text()), /Failed to load/);
    assert.doesNotMatch(taskOverview(view.text()), /No tasks|0\s*\/\s*0|Queued 1/);
    assert.deepEqual(taskRows(view), [["Failed to load"]]);

    view.api.tasks = async () => ({ tasks: [syntheticTask("recovered", { status: "queued" })] });
    await view.tick(5000);
    assert.match(taskOverview(view.text()), /Queued 1/);
    assert.equal(taskRows(view)[0][1], "Queued");
  } finally {
    view.unmount();
  }
});

test("done outcomes are counted separately and each task row keeps its own verified result", async () => {
  const tasks = [
    syntheticTask("verified", { goals_total: 3, goals_met: 3 }),
    syntheticTask("incomplete", { goals_total: 3, goals_met: 1 }),
    syntheticTask("unknown", { goals_total: 3 }),
  ];
  const view = mount(dashboard, { tasks: async () => ({ tasks }) });
  try {
    await setImmediate();
    const overview = taskOverview(view.text());
    for (const label of ["Completed", "Goals incomplete", "Outcome unverified"]) {
      assert.ok(overview.includes(`${label} 1`), label);
    }
    assert.doesNotMatch(overview, /Completed 3/);
    const rows = taskRows(view);
    assert.deepEqual(
      rows.map((row) => row[1]),
      ["Completed", "Goals incomplete", "Outcome unverified"],
    );
    assert.deepEqual(
      rows.map((row) => row[3]),
      ["3/3", "1/3", "—"],
    );
    assert.ok(
      rows.every((row) => row[2] !== "Idle"),
      "an absent engine mode must stay unknown",
    );
  } finally {
    view.unmount();
  }
});

test("valid zero and partial goal counts are incomplete and only all reached goals recover to completed", async () => {
  const view = mount(dashboard, {
    tasks: async () => ({ tasks: [syntheticTask("progress", { goals_total: 3, goals_met: 3, engine_mode: "idle" })] }),
  });
  try {
    await setImmediate();
    assert.match(taskOverview(view.text()), /Completed 1/);
    for (const met of [0, 1, 2, 3]) {
      view.api.tasks = async () => ({
        tasks: [syntheticTask("progress", { goals_total: 3, goals_met: met, engine_mode: "idle" })],
      });
      await view.tick(5000);
      const expected = met === 3 ? "Completed" : "Goals incomplete";
      assert.ok(taskOverview(view.text()).includes(`${expected} 1`));
      assert.doesNotMatch(
        taskOverview(view.text()),
        met === 3 ? /Goals incomplete|Outcome unverified/ : /Completed|Outcome unverified/,
      );
      const [row] = taskRows(view);
      assert.equal(row[1], expected);
      assert.equal(row[2], "Idle", "an explicitly reported idle engine is preserved");
      assert.equal(row[3], `${met}/3`);
    }
  } finally {
    view.unmount();
  }
});

test("missing, empty, inconsistent and invalid goal counts cannot verify done outcomes", async (t) => {
  const invalid = [
    ["both missing", {}],
    ["met missing", { goals_total: 3 }],
    ["total missing", { goals_met: 0 }],
    ["no goals", { goals_total: 0, goals_met: 0 }],
    ["met exceeds zero total", { goals_total: 0, goals_met: 1 }],
    ["negative total", { goals_total: -1, goals_met: -1 }],
    ["negative met", { goals_total: 3, goals_met: -1 }],
    ["met exceeds total", { goals_total: 3, goals_met: 4 }],
    ["fractional total", { goals_total: 1.5, goals_met: 1.5 }],
    ["fractional met", { goals_total: 3, goals_met: 1.5 }],
    ["string total", { goals_total: "3", goals_met: 3 }],
    ["string met", { goals_total: 3, goals_met: "3" }],
    ["not a number total", { goals_total: NaN, goals_met: 0 }],
    ["not a number met", { goals_total: 3, goals_met: NaN }],
    ["infinite total", { goals_total: Infinity, goals_met: 0 }],
    ["infinite met", { goals_total: 3, goals_met: Infinity }],
    ["null total", { goals_total: null, goals_met: 0 }],
    ["null met", { goals_total: 3, goals_met: null }],
    ["boolean counts", { goals_total: true, goals_met: true }],
  ];
  for (const [name, goals] of invalid) {
    await t.test(name, async () => {
      const view = mount(dashboard, { tasks: async () => ({ tasks: [syntheticTask("unverified", goals)] }) });
      try {
        await setImmediate();
        assert.match(taskOverview(view.text()), /Outcome unverified 1/);
        assert.doesNotMatch(taskOverview(view.text()), /Completed|Goals incomplete/);
        const [row] = taskRows(view);
        assert.equal(row[1], "Outcome unverified");
        assert.notEqual(row[2], "Idle");
        assert.equal(row[3], "—", "invalid counts cannot manufacture progress, including 0/3");

        view.api.tasks = async () => ({ tasks: [syntheticTask("unverified", { goals_total: 1, goals_met: 1 })] });
        await view.tick(5000);
        assert.match(taskOverview(view.text()), /Completed 1/);
        assert.doesNotMatch(taskOverview(view.text()), /Outcome unverified|Goals incomplete/);
        assert.equal(taskRows(view)[0][1], "Completed");
        assert.equal(taskRows(view)[0][3], "1/1");
      } finally {
        view.unmount();
      }
    });
  }
});

// Inspect the actual series and the data passed to the stacked chart, not only the total alongside it.
function dashboardNodes(tree, keep) {
  const found = [];
  function visit(node) {
    if (Array.isArray(node)) {
      for (const child of node) visit(child);
    } else if (node?.props) {
      if (keep(node)) found.push(node.props);
      visit(node.props.children);
    }
  }
  visit(tree);
  return found;
}

function selectUsageTab(view, label) {
  const choices = dashboardNodes(view.render(), (node) => node.type === "button");
  const button = choices.find(({ children }) => {
    const text = renderToStaticMarkup(children).replace(/<[^>]+>/g, "");
    return text === label || text === `${label}Default`;
  });
  assert.ok(button, `missing usage tab: ${label}`);
  button.onClick();
}

function checkBars(view, input, cacheRead, output) {
  const tree = view.render();
  const series = dashboardNodes(tree, ({ props }) => props.stackId != null);
  const charts = dashboardNodes(tree, ({ props }) => Array.isArray(props.data));
  assert.equal(charts.length, 1);
  assert.equal(new Set(series.map(({ stackId }) => stackId)).size, 1);
  assert.deepEqual(series.map(({ dataKey }) => dataKey).sort(), ["cacheRead", "input", "output"]);
  const rows = charts[0].data;
  assert.equal(rows.length, 1);
  const row = rows[0];
  const parts = series.map(({ dataKey }) => row[dataKey]);
  assert.ok(parts.every((value) => Number.isFinite(value) && value >= 0));
  assert.equal(
    parts.reduce((sum, value) => sum + value, 0),
    input + output,
  );
  assert.deepEqual([row.input, row.cacheRead, row.output], [input - cacheRead, cacheRead, output]);
  assert.ok(view.text().includes(`Token usage${input + output}In ${input} (incl. cache ${cacheRead}) · Out ${output}`));
}

const usage = (input, cache, output) => ({
  input_tokens: input,
  cache_read_tokens: cache,
  output_tokens: output,
  cache_write_tokens: 0,
});
const ledger = (rows) => ({
  by_profile: rows.map((row) => ({ ...row, tasks: 1 })),
  daily: rows.map((row) => ({ ...row, date: new Date().toISOString().slice(0, 10) })),
});

for (const source of ["Old", "New"]) {
  test(`${source} daily chart counts cached input once, including empty and excessive cache values`, async () => {
    const view = mount(dashboard);
    try {
      await setImmediate();
      selectUsageTab(view, source);
      for (const [cache, expected] of [
        [150, 150],
        [0, 0],
        [600, 600],
        [780, 600],
        [-8, 0],
      ]) {
        const sample = usage(600, cache, 60);
        view.api.conversationTokens = async () => [{ ...sample, created_at: new Date().toISOString() }];
        view.api.usageStats = async () => ledger([{ ...sample, profile_name: "Unmapped" }]);
        await view.tick();
        checkBars(view, 600, expected, 60);
      }
    } finally {
      view.unmount();
    }
  });
}

test("unmatched, blank and ambiguous ledger names stay separate from the default profile", async () => {
  const view = mount(dashboard, {
    llmProfiles: async () => [
      { id: 1, name: "Primary", is_default: true },
      { id: 2, name: "Shared" },
      { id: 3, name: "Shared" },
      { id: 4, name: "Other" },
    ],
    usageStats: async () =>
      ledger([
        { profile_name: "Primary", ...usage(10, 0, 1) },
        { profile_name: "Removed", ...usage(20, 0, 2) },
        { profile_name: "", ...usage(30, 0, 3) },
        { profile_name: "Shared", ...usage(40, 0, 4) },
        { profile_name: "Other", ...usage(50, 0, 5) },
      ]),
  });
  try {
    await setImmediate();
    selectUsageTab(view, "New");
    checkBars(view, 150, 0, 15);
    selectUsageTab(view, "Primary");
    checkBars(view, 10, 0, 1);
    selectUsageTab(view, "Other");
    checkBars(view, 50, 0, 5);
    selectUsageTab(view, "Unassigned");
    checkBars(view, 90, 0, 9);
    view.api.usageStats = async () => ledger([{ profile_name: "Other", ...usage(70, 0, 7) }]);
    await view.tick(15000);
    checkBars(view, 70, 0, 7);
    assert.doesNotMatch(view.text(), /Unassigned/);
  } finally {
    view.unmount();
  }
});

test("old missing id uses the default, removed explicit ids remain unassigned", async () => {
  const created_at = new Date().toISOString();
  const view = mount(dashboard, {
    llmProfiles: async () => [
      { id: 1, name: "Primary", is_default: true },
      { id: 2, name: "Other" },
    ],
    tasks: async () => ({
      tasks: [
        { id: "old", status: "done", description: "Sample", created_at, llm_profile_id: 99, tokens: usage(30, 0, 3) },
      ],
    }),
    conversationTokens: async () => [
      { created_at, ...usage(20, 0, 2) },
      { created_at, llm_profile_id: 2, ...usage(10, 0, 1) },
    ],
  });
  try {
    await setImmediate();
    checkBars(view, 60, 0, 6);
    selectUsageTab(view, "Primary");
    checkBars(view, 20, 0, 2);
    selectUsageTab(view, "Unassigned");
    checkBars(view, 30, 0, 3);
    selectUsageTab(view, "Other");
    checkBars(view, 10, 0, 1);
    view.api.llmProfiles = async () => [{ id: 1, name: "Primary", is_default: true }];
    await view.tick(15000);
    checkBars(view, 60, 0, 6);
    selectUsageTab(view, "Unassigned");
    checkBars(view, 40, 0, 4);
  } finally {
    view.unmount();
  }
});

test("an incomplete fraction never renders a full progress bar and unsafe counters stay unverified", async () => {
  const view = mount(dashboard, {
    tasks: async () => ({ tasks: [syntheticTask("almost", { goals_met: 199, goals_total: 200 })] }),
  });
  try {
    await setImmediate();
    const [bar] = dashboardNodes(view.render(), (node) => node.type === "progress");
    assert.ok(bar.value > 0 && bar.value < 100);
    assert.equal(taskRows(view)[0][1], "Goals incomplete");
    const unsafe = Number.MAX_SAFE_INTEGER + 1;
    view.api.tasks = async () => ({ tasks: [syntheticTask("unknown", { goals_met: unsafe, goals_total: unsafe })] });
    await view.tick(5000);
    assert.equal(taskRows(view)[0][1], "Outcome unverified");
    assert.equal(taskRows(view)[0][3], "—");
  } finally {
    view.unmount();
  }
});

test("a valid selected profile survives a switch between usage views", async () => {
  const created_at = new Date().toISOString();
  const view = mount(dashboard, {
    llmProfiles: async () => [
      { id: 1, name: "Primary", is_default: true },
      { id: 2, name: "Other" },
    ],
    conversationTokens: async () => [
      { created_at, llm_profile_id: 2, ...usage(30, 0, 3) },
      { created_at, ...usage(50, 0, 5) },
    ],
    usageStats: async () =>
      ledger([
        { profile_name: "Other", ...usage(80, 0, 8) },
        { profile_name: "Primary", ...usage(40, 0, 4) },
      ]),
  });
  try {
    await setImmediate();
    selectUsageTab(view, "Other");
    checkBars(view, 30, 0, 3);
    selectUsageTab(view, "New");
    checkBars(view, 80, 0, 8);
    selectUsageTab(view, "Old");
    checkBars(view, 30, 0, 3);
  } finally {
    view.unmount();
  }
});
