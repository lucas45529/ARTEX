import assert from "node:assert/strict";
import test from "node:test";
import { archiveContainsPair, chatProfileRoute, conversationProfileSelection, preferredStudioProfile, profilesWithAdditions, studioContext, studioProfiles, studioRequest, studioTimeline } from "./studio-text.ts";

test("inline chat gates missing profiles and separates pinned, explicitly selected and default Studio", () => {
  const general = { id: "11", model: "example", is_default: false };
  const studio = { id: "12", model: "deepseek-studio-1m", is_default: true };
  assert.deepEqual(chatProfileRoute([], 12, {}), { mode: "unavailable" });
  assert.deepEqual(chatProfileRoute([], null, {}), { mode: "unavailable" });
  assert.deepEqual(chatProfileRoute([general], 12, {}), { mode: "unavailable" });
  assert.deepEqual(chatProfileRoute([general, studio], 11, {}), { mode: "agent" });
  assert.deepEqual(chatProfileRoute([general, studio], 12, {}), { mode: "studio", profile: studio });
  assert.deepEqual(chatProfileRoute([general, studio], null, {}), { mode: "studio", profile: studio });
  assert.deepEqual(chatProfileRoute([general, studio], 11, undefined), { mode: "unavailable" });
  assert.deepEqual(chatProfileRoute([general, studio], 12, undefined), { mode: "studio", profile: studio });
  assert.deepEqual(chatProfileRoute([general, studio], 11, { llm_profile_id: 12 }), { mode: "studio", profile: studio });
  assert.deepEqual(chatProfileRoute([general, studio], 12, { llm_profile_id: 11 }), { mode: "studio", profile: studio });
  assert.deepEqual(chatProfileRoute([general, studio], null, { llm_profile_id: 11 }), { mode: "agent" });
  assert.deepEqual(chatProfileRoute([general, studio], 11, { llm_profile_id: 99 }), { mode: "unavailable" });
  assert.equal(chatProfileRoute([{ ...studio, model: "DEEPSEEK-STUDIO-unknown" }], 12, {}).mode, "studio");
});

test("only explicit Studio chat profiles are offered, with the 1M variant preferred", () => {
  const profiles = [
    { id: "1", format: "openai", model: "deepseek-studio-turbo" },
    { id: "2", format: "openai", model: "deepseek-studio" },
    { id: "3", format: "openai", model: "deepseek-studio-1m" },
    { id: "4", format: "ollama", model: "deepseek-studio" },
    { id: "5", format: "openai", model: "deepseek-studio-extra" },
    { id: "0", format: "openai", model: "deepseek-studio" },
  ];
  const eligible = studioProfiles(profiles);
  assert.deepEqual(eligible, profiles.slice(0, 3));
  assert.equal(preferredStudioProfile(eligible), profiles[2]);
  assert.equal(preferredStudioProfile(eligible.slice(0, 2)), profiles[0]);
  assert.equal(preferredStudioProfile([]), undefined);
});

test("sending or retrying adds the draft exactly once and sends only role and literal text", () => {
  const previous = [
    { id: "u1", role: "user", text: "@example <button>hello</button>" },
    { id: "a1", role: "assistant", text: "Hi!", model: "deepseek-studio" },
  ];
  const expected = {
    profile_id: 7,
    expected_model: "deepseek-studio-1m",
    messages: [
      { role: "user", text: "@example <button>hello</button>" },
      { role: "assistant", text: "Hi!" },
      { role: "user", text: "What about\nthis?" },
    ],
  };
  assert.deepEqual(studioRequest(7, "deepseek-studio-1m", previous, "What about\nthis?"), expected);
  assert.deepEqual(studioRequest(7, "deepseek-studio-1m", previous, "What about\nthis?"), expected);
  assert.equal(previous.length, 2);
});

test("mixed speaker timeline preserves persisted order, keeps equal-time pairs together, and does not mutate input", () => {
  const at = (n) => `2026-11-29T00:00:0${n}Z`;
  const ordinary = [1, 5].map((n) => ({ ts: at(n), detail: `ordinary-${n}` }));
  const pair = (n) => [
    { id: n, role: "user", text: "Q", created_at: at(n) },
    { id: n + 1, role: "assistant", text: "A", model: "s", created_at: at(n) },
  ];
  const manual = [...pair(3), ...pair(8)];
  const before = structuredClone([ordinary, manual]);
  assert.deepEqual(studioTimeline(ordinary, manual), [
    { kind: "ordinary", items: [ordinary[0]] }, { kind: "studio", items: manual.slice(0, 2) },
    { kind: "ordinary", items: [ordinary[1]] }, { kind: "studio", items: manual.slice(2) },
  ]);
  assert.deepEqual([ordinary, manual], before);
  assert.deepEqual(studioTimeline([], []), []);
  assert.deepEqual(studioTimeline([], manual), [{ kind: "studio", items: manual }]);
  assert.deepEqual(studioTimeline(ordinary, []), [{ kind: "ordinary", items: ordinary }]);
});

test("a lost archive acknowledgement is reconciled only against the matching pair at the expected offset", () => {
  const turns = [{ id: 1, role: "user", text: "Q" }, { id: 2, role: "assistant", text: "A", model: "s" }];
  const pair = { after: 0, user_text: "Q", assistant_text: "A", model: "s" };
  assert.equal(archiveContainsPair(turns, pair), true);
  for (const patch of [{ after: 2 }, { model: "other" }, { user_text: "X" }, { assistant_text: "X" }]) {
    assert.equal(archiveContainsPair(turns, { ...pair, ...patch }), false);
  }
  assert.equal(archiveContainsPair(turns.slice(0, 1), pair), false);
});

test("timeline compares RFC3339 nanoseconds and keeps existing order on an exact tie", () => {
  const ordinary = [{ ts: "2026-11-29T14:00:00.000100001+01:00" }];
  const s = (ns) => ({ id: 1, role: "user", text: "s", created_at: `2026-11-29T13:00:00.000${ns}Z` });
  for (const [fraction, sequence] of [["100000", ["studio", "ordinary"]], ["100001", ["ordinary", "studio"]], ["100002", ["ordinary", "studio"]]]) {
    assert.deepEqual(studioTimeline(ordinary, [s(fraction)]).map((group) => group.kind), sequence);
  }
});

test("Studio context keeps the newest complete exchanges inside the 256-message limit", () => {
  const turns = Array.from({ length: 128 }, (_, i) => [
    { id: 2 * i, role: "user", text: `Q${i}` }, { id: 2 * i + 1, role: "assistant", text: `A${i}`, model: "s" },
  ]).flat();
  const snapshot = structuredClone(turns);
  for (const [count, omitted] of [[0, 0], [2, 0], [254, 0], [256, 2]]) {
    const previous = turns.slice(0, count);
    const result = studioContext(1, "s", previous, "  now\n");
    assert.equal(result.omitted, omitted);
    assert.deepEqual(result.request.messages, [
      ...previous.slice(omitted).map(({ role, text }) => ({ role, text })), { role: "user", text: "  now\n" },
    ]);
  }
  assert.deepEqual(turns, snapshot);
});

test("Studio validates the current message in UTF-8 and enforces the exact JSON envelope size", () => {
  const mb = 1024 * 1024;
  const maxPrompt = "🚀".repeat(2 * mb);
  assert.equal(studioContext(1, "s", [], maxPrompt).request.messages[0].text, maxPrompt);
  assert.throws(() => studioContext(1, "s", [], maxPrompt + "a"), /8 MiB/);
  const emptyRequest = { profile_id: 1, expected_model: "s", messages: [{ role: "user", text: "" }] };
  const escapedBytes = 16 * mb - Buffer.byteLength(JSON.stringify(emptyRequest));
  const boundary = "\u0001".repeat(Math.floor(escapedBytes / 6)) + "a".repeat(escapedBytes % 6);
  assert.equal(Buffer.byteLength(JSON.stringify(studioContext(1, "s", [], boundary).request)), 16 * mb);
  assert.throws(() => studioContext(1, "s", [], boundary + "a"), /16 MiB/);
});

test("Studio drops a whole oversized pair and every older pair, keeps subsequent pairs, and measures JSON escaping", () => {
  const mb = 1024 * 1024;
  const pair = (q, a) => [{ role: "user", text: q }, { role: "assistant", text: a }];
  const suffix = pair("literal @record", "\n");
  const prefix = pair("oldest", "oldest answer");
  const escaped = pair("\u0000".repeat(3 * mb), "too large on wire");
  const { request, omitted } = studioContext(1, "s", [...prefix, ...escaped, ...suffix], "now");
  assert.equal(omitted, 4);
  assert.deepEqual(request.messages, [...suffix, { role: "user", text: "now" }]);
  const onlyBadPair = studioContext(1, "s", pair("x".repeat(8 * mb + 1), "reply"), "now");
  assert.deepEqual(onlyBadPair, { omitted: 2, request: { profile_id: 1, expected_model: "s", messages: [{ role: "user", text: "now" }] } });
  const skeleton = studioContext(1, "s", pair("", "reply"), "now").request;
  const room = 16 * mb - Buffer.byteLength(JSON.stringify(skeleton));
  const withQuestion = (n) => pair("\u0000".repeat(Math.floor(n / 6)) + "a".repeat(n % 6), "reply");
  assert.equal(studioContext(1, "s", withQuestion(room), "now").omitted, 0);
  assert.equal(studioContext(1, "s", withQuestion(room + 1), "now").omitted, 2);
});
test("the reporter selection adds only its text role and counts the role in the request limit", () => {
  const previous = [{ role: "user", text: "Notes" }, { role: "assistant", text: "Draft" }];
  const manual = studioContext(7, "deepseek-studio", previous, "Revise").request;
  assert.deepEqual(studioContext(7, "deepseek-studio", previous, "Revise", "reporter").request, {
    ...manual, text_role: "reporter",
  });
  assert.equal("text_role" in manual, false);
  const mb = 1024 * 1024;
  const prefix = JSON.stringify(studioContext(7, "deepseek-studio", [], "").request).length;
  const text = '"'.repeat(Math.floor((16 * mb - prefix) / 2));
  assert.doesNotThrow(() => studioContext(7, "deepseek-studio", [], text));
  assert.throws(() => studioContext(7, "deepseek-studio", [], text, "reporter"), /16 MiB/);
});

test("only exact MiMo IDs route Auto selected, inherited and default profiles to manual text", () => {
  const general = { id: "9", model: "other-provider", is_default: false };
  for (const model of ["mimo-studio", "mimo-studio-1m"]) {
    const mimo = { id: "1", model, format: "openai", is_default: true };
    const profiles = [mimo, general];
    assert.deepEqual(studioProfiles(profiles), [mimo]);
    for (const [selected, agent] of [
      [1, { key: "auto" }], [null, { key: "auto" }],
      [null, { key: "auto", llm_profile_id: 1 }],
      [9, { key: "auto", llm_profile_id: 1 }],
      [1, { key: "auto", llm_profile_id: 9 }],
    ]) assert.deepEqual(chatProfileRoute(profiles, selected, agent), { mode: "studio", profile: mimo });
    for (const key of ["reporter", "mainagent", "custom-role"]) {
      assert.deepEqual(chatProfileRoute(profiles, 1, { key }), { mode: "agent" });
      assert.deepEqual(chatProfileRoute(profiles, null, { key, llm_profile_id: 1 }), { mode: "agent" });
    }
    assert.deepEqual(chatProfileRoute(profiles, 1, undefined), { mode: "unavailable" });
    assert.deepEqual(chatProfileRoute(profiles, null, { key: "auto", llm_profile_id: 9 }), { mode: "agent" });
    assert.deepEqual(chatProfileRoute(profiles, 9, { key: "auto" }), { mode: "agent" });
    assert.deepEqual(chatProfileRoute(profiles, 99, { key: "auto" }), { mode: "unavailable" });
    assert.deepEqual(studioRequest(1, model, [], "test"), {
      profile_id: 1, expected_model: model, messages: [{ role: "user", text: "test" }],
    });
  }
  for (const model of ["MIMO-STUDIO", "mimo-studio-custom", "mimo-studioish", "other-provider"]) {
    const profile = { id: "1", model, format: "openai", is_default: true };
    assert.deepEqual(studioProfiles([profile]), []);
    assert.deepEqual(chatProfileRoute([profile], 1, { key: "auto" }), { mode: "agent" });
  }
});


test("loading an existing Auto MiMo chat preserves its persisted ID without changing other selections", () => {
 const profiles = ["mimo-studio", "mimo-studio-1m", "regular", "deepseek-studio"].map((model, i) => ({ id: String(i + 1), model, is_default: false }));
 for (const current of [1, 2]) {
  assert.equal(conversationProfileSelection(profiles, current, 4, "auto"), current);
  assert.equal(conversationProfileSelection(profiles, current, null, "auto"), current);
  assert.equal(conversationProfileSelection(profiles, current, 4, "reporter"), 4);
 }
 assert.equal(conversationProfileSelection(profiles, 3, 4, "auto"), 4);
 assert.equal(conversationProfileSelection(profiles, null, 1, "auto"), 1);
 assert.equal(conversationProfileSelection(profiles, undefined, null, "auto"), null);
});

test("a quiet look at the server appends unknown profiles and leaves the shown ones alone", () => {
  const profile = (id, extra = {}) => ({ id: String(id), name: `p${id}`, model: "example", is_default: id === 1, ...extra });
  const shown = [profile(1), profile(2), profile(3)];
  const copy = () => shown.map((item) => ({ ...item }));
  const ids = (list) => list.map((item) => item.id);

  // one added, several added, added while nothing was shown
  for (const [server, want] of [
    [[...copy(), profile(4)], ["1", "2", "3", "4"]],
    [[...copy(), profile(4), profile(5)], ["1", "2", "3", "4", "5"]],
    [[profile(0), ...copy()], ["1", "2", "3", "0"]],
  ]) {
    const next = profilesWithAdditions(shown, server);
    assert.deepEqual(ids(next), want);
    // the shown entries are the very same objects, in their order
    for (const [index, item] of shown.entries()) assert.equal(next[index], item);
  }
  const first = [profile(1)];
  assert.deepEqual(profilesWithAdditions([], first), first);

  // nothing new: the list keeps its identity, whatever else changed on the server
  for (const server of [copy(), [], [profile(2), profile(3)], [profile(1), profile(3)], [profile(1), profile(2)], [profile(1), profile(2, { model: "other" }), profile(3)]]) {
    assert.equal(profilesWithAdditions(shown, server), shown);
  }
  assert.equal(profilesWithAdditions([], []).length, 0);

  // an addition arrives although a shown profile was edited, removed or lost the default
  const edited = profilesWithAdditions(shown, [profile(1, { is_default: false }), profile(2, { model: "other" }), profile(4, { is_default: true })]);
  assert.deepEqual(ids(edited), ["1", "2", "3", "4"]);
  assert.equal(edited[1].model, "example");
  // the default the page works with stays the shown one
  assert.equal(edited.find((item) => item.is_default).id, "1");
  // and a first default is taken as the server has it
  assert.equal(profilesWithAdditions([profile(2)], [profile(2), profile(5, { is_default: true })]).find((item) => item.is_default).id, "5");

  // what the open chat resolves to is the same before and after
  const agent = { key: "recon", llm_profile_id: 2 };
  const after = profilesWithAdditions(shown, [profile(1), profile(3), profile(4)]);
  assert.deepEqual(chatProfileRoute(after, null, agent), chatProfileRoute(shown, null, agent));
  assert.deepEqual(chatProfileRoute(after, 2, {}), chatProfileRoute(shown, 2, {}));
  assert.deepEqual(chatProfileRoute(after, null, {}), chatProfileRoute(shown, null, {}));
  // ids compare as text, whichever type they come in
  assert.equal(profilesWithAdditions([{ id: 7 }], [{ id: "7" }]).length, 1);
});
