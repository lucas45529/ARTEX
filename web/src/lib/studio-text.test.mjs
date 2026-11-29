import assert from "node:assert/strict";
import test from "node:test";
import { chatProfileRoute, preferredStudioProfile, studioProfiles, studioRequest } from "./studio-text.ts";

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
