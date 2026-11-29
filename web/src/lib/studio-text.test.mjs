import assert from "node:assert/strict";
import test from "node:test";
import { preferredStudioProfile, studioProfiles, studioRequest } from "./studio-text.ts";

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
    messages: [
      { role: "user", text: "@example <button>hello</button>" },
      { role: "assistant", text: "Hi!" },
      { role: "user", text: "What about\nthis?" },
    ],
  };
  assert.deepEqual(studioRequest(7, previous, "What about\nthis?"), expected);
  assert.deepEqual(studioRequest(7, previous, "What about\nthis?"), expected);
  assert.equal(previous.length, 2);
});
