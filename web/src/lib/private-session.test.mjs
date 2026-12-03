import {
  conversationReactKey,
  formatPrivateSessionBanner,
  formatShortSessionId,
  hasPrivateSessionTransition,
  hasSessionChanged,
  INITIAL_POLL_STATE,
  isPrivateModeActive,
  isPrivateStorageSuppressed,
  isUnauthorizedError,
  MAX_POLL_FAILURES,
  parseAuthStatus,
  recordPollFailure,
  recordPollSuccess,
  resetPrivateSessionRuntime,
  setPrivateSessionRuntime,
  shouldHidePrivateContent,
} from "./private-session.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("parseAuthStatus parses private_mode and session_id safely", () => {
  assert.deepEqual(parseAuthStatus(null), { privateMode: false, sessionId: null });
  assert.deepEqual(parseAuthStatus(undefined), { privateMode: false, sessionId: null });
  assert.deepEqual(parseAuthStatus([]), { privateMode: false, sessionId: null });
  assert.deepEqual(parseAuthStatus({ initialized: true }), { privateMode: false, sessionId: null });
  assert.deepEqual(parseAuthStatus({ initialized: true, private_mode: false, session_id: "   " }), {
    privateMode: false,
    sessionId: null,
  });
  assert.deepEqual(parseAuthStatus({ initialized: true, private_mode: true, session_id: "  a1b2c3d4e5f6  " }), {
    privateMode: true,
    sessionId: "a1b2c3d4e5f6",
  });
});

test("hasSessionChanged ignores initial establishment and detects session rotation or drop", () => {
  assert.equal(hasSessionChanged(null, null), false);
  assert.equal(hasSessionChanged(undefined, "sess-1"), false);
  assert.equal(hasSessionChanged(null, "sess-1"), false);
  assert.equal(hasSessionChanged("", "sess-1"), false);
  assert.equal(hasSessionChanged("sess-1", "sess-1"), false);
  assert.equal(hasSessionChanged("sess-1", " sess-1 "), false);
  assert.equal(hasSessionChanged("sess-1", "sess-2"), true);
  assert.equal(hasSessionChanged("sess-1", null), true);
  assert.equal(hasSessionChanged("sess-1", ""), true);
});

test("formatShortSessionId and formatPrivateSessionBanner produce expected German RAM-mode banner", () => {
  assert.equal(formatShortSessionId(null), "");
  assert.equal(formatShortSessionId("abcdef123456"), "abcdef12");
  assert.equal(formatShortSessionId("abc"), "abc");
  assert.equal(formatPrivateSessionBanner(null), "ANONYM · VM-RAM");
  assert.equal(formatPrivateSessionBanner("abcdef123456"), "ANONYM · VM-RAM · Sitzung #abcdef12");
});

test("conversationReactKey isolates conversation IDs across sessions", () => {
  assert.equal(conversationReactKey(null, 1), "work:1");
  assert.equal(conversationReactKey(undefined, 1), "work:1");
  assert.equal(conversationReactKey("", 1), "work:1");
  assert.equal(conversationReactKey("sess-a", 1), "sess-a:1");
  assert.equal(conversationReactKey("sess-b", 1), "sess-b:1");
  assert.notEqual(conversationReactKey("sess-a", 1), conversationReactKey("sess-b", 1));
});

test("disconnect state tracking trips at MAX_POLL_FAILURES=2, hides private content, and recovers", () => {
  assert.equal(MAX_POLL_FAILURES, 2);

  // First transient failure does not trigger disconnect banner or stop live badge.
  const first = recordPollFailure(INITIAL_POLL_STATE, new TypeError("Failed to fetch"), true);
  assert.deepEqual(first, {
    state: { consecutiveFailures: 1, disconnected: false },
    shouldStopLive: false,
    shouldRedactContent: false,
    shouldWipeAndLogout: false,
  });

  // Second consecutive failure turns disconnect on, stops live badge, and redacts private mode content.
  const second = recordPollFailure(first.state, new TypeError("Failed to fetch"), true);
  assert.deepEqual(second, {
    state: { consecutiveFailures: 2, disconnected: true },
    shouldStopLive: true,
    shouldRedactContent: true,
    shouldWipeAndLogout: false,
  });

  // Non-private mode stops live badge and shows disconnect banner without redacting transcript.
  const secondWorkMode = recordPollFailure(first.state, new Error("502 Bad Gateway"), false);
  assert.deepEqual(secondWorkMode, {
    state: { consecutiveFailures: 2, disconnected: true },
    shouldStopLive: true,
    shouldRedactContent: false,
    shouldWipeAndLogout: false,
  });

  // Recovery clears failure count and unhides content.
  const recovered = recordPollSuccess();
  assert.deepEqual(recovered, { consecutiveFailures: 0, disconnected: false });
  assert.equal(shouldHidePrivateContent(true, recovered.disconnected), false);
});

test("HTTP 401 triggers immediate wipe and logout redirect on first failure", () => {
  const errWithStatus = Object.assign(new Error("Unauthorized"), { status: 401 });
  assert.equal(isUnauthorizedError(errWithStatus), true);
  assert.equal(isUnauthorizedError(new Error("Unauthorized")), true);
  assert.equal(isUnauthorizedError(Object.assign(new Error("Server error"), { status: 500 })), false);

  const transition = recordPollFailure(INITIAL_POLL_STATE, errWithStatus, true);
  assert.deepEqual(transition, {
    state: { consecutiveFailures: 1, disconnected: true },
    shouldStopLive: true,
    shouldRedactContent: true,
    shouldWipeAndLogout: true,
  });

  const nonPrivate401 = recordPollFailure(INITIAL_POLL_STATE, errWithStatus, false);
  assert.deepEqual(nonPrivate401, {
    state: { consecutiveFailures: 1, disconnected: true },
    shouldStopLive: true,
    shouldRedactContent: false,
    shouldWipeAndLogout: true,
  });
});

test("hasPrivateSessionTransition detects work <-> private mode changes and session rotations", () => {
  // Initial status load is never treated as a transition.
  assert.equal(hasPrivateSessionTransition({ known: false, privateMode: false, sessionId: null }, { privateMode: true, sessionId: "sess-1" }), false);
  assert.equal(hasPrivateSessionTransition({ known: false, privateMode: false, sessionId: null }, { privateMode: false, sessionId: null }), false);

  // Stable confirmed state is not a transition.
  assert.equal(hasPrivateSessionTransition({ known: true, privateMode: false, sessionId: null }, { privateMode: false, sessionId: null }), false);
  assert.equal(hasPrivateSessionTransition({ known: true, privateMode: true, sessionId: "sess-1" }, { privateMode: true, sessionId: "sess-1" }), false);

  // Work -> Private transition MUST trigger wipe/logout.
  assert.equal(hasPrivateSessionTransition({ known: true, privateMode: false, sessionId: null }, { privateMode: true, sessionId: "sess-1" }), true);
  // Private -> Work transition MUST trigger wipe/logout.
  assert.equal(hasPrivateSessionTransition({ known: true, privateMode: true, sessionId: "sess-1" }, { privateMode: false, sessionId: null }), true);
  // Session ID rotation MUST trigger wipe/logout.
  assert.equal(hasPrivateSessionTransition({ known: true, privateMode: true, sessionId: "sess-1" }, { privateMode: true, sessionId: "sess-2" }), true);
});

test("runtime privacy flags suppress storage until confirmed work mode and always in private mode", () => {
  assert.equal(globalThis.__artexStorageSuppressed, true);
  resetPrivateSessionRuntime();
  assert.equal(isPrivateModeActive(), false);
  assert.equal(isPrivateStorageSuppressed(), true);

  setPrivateSessionRuntime({ privateMode: false, sessionId: null, statusKnown: true, disconnected: false });
  assert.equal(isPrivateModeActive(), false);
  assert.equal(isPrivateStorageSuppressed(), false);

  setPrivateSessionRuntime({ privateMode: true, sessionId: "sess-1", statusKnown: true, disconnected: false });
  assert.equal(isPrivateModeActive(), true);
  assert.equal(isPrivateStorageSuppressed(), true);

  resetPrivateSessionRuntime();
  assert.equal(isPrivateModeActive(), false);
  assert.equal(isPrivateStorageSuppressed(), true);
});
