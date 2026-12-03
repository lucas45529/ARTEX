export const MAX_POLL_FAILURES = 2;

export interface AuthStatusPayload {
  initialized?: boolean;
  private_mode?: boolean;
  session_id?: string;
}

export interface PrivateSessionState {
  privateMode: boolean;
  sessionId: string | null;
}

export interface PrivateSessionRuntimeState extends PrivateSessionState {
  statusKnown: boolean;
  disconnected: boolean;
}

export interface PollConnectionState {
  consecutiveFailures: number;
  disconnected: boolean;
}

export interface PollTransition {
  state: PollConnectionState;
  shouldStopLive: boolean;
  shouldRedactContent: boolean;
  shouldWipeAndLogout: boolean;
}

export const INITIAL_POLL_STATE: PollConnectionState = {
  consecutiveFailures: 0,
  disconnected: false,
};

function normalizeSessionId(sessionId: string | null | undefined): string | null {
  if (typeof sessionId !== "string") return null;
  const trimmed = sessionId.trim();
  return trimmed.length > 0 ? trimmed : null;
}

// Parse /api/auth/status payloads defensively into normalized private-mode state.
export function parseAuthStatus(payload: unknown): PrivateSessionState {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { privateMode: false, sessionId: null };
  }
  const raw = payload as AuthStatusPayload;
  return {
    privateMode: raw.private_mode === true,
    sessionId: normalizeSessionId(raw.session_id),
  };
}

export const DISCONNECT_BANNER_TEXT =
  "Verbindung zur ARTEX-Sitzung unterbrochen — angezeigter Stand ggf. veraltet";

export const INITIAL_RUNTIME_STATE: PrivateSessionRuntimeState = {
  privateMode: false,
  sessionId: null,
  statusKnown: false,
  disconnected: false,
};

type GlobalPrivacyFlags = typeof globalThis & {
  __artexPrivateMode?: boolean;
  __artexStorageSuppressed?: boolean;
};

let runtimeState: PrivateSessionRuntimeState = { ...INITIAL_RUNTIME_STATE };

function syncGlobalPrivacyFlags(state: PrivateSessionRuntimeState): void {
  const flags = globalThis as GlobalPrivacyFlags;
  flags.__artexPrivateMode = state.privateMode;
  flags.__artexStorageSuppressed = state.privateMode || !state.statusKnown;
}

syncGlobalPrivacyFlags(runtimeState);

export function getPrivateSessionRuntime(): PrivateSessionRuntimeState {
  return runtimeState;
}

export function setPrivateSessionRuntime(next: PrivateSessionRuntimeState): void {
  runtimeState = {
    privateMode: next.privateMode,
    sessionId: normalizeSessionId(next.sessionId),
    statusKnown: next.statusKnown,
    disconnected: next.disconnected,
  };
  syncGlobalPrivacyFlags(runtimeState);
}

export function resetPrivateSessionRuntime(): void {
  runtimeState = { ...INITIAL_RUNTIME_STATE };
  syncGlobalPrivacyFlags(runtimeState);
}

export function isPrivateModeActive(): boolean {
  return runtimeState.privateMode || (globalThis as GlobalPrivacyFlags).__artexPrivateMode === true;
}

// Suppress persistent client storage (localStorage/sessionStorage/non-auth cookies)
// whenever private mode is active OR backend auth status has not yet been confirmed.
export function isPrivateStorageSuppressed(): boolean {
  return runtimeState.privateMode || !runtimeState.statusKnown || (globalThis as GlobalPrivacyFlags).__artexStorageSuppressed === true;
}

// Detect whether an already-established backend session ID has changed.
// An initial null -> id transition establishes the session and is not a change.
export function hasSessionChanged(prev: string | null | undefined, next: string | null | undefined): boolean {
  const prevNorm = normalizeSessionId(prev);
  if (prevNorm === null) return false;
  const nextNorm = normalizeSessionId(next);
  return prevNorm !== nextNorm;
}

// Detect any transition after initial auth status has been established:
// work <-> private mode changes, session ID rotation, or session drop.
export function hasPrivateSessionTransition(
  prev: { known: boolean; privateMode: boolean; sessionId: string | null },
  next: PrivateSessionState,
): boolean {
  if (!prev.known) return false;
  if (prev.privateMode !== next.privateMode) return true;
  return hasSessionChanged(prev.sessionId, next.sessionId);
}

export function formatShortSessionId(sessionId: string | null | undefined, length = 8): string {
  const norm = normalizeSessionId(sessionId);
  if (!norm) return "";
  return norm.slice(0, length);
}

export function formatPrivateSessionBanner(sessionId: string | null | undefined): string {
  const short = formatShortSessionId(sessionId);
  return short ? `ANONYM · VM-RAM · Sitzung #${short}` : "ANONYM · VM-RAM";
}

// Build a session-scoped React key so conversation IDs like #1 never collide across sessions.
export function conversationReactKey(sessionId: string | null | undefined, convId: number | string): string {
  const scope = normalizeSessionId(sessionId) ?? "work";
  return `${scope}:${convId}`;
}

export function isUnauthorizedError(error: unknown): boolean {
  if (!error || typeof error !== "object") return false;
  const maybeStatus = (error as { status?: unknown }).status;
  if (maybeStatus === 401) return true;
  if (error instanceof Error) {
    return error.message.trim().toLowerCase() === "unauthorized";
  }
  return false;
}

export function shouldHidePrivateContent(privateMode: boolean, disconnected: boolean): boolean {
  return privateMode && disconnected;
}

export function recordPollSuccess(): PollConnectionState {
  return INITIAL_POLL_STATE;
}

export function recordPollFailure(prev: PollConnectionState, error: unknown, privateMode: boolean): PollTransition {
  const consecutiveFailures = prev.consecutiveFailures + 1;
  if (isUnauthorizedError(error)) {
    return {
      state: { consecutiveFailures, disconnected: true },
      shouldStopLive: true,
      shouldRedactContent: privateMode,
      shouldWipeAndLogout: true,
    };
  }
  const disconnected = consecutiveFailures >= MAX_POLL_FAILURES;
  return {
    state: { consecutiveFailures, disconnected },
    shouldStopLive: disconnected,
    shouldRedactContent: shouldHidePrivateContent(privateMode, disconnected),
    shouldWipeAndLogout: false,
  };
}
