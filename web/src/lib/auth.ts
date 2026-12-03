const TOKEN_KEY = "artex_token";
const LOGGED_OUT_KEY = "artex_logged_out";
export const SESSION_CLEARED_EVENT = "artex:session-cleared";

let ramToken: string | null = null;

function isPrivateMode(): boolean {
  return (globalThis as { __artexPrivateMode?: boolean }).__artexPrivateMode === true;
}

function absorbPrivateTokenFromStorage(): void {
  if (!isPrivateMode() || typeof localStorage === "undefined") return;
  try {
    const stored = localStorage.getItem(TOKEN_KEY);
    if (stored) {
      ramToken = stored;
      localStorage.removeItem(TOKEN_KEY);
    }
  } catch {
    // localStorage may be unavailable in test or restricted contexts.
  }
}

const SENSITIVE_LOCAL_KEYS = [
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
const STUDIO_SELECTION_PREFIX = "artex_studio_text_profile:";

// A logout or cookie request the server does not answer is given up after this
// long, so the page is not left waiting on it.
const SESSION_TIMEOUT_MS = 3000;

// What the server said about the stored token: "ok" (a session, the cookie is
// set), "rejected" (no session: no token, or a 401 for it) or "unreachable" (no
// answer in time, or one that says nothing about the token).
export type SessionSync = "ok" | "rejected" | "unreachable";

export interface AuthStatus {
  initialized?: boolean;
  private_mode?: boolean;
  session_id?: string;
}

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export const auth = {
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    if (isPrivateMode()) {
      absorbPrivateTokenFromStorage();
      return ramToken ?? (process.env.NEXT_PUBLIC_MOCK === "1" ? "mock-demo" : null);
    }
    const stored = typeof localStorage !== "undefined" ? localStorage.getItem(TOKEN_KEY) : null;
    // Mock demo: no real login; return a fake token so the route guard allows going straight into the main UI.
    return stored ?? ramToken ?? (process.env.NEXT_PUBLIC_MOCK === "1" ? "mock-demo" : null);
  },

  // The session cookie (for the Next.js route guard and plain navigations) is
  // set by the server as HttpOnly on login and init; a script never writes it.
  // Only explicit interactive form login/setup clears the logged-out flag so
  // external auto-login scripts (e.g. WKWebView) cannot override an explicit logout.
  // In private mode, the bearer token stays in module-scoped RAM only.
  setToken(token: string, options?: { explicit?: boolean }): void {
    if (isPrivateMode()) {
      ramToken = token;
      if (typeof localStorage !== "undefined") {
        try {
          localStorage.removeItem(TOKEN_KEY);
        } catch {
          // localStorage may be unavailable in test or restricted contexts.
        }
      }
      return;
    }
    ramToken = null;
    localStorage.setItem(TOKEN_KEY, token);
    if (options?.explicit) {
      try {
        sessionStorage.removeItem(LOGGED_OUT_KEY);
      } catch {
        // sessionStorage may be unavailable in test or restricted contexts.
      }
    }
  },

  clearClientStorage(): void {
    if (typeof localStorage !== "undefined") {
      try {
        for (const key of SENSITIVE_LOCAL_KEYS) {
          localStorage.removeItem(key);
        }
      } catch {
        // localStorage may be unavailable in test or restricted contexts.
      }
    }
    if (typeof sessionStorage !== "undefined") {
      try {
        if (typeof sessionStorage.length === "number" && typeof sessionStorage.key === "function") {
          for (let i = sessionStorage.length - 1; i >= 0; i--) {
            const key = sessionStorage.key(i);
            if (key?.startsWith(STUDIO_SELECTION_PREFIX)) {
              sessionStorage.removeItem(key);
            }
          }
        }
      } catch {
        // sessionStorage may be unavailable in test or restricted contexts.
      }
    }
  },

  // Forget the session: drop the stored token and have the server expire the
  // HttpOnly cookie, which a script cannot remove itself. Settles even when
  // the server cannot be reached or does not answer in time.
  async clearToken(): Promise<void> {
    ramToken = null;
    if (typeof localStorage !== "undefined") {
      localStorage.removeItem(TOKEN_KEY);
    }
    this.clearClientStorage();
    if (!isPrivateMode()) {
      try {
        sessionStorage.setItem(LOGGED_OUT_KEY, "1");
      } catch {
        // sessionStorage may be unavailable in test or restricted contexts.
      }
    }
    if (typeof window !== "undefined" && typeof window.dispatchEvent === "function") {
      try {
        window.dispatchEvent(new Event(SESSION_CLEARED_EVENT));
      } catch {
        // Ignore in minimal test environments without Event constructor.
      }
    }
    try {
      await fetch("/api/auth/logout", { method: "POST", signal: AbortSignal.timeout(SESSION_TIMEOUT_MS) });
    } catch {
      // The server was not reached, so the cookie stays in the browser. After a
      // sign-out its token is still a session: the cookie stays valid until it
      // expires (seven days after login) or a later logout reaches the server.
      // Only a cookie whose token the server no longer accepts is expired by
      // the next request that relies on it.
    }
  },

  // Query backend auth/session mode status (including RAM-only private mode and
  // current ephemeral session_id). Returns null when unreachable or invalid;
  // throws a 401 error on HTTP 401 after clearing the session.
  async getAuthStatus(): Promise<AuthStatus | null> {
    if (process.env.NEXT_PUBLIC_MOCK === "1") {
      return { initialized: true, private_mode: false };
    }
    const token = this.getToken();
    try {
      const r = await fetch("/api/auth/status", {
        cache: "no-store",
        headers: token ? { Authorization: `Bearer ${token}` } : undefined,
        signal: AbortSignal.timeout(SESSION_TIMEOUT_MS),
      });
      if (r.status === 401) {
        await this.clearToken();
        throw Object.assign(new Error("Unauthorized"), { status: 401 });
      }
      if (!r.ok) return null;
      const data: unknown = await r.json();
      if (!data || typeof data !== "object" || Array.isArray(data)) return null;
      const status = data as AuthStatus;
      (globalThis as { __artexPrivateMode?: boolean }).__artexPrivateMode = status.private_mode === true;
      if (status.private_mode === true) {
        absorbPrivateTokenFromStorage();
      }
      return status;
    } catch (error) {
      if (error && typeof error === "object" && (error as { status?: unknown }).status === 401) {
        throw error;
      }
      return null;
    }
  },

  // A session that lives only in localStorage (an earlier login, or a cookie the
  // browser withheld) has no cookie for the route guard, and an earlier login
  // may have left a cookie that scripts can read. This asks the server to set
  // the HttpOnly cookie for the stored bearer token and reports its answer; it
  // changes nothing itself.
  async syncSession(): Promise<SessionSync> {
    // Mock demo: there is no server, and the fake token is the session.
    if (process.env.NEXT_PUBLIC_MOCK === "1") return "ok";
    const token = this.getToken();
    if (!token) return "rejected";
    try {
      const r = await fetch("/api/auth/session", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(SESSION_TIMEOUT_MS),
      });
      if (r.ok) return "ok";
      return r.status === 401 ? "rejected" : "unreachable";
    } catch {
      // Not fatal: the bearer token keeps working without the cookie.
      return "unreachable";
    }
  },

  // For the places that are about to rely on the stored token (login page, main
  // layout): syncs the cookie and forgets a token the server refused, as a 401
  // on any other request does. A server that could not be asked signs nobody
  // out. Where to go with the answer is the caller's decision.
  async resumeSession(): Promise<SessionSync> {
    const result = await this.syncSession();
    if (result === "rejected") await this.clearToken();
    return result;
  },

  // Parse the current user from the JWT payload's sub field; display only, no signature verification.
  getCurrentUser(): CurrentUser | null {
    const token = this.getToken();
    if (!token) return null;
    try {
      const parts = token.split(".");
      if (parts.length !== 3) return null;
      // base64url → base64
      const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
      const username: string = payload.sub ?? "ARTEX";
      return { id: "1", name: username, username, email: "", avatar: "", role: "operator" };
    } catch {
      return null;
    }
  },
};
