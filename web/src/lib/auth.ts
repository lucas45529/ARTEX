const TOKEN_KEY = "artex_token";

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
    // Mock demo: no real login; return a fake token so the route guard allows going straight into the main UI.
    return localStorage.getItem(TOKEN_KEY) ?? (process.env.NEXT_PUBLIC_MOCK === "1" ? "mock-demo" : null);
  },

  // The session cookie (for the Next.js route guard and plain navigations) is
  // set by the server as HttpOnly on login and init; a script never writes it.
  setToken(token: string): void {
    localStorage.setItem(TOKEN_KEY, token);
  },

  // Forget the session: drop the stored token and have the server expire the
  // HttpOnly cookie, which a script cannot remove itself. Settles even when
  // the server cannot be reached.
  async clearToken(): Promise<void> {
    localStorage.removeItem(TOKEN_KEY);
    try {
      await fetch("/api/auth/logout", { method: "POST" });
    } catch {
      // Unreachable server: the cookie expires on its own after seven days, and
      // the next request that carries it is rejected and expires it.
    }
  },

  // A session that lives only in localStorage (an earlier login, or a cookie the
  // browser withheld) has no cookie for the route guard. This asks the server to
  // set it for the stored bearer token; a refusal changes nothing.
  async syncSession(): Promise<void> {
    const token = this.getToken();
    if (!token) return;
    try {
      await fetch("/api/auth/session", { method: "POST", headers: { Authorization: `Bearer ${token}` } });
    } catch {
      // Not fatal: the bearer token keeps working without the cookie.
    }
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
