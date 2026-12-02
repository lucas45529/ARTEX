"use client";

import type { ReactNode } from "react";
import * as React from "react";

import { ShieldCheck } from "lucide-react";

import { AppSidebar } from "@/app/(main)/_components/sidebar/app-sidebar";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { auth } from "@/lib/auth";
import { getClientCookie } from "@/lib/cookie.client";
import {
  SIDEBAR_COLLAPSIBLE_VALUES,
  SIDEBAR_VARIANT_VALUES,
  type SidebarCollapsible,
  type SidebarVariant,
} from "@/lib/preferences/layout";
import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import { formatPrivateSessionBanner, type PrivateSessionState, parseAuthStatus } from "@/lib/private-session";
import { PrivateSessionContext, PrivateSessionUpdateContext } from "@/lib/private-session-context";
import { cn } from "@/lib/utils";

import { MainContent } from "./_components/main-content";

// Reads a layout-critical preference from the browser cookie (falls back to the
// default during static-export prerender where document is unavailable). Kept
// fully client-side so the app can be statically exported — no Server Actions /
// next/headers.
function readPref<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  if (typeof document === "undefined") return fallback;
  const value = getClientCookie(key);
  return value && (allowed as readonly string[]).includes(value) ? (value as T) : fallback;
}

export default function Layout({ children }: Readonly<{ children: ReactNode }>) {
  // Client-side auth gate — replaces the Next proxy/middleware that static export
  // disables. No token → bounce to /login; render nothing until confirmed so no
  // protected UI (or its API calls) flashes for a logged-out visitor.
  const [authed, setAuthed] = React.useState(false);
  const [privateSession, setPrivateSession] = React.useState<PrivateSessionState>({
    privateMode: false,
    sessionId: null,
  });
  const synced = React.useRef(false);
  React.useEffect(() => {
    if (auth.getToken()) {
      setAuthed(true);
      // Once per mount (the ref also covers the effect React repeats in development): have the server replace
      // whatever cookie an earlier login left, one scripts could read, with the HttpOnly one. A token the server
      // refuses ends the session like a 401 on any API request; a server that cannot be reached changes nothing.
      if (!synced.current) {
        synced.current = true;
        void auth.resumeSession().then((result) => {
          if (result === "rejected") {
            window.location.href = "/login";
            return;
          }
          void auth.getAuthStatus().then((status) => {
            if (!status) return;
            setPrivateSession(parseAuthStatus(status));
          });
        });
      }
    } else {
      // When the client-side guard sees a logged-out state, the cookie must be cleared too: otherwise proxy.ts, going
      // by "cookie exists" alone, would bounce us from /login back to the main UI and ping-pong with this guard
      // in an infinite redirect → blank screen (triggered when cookie and localStorage disagree).
      // The server expires the HttpOnly cookie, so leave only once that request has settled.
      void auth.clearToken().then(() => {
        window.location.href = "/login";
      });
    }
  }, []);

  const defaultOpen = typeof document === "undefined" ? true : getClientCookie("sidebar_state") !== "false";
  const variant = readPref<SidebarVariant>(
    "sidebar_variant",
    SIDEBAR_VARIANT_VALUES,
    PREFERENCE_DEFAULTS.sidebar_variant,
  );
  const collapsible = readPref<SidebarCollapsible>(
    "sidebar_collapsible",
    SIDEBAR_COLLAPSIBLE_VALUES,
    PREFERENCE_DEFAULTS.sidebar_collapsible,
  );

  if (!authed) return null;

  return (
    <PrivateSessionContext.Provider value={privateSession}>
      <PrivateSessionUpdateContext.Provider value={setPrivateSession}>
        <SidebarProvider
          defaultOpen={defaultOpen}
          style={
            {
              "--sidebar-width": "calc(var(--spacing) * 68)",
            } as React.CSSProperties
          }
        >
          <AppSidebar variant={variant} collapsible={collapsible} />
          <SidebarInset
            className={cn(
              "[html[data-content-layout=centered]_&>*]:mx-auto",
              "[html[data-content-layout=centered]_&>*]:w-full",
              "[html[data-content-layout=centered]_&>*]:max-w-screen-2xl",
              "peer-data-[variant=inset]:border",
              "[--dashboard-header-height:--spacing(12)]",
              "min-w-0 overflow-x-hidden",
            )}
          >
            {privateSession.privateMode && (
              <div
                role="status"
                data-testid="private-mode-banner"
                className="flex shrink-0 items-center justify-center gap-2 border-b border-amber-500/40 bg-amber-500/15 px-4 py-1.5 font-semibold text-amber-800 text-xs tracking-wide dark:text-amber-300"
              >
                <ShieldCheck className="size-3.5 shrink-0" aria-hidden="true" />
                <span>{formatPrivateSessionBanner(privateSession.sessionId)}</span>
              </div>
            )}
            <MainContent>{children}</MainContent>
          </SidebarInset>
        </SidebarProvider>
      </PrivateSessionUpdateContext.Provider>
    </PrivateSessionContext.Provider>
  );
}
