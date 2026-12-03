"use client";

import type { ReactNode } from "react";
import * as React from "react";

import { ShieldCheck } from "lucide-react";
import { toast } from "sonner";

import { AppSidebar } from "@/app/(main)/_components/sidebar/app-sidebar";
import { PrivateDisconnectOverlay } from "@/components/private-disconnect-overlay";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { clearRecordHistoryCache } from "@/hooks/use-record-history";
import { api, onUnauthorized } from "@/lib/api";
import { auth } from "@/lib/auth";
import { getClientCookie } from "@/lib/cookie.client";
import { MOCK } from "@/lib/mock/enabled";
import { setVisibleInterval } from "@/lib/polling";
import {
  SIDEBAR_COLLAPSIBLE_VALUES,
  SIDEBAR_VARIANT_VALUES,
  type SidebarCollapsible,
  type SidebarVariant,
} from "@/lib/preferences/layout";
import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import {
  formatPrivateSessionBanner,
  hasPrivateSessionTransition,
  INITIAL_POLL_STATE,
  INITIAL_RUNTIME_STATE,
  isUnauthorizedError,
  type PollConnectionState,
  type PrivateSessionRuntimeState,
  type PrivateSessionState,
  parseAuthStatus,
  recordPollFailure,
  recordPollSuccess,
  resetPrivateSessionRuntime,
  setPrivateSessionRuntime,
  shouldHidePrivateContent,
} from "@/lib/private-session";
import {
  PrivateSessionConnectionContext,
  PrivateSessionContext,
  PrivateSessionUpdateContext,
} from "@/lib/private-session-context";
import { cn } from "@/lib/utils";
import { resetCompanyStore, useCompanyStore } from "@/stores/company/company-store";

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
  // protected UI (or its API calls) flashes for a logged-out visitor or before
  // private_mode is resolved.
  const [authed, setAuthed] = React.useState(false);
  const [privateSession, setPrivateSession] = React.useState<PrivateSessionRuntimeState>({
    ...INITIAL_RUNTIME_STATE,
  });
  const synced = React.useRef(false);
  const wipingRef = React.useRef(false);
  const pollRef = React.useRef<PollConnectionState>(INITIAL_POLL_STATE);
  const knownSessionRef = React.useRef<{ known: boolean; privateMode: boolean; sessionId: string | null }>({
    known: false,
    privateMode: false,
    sessionId: null,
  });

  const wipeAndLogout = React.useCallback(async () => {
    if (wipingRef.current) return;
    wipingRef.current = true;
    setAuthed(false);
    toast.dismiss();
    clearRecordHistoryCache();
    resetCompanyStore();
    resetPrivateSessionRuntime();
    await auth.clearToken();
    window.location.replace("/login");
  }, []);

  React.useEffect(() => {
    return onUnauthorized(() => {
      setAuthed(false);
      toast.dismiss();
      clearRecordHistoryCache();
      resetCompanyStore();
      resetPrivateSessionRuntime();
    });
  }, []);

  const applyAuthStatus = React.useCallback(
    (status: Awaited<ReturnType<typeof auth.getAuthStatus>>) => {
      if (!status) {
        const sensitive = knownSessionRef.current.privateMode || !knownSessionRef.current.known;
        const transition = recordPollFailure(pollRef.current, new Error("Auth status unavailable"), sensitive);
        pollRef.current = transition.state;
        if (transition.state.disconnected) {
          if (sensitive) clearRecordHistoryCache();
          setPrivateSession((prev) => {
            const next: PrivateSessionRuntimeState = { ...prev, disconnected: true };
            setPrivateSessionRuntime(next);
            return next;
          });
        }
        return false;
      }
      const parsed = parseAuthStatus(status);
      if (hasPrivateSessionTransition(knownSessionRef.current, parsed)) {
        void wipeAndLogout();
        return false;
      }
      const wasKnown = knownSessionRef.current.known;
      knownSessionRef.current = { known: true, ...parsed };
      pollRef.current = recordPollSuccess();
      const nextRuntime: PrivateSessionRuntimeState = {
        ...parsed,
        statusKnown: true,
        disconnected: false,
      };
      setPrivateSessionRuntime(nextRuntime);
      setPrivateSession(nextRuntime);
      if (!wasKnown) {
        if (parsed.privateMode) {
          resetCompanyStore();
        } else {
          void useCompanyStore.persist.rehydrate();
        }
      }
      return true;
    },
    [wipeAndLogout],
  );

  const updatePrivateSession = React.useCallback(
    (next: PrivateSessionState) => {
      if (hasPrivateSessionTransition(knownSessionRef.current, next)) {
        void wipeAndLogout();
        return;
      }
      knownSessionRef.current = { known: true, ...next };
      pollRef.current = recordPollSuccess();
      const nextRuntime: PrivateSessionRuntimeState = {
        ...next,
        statusKnown: true,
        disconnected: false,
      };
      setPrivateSessionRuntime(nextRuntime);
      setPrivateSession(nextRuntime);
    },
    [wipeAndLogout],
  );

  const connectionReporter = React.useMemo(
    () => ({
      reportFailure(error: unknown): boolean {
        const sensitive = knownSessionRef.current.privateMode || !knownSessionRef.current.known;
        const transition = recordPollFailure(pollRef.current, error, sensitive);
        pollRef.current = transition.state;
        if (transition.shouldWipeAndLogout) {
          void wipeAndLogout();
          return true;
        }
        if (transition.state.disconnected) {
          if (sensitive) clearRecordHistoryCache();
          setPrivateSession((prev) => {
            if (prev.disconnected) return prev;
            const next: PrivateSessionRuntimeState = { ...prev, disconnected: true };
            setPrivateSessionRuntime(next);
            return next;
          });
        }
        return transition.state.disconnected;
      },
      reportSuccess(): void {
        if (!knownSessionRef.current.known) return;
        pollRef.current = recordPollSuccess();
        setPrivateSession((prev) => {
          if (!prev.disconnected) return prev;
          const next: PrivateSessionRuntimeState = { ...prev, disconnected: false };
          setPrivateSessionRuntime(next);
          return next;
        });
      },
    }),
    [wipeAndLogout],
  );

  const enterUnreachableState = React.useCallback(() => {
    // Backend unreachable on boot: suppress persistent storage and show disconnect redaction until confirmed.
    const unreachableState: PrivateSessionRuntimeState = {
      privateMode: false,
      sessionId: null,
      statusKnown: false,
      disconnected: true,
    };
    pollRef.current = { consecutiveFailures: 2, disconnected: true };
    setPrivateSessionRuntime(unreachableState);
    setPrivateSession(unreachableState);
  }, []);

  React.useEffect(() => {
    if (synced.current) return;
    synced.current = true;
    void (async () => {
      try {
        const token = auth.getToken();
        if (token) {
          const result = await auth.resumeSession();
          if (result === "rejected") {
            void wipeAndLogout();
            return;
          }
          const status = await auth.getAuthStatus();
          if (status) {
            applyAuthStatus(status);
          } else {
            enterUnreachableState();
          }
        } else {
          // Private mode keeps bearer tokens in module-scoped RAM only; after a full navigation or reload,
          // check whether an HttpOnly private-mode session cookie is already valid.
          const status = await auth.getAuthStatus();
          if (!status) {
            enterUnreachableState();
            if (!wipingRef.current) setAuthed(true);
            return;
          }
          if (status.private_mode !== true) {
            void wipeAndLogout();
            return;
          }
          const health = await api.health().catch(() => null);
          if (health?.service !== "artex") {
            void wipeAndLogout();
            return;
          }
          applyAuthStatus(status);
        }
        if (!wipingRef.current) setAuthed(true);
      } catch (error) {
        if (isUnauthorizedError(error)) {
          void wipeAndLogout();
          return;
        }
        enterUnreachableState();
        if (!wipingRef.current) setAuthed(true);
      }
    })();
  }, [applyAuthStatus, enterUnreachableState, wipeAndLogout]);

  React.useEffect(() => {
    if (!authed || MOCK) return;
    const poll = async () => {
      try {
        const status = await auth.getAuthStatus();
        applyAuthStatus(status);
      } catch (error) {
        connectionReporter.reportFailure(error);
      }
    };
    return setVisibleInterval(() => void poll(), 2000);
  }, [authed, applyAuthStatus, connectionReporter]);

  const hidePrivateContent =
    shouldHidePrivateContent(privateSession.privateMode, privateSession.disconnected) ||
    (!privateSession.statusKnown && privateSession.disconnected);

  React.useEffect(() => {
    if (hidePrivateContent) toast.dismiss();
  }, [hidePrivateContent]);

  if (!authed) return null;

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

  return (
    <PrivateSessionContext.Provider value={privateSession}>
      <PrivateSessionUpdateContext.Provider value={updatePrivateSession}>
        <PrivateSessionConnectionContext.Provider value={connectionReporter}>
          <SidebarProvider
            defaultOpen={defaultOpen}
            inert={hidePrivateContent}
            aria-hidden={hidePrivateContent || undefined}
            className={cn(hidePrivateContent && "invisible select-none")}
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
              <div className="relative flex min-h-0 flex-1 flex-col">
                <div
                  className={cn("flex min-h-0 flex-1 flex-col", hidePrivateContent && "invisible select-none")}
                  aria-hidden={hidePrivateContent || undefined}
                >
                  <MainContent>{children}</MainContent>
                </div>
                {hidePrivateContent && (
                  <PrivateDisconnectOverlay
                    message={
                      privateSession.privateMode
                        ? undefined
                        : "Verbindung zum ARTEX-Dienst unterbrochen — Sitzungsstatus wird geprüft."
                    }
                  />
                )}
              </div>
            </SidebarInset>
          </SidebarProvider>
        </PrivateSessionConnectionContext.Provider>
      </PrivateSessionUpdateContext.Provider>
    </PrivateSessionContext.Provider>
  );
}
