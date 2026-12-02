"use client";

import * as React from "react";

import type { PrivateSessionState } from "@/lib/private-session";

export const PrivateSessionContext = React.createContext<PrivateSessionState>({
  privateMode: false,
  sessionId: null,
});

export const PrivateSessionUpdateContext = React.createContext<(next: PrivateSessionState) => void>(() => undefined);

export function usePrivateSession(): PrivateSessionState {
  return React.useContext(PrivateSessionContext);
}

export function usePrivateSessionUpdater(): (next: PrivateSessionState) => void {
  return React.useContext(PrivateSessionUpdateContext);
}
