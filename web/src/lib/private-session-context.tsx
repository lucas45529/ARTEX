"use client";

import * as React from "react";

import {
  INITIAL_RUNTIME_STATE,
  type PrivateSessionRuntimeState,
  type PrivateSessionState,
} from "@/lib/private-session";

export const PrivateSessionContext = React.createContext<PrivateSessionRuntimeState>({
  ...INITIAL_RUNTIME_STATE,
});

export const PrivateSessionUpdateContext = React.createContext<(next: PrivateSessionState) => void>(() => undefined);

export const PrivateSessionConnectionContext = React.createContext<{
  reportFailure: (error: unknown) => boolean;
  reportSuccess: () => void;
}>({
  reportFailure: () => false,
  reportSuccess: () => undefined,
});

export function usePrivateSession(): PrivateSessionRuntimeState {
  return React.useContext(PrivateSessionContext);
}

export function usePrivateSessionUpdater(): (next: PrivateSessionState) => void {
  return React.useContext(PrivateSessionUpdateContext);
}

export function usePrivateSessionConnection() {
  return React.useContext(PrivateSessionConnectionContext);
}
