"use client";

import { isPrivateStorageSuppressed } from "@/lib/private-session";

export function setLocalStorageValue(key: string, value: string) {
  if (isPrivateStorageSuppressed()) return;
  try {
    window.localStorage.setItem(key, value);
  } catch (error) {
    if (process.env.NODE_ENV !== "production") {
      console.error("[localStorage] Failed to write value:", error);
    }
  }
}

export function getLocalStorageValue(key: string): string | null {
  if (isPrivateStorageSuppressed()) return null;
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

export function removeLocalStorageValue(key: string) {
  try {
    window.localStorage.removeItem(key);
  } catch {
    // Storage unavailable (private mode, blocked site data): nothing to remove.
  }
}
