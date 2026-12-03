"use client";

import * as React from "react";

import { usePathname } from "next/navigation";

import { useQueryState } from "@/hooks/use-query-state";
import { onUnauthorized } from "@/lib/api";
import { shouldHidePrivateContent } from "@/lib/private-session";
import { usePrivateSession } from "@/lib/private-session-context";

// Inspectors have no detail route. Cache visited rows in memory so back/forward
// can reopen them even after changing pages or filters. Do not put payloads in
// history.state, localStorage, sessionStorage, IndexedDB, or URLs. A reload resolves against the loaded rows.
const visited = new Map<string, { id: string | number }>();

export function clearRecordHistoryCache(): void {
  visited.clear();
}

if (typeof window !== "undefined") {
  onUnauthorized(clearRecordHistoryCache);
}

export function useRecordHistory<T extends { id: string | number }>(key: string, rows: readonly T[]) {
  const pathname = usePathname();
  const { privateMode, sessionId, statusKnown, disconnected } = usePrivateSession();
  const [id, setID] = useQueryState(key, "");
  const hidden = shouldHidePrivateContent(privateMode, disconnected) || (!statusKnown && disconnected);
  const scope = sessionId ?? "work";
  const prefix = `${scope}:${pathname}:${key}:`;

  React.useEffect(() => {
    if (hidden) clearRecordHistoryCache();
  }, [hidden]);

  const prevScopeRef = React.useRef(`${privateMode}:${scope}`);
  React.useEffect(() => {
    const nextScope = `${privateMode}:${scope}`;
    if (prevScopeRef.current !== nextScope) {
      prevScopeRef.current = nextScope;
      clearRecordHistoryCache();
    }
  }, [privateMode, scope]);

  const selected = hidden
    ? null
    : ((visited.get(prefix + id) as T | undefined) ?? rows.find((row) => String(row.id) === id) ?? null);
  const select = React.useCallback(
    (row: T | null) => {
      if (row && !hidden && statusKnown) {
        const cacheKey = prefix + String(row.id);
        visited.delete(cacheKey);
        visited.set(cacheKey, row);
        // Bound retention when an operator inspects a large log.
        if (visited.size > 100) {
          const oldest = visited.keys().next().value;
          if (oldest !== undefined) visited.delete(oldest);
        }
      }
      setID(row === null ? "" : String(row.id));
    },
    [hidden, prefix, setID, statusKnown],
  );
  return [selected, select] as const;
}
