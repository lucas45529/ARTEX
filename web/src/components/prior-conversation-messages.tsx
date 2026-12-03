"use client";

import * as React from "react";

import { StudioTurnList } from "@/components/inline-studio-chat";
import { studioTimeline, type StudioTurn } from "@/lib/studio-text";
import { ChatAnswerMessage, ChatUserMessage } from "@/components/chat-bubbles";
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api, onUnauthorized } from "@/lib/api";
import type { Activity } from "@/lib/types";

function isConversationMessage(row: Activity) {
  return !row.tool && !row.tool_use_id && (row.kind === "user" || row.kind === "text" || row.kind === "result");
}

function displayBody(row: Activity, detail: string) {
  if (row.kind === "user" && detail.trimStart().startsWith("{")) {
    try {
      const envelope = JSON.parse(detail);
      if (Array.isArray(envelope?.attachments) && typeof envelope.text === "string") {
        const names = envelope.attachments
          .map((file: { name?: unknown } | null) => typeof file?.name === "string" ? file.name : "")
          .filter(Boolean);
        return [envelope.text, ...names].filter(Boolean).join("\n");
      }
    } catch { /* Ordinary prose can start with an opening brace. */ }
  }
  return detail || row.summary;
}

function PriorMessage({ conversationId, row }: { conversationId: number; row: Activity }) {
  const element = React.useRef<HTMLDivElement>(null);
  const request = React.useRef<Promise<string> | null>(null);
  const [text, setText] = React.useState(row.summary);
  React.useEffect(() => {
    // Diagnostic results can embed a trace in their detail even though their kind is "result".
    const diagnostic = row.is_error === true || (row.kind === "result" &&
      /^\((?:paused for operator input:|run interrupted:|run budget cap reached|no text summary;)/.test(row.summary));
    if (!element.current || diagnostic) return;
    let active = true;
    function readDetail() {
      request.current ??= api.conversationMsgDetail(conversationId, row.seq);
      void request.current.then((detail) => {
        if (active) setText(displayBody(row, detail));
      }).catch(() => { /* Keep the saved summary if the detail is unavailable. */ });
    }
    if (typeof IntersectionObserver === "undefined") {
      readDetail();
      return () => { active = false; };
    }
    const observer = new IntersectionObserver((entries) => {
      if (!entries.some((entry) => entry.isIntersecting)) return;
      observer.disconnect();
      readDetail();
    }, { rootMargin: "200px" });
    observer.observe(element.current);
    return () => { active = false; observer.disconnect(); };
  }, [conversationId, row]);
  React.useEffect(() => onUnauthorized(() => {
    request.current = null;
    setText("");
  }), []);
  return row.kind === "user"
    ? <ChatUserMessage rowRef={element} text={text} timestamp={row.ts} />
    : <ChatAnswerMessage rowRef={element} text={text} timestamp={row.ts} error={row.is_error} passive />;
}

type PriorProps = { conversationId: number; turns?: StudioTurn[]; empty?: React.ReactNode };

function PriorHistory({ conversationId, turns = [], empty }: PriorProps) {
  const [rows, setRows] = React.useState<Activity[]>([]);
  const [before, setBefore] = React.useState(0);
  const [nextBefore, setNextBefore] = React.useState(0);
  const [attempt, setAttempt] = React.useState(0);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState(false);
  const request = React.useRef<{ before: number; attempt: number; page: ReturnType<typeof api.conversationHistory> } | null>(null);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    setError(false);
    if (request.current?.before !== before || request.current.attempt !== attempt) {
      request.current = { before, attempt, page: api.conversationHistory(conversationId, before, 200) };
    }
    void request.current.page.then((page) => {
      if (!active) return;
      const kept = page.items.filter(isConversationMessage);
      setRows((previous) => before === 0 ? kept : [...kept, ...previous]);
      const first = page.items[0]?.seq ?? 0;
      setNextBefore(page.hasMore && (before === 0 || first < before) ? first : 0);
    }).catch(() => { if (active) setError(true); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [conversationId, before, attempt]);

  React.useEffect(() => onUnauthorized(() => {
    request.current = null;
    setRows([]);
    setNextBefore(0);
    setError(false);
    setLoading(false);
  }), []);

  const timeline = React.useMemo(() => studioTimeline(rows, turns), [rows, turns]);
  if (!loading && !error && !nextBefore && timeline.length === 0) return empty ?? null;
  return (
    <section aria-label={t("History · Read-only")} className="min-w-0 space-y-2">
      {error ? (
        <div role="alert" className="flex items-center gap-2 text-sm">
          {t("Failed to load")}
          <Button type="button" size="sm" variant="outline" onClick={() => setAttempt((count) => count + 1)}>{t("Retry")}</Button>
        </div>
      ) : loading ? (
        <p role="status" className="text-muted-foreground text-xs">{t("Loading the conversation…")}</p>
      ) : nextBefore > 0 ? (
        <Button type="button" size="sm" variant="ghost" onClick={() => setBefore(nextBefore)}>{t("Load more")}</Button>
      ) : null}
      <div className="flex flex-col">
        {timeline.flatMap((group) => group.kind === "studio"
          ? [<StudioTurnList key={`studio-${group.items[0].id}`} turns={group.items} />]
          : group.items.map((row) => <PriorMessage key={`ordinary-${row.seq}`} row={row} conversationId={conversationId} />))}
      </div>
    </section>
  );
}

export function PriorConversationMessages({ conversationId, ...props }: PriorProps) {
  return <PriorHistory key={conversationId} conversationId={conversationId} {...props} />;
}
