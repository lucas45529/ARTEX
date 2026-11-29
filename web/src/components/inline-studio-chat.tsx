"use client";

import * as React from "react";
import { Bot, UserIcon } from "lucide-react";

import { AnswerBubble, UserTextBubble } from "@/components/chat-bubbles";
import { Composer } from "@/components/chat-composer";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { studioProfiles, type StudioProfile, type StudioTurn } from "@/lib/studio-text";

type Turns = StudioTurn[];
type Submit = (profile: StudioProfile, message: string, signal: AbortSignal) => Promise<void>;

export function StudioTurnList({ turns }: { turns: Turns }) {
  return turns.map((turn) => turn.role === "user" ? (
    <div key={turn.id} className="mt-3 mb-2 flex min-w-0 justify-end gap-2">
      <div className="flex min-w-0 max-w-[85%] flex-col items-end">
        <UserTextBubble text={turn.text} />
      </div>
      <div className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full bg-primary/10">
        <UserIcon className="size-3.5 text-primary" />
      </div>
    </div>
  ) : (
    <div key={turn.id} className="mb-2 mt-1 flex min-w-0 flex-col gap-1">
      <AnswerBubble><p className="whitespace-pre-wrap text-sm [overflow-wrap:anywhere]">{turn.text}</p></AnswerBubble>
      {turn.model && <span className="text-xs text-muted-foreground">{turn.model}</span>}
    </div>
  ));
}

export function InlineStudioChat({ profile, state, onDraftChange, onSubmit, footer, history, title, claim, frozen, saveStatus, historyIncludesTurns, initialEcho, contextOmitted }: {
  profile: { id: string; model: string; name: string };
  state: { turns: Turns; draft: string };
  onDraftChange: (draft: string) => void;
  onSubmit: Submit;
  footer: (busy: boolean) => React.ReactNode;
  history?: React.ReactNode;
  title?: string;
  claim?: () => boolean;
  frozen?: boolean;
  saveStatus?: React.ReactNode;
  historyIncludesTurns?: boolean;
  initialEcho?: string;
  contextOmitted?: number;
}) {
  const [verified, setVerified] = React.useState<StudioProfile | null>(null);
  const [validationError, setValidationError] = React.useState("");
  const profileCheck = React.useRef<AbortController | null>(null);
  const [pending, setPending] = React.useState<string | null>(null);
  const [error, setError] = React.useState("");
  const inFlight = React.useRef<AbortController | null>(null);
  const latest = React.useRef<HTMLDivElement>(null);
  const { id, model, name } = profile;
  const loadProfile = React.useCallback(() => {
    profileCheck.current?.abort();
    const check = new AbortController();
    profileCheck.current = check;
    setVerified(null);
    setValidationError("");
    setError("");
    api.studioTextProfiles(check.signal).then((profiles) => {
      if (check.signal.aborted) return;
      const match = studioProfiles(profiles).find((p) => p.id === id && p.model === model);
      if (match) setVerified(match);
      else setValidationError(t("No matching LLM profiles"));
    }).catch((reason: Error) => {
      if (!check.signal.aborted) setValidationError(reason.message || t("Unexpected model response"));
    });
  }, [id, model]);
  React.useEffect(() => {
    loadProfile();
    return () => profileCheck.current?.abort();
  }, [loadProfile]);
  React.useEffect(() => () => inFlight.current?.abort(), []);
  React.useEffect(() => {
    if (pending !== null || state.turns.length) latest.current?.scrollIntoView({ block: "nearest" });
  }, [pending, state.turns.length]);
  const ready = verified !== null && verified.id === id && verified.model === model;

  async function send() {
    if (frozen || !ready || !verified || inFlight.current || !state.draft.trim()) return;
    const controller = new AbortController();
    inFlight.current = controller;
    setError("");
    setPending(state.draft);
    try {
      await onSubmit(verified, state.draft, controller.signal);
    } catch (reason) {
      if (!controller.signal.aborted) setError(reason instanceof Error ? t(reason.message) : t("Unexpected model response"));
    } finally {
      if (inFlight.current === controller) {
        inFlight.current = null;
        setPending(null);
      }
    }
  }

  React.useEffect(() => {
    if (ready && !frozen && claim?.()) void send();
  });

  function cancel() {
    inFlight.current?.abort();
    inFlight.current = null;
    setPending(null);
  }

  return <>
    {title && <div className="flex min-w-0 items-center gap-2 border-b px-4 py-2.5">
      <Bot className="size-4 shrink-0 text-muted-foreground" />
      <span className="truncate text-sm font-medium">{title}</span>
    </div>}
    {!title && state.turns.length === 0 && pending === null ? (
      <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 px-4 text-center">
        <div className="flex size-12 items-center justify-center rounded-full bg-primary/10"><Bot className="size-6 text-primary" /></div>
        <div className="text-sm font-medium">{t('Start a conversation with "{name}"', { name })}</div>
      </div>
    ) : (
      <ScrollArea type="auto" className="min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!">
        <div className="min-w-0 max-w-full px-4 py-3">
          <div role="log" aria-label={t("Chat")}>
            {history}
            {!historyIncludesTurns && <StudioTurnList turns={state.turns} />}
            {(pending !== null || (initialEcho && !ready && !validationError)) && !frozen && <>
              <StudioTurnList turns={[{ id: -1, role: "user", text: pending ?? initialEcho ?? "" }]} />
              <p role="status" className="text-xs text-muted-foreground">{t("Sending")}</p>
            </>}
          </div>
          <div ref={latest} />
        </div>
      </ScrollArea>
    )}
    {validationError ? <div className="flex items-center gap-2 px-3 py-1">
      <span role="alert" className="text-sm text-destructive">{validationError}</span>
      <Button size="sm" variant="outline" onClick={loadProfile}>{t("Retry")}</Button>
    </div> : !ready ? <p role="status" className="px-3 py-1 text-xs text-muted-foreground">{t("Loading…")}</p> : null}
    {contextOmitted !== undefined && contextOmitted > 0 && <p role="status" className="px-3 py-1 text-xs text-muted-foreground">{t("{count} older messages remain in this chat and were omitted from the model request.", { count: contextOmitted })}</p>}
    {saveStatus}
    {error && <p role="alert" className="px-3 py-1 text-sm text-destructive">{error}</p>}
    <Composer plainText value={pending === null ? state.draft : ""} onChange={(value) => { setError(""); onDraftChange(value); }}
      onSend={() => { void send(); }} disabled={!ready || pending !== null || frozen === true} running={pending !== null && !frozen} onStop={cancel}
      placeholder={t("User message")} sendLabel={error ? t("Retry") : t("Send message")} />
    {footer(pending !== null)}
  </>;
}
