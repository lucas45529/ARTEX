"use client";

import * as React from "react";

import { ChatAnswerMessage, ChatReplyIndicator, ChatUserMessage } from "@/components/chat-bubbles";
import { Composer } from "@/components/chat-composer";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { t } from "@/i18n";
import { api, onUnauthorized } from "@/lib/api";
import { studioProfiles, type StudioProfile, type StudioTurn } from "@/lib/studio-text";

type Turns = StudioTurn[];
type Submit = (profile: StudioProfile, message: string, signal: AbortSignal) => Promise<void>;

export function StudioTurnList({ turns }: { turns: Turns }) {
  return turns.map((turn) => turn.role === "user"
    ? <ChatUserMessage key={turn.id} text={turn.text} timestamp={turn.created_at} />
    : <ChatAnswerMessage key={turn.id} text={turn.text} timestamp={turn.created_at} passive />);
}

export function InlineStudioChat({ profile, state, onDraftChange, onSubmit, footer, history, header, landing, leftSlot, claim, frozen, saveStatus, historyIncludesTurns, initialEcho, contextOmitted }: {
  profile: { id: string; model: string; name: string };
  state: { turns: Turns; draft: string };
  onDraftChange: (draft: string) => void;
  onSubmit: Submit;
  footer: (busy: boolean) => React.ReactNode;
  history?: (showPending: boolean) => React.ReactNode;
  header?: React.ReactNode;
  landing?: React.ReactNode;
  leftSlot?: (busy: boolean) => React.ReactNode;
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
  const content = React.useRef<HTMLDivElement>(null);
  const showingLanding = !!landing && state.turns.length === 0 && pending === null;
  React.useLayoutEffect(() => {
    if (showingLanding) return;
    const node = content.current;
    const viewport = node?.closest<HTMLElement>('[data-slot="scroll-area-viewport"]');
    if (!node || !viewport) return;
    let pinned = true;
    const track = () => { pinned = viewport.scrollHeight - viewport.scrollTop - viewport.clientHeight <= 32; };
    const follow = () => { if (pinned) viewport.scrollTop = viewport.scrollHeight; };
    follow();
    const observer = new ResizeObserver(follow);
    observer.observe(node);
    viewport.addEventListener("scroll", track);
    return () => { observer.disconnect(); viewport.removeEventListener("scroll", track); };
  }, [showingLanding]);
  const { id, model } = profile;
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
    return onUnauthorized(() => {
      profileCheck.current?.abort();
      profileCheck.current = null;
      inFlight.current?.abort();
      inFlight.current = null;
      setVerified(null);
      setValidationError("");
      setPending(null);
      setError("");
    });
  }, []);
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

  const showPending = !frozen && (pending !== null || (!!initialEcho && !ready && !validationError));
  return <>
    {header}
    {showingLanding ? landing : (
      <ScrollArea type="auto" className="min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!">
        <div ref={content} className="min-w-0 max-w-full px-4 py-3">
          <div role="log" aria-label={t("Chat")} className="flex flex-col">
            {history?.(showPending)}
            {!historyIncludesTurns && <StudioTurnList turns={state.turns} />}
            {showPending && <>
              <StudioTurnList turns={[{ id: -1, role: "user", text: pending ?? initialEcho ?? "" }]} />
              <ChatReplyIndicator label={t("Sending")} />
            </>}
          </div>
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
      leftSlot={leftSlot?.(pending !== null)} sendLabel={error ? t("Retry") : t("Send message")} />
    {footer(pending !== null)}
  </>;
}
