"use client";

import * as React from "react";

import { InlineStudioChat, StudioTurnList } from "@/components/inline-studio-chat";
import { Button } from "@/components/ui/button";
import { api, ApiError, onUnauthorized } from "@/lib/api";
import { archiveContainsPair, studioContext, studioTimeline, type StudioArchivePair, type StudioChatRole, type StudioProfile, type StudioTurn } from "@/lib/studio-text";
import { t } from "@/i18n";
import type { Activity } from "@/lib/types";
import { PriorConversationMessages } from "@/components/prior-conversation-messages";

export type HumanDraft = {
  draft: string;
  unsaved?: StudioArchivePair;
  autoSend?: { id: string; model: string };
};
export type Drafts = Map<number, HumanDraft>;

function useStoredTurns(id: number) {
  const [turns, setTurns] = React.useState<StudioTurn[] | null>(null);
  const [issue, setIssue] = React.useState("");
  const loading = React.useRef<AbortController | null>(null);
  const reload = React.useCallback(() => {
    loading.current?.abort();
    const controller = new AbortController();
    loading.current = controller;
    setTurns(null);
    setIssue("");
    api.studioHistory(id, controller.signal).then((data) => {
      if (!controller.signal.aborted) setTurns(data.turns);
    }).catch((error: Error) => {
      if (!controller.signal.aborted) setIssue(error.message || t("Unexpected model response"));
    });
  }, [id]);
  React.useEffect(() => {
    reload();
    return () => loading.current?.abort();
  }, [reload]);
  React.useEffect(() => onUnauthorized(() => {
    loading.current?.abort();
    setTurns(null);
    setIssue("");
  }), []);
  return { turns, setTurns, issue, reload };
}

export function ArchivedStudioTurns({ id, activity, running, empty, renderActivity }: {
  id: number;
  activity: Activity[];
  running: boolean;
  empty: React.ReactNode;
  renderActivity: (items: Activity[], live: boolean) => React.ReactNode;
}) {
  const archive = useStoredTurns(id);
  const groups = React.useMemo(() => studioTimeline(activity, archive.turns ?? []), [activity, archive.turns]);
  const latest = groups[groups.length - 1];
  return <>
    {archive.issue && <div role="alert" className="flex items-center gap-2 text-sm text-destructive">
      {archive.issue}<Button variant="outline" size="sm" onClick={archive.reload}>{t("Retry")}</Button>
    </div>}
    {groups.map((group) => group.kind === "studio"
      ? <div key={`s-${group.items[0].id}`} className="flex flex-col"><StudioTurnList turns={group.items} /></div>
      : <React.Fragment key={`a-${group.items[0].seq}`}>{renderActivity(group.items, running && group === latest)}</React.Fragment>)}
    {running && latest?.kind !== "ordinary" && renderActivity([], true)}
    {!running && !groups.length && archive.turns !== null && empty}
  </>;
}

type Profile = { id: string; model: string; name: string };
export function SavedStudioChat({ id, header, empty, role, profile, drafts, footer, paused, onFirstExchangeSaved }: {
  id: number;
  onFirstExchangeSaved: () => void;
  header: React.ReactNode;
  role: StudioChatRole | null;
  empty: React.ReactNode;
  profile: Profile;
  drafts: Drafts;
  paused: boolean;
  footer: (busy: boolean) => React.ReactNode;
}) {
  const archive = useStoredTurns(id);
  const [local, setLocal] = React.useState<HumanDraft>(() => drafts.get(id) ?? { draft: "" });
  const [saving, setSaving] = React.useState(false);
  const [saveError, setSaveError] = React.useState("");
  const [omitted, setOmitted] = React.useState(0);
  const [conflict, setConflict] = React.useState(false);
  const savingRef = React.useRef(false);
  const mounted = React.useRef(true);
  React.useEffect(() => {
    mounted.current = true;
    const off = onUnauthorized(() => {
      drafts.clear();
      setLocal({ draft: "" });
      setSaveError("");
      setConflict(false);
      setSaving(false);
      savingRef.current = false;
    });
    return () => {
      mounted.current = false;
      off();
    };
  }, [drafts]);
  function edit(next: HumanDraft) {
    drafts.set(id, next);
    if (mounted.current) setLocal(next);
  }
  async function save(pair: StudioArchivePair) {
    if (savingRef.current) return;
    savingRef.current = true;
    setSaving(true);
    setSaveError("");
    try {
      const updated = await api.saveStudioPair(id, pair);
      edit({ draft: "" });
      if (mounted.current) archive.setTurns(updated.turns);
      if (pair.after === 0) onFirstExchangeSaved();
    } catch (reason) {
      if (mounted.current) {
        setConflict(reason instanceof ApiError && reason.status === 409);
        setSaveError(reason instanceof Error ? reason.message : t("Unexpected model response"));
      }
    } finally {
      savingRef.current = false;
      if (mounted.current) setSaving(false);
    }
  }
  const current = archive.turns;
  React.useEffect(() => {
    const pending = drafts.get(id)?.unsaved;
    if (current && pending && !savingRef.current && archiveContainsPair(current, pending)) {
      drafts.set(id, { draft: "" });
      setLocal({ draft: "" });
      setSaveError("");
      setConflict(false);
    }
  }, [current, drafts, id]);
  async function submit(selected: StudioProfile, message: string, signal: AbortSignal) {
    if (!current || local.unsaved || !role) return;
    const uuid = crypto.getRandomValues(new Uint8Array(16));
    uuid[6] = (uuid[6] & 15) | 64;
    uuid[8] = (uuid[8] & 63) | 128;
    const hex = Array.from(uuid, (byte) => byte.toString(16).padStart(2, "0")).join("");
    const requestId = [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-");
    const context = studioContext(Number(selected.id), selected.model, current, message, role);
    setOmitted(context.omitted);
    const request = context.request;
    const reply = await api.studioText(request, signal);
    if (signal.aborted) return;
    if (reply?.profile_id !== request.profile_id || reply.model !== request.expected_model || !reply.text?.trim()) {
      throw new Error(t("Unexpected model response"));
    }
    const pair = { request_id: requestId, after: current.length, user_text: message, assistant_text: reply.text, model: reply.model };
    edit({ draft: message, unsaved: pair });
    await save(pair);
  }
  function claim() {
    const entry = drafts.get(id);
    if (!entry?.autoSend || entry.autoSend.id !== profile.id || entry.autoSend.model !== profile.model) return false;
    edit({ draft: entry.draft });
    return true;
  }
  if (!current) return <>
    {header}
    {local.autoSend && <div className="px-4 py-3"><StudioTurnList turns={[{ id: -1, role: "user", text: local.draft }]} /></div>}
    <div className="flex flex-1 items-center justify-center gap-2">
      {archive.issue ? <><p role="alert">{archive.issue}</p><Button variant="outline" onClick={archive.reload}>{t("Retry")}</Button></> :
        <p role="status">{t("Loading…")}</p>}
    </div>
    {footer(false)}
  </>;
  const pending = local.unsaved;
  const visible = pending && !archiveContainsPair(current, pending) ? [...current, { id: -2, role: "user" as const, text: pending.user_text },
    { id: -1, role: "assistant" as const, text: pending.assistant_text, model: pending.model }] : current;
  return <InlineStudioChat profile={profile} header={header} state={{ turns: visible, draft: pending ? "" : local.draft }}
    onDraftChange={(draft) => edit({ draft })} onSubmit={submit} claim={claim}
    history={(showPending) => <PriorConversationMessages conversationId={id} turns={visible} empty={showPending ? null : empty} />}
    contextOmitted={omitted} historyIncludesTurns initialEcho={local.autoSend?.model === profile.model ? local.draft : undefined}
    frozen={!!pending || paused || !role} footer={(busy) => footer(busy || saving)}
    saveStatus={pending && <div className="flex flex-wrap items-center gap-2 px-3 py-1">
      {saveError && <p role="alert" className="text-sm text-destructive">{saveError}</p>}
      {saving ? <p role="status" className="text-sm">{t("Saving…")}</p> :
        <>
          {!conflict && <Button size="sm" variant="outline" onClick={() => { void save(pending); }}>{t("Retry")}</Button>}
          <Button size="sm" variant="ghost" onClick={() => {
            edit({ draft: pending.user_text });
            setConflict(false);
            setSaveError("");
            archive.reload();
          }}>{t("Cancel")}</Button>
        </>}
    </div>} />;
}
