"use client";

import * as React from "react";

import Link from "next/link";

import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { shouldSubmitOnKey } from "@/lib/chat-send-mode";
import { preferredStudioProfile, studioProfiles, studioRequest, type StudioMessage, type StudioProfile } from "@/lib/studio-text";

type Turn = StudioMessage & { id: number; model?: string };

export default function StudioTextPage() {
  const [profiles, setProfiles] = React.useState<StudioProfile[] | null>(null);
  const [profileId, setProfileId] = React.useState("");
  const [profileError, setProfileError] = React.useState("");
  const profileRequest = React.useRef<AbortController | null>(null);
  const [turns, setTurns] = React.useState<Turn[]>([]);
  const [draft, setDraft] = React.useState("");
  const [pending, setPending] = React.useState(false);
  const [sendError, setSendError] = React.useState("");
  const inFlight = React.useRef<AbortController | null>(null);
  const latest = React.useRef<HTMLDivElement>(null);

  const loadProfiles = React.useCallback(async () => {
    profileRequest.current?.abort();
    const controller = new AbortController();
    profileRequest.current = controller;
    setProfiles(null);
    setProfileId("");
    setProfileError("");
    try {
      const eligible = studioProfiles(await api.studioTextProfiles(controller.signal));
      if (controller.signal.aborted) return;
      setProfiles(eligible);
      setProfileId(String(preferredStudioProfile(eligible)?.id ?? ""));
    } catch (error) {
      if (!controller.signal.aborted) {
        setProfileError(error instanceof Error ? error.message : t("Unexpected model response"));
      }
    }
  }, []);

  React.useEffect(() => {
    void loadProfiles();
    return () => {
      profileRequest.current?.abort();
      inFlight.current?.abort();
      inFlight.current = null;
    };
  }, [loadProfiles]);

  React.useEffect(() => {
    if (turns.length) latest.current?.scrollIntoView({ block: "nearest" });
  }, [turns]);

  async function send(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current || !profileId || !draft.trim()) return;
    const controller = new AbortController();
    inFlight.current = controller;
    setPending(true);
    setSendError("");
    try {
      const request = studioRequest(Number(profileId), turns, draft);
      const reply = await api.studioText(request, controller.signal);
      if (controller.signal.aborted) return;
      if (reply?.profile_id !== request.profile_id || !reply.model?.trim() || !reply.text?.trim()) {
        throw new Error(t("Unexpected model response"));
      }
      setTurns([...turns,
        { id: turns.length, role: "user", text: draft },
        { id: turns.length + 1, role: "assistant", text: reply.text, model: reply.model },
      ]);
      setDraft("");
    } catch (error) {
      if (!controller.signal.aborted) {
        setSendError(error instanceof Error ? error.message : t("Unexpected model response"));
      }
    } finally {
      if (inFlight.current === controller) {
        inFlight.current = null;
        setPending(false);
      }
    }
  }

  return (
    <section className="mx-auto flex min-w-0 max-w-3xl flex-col gap-4">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold">Studio-Text</h1>
        <Button variant="outline" size="sm" asChild><Link href="/chat">{t("Chat")}</Link></Button>
      </header>
      <p className="text-sm text-muted-foreground">{t("Only the text in this chat is sent to the selected model.")}</p>
      {profileError ? (
        <div className="flex items-center gap-3">
          <p role="alert" className="text-sm text-destructive">{profileError}</p>
          <Button variant="outline" size="sm" onClick={() => { void loadProfiles(); }}>{t("Retry")}</Button>
        </div>
      ) : profiles === null ? (
        <p role="status">{t("Loading…")}</p>
      ) : profiles.length === 0 ? (
        <div className="flex items-center gap-3">
          <p role="status">{t("No matching LLM profiles")}</p>
          <Button variant="outline" size="sm" onClick={() => { void loadProfiles(); }}>{t("Retry")}</Button>
        </div>
      ) : (
        <label className="flex flex-wrap items-center gap-2 text-sm font-medium">
          {t("Model")}
          <select className="max-w-full rounded-md border bg-background px-3 py-1.5" value={profileId}
            disabled={pending} onChange={(event) => { setProfileId(event.target.value); setSendError(""); }}>
            {profiles.map((profile) => (
              <option key={profile.id} value={profile.id}>
                {profile.name === profile.model ? profile.model : `${profile.name} · ${profile.model}`}
              </option>
            ))}
          </select>
        </label>
      )}
      <div role="log" aria-label="Studio-Text" className="max-h-[48svh] space-y-3 overflow-y-auto">
        {turns.map((turn) => (
          <div key={turn.id} className="rounded-lg border px-3 py-2">
            <p className="mb-1 text-xs font-medium text-muted-foreground">{turn.model ?? t("user")}</p>
            <p className="whitespace-pre-wrap break-words text-sm">{turn.text}</p>
          </div>
        ))}
        <div ref={latest} />
      </div>
      <form onSubmit={(event) => { void send(event); }} className="space-y-2">
        <label htmlFor="studio-text-input" className="text-sm font-medium">{t("User message")}</label>
        <Textarea id="studio-text-input" value={draft} disabled={pending || !profileId}
          onKeyDown={(event) => {
            if (!shouldSubmitOnKey(event, "enter")) return;
            event.preventDefault();
            event.currentTarget.form?.requestSubmit();
          }}
          aria-describedby="studio-text-shortcut"
          onChange={(event) => { setDraft(event.target.value); setSendError(""); }} />
        <p id="studio-text-shortcut" className="text-xs text-muted-foreground">
          {t("Enter to send, Shift+Enter for newline")}
        </p>
        {sendError && <p role="alert" className="text-sm text-destructive">{sendError}</p>}
        <div className="flex items-center justify-end gap-3">
          {pending && <span role="status" className="text-sm text-muted-foreground">{t("Sending")}</span>}
          <Button type="submit" disabled={pending || !profileId || !draft.trim()}>
            {sendError ? t("Retry") : t("Send")}
          </Button>
        </div>
      </form>
    </section>
  );
}
