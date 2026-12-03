"use client";

import * as React from "react";
import { ArrowUpIcon, Loader2Icon, PaperclipIcon, Square, XIcon } from "lucide-react";

import { MentionTextarea } from "@/components/mention-textarea";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { activeMention } from "@/lib/chat-mentions";
import { shouldSubmitOnKey, useChatSendMode } from "@/lib/chat-send-mode";
import { formatBytes } from "@/lib/format";
import { isBtwCommand } from "@/lib/side-questions";
import type { ChatAttachment } from "@/lib/types";

// Composer is the shared bottom input (textarea grows to a cap, Enter sends,
// Shift+Enter newlines) — the same affordance across DraftChat and ChatView.
export function Composer({
  value,
  onChange,
  onSend,
  disabled,
  placeholder,
  leftSlot,
  running,
  onStop,
  stopDisabled,
  attachments,
  onPickFiles,
  onRemoveAttachment,
  uploading,
  allowBtw,
  plainText,
  sendLabel = t("Send message"),
}: {
  value: string;
  onChange: (v: string) => void;
  onSend: () => void;
  disabled: boolean;
  placeholder?: string;
  leftSlot?: React.ReactNode;
  running?: boolean;
  onStop?: () => void;
  stopDisabled?: boolean;
  // Upload method 1: the paperclip button + attachment chip preview only appear when onPickFiles is provided.
  attachments?: ChatAttachment[];
  onPickFiles?: (files: File[]) => void;
  onRemoveAttachment?: (path: string) => void;
  uploading?: boolean;
  allowBtw?: boolean;
  plainText?: boolean;
  sendLabel?: string;
}) {
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const atts = attachments ?? [];
  const [fileHint, setFileHint] = React.useState(false);
  const textHint = plainText && (isBtwCommand(value) || activeMention(value, value.length))
    ? t("References and commands are sent as plain text.")
    : null;
  // The send key binding comes from system settings (localStorage); Enter sends by default.
  const sendMode = useChatSendMode();
  const defaultHint = plainText
    ? (sendMode === "enter" ? t("Type a message, Enter to send") : t("Type a message, Ctrl+Enter to send"))
    : (sendMode === "enter" ? t("Type a message, @ to reference records, Enter to send") : t("Type a message, @ to reference records, Ctrl+Enter to send"));
  const hint = placeholder ?? defaultHint;
  function onKeyDown(e: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (!shouldSubmitOnKey(e, sendMode)) return;
    e.preventDefault();
    onSend();
  }
  return (
    <div className="border-t p-3">
      {atts.length > 0 && (
        <div className="mb-2 flex flex-wrap gap-1.5">
          {atts.map((a) => (
            <div
              key={a.path}
              className="flex items-center gap-1.5 rounded-md border bg-muted/50 px-2 py-1 text-xs"
              title={a.path}
            >
              <PaperclipIcon className="size-3 shrink-0 text-primary" />
              <span className="max-w-[160px] truncate">{a.name}</span>
              <span className="text-muted-foreground">{formatBytes(a.size)}</span>
              {onRemoveAttachment && (
                <button
                  type="button"
                  className="ml-0.5 text-muted-foreground hover:text-foreground"
                  onClick={() => onRemoveAttachment(a.path)}
                  title={t("Remove")}
                >
                  <XIcon className="size-3" />
                </button>
              )}
            </div>
          ))}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        {leftSlot ? <div className="w-full sm:w-auto">{leftSlot}</div> : null}
        {onPickFiles && (
          <>
            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => {
                // A FileList is live-bound to the input element: snapshot it into an array first, then clear value,
                // otherwise the async onPickFiles (which may need to create a conversation first in draft mode) resumes with an empty list.
                const picked = Array.from(e.target.files ?? []);
                e.target.value = ""; // allow re-picking the same file
                if (picked.length > 0) onPickFiles(picked);
              }}
            />
            <Button
              size="icon"
              variant="ghost"
              onClick={() => fileInputRef.current?.click()}
              disabled={disabled || uploading}
              title={t("Upload files")}
            >
              {uploading ? <Loader2Icon className="size-4 animate-spin" /> : <PaperclipIcon className="size-4" />}
            </Button>
          </>
        )}
        {plainText ? (
          <>
            <span className="size-8 shrink-0" aria-hidden="true" />
            <div className="min-w-0 flex-1 self-stretch">
              <Textarea
                className="max-h-40 min-h-10 min-w-0 flex-1 resize-none"
                rows={1}
                autoComplete="off"
                aria-label={t("User message")}
                placeholder={hint}
                value={value}
                disabled={disabled}
                onChange={(event) => { setFileHint(false); onChange(event.target.value); }}
                onPaste={(event) => {
                  if (!event.clipboardData.files.length) return;
                  setFileHint(true);
                  if (!event.clipboardData.getData("text/plain")) event.preventDefault();
                }}
                onDragOver={(event) => { if (event.dataTransfer.types.includes("Files")) event.preventDefault(); }}
                onDrop={(event) => {
                  if (!event.dataTransfer.files.length) return;
                  event.preventDefault();
                  setFileHint(true);
                }}
                onKeyDown={onKeyDown}
              />
            </div>
          </>
        ) : (
          <MentionTextarea
            className="max-h-40 min-h-10 min-w-0 flex-1 resize-none"
            rows={1}
            placeholder={hint}
            value={value}
            disabled={disabled && !(running && allowBtw)}
            onValueChange={onChange}
            onKeyDown={onKeyDown}
          />
        )}
        {running && allowBtw && isBtwCommand(value) && (
          <Button size="icon" onClick={onSend} aria-label={t("Send side question")} title={t("Send side question")}>
            <ArrowUpIcon />
          </Button>
        )}
        {running ? (
          // while a run is in flight the send button becomes a stop button —
          // aborts just this session (the trigger queue keeps going).
          <Button size="icon" variant="destructive" onClick={onStop} disabled={stopDisabled} title={plainText ? t("Cancel") : t("Stop this run")} aria-label={plainText ? t("Cancel") : t("Stop this run")}>
            <Square className="size-3.5 fill-current" />
          </Button>
        ) : (
          <Button
            size="icon"
            onClick={onSend}
            disabled={disabled || (!value.trim() && atts.length === 0)}
            title={sendLabel}
            aria-label={sendLabel}
          >
            <ArrowUpIcon />
          </Button>
        )}
      </div>
      {plainText && (fileHint || textHint) && <p role="status" className="mt-1 text-xs text-muted-foreground">
        {fileHint ? t("This model accepts text only.") : textHint}
      </p>}
    </div>
  );
}
