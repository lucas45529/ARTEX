import type { ReactNode, Ref } from "react";
import { CrosshairIcon, UserIcon } from "lucide-react";
import { intlLocale, t } from "@/i18n";
import { Markdown } from "@/components/markdown";

export function UserTextBubble({ text }: { text: string }) {
  return <div className="min-w-0 max-w-full whitespace-pre-wrap rounded-lg rounded-tr-sm bg-primary px-3 py-1.5 text-sm text-primary-foreground [overflow-wrap:anywhere]">{text}</div>;
}

export function AnswerBubble({ children, error }: { children: ReactNode; error?: boolean }) {
  return (
    <div className={"min-w-0 flex-1 break-words rounded-lg bg-muted px-3 py-2 " + (error ? "text-sm text-red-600 dark:text-red-400" : "")}>
      {children}
    </div>
  );
}

function ActivityTime({ ts = "" }: { ts?: string }) {
  const date = new Date(ts);
  if (!ts || Number.isNaN(date.getTime())) return null;
  return (
    <time
      dateTime={date.toISOString()}
      title={date.toLocaleString(intlLocale)}
      className="text-[10px] text-muted-foreground tabular-nums"
      suppressHydrationWarning
    >
      {date.toLocaleString(intlLocale, {
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      })}
    </time>
  );
}

export function ChatUserMessage({ text, timestamp, children, rowRef, intent }: {
  text: string;
  timestamp?: string;
  children?: ReactNode;
  rowRef?: Ref<HTMLDivElement>;
  intent?: boolean;
}) {
  const Icon = intent ? CrosshairIcon : UserIcon;
  return (
    <div ref={rowRef} className="mt-3 mb-2 flex min-w-0 justify-end gap-2">
      <div className="flex min-w-0 max-w-[85%] flex-col items-end gap-1.5">
        <span className="sr-only">{intent ? t("Agent") : t("user")}</span>
        {children}
        {text && <UserTextBubble text={text} />}
        <ActivityTime ts={timestamp} />
      </div>
      <div className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full bg-primary/10">
        <Icon className="size-3.5 text-primary" />
      </div>
    </div>
  );
}

export function ChatAnswerMessage({ text, timestamp, rowRef, error, passive }: {
  text: string;
  timestamp?: string;
  rowRef?: Ref<HTMLDivElement>;
  error?: boolean;
  passive?: boolean;
}) {
  return (
    <div ref={rowRef} className="mb-2 mt-1 flex min-w-0 flex-col gap-1">
      <span className="sr-only">{t("Assistant")}</span>
      <AnswerBubble error={error}>
        {error ? <span className="whitespace-pre-wrap">{text}</span> : <Markdown text={text} passive={passive} />}
      </AnswerBubble>
      <ActivityTime ts={timestamp} />
    </div>
  );
}

export function ChatReplyIndicator({ label }: { label: string }) {
  return (
    <div role="status" className="flex items-center gap-2 pl-2 pt-1 text-xs text-muted-foreground">
      <span className="flex gap-1" aria-hidden="true">
        <span className="size-1.5 animate-bounce rounded-full bg-blue-500 [animation-delay:-0.3s]" />
        <span className="size-1.5 animate-bounce rounded-full bg-blue-500 [animation-delay:-0.15s]" />
        <span className="size-1.5 animate-bounce rounded-full bg-blue-500" />
      </span>
      {label}
    </div>
  );
}
