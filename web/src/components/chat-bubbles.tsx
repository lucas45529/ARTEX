import type { ReactNode } from "react";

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
