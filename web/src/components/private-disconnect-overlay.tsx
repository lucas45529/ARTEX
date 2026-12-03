"use client";

import { ShieldAlert } from "lucide-react";

import { DISCONNECT_BANNER_TEXT } from "@/lib/private-session";

export function PrivateDisconnectOverlay({
  message = "Transkript im Privatmodus verborgen, bis die Verbindung wiederhergestellt ist.",
}: {
  message?: string;
}) {
  return (
    <div
      role="status"
      data-testid="private-disconnect-overlay"
      className="absolute inset-0 z-20 flex flex-col items-center justify-center gap-2 bg-background p-6 text-center"
    >
      <ShieldAlert className="size-8 text-destructive" aria-hidden="true" />
      <p className="font-medium text-sm">{DISCONNECT_BANNER_TEXT}</p>
      <p className="max-w-sm text-muted-foreground text-xs">{message}</p>
    </div>
  );
}
