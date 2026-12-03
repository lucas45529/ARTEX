"use client";

import { useQueryState } from "@/hooks/use-query-state";
import { updateQuery } from "@/lib/navigation";

import * as React from "react";

import {
  AlertTriangle,
  Bot,
  ChevronDownIcon,
  ChevronRightIcon,
  ListChecksIcon,
  Loader2Icon,
  MoreHorizontalIcon,
  PencilIcon,
  PinIcon,
  PinOffIcon,
  PlusIcon,
  Trash2Icon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { InlineStudioChat } from "@/components/inline-studio-chat";
import { ArchivedStudioTurns, SavedStudioChat, type Drafts } from "@/components/saved-studio-chat";
import {
  clearStudioSelections,
  getStudioSelection,
  setStudioSelection,
  studioChatRole,
  studioContext,
  type StudioChatRole,
  type StudioProfile,
} from "@/lib/studio-text";
import { chatProfileRoute, conversationProfileSelection, miMoStudioModel, profilesWithAdditions } from "@/lib/studio-text";
import { Composer } from "@/components/chat-composer";
import { PrivateDisconnectOverlay } from "@/components/private-disconnect-overlay";
import { SideQuestionButton, SideQuestionWorkspace } from "@/components/side-question-workspace";
import { TodoPopover } from "@/components/todo-popover";
import { ApprovalExecutionFocus, useApprovalFocus, useApprovalHistory } from "@/components/approval-execution-focus";
import { Transcript } from "@/components/transcript";
import { nextSelectedIdForAgentFilter, resolveDraftAgentKey } from "@/lib/chat-agent-filter";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { clearRecordHistoryCache } from "@/hooks/use-record-history";
import { useSideQuestions } from "@/hooks/use-side-questions";
import { mergeActivities } from "@/lib/activity-merge";
import { api, onUnauthorized } from "@/lib/api";
import { auth } from "@/lib/auth";
import { formatTokens } from "@/lib/format";
import { getLocalStorageValue, removeLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import {
  conversationReactKey,
  DISCONNECT_BANNER_TEXT,
  hasPrivateSessionTransition,
  INITIAL_POLL_STATE,
  isUnauthorizedError,
  type PollConnectionState,
  parseAuthStatus,
  recordPollFailure,
  recordPollSuccess,
  shouldHidePrivateContent,
} from "@/lib/private-session";
import {
  usePrivateSession,
  usePrivateSessionConnection,
  usePrivateSessionUpdater,
} from "@/lib/private-session-context";
import type { Activity, Agent, ChatAttachment, Conversation, LLMProfile } from "@/lib/types";
import { cn } from "@/lib/utils";
import { intlLocale, t } from "@/i18n";

// HISTORY_PAGE is how many steps one history page loads: the latest page on open,
// then one more page each time the user scrolls to the top. Kept modest so a long
// thread stays snappy (only ~a page of rows is in the DOM until you scroll up).
const HISTORY_PAGE = 200;
const CONVERSATION_LIST_PAGE = 100;

// Which agent groups the user has collapsed in the left rail. Persisted so the
// rail looks the same after a reload; unknown keys are harmless (a deleted agent
// simply never renders a group again).
const COLLAPSED_AGENTS_KEY = "artex.chat.collapsed-agents";
// The conversation that was open when the user last left the chat page. The
// sidebar links to a bare /chat, so without this, coming back from another page
// always lands on the empty draft view. A ?c= in the URL takes precedence.
const LAST_CONVERSATION_KEY = "artex.chat.last-conversation";

function conversationIsPinned(conversation: Conversation): boolean {
  return conversation.pinned ?? Boolean(conversation.pinned_at);
}

// AgentGroup is one collapsible section of the left rail: all unpinned
// conversations of a single agent, newest activity first.
interface AgentGroup {
  key: string;
  name: string;
  conversations: Conversation[];
  runningCount: number;
}

// groupByAgent buckets conversations by agent, preserving the incoming order
// both inside a group and across groups. The server already sorts by updated_at
// DESC, so first-appearance order == most-recently-active group first.
function groupByAgent(conversations: Conversation[], agentByKey: Map<string, Agent>): AgentGroup[] {
  const groups = new Map<string, AgentGroup>();
  for (const conversation of conversations) {
    let group = groups.get(conversation.agent_key);
    if (!group) {
      group = {
        key: conversation.agent_key,
        name: agentByKey.get(conversation.agent_key)?.name || conversation.agent_key,
        conversations: [],
        runningCount: 0,
      };
      groups.set(conversation.agent_key, group);
    }
    group.conversations.push(conversation);
    if (conversation.running) group.runningCount++;
  }
  return [...groups.values()];
}

// LiveBadge is the small pulsing "live" chip reused from the task's main-agent
// console — shown while a turn is streaming.
function LiveBadge() {
  return (
    <span className="inline-flex items-center gap-1 rounded bg-blue-500/15 px-1.5 py-0.5 text-[10px] font-medium text-blue-600 dark:text-blue-400">
      <span className="size-1 animate-pulse rounded-full bg-blue-500" />
      {t("Live")}
    </span>
  );
}

// Asks the page to look for profiles added since it loaded (settings in another
// window, the API). The profile menu calls it when it opens.
const ProfileAdditions = React.createContext<() => void>(() => undefined);

// LLMProfileRow shows the active LLM config below the composer and lets the user
// switch it via a Popover. `selected` is the profile id or null for default.
function LLMProfileRow({
  profiles,
  selected,
  onChange,
  disabled,
  rightSlot,
}: {
  profiles: LLMProfile[];
  selected: number | null;
  onChange: (id: number | null) => void;
  disabled?: boolean;
  rightSlot?: React.ReactNode;
}) {
  const [open, setOpen] = React.useState(false);
  const lookForAdditions = React.useContext(ProfileAdditions);
  const openChange = (next: boolean) => {
    if (next) lookForAdditions();
    setOpen(next);
  };
  const activeDefault = profiles.find((p) => p.is_default);
  const current = selected != null ? profiles.find((p) => Number(p.id) === selected) : null;
  const label = current
    ? current.name
    : activeDefault
      ? t("Default ({name})", { name: activeDefault.name })
      : t("Default");

  return (
    <div className="flex min-w-0 shrink-0 items-center gap-1 px-1 pt-0.5 pb-1">
      <ZapIcon className="text-muted-foreground/50 size-3 shrink-0" />
      <span className="truncate text-muted-foreground/70 text-xs" title={label}>
        {label}
      </span>
      <Popover open={open} onOpenChange={disabled ? undefined : openChange}>
        <PopoverTrigger asChild>
          <button
            type="button"
            disabled={disabled}
            className="flex shrink-0 items-center gap-0.5 text-primary text-xs hover:underline disabled:pointer-events-none disabled:opacity-40"
          >
            {t("Change")}
            <ChevronDownIcon className="size-3" />
          </button>
        </PopoverTrigger>
        {/* A long list stays inside the window and scrolls: the popper only shifts sideways. */}
        <PopoverContent align="start" collisionPadding={8} className="max-h-(--radix-popover-content-available-height) w-64 overflow-y-auto overflow-x-hidden p-1">
          <p className="text-muted-foreground px-2 py-1 text-[11px] font-medium">{t("Select an LLM profile")}</p>
          {/* default option */}
          <button
            type="button"
            onClick={() => {
              onChange(null);
              setOpen(false);
            }}
            className={cn(
              "flex w-full flex-col rounded px-2 py-1.5 text-left hover:bg-accent",
              selected == null && "bg-accent",
            )}
          >
            <span className="text-sm">
              {activeDefault ? t("Default ({name})", { name: activeDefault.name }) : t("Default")}
            </span>
            {activeDefault && (
              <span className="text-muted-foreground text-[11px]">
                {activeDefault.format} · {activeDefault.model}
              </span>
            )}
          </button>
          {profiles.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => {
                onChange(Number(p.id));
                setOpen(false);
              }}
              className={cn(
                "flex w-full flex-col rounded px-2 py-1.5 text-left hover:bg-accent",
                selected === Number(p.id) && "bg-accent",
              )}
            >
              <span className="text-sm">{p.name}</span>
              <span className="text-muted-foreground text-[11px]">
                {p.format} · {p.model}
              </span>
            </button>
          ))}
        </PopoverContent>
      </Popover>
      {rightSlot}
    </div>
  );
}

type AgentComposerState = { input: string; attachments: ChatAttachment[] };

function studioRoleDescription(role: StudioChatRole | null) {
  if (role === "auto") return t("Text replies from the selected model.");
  if (role === "reporter") return t("Drafts factual reports from the text you provide.");
  return t("This agent is unavailable for this model.");
}

function UnavailableProfile({ footer, retry }: { footer: React.ReactNode; retry: () => void }) {
  return <>
    <div className="flex flex-1 items-center justify-center gap-3">
      <p role="status">{t("No matching LLM profiles")}</p>
      <Button size="sm" variant="outline" onClick={retry}>{t("Retry")}</Button>
    </div>
    {footer}
  </>;
}

// DraftChat is the default right-pane view: a fresh chat (agent picker in the
// header, centered empty state, composer) with NO conversation created yet. The
// conversation is created lazily on the first send (ChatGPT-style), then the
// parent switches to the real ChatView.
function DraftChat({
  agents,
  profiles,
  retryProfiles,
  defaultAgentKey = null,
  onStarted,
  studioDrafts,
}: {
  studioDrafts: Drafts;
  agents: Agent[];
  profiles: LLMProfile[];
  defaultAgentKey?: string | null;
  retryProfiles: () => void;
  onStarted: (c: Conversation, pending?: { input?: string; attachments?: ChatAttachment[] }) => void;
}) {
  const [agentKey, setAgentKey] = React.useState(() => resolveDraftAgentKey("", agents, defaultAgentKey, true));
  const [llmProfileId, setLlmProfileId] = React.useState<number | null>(null);
  const [input, setInput] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);
  const prevDefaultAgentKey = React.useRef<string | null>(defaultAgentKey);

  // Default to the active agent filter (falling back to Auto) on load and
  // whenever the sidebar agent filter changes.
  React.useEffect(() => {
    const filterChanged = prevDefaultAgentKey.current !== defaultAgentKey;
    prevDefaultAgentKey.current = defaultAgentKey;
    setAgentKey((current) => resolveDraftAgentKey(current, agents, defaultAgentKey, filterChanged));
  }, [agents, defaultAgentKey]);

  const agent = agents.find((a) => a.key === agentKey);
  const route = chatProfileRoute(profiles, llmProfileId, agent);
  const [studioDraft, setStudioDraft] = React.useState<string | null>(null);
  const shell = React.useRef<{
    agentKey: string;
    creation: Promise<Conversation>;
    binding?: Promise<void>;
    bindingUncertain?: boolean;
  } | null>(null);
  React.useEffect(() => {
    return onUnauthorized(() => {
      setLlmProfileId(null);
      setInput("");
      setStudioDraft(null);
      setSending(false);
      setUploading(false);
      shell.current = null;
    });
  }, []);
  function selectProfile(id: number | null) {
    const next = chatProfileRoute(profiles, id, agent);
    if (route.mode === "agent" && next.mode === "studio" && studioDraft === null) {
      setStudioDraft(input);
      setInput("");
    }
    setLlmProfileId(id);
  }
  function footer(busy = false) {
    return <LLMProfileRow profiles={profiles} selected={llmProfileId} onChange={selectProfile} disabled={busy || sending || uploading} />;
  }
  async function startStudio(profile: StudioProfile, message: string, signal: AbortSignal) {
    const role = studioChatRole(agentKey);
    if (!role) throw new Error(t("This agent is unavailable for this model."));
    studioContext(Number(profile.id), profile.model, [], message, role);
    // Cancellation can precede the create response. Reuse the same shell on retry.
    if (!shell.current || shell.current.agentKey !== agentKey) {
      shell.current = { agentKey, creation: api.createConversation(agentKey, "", Number(profile.id)) };
    }
    const creating = shell.current;
    let conversation: Conversation;
    try {
      conversation = await creating.creation;
    } catch (error) {
      if (shell.current === creating) shell.current = null;
      throw error;
    }
    const selected = Number(profile.id);
    // A cancelled attempt may already have its PATCH on the wire. Even an
    // apparent no-op must wait until that write has settled before handoff.
    const bind = (creating.binding ?? Promise.resolve()).then(async () => {
      if (signal.aborted || shell.current !== creating) return;
      if (!creating.bindingUncertain && Number(conversation.llm_profile_id) === selected) return;
      creating.bindingUncertain = true;
      await api.updateConversationProfile(conversation.id, selected);
      conversation.llm_profile_id = selected;
      creating.bindingUncertain = false;
    });
    creating.binding = bind.catch(() => { /* A later send reconciles an uncertain server write. */ });
    await bind;
    if (signal.aborted || shell.current !== creating) return;
    setStudioSelection(conversation.id, profile.id);
    studioDrafts.set(conversation.id, { draft: message, autoSend: { id: profile.id, model: profile.model } });
    onStarted(conversation);
  }

  async function send() {
    const msg = input.trim();
    if (!msg || !agentKey || sending) return;
    setSending(true);
    try {
      const c = await api.createConversation(agentKey, "", llmProfileId);
      await api.sendConversationMessage(c.id, msg);
      onStarted(c);
    } catch (e) {
      if (!isUnauthorizedError(e)) toast.error(t("Send failed: {error}", { error: (e as Error).message }));
      setSending(false);
    }
  }

  // Attachments need a conversation to own the uploads dir (sessions/conv-<id>/),
  // and a draft has none yet — so picking a file CREATES the conversation, uploads
  // into it, then hands off to ChatView carrying the typed text + attachments (the
  // user sends from there). Mirrors the task main-agent console's upload, adapted to
  // the ChatGPT-style lazy-create flow.
  async function pickFiles(files: File[]) {
    if (files.length === 0 || !agentKey || uploading || sending) return;
    setUploading(true);
    try {
      const c = await api.createConversation(agentKey, "", llmProfileId);
      const r = await api.chatUpload("session", `conv-${c.id}`, files);
      onStarted(c, { input, attachments: r.attachments });
    } catch (e) {
      if (!isUnauthorizedError(e)) toast.error(t("Upload failed: {error}", { error: (e as Error).message }));
      setUploading(false);
    }
  }

  function chooseAgent(key: string) {
    const next = chatProfileRoute(profiles, llmProfileId, agents.find((item) => item.key === key));
    if (route.mode === "studio" && !miMoStudioModel(route.profile.model)) {
      if (!studioChatRole(key)) return;
      // Changing editors must preserve an inherited Studio model as well as an explicit one.
      if (next.mode !== "studio" || next.profile.id !== route.profile.id) setLlmProfileId(Number(route.profile.id));
    } else if (next.mode === "studio" && studioDraft === null) {
      setStudioDraft(input);
    } else if (route.mode === "studio" && next.mode === "agent" && studioDraft !== null) {
      setInput(studioDraft);
    }
    setAgentKey(key);
  }
  const role = studioChatRole(agentKey);
  const agentPicker = (busy = false) => (
    <Select value={agentKey} onValueChange={chooseAgent} disabled={busy}>
      <SelectTrigger className="w-full sm:w-40" title={route.mode === "studio" ? t("Select an agent…") : undefined}>
        <SelectValue placeholder={t("Select an agent…")} />
      </SelectTrigger>
      <SelectContent>
        <SelectGroup>
          {agents.map((a) => (
            <SelectItem key={a.key} value={a.key} disabled={route.mode === "studio" && !miMoStudioModel(route.profile.model) && !studioChatRole(a.key)}>
              <span className="flex items-center gap-2">
                <Bot className="size-3.5" />
                {a.name}
                {route.mode === "studio" && !miMoStudioModel(route.profile.model) && !studioChatRole(a.key) &&
                  <span className="text-xs text-muted-foreground">{t("Unavailable for this model")}</span>}
                {!a.builtin && (
                  <Badge variant="outline" className="px-1 py-0 text-[9px]">
                    {t("Custom")}
                  </Badge>
                )}
              </span>
            </SelectItem>
          ))}
        </SelectGroup>
      </SelectContent>
    </Select>
  );

  const description = route.mode === "studio" ? studioRoleDescription(role) : agent?.description;
  const landing = (
    <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 px-4 text-center">
      <div className="bg-primary/10 flex size-12 items-center justify-center rounded-full">
        <Bot className="text-primary size-6" />
      </div>
      <div className="text-sm font-medium">
        {route.mode === "studio" && !role
          ? t("Select an agent…")
          : t('Start a conversation with "{name}"', { name: agent?.name ?? t("Agent") })}
      </div>
      {description && <p className="text-muted-foreground max-w-md text-xs">{description}</p>}
    </div>
  );

  if (route.mode === "unavailable") {
    return <UnavailableProfile footer={<div className="flex flex-wrap items-center gap-2 p-2">{agentPicker()}{footer()}</div>} retry={retryProfiles} />;
  }
  if (route.mode === "studio") {
    return <InlineStudioChat key={route.profile.id} profile={route.profile} state={{ turns: [], draft: studioDraft ?? "" }}
      onDraftChange={setStudioDraft} onSubmit={startStudio} frozen={!role}
      landing={landing} leftSlot={agentPicker} footer={footer} />;
  }
  return (
    <>
      {landing}

      <Composer
        value={input}
        onChange={setInput}
        onSend={send}
        disabled={sending || uploading || !agentKey}
        leftSlot={agentPicker(sending || uploading)}
        onPickFiles={pickFiles}
        uploading={uploading}
      />
      {footer()}
    </>
  );
}

function ConversationHeader({ agent, agentKey, description = agent?.description, children }: {
  agent?: Agent;
  agentKey: string;
  description?: string;
  children?: React.ReactNode;
}) {
  return (
    <div className="flex min-h-[calc(3rem+1px)] min-w-0 shrink-0 flex-wrap items-center gap-2 border-b px-4 py-2.5">
      <Bot className="text-muted-foreground size-4 shrink-0" />
      <span className="min-w-0 max-w-48 truncate text-sm font-medium">{agent?.name ?? agentKey}</span>
      <span className="text-muted-foreground hidden shrink-0 font-mono text-xs sm:inline">{agentKey}</span>
      {agent && !agent.builtin && (
        <Badge variant="outline" className="shrink-0 px-1.5 py-0 text-[10px]">
          {t("Custom")}
        </Badge>
      )}
      {description && (
        <span className="text-muted-foreground min-w-0 truncate text-xs" title={description}>{description}</span>
      )}
      {children}
    </div>
  );
}

function ConversationEmpty({ name }: { name: string }) {
  return <div className="text-muted-foreground py-10 text-center text-sm">
    {t('Start a conversation with "{name}"', { name })}
  </div>;
}

// ChatView is the right pane for one conversation — mirrors the task detail's
// main-agent console: header with agent + live badge + token/duration meta, a
// scroll-stick transcript (chat mode), and the composer.
function ChatView({
  conv,
  agents,
  profiles,
  initial,
  onTitleMaybeChanged,
  onProfileChange,
  onDraftChange,
  profileChanging,
  privateMode,
  statusKnown,
  disconnected,
  onConnectionLost,
  onPollSuccess,
  onWipeAndLogout,
}: {
  conv: Conversation;
  agents: Agent[];
  profiles: LLMProfile[];
  // pending text + already-uploaded attachments handed off from a draft that
  // created this conversation via the paperclip (consumed once, on mount).
  initial?: { input?: string; attachments?: ChatAttachment[] };
  onTitleMaybeChanged: () => void;
  onProfileChange: (id: number | null, draft: string) => void;
  onDraftChange: (draft: AgentComposerState) => void;
  profileChanging: boolean;
  privateMode: boolean;
  statusKnown: boolean;
  disconnected: boolean;
  onConnectionLost: () => void;
  onPollSuccess: () => void;
  onWipeAndLogout: () => void;
}) {
  const connectionReporter = usePrivateSessionConnection();
  const approvalFocus = useApprovalFocus({ conversationId: conv.id });
  const [messages, setMessages] = React.useState<Activity[]>([]);
  const [running, setRunning] = React.useState(false);
  const [input, setInput] = React.useState(initial?.input ?? "");
  const [sending, setSending] = React.useState(false);
  const [stopping, setStopping] = React.useState(false);
  // Upload method 1: already-uploaded attachments (stored under sessions/conv-<id>/uploads/) are sent with the next message.
  const [attachments, setAttachments] = React.useState<ChatAttachment[]>(initial?.attachments ?? []);
  const [uploading, setUploading] = React.useState(false);
  React.useLayoutEffect(() => {
    onDraftChange({ input, attachments });
  }, [input, attachments, onDraftChange]);
  const cursorRef = React.useRef(0); // newest loaded id — incremental-tail anchor
  const earliestRef = React.useRef(0); // earliest loaded id — reverse-pagination anchor
  const hasMoreRef = React.useRef(false); // older history remains above the loaded window
  const loadingMoreRef = React.useRef(false); // guard: one scroll-up load at a time
  const pollStateRef = React.useRef<PollConnectionState>(INITIAL_POLL_STATE);
  const wasDisconnectedRef = React.useRef(false);
  const [historyLoaded, setHistoryLoaded] = React.useState(false);
  const [hasMore, setHasMore] = React.useState(false); // drives the "load earlier" hint
  const agent = agents.find((a) => a.key === conv.agent_key);
  const currentProfileId = conv.llm_profile_id ?? null;
  const side = useSideQuestions(`/api/conversations/${conv.id}`);

  const clearLocalViewState = React.useCallback(() => {
    setMessages([]);
    setInput("");
    setAttachments([]);
    setRunning(false);
    setSending(false);
    setStopping(false);
    setUploading(false);
    setHasMore(false);
    setHistoryLoaded(false);
    cursorRef.current = 0;
    earliestRef.current = 0;
    hasMoreRef.current = false;
    loadingMoreRef.current = false;
  }, []);

  React.useEffect(() => {
    return onUnauthorized(clearLocalViewState);
  }, [clearLocalViewState]);

  // conversation-scoped detail fetcher for the reused Transcript renderer.
  const fetchDetail = React.useCallback((seq: number) => api.conversationMsgDetail(conv.id, seq), [conv.id]);

  // seq of the most-recent TodoWrite tool call (for the Todo popover); null if none.
  const latestTodoSeq = React.useMemo(() => {
    for (let i = messages.length - 1; i >= 0; i--) {
      const a = messages[i];
      if (a.kind === "tool_use" && a.tool === "TodoWrite") return a.seq;
    }
    return null;
  }, [messages]);

  // reset + load whenever the selected conversation changes. Load only the LATEST
  // page on open — a long thread's final answer sits at the very end, so the newest
  // page shows it immediately (issue #3: opening/refresh used to load the oldest
  // page, so the completed result was missing until another message advanced the
  // cursor). Older history streams in on scroll-up (loadEarlier below).
  React.useEffect(() => {
    cursorRef.current = 0;
    earliestRef.current = 0;
    hasMoreRef.current = false;
    pollStateRef.current = INITIAL_POLL_STATE;
    wasDisconnectedRef.current = false;
    setHasMore(false);
    setMessages([]);
    setHistoryLoaded(false);
    setRunning(false);
    let live = true;
    api
      .conversationHistory(conv.id, 0, HISTORY_PAGE)
      .then((r) => {
        if (!live) return;
        pollStateRef.current = recordPollSuccess();
        onPollSuccess();
        setMessages((current) => mergeActivities(r.items, current));
        cursorRef.current = Math.max(cursorRef.current, r.cursor);
        earliestRef.current = r.items.length ? r.items[0].seq : 0;
        hasMoreRef.current = r.hasMore;
        setHasMore(r.hasMore);
        setRunning((current) => current || r.running);
        setHistoryLoaded(true);
      })
      .catch((error) => {
        if (!live) return;
        connectionReporter.reportFailure(error);
        const transition = recordPollFailure(pollStateRef.current, error, privateMode);
        pollStateRef.current = transition.state;
        if (transition.shouldWipeAndLogout) {
          clearLocalViewState();
          onWipeAndLogout();
          return;
        }
        if (transition.shouldStopLive) {
          setRunning(false);
          onConnectionLost();
        }
        // A source link can retry history through its locator; ordinary chats
        // retain the existing usable empty state on a transient failure.
        setHistoryLoaded(true);
      });
    return () => {
      live = false;
    };
  }, [conv.id, privateMode, clearLocalViewState, connectionReporter, onConnectionLost, onPollSuccess, onWipeAndLogout]);

  // A trigger or another tab may start a turn while this conversation is open.
  // A false list snapshot must not stop the tail before its final messages load.
  React.useEffect(() => {
    if (conv.running && !disconnected) setRunning(true);
  }, [conv.running, disconnected]);

  // When connection recovers after an outage, pull missed messages and resume live polling if still running.
  React.useEffect(() => {
    if (disconnected) {
      wasDisconnectedRef.current = true;
      return;
    }
    if (!wasDisconnectedRef.current) return;
    wasDisconnectedRef.current = false;
    pollStateRef.current = recordPollSuccess();
    let live = true;
    void api
      .conversationMessages(conv.id, cursorRef.current)
      .then((r) => {
        if (!live) return;
        onPollSuccess();
        if (r.items.length) {
          setMessages((prev) => mergeActivities(prev, r.items));
        }
        cursorRef.current = Math.max(cursorRef.current, r.cursor);
        if (r.running || conv.running) {
          setRunning(true);
        } else {
          onTitleMaybeChanged();
        }
      })
      .catch((error) => {
        if (!live) return;
        connectionReporter.reportFailure(error);
        const transition = recordPollFailure(pollStateRef.current, error, privateMode);
        pollStateRef.current = transition.state;
        if (transition.shouldWipeAndLogout) {
          clearLocalViewState();
          onWipeAndLogout();
          return;
        }
        if (transition.shouldStopLive) {
          setRunning(false);
          onConnectionLost();
        }
      });
    return () => {
      live = false;
    };
  }, [disconnected, conv.id, conv.running, privateMode, clearLocalViewState, connectionReporter, onConnectionLost, onPollSuccess, onTitleMaybeChanged, onWipeAndLogout]);

  // poll while a turn is running: pull new steps after the cursor.
  React.useEffect(() => {
    if (!running) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      let keepPolling = true;
      try {
        const r = await api.conversationMessages(conv.id, cursorRef.current);
        if (!live) return;
        pollStateRef.current = recordPollSuccess();
        onPollSuccess();
        if (r.items.length) {
          setMessages((prev) => mergeActivities(prev, r.items));
        }
        cursorRef.current = Math.max(cursorRef.current, r.cursor);
        keepPolling = r.running;
        setRunning(r.running);
        if (!r.running) onTitleMaybeChanged(); // first-turn auto-title landed
      } catch (error) {
        if (!live) return;
        connectionReporter.reportFailure(error);
        const transition = recordPollFailure(pollStateRef.current, error, privateMode);
        pollStateRef.current = transition.state;
        if (transition.shouldWipeAndLogout) {
          keepPolling = false;
          clearLocalViewState();
          onWipeAndLogout();
          return;
        }
        if (transition.shouldStopLive) {
          keepPolling = false;
          setRunning(false);
          onConnectionLost();
        }
      } finally {
        // Slow responses must not overlap another poll with the same cursor.
        if (live && keepPolling) timer = setTimeout(() => void tick(), 1000);
      }
    };
    void tick();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [running, conv.id, privateMode, clearLocalViewState, connectionReporter, onConnectionLost, onPollSuccess, onTitleMaybeChanged, onWipeAndLogout]);

  const loadFocusPage = React.useCallback((before: number) => api.conversationHistory(conv.id, before, HISTORY_PAGE), [conv.id]);
  const mergeFocusPage = React.useCallback((page: { items: Activity[]; hasMore: boolean }) => {
    setMessages((prev) => mergeActivities(page.items, prev));
    earliestRef.current = page.items[0]?.seq ?? earliestRef.current;
    hasMoreRef.current = page.hasMore;
    setHasMore(page.hasMore);
  }, []);
  const focusHistory = useApprovalHistory(approvalFocus.state?.source, historyLoaded, messages, loadFocusPage, mergeFocusPage);

  // ---- transcript auto-scroll (open → bottom; stick to bottom unless scrolled up) ----
  const contentRef = React.useRef<HTMLDivElement | null>(null);
  const atBottomRef = React.useRef(true);
  const viewport = React.useCallback(
    () => (contentRef.current?.closest('[data-slot="scroll-area-viewport"]') as HTMLElement | null) ?? null,
    [],
  );
  // Scroll-up loads one older page and prepends it, preserving the visual position
  // so the view doesn't jump (record height/offset before, restore the delta after).
  const loadEarlier = React.useCallback(async () => {
    if (loadingMoreRef.current || !hasMoreRef.current) return;
    const vp = viewport();
    if (!vp) return;
    loadingMoreRef.current = true;
    const prevH = vp.scrollHeight;
    const prevTop = vp.scrollTop;
    try {
      const r = await api.conversationHistory(conv.id, earliestRef.current, HISTORY_PAGE);
      if (r.items.length) {
        setMessages((prev) => mergeActivities(r.items, prev));
        earliestRef.current = r.items[0].seq;
      }
      hasMoreRef.current = r.hasMore;
      setHasMore(r.hasMore);
      requestAnimationFrame(() => {
        const v = viewport();
        if (v) v.scrollTop = prevTop + (v.scrollHeight - prevH);
      });
    } catch {
      /* transient — a later scroll retries */
    } finally {
      loadingMoreRef.current = false;
    }
  }, [conv.id, viewport]);
  React.useEffect(() => {
    const vp = viewport();
    if (!vp) return;
    const onScroll = () => {
      if (approvalFocus.state && !focusHistory.ready) return;
      atBottomRef.current = vp.scrollTop + vp.clientHeight >= vp.scrollHeight - 60;
      if (vp.scrollTop <= 80) void loadEarlier(); // near top → pull an older page
    };
    vp.addEventListener("scroll", onScroll, { passive: true });
    return () => vp.removeEventListener("scroll", onScroll);
  }, [viewport, loadEarlier, approvalFocus.state, focusHistory.ready]);
  // open/switch a conversation → jump to the latest (bottom)
  // biome-ignore lint/correctness/useExhaustiveDependencies: changing conversations intentionally retriggers the scroll reset.
  React.useLayoutEffect(() => {
    const vp = viewport();
    if (vp) {
      vp.scrollTop = vp.scrollHeight;
      atBottomRef.current = true;
    }
  }, [conv.id, viewport]);
  // new activity → stick to bottom only if the user is already pinned there
  // biome-ignore lint/correctness/useExhaustiveDependencies: message and running changes intentionally retrigger bottom anchoring.
  React.useLayoutEffect(() => {
    if (approvalFocus.state || !atBottomRef.current) return;
    const vp = viewport();
    if (vp) vp.scrollTop = vp.scrollHeight;
  }, [messages, running, viewport, approvalFocus.state]);

  // Per-conversation token total, live — same accounting as the main-agent
  // console: completed runs' `result` sum + the in-progress run's latest `usage`.
  const tokenTotal = React.useMemo(() => {
    let i = 0,
      o = 0,
      cr = 0;
    let li = 0,
      lo = 0,
      lcr = 0;
    let turns = 0; // agent loop turns = model call count (one kind='usage' entry each)
    for (const a of messages) {
      if (a.kind === "result") {
        i += a.input_tokens ?? 0;
        o += a.output_tokens ?? 0;
        cr += a.cache_read_tokens ?? 0;
        li = lo = lcr = 0;
      } else if (a.kind === "usage") {
        turns += 1;
        li = a.input_tokens ?? 0;
        lo = a.output_tokens ?? 0;
        lcr = a.cache_read_tokens ?? 0;
      }
    }
    const I = i + li,
      O = o + lo,
      CR = cr + lcr;
    return { i: I, o: O, cr: CR, turns, any: I + O + CR > 0 };
  }, [messages]);

  // pickFiles uploads into this conversation's session dir (sessions/conv-<id>/
  // uploads/) and queues the returned metadata to send with the next message.
  async function pickFiles(files: File[]) {
    if (profileChanging || files.length === 0) return;
    setUploading(true);
    try {
      const r = await api.chatUpload("session", `conv-${conv.id}`, files);
      setAttachments((prev) => [...prev, ...r.attachments]);
    } catch (e) {
      toast.error(t("Upload failed: {error}", { error: (e as Error).message }));
    } finally {
      setUploading(false);
    }
  }

  async function send() {
    const msg = input.trim();
    if (profileChanging) return;
    const atts = attachments;
    if (side.handleCommand(msg, () => setInput(""))) return;
    if ((!msg && atts.length === 0) || sending || running) return;
    setSending(true);
    setInput("");
    setAttachments([]);
    try {
      await api.sendConversationMessage(conv.id, msg, atts.length ? atts : undefined);
      // The live loop pulls the persisted human turn immediately. Sharing that
      // fetch avoids racing a separate post-send request against the poller.
      setRunning(true);
    } catch (e) {
      toast.error(t("Send failed: {error}", { error: (e as Error).message }));
      setInput(msg); // restore so the user doesn't lose their text
      setAttachments(atts); // and their attachments
    } finally {
      setSending(false);
    }
  }

  // stop aborts the in-flight run for this conversation. running flips to false on
  // the next 1s poll once the backend unwinds the agent; the trigger queue is not
  // affected — the agent's next queued fire still starts.
  async function stop() {
    if (stopping) return;
    setStopping(true);
    try {
      await api.stopConversation(conv.id);
    } catch (e) {
      toast.error(t("Stop failed: {error}", { error: (e as Error).message }));
    } finally {
      setStopping(false);
    }
  }

  const hideTranscript = shouldHidePrivateContent(privateMode, disconnected) || (!statusKnown && disconnected);

  return (
    <SideQuestionWorkspace side={side} label={agent?.name ?? conv.agent_key} composerLayout="inline">
      <ConversationHeader agent={agent} agentKey={conv.agent_key}>
        {running && !disconnected && <LiveBadge />}
        <SideQuestionButton side={side} />
        <div className="text-muted-foreground ml-auto flex min-w-0 max-w-full items-center justify-end gap-x-3 gap-y-1 text-xs max-sm:w-full max-sm:flex-wrap">
          {tokenTotal.turns > 0 && (
            <span title={t("Agent loop turns (model calls)")} className="tabular-nums">
              {t("{count} turns", { count: tokenTotal.turns })}
            </span>
          )}
          {tokenTotal.any && (
            <span title={t("input / cache(read) / output tokens")} className="min-w-0 truncate tabular-nums">
              {t("input {input} · cache {cache} · output {output}", {
                input: formatTokens(tokenTotal.i),
                cache: formatTokens(tokenTotal.cr),
                output: formatTokens(tokenTotal.o),
              })}
            </span>
          )}
        </div>
      </ConversationHeader>

      <ApprovalExecutionFocus focus={approvalFocus} history={focusHistory} />

      {/* messages */}
      <div className="relative flex min-h-0 min-w-0 flex-1 flex-col">
        <ScrollArea
          type="auto"
          aria-hidden={hideTranscript || undefined}
          className={cn(
            "min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!",
            hideTranscript && "invisible select-none",
          )}
        >
          <div className="min-w-0 max-w-full px-4 py-3" ref={contentRef}>
            {hasMore && (
              <div className="text-muted-foreground/70 pb-2 text-center text-[11px]">{t("Scroll up to load earlier messages…")}</div>
            )}
            <ArchivedStudioTurns id={conv.id} activity={messages} running={running}
              empty={<ConversationEmpty name={agent?.name ?? conv.agent_key} />}
              renderActivity={(items, live) => <Transcript activity={items} live={live} chat fetchDetail={fetchDetail}
                focusedSeq={focusHistory.ready ? approvalFocus.state?.source?.seq : undefined} />} />
          </div>
        </ScrollArea>
        {hideTranscript && <PrivateDisconnectOverlay />}
      </div>

      <Composer
        value={input}
        onChange={setInput}
        onSend={send}
        disabled={running || sending || profileChanging}
        allowBtw
        placeholder={
          running
            ? t("Agent is replying; type /btw to ask a side question…")
            : undefined
        }
        running={running}
        onStop={stop}
        stopDisabled={stopping}
        attachments={attachments}
        onPickFiles={pickFiles}
        onRemoveAttachment={(path) => {
          const removed = attachments.find((x) => x.path === path);
          setAttachments((p) => p.filter((x) => x.path !== path));
          const uploadName = removed?.name ?? path.split("/").pop() ?? "";
          if (uploadName) {
            void api.deleteChatUpload("session", `conv-${conv.id}`, uploadName).catch(() => {
              // Best-effort cleanup of orphaned tmpfs uploads.
            });
          }
        }}
        uploading={uploading}
      />
      <LLMProfileRow
        profiles={profiles}
        selected={currentProfileId}
        onChange={(id) => onProfileChange(id, input)}
        disabled={running || sending || uploading || profileChanging}
        rightSlot={<TodoPopover seq={latestTodoSeq} fetchDetail={fetchDetail} />}
      />
    </SideQuestionWorkspace>
  );
}

function SelectedChat({ retryProfiles, studioDrafts, agentDrafts, profileVersions, onProfileSaved, ...props }:
  Omit<React.ComponentProps<typeof ChatView>, "onProfileChange" | "onDraftChange" | "profileChanging"> & {
    retryProfiles: () => void;
    studioDrafts: Drafts;
    agentDrafts: Map<number, AgentComposerState>;
    profileVersions: Map<number, number>;
    onProfileSaved: (conversationId: number, id: number | null) => void;
  }) {
  const { conv, profiles, agents } = props;
  const rememberDraft = React.useCallback((draft: AgentComposerState) => {
    agentDrafts.set(conv.id, draft);
  }, [agentDrafts, conv.id]);
  const [override, setOverride] = React.useState<number | null>(() => getStudioSelection(conv.id));
  const [saving, setSaving] = React.useState(false);
  React.useEffect(() => {
    return onUnauthorized(() => {
      setOverride(null);
      setSaving(false);
    });
  }, []);
  const agent = agents.find((item) => item.key === conv.agent_key);
  const selected = conversationProfileSelection(profiles, conv.llm_profile_id, override, conv.agent_key);
  const resolved = chatProfileRoute(profiles, selected, agent);
  const rememberedProfile = override === null ? undefined : profiles.find((p) => Number(p.id) === override);
  // A remembered human-only selection must never become an agent if the saved ID is reassigned.
  const route = selected === override && override !== null && resolved.mode !== "studio" && !miMoStudioModel(rememberedProfile?.model ?? "")
    ? { mode: "unavailable" } as const
    : resolved;
  async function changeProfile(id: number | null, draft = "") {
    const next = chatProfileRoute(profiles, id, agent);
    if (next.mode === "unavailable" || saving) return;
    const version = (profileVersions.get(conv.id) ?? 0) + 1;
    profileVersions.set(conv.id, version);
    const studioId = next.mode === "studio" ? Number(next.profile.id) : null;
    const profileId = studioId ?? id;
    setSaving(true);
    try {
      await api.updateConversationProfile(conv.id, profileId);
      if (profileVersions.get(conv.id) !== version) return;
      if (studioId !== null && draft && !studioDrafts.has(conv.id)) studioDrafts.set(conv.id, { draft });
      const saved = studioDrafts.get(conv.id);
      if (saved?.autoSend) studioDrafts.set(conv.id, { ...saved, autoSend: undefined });
      if (next.mode === "studio") {
        const agentDraft = agentDrafts.get(conv.id);
        if (agentDraft?.attachments.length) {
          for (const att of agentDraft.attachments) {
            const uploadName = att.name ?? att.path.split("/").pop() ?? "";
            if (uploadName) {
              void api.deleteChatUpload("session", `conv-${conv.id}`, uploadName).catch(() => {
                // Best-effort cleanup of abandoned agent uploads on Studio switch.
              });
            }
          }
          agentDrafts.set(conv.id, { ...agentDraft, attachments: [] });
        }
      }
      setStudioSelection(conv.id, studioId);
      setOverride(studioId);
      onProfileSaved(conv.id, profileId);
    } catch (e) {
      toast.error(t("Failed to switch LLM: {error}", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  }
  if (route.mode !== "agent") {
    const footer = (busy: boolean) => <LLMProfileRow profiles={profiles} selected={selected} disabled={busy || saving}
      onChange={(id) => { void changeProfile(id); }} />;
    if (route.mode === "unavailable") return <UnavailableProfile footer={footer(false)} retry={retryProfiles} />;
    const role = studioChatRole(conv.agent_key);
    const hideStudioTranscript =
      shouldHidePrivateContent(props.privateMode, props.disconnected) || (!props.statusKnown && props.disconnected);
    return <div className="relative flex min-h-0 min-w-0 flex-1 flex-col" inert={saving}>
      <div className={cn("contents", hideStudioTranscript && "invisible select-none")} aria-hidden={hideStudioTranscript || undefined}>
        <SavedStudioChat id={conv.id} role={role} onFirstExchangeSaved={props.onTitleMaybeChanged}
          header={<ConversationHeader agent={agent} agentKey={conv.agent_key} description={studioRoleDescription(role)} />}
          empty={role ? <ConversationEmpty name={agent?.name ?? conv.agent_key} /> : null}
          profile={route.profile} drafts={studioDrafts} paused={saving} footer={footer} />
      </div>
      {hideStudioTranscript && <PrivateDisconnectOverlay />}
    </div>;
  }
  return <div className="contents" inert={saving}>
    <ChatView {...props} initial={agentDrafts.get(conv.id) ?? props.initial} onDraftChange={rememberDraft}
      profileChanging={saving} onProfileChange={(id, draft) => { void changeProfile(id, draft); }} />
  </div>;
}

// ConversationItem is one row in the left rail: title, agent subtitle, inline
// rename, pin marker, and a compact action menu. Rows nested under an agent
// group drop the agent subtitle (showAgent=false) — the header already says it.
const ConversationItem = React.memo(function ConversationItem({
  conv,
  agent,
  showAgent = true,
  active,
  renaming,
  renameText,
  onSelect,
  onStartRename,
  onRenameText,
  onCommitRename,
  onCancelRename,
  onTogglePinned,
  onDelete,
  selectionMode,
  selectedForDelete,
  onSelectedForDeleteChange,
}: {
  conv: Conversation;
  agent?: Agent;
  showAgent?: boolean;
  active: boolean;
  renaming: boolean;
  renameText: string;
  onSelect: (id: number) => void;
  onStartRename: (conversation: Conversation) => void;
  onRenameText: (v: string) => void;
  onCommitRename: (id: number, title: string) => void;
  onCancelRename: () => void;
  onTogglePinned: (conversation: Conversation) => void;
  onDelete: (id: number) => void;
  selectionMode: boolean;
  selectedForDelete: boolean;
  onSelectedForDeleteChange: (id: number, checked: boolean) => void;
}) {
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const renameInputRef = React.useRef<HTMLInputElement>(null);
  const cancelRenameRef = React.useRef(false);
  const pinned = conversationIsPinned(conv);

  React.useEffect(() => {
    if (!renaming) return;
    cancelRenameRef.current = false;
    renameInputRef.current?.focus();
    renameInputRef.current?.select();
  }, [renaming]);

  return (
    <div
      className={cn(
        "group flex min-w-0 items-center gap-1 rounded-md pr-1 transition-colors",
        active ? "bg-accent text-accent-foreground" : "hover:bg-accent/50",
      )}
    >
      {selectionMode && (
        <Checkbox
          checked={selectedForDelete}
          onCheckedChange={(checked) => onSelectedForDeleteChange(conv.id, checked === true)}
          aria-label={t('Select conversation "{title}"', { title: conv.title || t("New conversation") })}
          className="ml-1 shrink-0"
        />
      )}
      {renaming ? (
        <input
          ref={renameInputRef}
          value={renameText}
          onChange={(e) => onRenameText(e.target.value)}
          onBlur={() => {
            if (!cancelRenameRef.current) onCommitRename(conv.id, renameText);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter") onCommitRename(conv.id, renameText);
            if (e.key === "Escape") {
              e.preventDefault();
              cancelRenameRef.current = true;
              onCancelRename();
            }
          }}
          className="border-input bg-background min-w-0 flex-1 rounded-md border px-2 py-1 text-sm"
        />
      ) : (
        <button
          type="button"
          onClick={() => onSelect(conv.id)}
          onDoubleClick={() => onStartRename(conv)}
          title={t("Double-click to rename")}
          className="min-w-0 flex-1 rounded-md px-2 py-1.5 text-left"
        >
          <div className="flex min-w-0 items-center gap-1.5">
            {pinned && <PinIcon className="text-primary size-3 shrink-0" aria-label={t("Pinned")} />}
            <div className="truncate text-sm">{conv.title || t("New conversation")}</div>
            {conv.running ? (
              <Badge variant="secondary" className="shrink-0 gap-1" title={t("Agent is running")}>
                <Spinner className="size-3" aria-hidden="true" />
                {t("Running")}
              </Badge>
            ) : null}
          </div>
          <div className="text-muted-foreground flex min-w-0 items-center gap-1 text-[11px]">
            {showAgent && (
              <>
                <Bot className="size-3 shrink-0" />
                <span className="min-w-0 truncate">{agent?.name ?? conv.agent_key}</span>
                <span className="shrink-0">·</span>
              </>
            )}
            <span className="shrink-0">
              {new Date(conv.created_at).toLocaleDateString(intlLocale, {
                month: "numeric",
                day: "numeric",
                hour: "2-digit",
                minute: "2-digit",
              })}
            </span>
            <span className="shrink-0 opacity-60">#{conv.id}</span>
          </div>
        </button>
      )}
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            variant="ghost"
            size="icon-sm"
            className="text-muted-foreground shrink-0"
            aria-label={t('Manage conversation "{title}"', { title: conv.title || t("New conversation") })}
          >
            <MoreHorizontalIcon />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuGroup>
            <DropdownMenuItem onSelect={() => onStartRename(conv)}>
              <PencilIcon />
              {t("Rename")}
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => onTogglePinned(conv)}>
              {pinned ? <PinOffIcon /> : <PinIcon />}
              {pinned ? t("Unpin") : t("Pin")}
            </DropdownMenuItem>
          </DropdownMenuGroup>
          <DropdownMenuSeparator />
          <DropdownMenuGroup>
            <DropdownMenuItem variant="destructive" onSelect={() => setDeleteOpen(true)}>
              <Trash2Icon />
              {t("Delete")}
            </DropdownMenuItem>
          </DropdownMenuGroup>
        </DropdownMenuContent>
      </DropdownMenu>
      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t('Delete conversation "{title}"?', { title: conv.title || t("New conversation") })}
            </AlertDialogTitle>
            <AlertDialogDescription>{t("This action cannot be undone.")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => onDelete(conv.id)}>{t("Delete")}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
});

// AgentGroupHeader is the sticky, clickable divider above one agent's rows:
// collapse chevron, agent name, a running marker, and the row count.
function AgentGroupHeader({
  group,
  collapsed,
  hasActive,
  onToggle,
}: {
  group: AgentGroup;
  collapsed: boolean;
  hasActive: boolean;
  onToggle: (key: string) => void;
}) {
  return (
    <button
      type="button"
      onClick={() => onToggle(group.key)}
      aria-expanded={!collapsed}
      title={collapsed ? t('Expand "{name}"', { name: group.name }) : t('Collapse "{name}"', { name: group.name })}
      className={cn(
        "sticky top-0 z-10 flex min-w-0 items-center gap-1.5 rounded-md bg-card px-1.5 py-1 text-left font-medium text-[11px] transition-colors hover:bg-accent/50",
        collapsed && hasActive ? "text-foreground" : "text-muted-foreground",
      )}
    >
      <ChevronRightIcon className={cn("size-3 shrink-0 transition-transform", !collapsed && "rotate-90")} />
      <Bot className="size-3 shrink-0" />
      <span className="min-w-0 flex-1 truncate">{group.name}</span>
      {collapsed && hasActive && (
        <span className="size-1.5 shrink-0 rounded-full bg-primary" title={t("The current conversation is in this group")} />
      )}
      {group.runningCount > 0 && (
        <Spinner className="size-3 shrink-0" aria-label={t("{count} conversations running", { count: group.runningCount })} />
      )}
      <span className="shrink-0 tabular-nums opacity-60">{group.conversations.length}</span>
    </button>
  );
}

export default function ChatPage() {
  const { privateMode, sessionId, statusKnown, disconnected: contextDisconnected } = usePrivateSession();
  const updatePrivateSession = usePrivateSessionUpdater();
  const connectionReporter = usePrivateSessionConnection();
  const knownSessionRef = React.useRef<{ known: boolean; privateMode: boolean; sessionId: string | null }>({
    known: statusKnown,
    privateMode,
    sessionId,
  });
  const wipingRef = React.useRef(false);
  const listPollRef = React.useRef<PollConnectionState>(INITIAL_POLL_STATE);
  const [listDisconnected, setListDisconnected] = React.useState(false);
  const [chatDisconnected, setChatDisconnected] = React.useState(false);
  const disconnected = listDisconnected || chatDisconnected || contextDisconnected;

  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [profileStatus, setProfileStatus] = React.useState<"loading" | "error" | "ready">("loading");
  const [draftGeneration, setDraftGeneration] = React.useState(0);
  const studioDrafts = React.useRef<Drafts>(new Map());
  const agentDrafts = React.useRef(new Map<number, AgentComposerState>());
  const profileVersions = React.useRef(new Map<number, number>());
  const profileListSeq = React.useRef(0);
  const reloadProfiles = React.useCallback(() => {
    profileListSeq.current++;
    setProfileStatus("loading");
    void api.agents().then(setAgents).catch(() => { /* Unresolved agent bindings remain disabled. */ });
    void api.llmProfiles().then((items) => {
      setProfiles(items);
      setProfileStatus("ready");
    }).catch(() => setProfileStatus("error"));
  }, []);
  const [convs, setConvs] = React.useState<Conversation[]>([]);
  const [agentFilter, setAgentFilter] = React.useState<string | null>(null);
  const [conversationID] = useQueryState("c", "");
  const selectedId = /^[1-9]\d*$/.test(conversationID) ? Number(conversationID) : null;
  const setSelectedId = React.useCallback((next: React.SetStateAction<number | null>) => {
    const raw = new URLSearchParams(window.location.search).get("c");
    const current = raw && /^[1-9]\d*$/.test(raw) ? Number(raw) : null;
    const id = typeof next === "function" ? next(current) : next;
    if (id !== current) updateQuery({ c: id === null ? "" : String(id), approval: null });
  }, []);
  const [approvalID] = useQueryState("approval", "");
  const sourceRequested = Boolean(approvalID);
  const [convsLoaded, setConvsLoaded] = React.useState(false);
  const selectConversation = React.useCallback((id: number | null) => {
    setSelectedId(id);
  }, [setSelectedId]);

  React.useEffect(() => {
    // A handoff belongs to the explicit send that opened this conversation.
    // Leaving it during profile/history loading cancels automatic delivery.
    for (const [id, entry] of studioDrafts.current) {
      if (id !== selectedId && entry.autoSend) studioDrafts.current.set(id, { ...entry, autoSend: undefined });
    }
  }, [selectedId]);

  const [renamingId, setRenamingId] = React.useState<number | null>(null);
  const [renameText, setRenameText] = React.useState("");
  const [selectedConversationIds, setSelectedConversationIds] = React.useState<Set<number>>(() => new Set());
  // selectionMode gates the multi-select UI: off by default (clean list, no
  // checkboxes); the header "Select" button turns it on, "Done" turns it off and
  // clears the selection.
  const [selectionMode, setSelectionMode] = React.useState(false);
  const [bulkDeleteOpen, setBulkDeleteOpen] = React.useState(false);
  const [bulkDeleting, setBulkDeleting] = React.useState(false);
  const [visibleConversationCount, setVisibleConversationCount] = React.useState(CONVERSATION_LIST_PAGE);
  // Collapsed agent groups. Hydrated from localStorage after mount (not a lazy
  // useState init) so the server and client render the same first pass.
  const [collapsedAgents, setCollapsedAgents] = React.useState<Set<string>>(() => new Set());
  // Pending text + uploaded attachments handed off from a draft that created a
  // conversation via the paperclip, keyed by the new conversation id (consumed once
  // by ChatView on mount; ids never repeat, so leftover entries are harmless).
  const [pendingByConv, setPendingByConv] = React.useState<
    Record<number, { input?: string; attachments?: ChatAttachment[] }>
  >({});

  const clearAllChatState = React.useCallback(() => {
    setAgents([]);
    setProfiles([]);
    setConvs([]);
    setConvsLoaded(false);
    setAgentFilter(null);
    setRenamingId(null);
    setRenameText("");
    setSelectionMode(false);
    setBulkDeleteOpen(false);
    setBulkDeleting(false);
    setCollapsedAgents(new Set());
    setPendingByConv({});
    setSelectedConversationIds(new Set());
    setDraftGeneration((current) => current + 1);
    agentDrafts.current.clear();
    studioDrafts.current.clear();
    profileVersions.current.clear();
    clearStudioSelections();
    clearRecordHistoryCache();
    removeLocalStorageValue(LAST_CONVERSATION_KEY);
    removeLocalStorageValue(COLLAPSED_AGENTS_KEY);
  }, []);

  const wipeAndLogout = React.useCallback(async () => {
    if (wipingRef.current) return;
    wipingRef.current = true;
    clearAllChatState();
    await auth.clearToken();
    window.location.replace("/login");
  }, [clearAllChatState]);

  const handleWipeAndLogout = React.useCallback(() => {
    void wipeAndLogout();
  }, [wipeAndLogout]);

  React.useEffect(() => {
    return onUnauthorized(clearAllChatState);
  }, [clearAllChatState]);

  React.useEffect(() => {
    if (!statusKnown) return;
    const next = { privateMode, sessionId };
    if (!knownSessionRef.current.known) {
      knownSessionRef.current = { known: true, ...next };
      return;
    }
    if (hasPrivateSessionTransition(knownSessionRef.current, next)) {
      void wipeAndLogout();
      return;
    }
    knownSessionRef.current = { known: true, ...next };
  }, [privateMode, sessionId, statusKnown, wipeAndLogout]);

  const handleChatConnectionLost = React.useCallback(() => {
    setChatDisconnected(true);
  }, []);

  const handleChatPollSuccess = React.useCallback(() => {
    setChatDisconnected(false);
  }, []);

  const conversationListSeq = React.useRef(0);
  const reloadConvs = React.useCallback(async () => {
    const seq = ++conversationListSeq.current;
    try {
      const [items, status] = await Promise.all([api.conversations(), auth.getAuthStatus()]);
      if (seq !== conversationListSeq.current) return;
      if (!status) {
        throw new Error("Auth status unavailable");
      }
      const parsed = parseAuthStatus(status);
      if (hasPrivateSessionTransition(knownSessionRef.current, parsed)) {
        await wipeAndLogout();
        return;
      }
      knownSessionRef.current = { known: true, ...parsed };
      updatePrivateSession(parsed);
      connectionReporter.reportSuccess();
      listPollRef.current = recordPollSuccess();
      setListDisconnected(false);
      setChatDisconnected(false);
      setConvs(items);
      setConvsLoaded(true);
    } catch (error) {
      if (seq !== conversationListSeq.current) return;
      connectionReporter.reportFailure(error);
      const transition = recordPollFailure(listPollRef.current, error, privateMode);
      listPollRef.current = transition.state;
      if (transition.shouldWipeAndLogout) {
        await wipeAndLogout();
        return;
      }
      if (transition.state.disconnected) {
        setListDisconnected(true);
      }
    }
  }, [connectionReporter, privateMode, updatePrivateSession, wipeAndLogout]);
  React.useEffect(() => {
    reloadProfiles();
  }, [reloadProfiles]);
  // Profiles are also added outside this page. Opening the profile menu looks
  // for them and appends the unknown ones; a failed request and an answer that
  // a load of the page has overtaken leave what is shown as it is.
  const lookForAddedProfiles = React.useCallback(() => {
    const seq = ++profileListSeq.current;
    void api.llmProfiles().then((items) => {
      if (seq === profileListSeq.current) setProfiles((shown) => profilesWithAdditions(shown, items));
    }).catch(() => { /* The list on screen stays. */ });
  }, []);

  // One list poll supplies runtime state for all sidebar rows, including the
  // unselected ones. Await completion so slow requests do not overlap.
  React.useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      await reloadConvs();
      if (!disposed) timer = setTimeout(() => void poll(), 2000);
    }
    void poll();
    return () => {
      disposed = true;
      conversationListSeq.current++;
      clearTimeout(timer);
    };
  }, [reloadConvs]);

  React.useEffect(() => {
    setSelectedConversationIds((current) => {
      if (current.size === 0) return current;
      const live = new Set(convs.map((conversation) => conversation.id));
      const next = new Set([...current].filter((id) => live.has(id)));
      return next.size === current.size ? current : next;
    });
  }, [convs]);

  React.useEffect(() => {
    if (!statusKnown || privateMode) return;
    const raw = getLocalStorageValue(COLLAPSED_AGENTS_KEY);
    if (!raw) return;
    try {
      const keys = JSON.parse(raw);
      if (Array.isArray(keys))
        setCollapsedAgents(new Set(keys.filter((key): key is string => typeof key === "string")));
    } catch {
      // Corrupted entry → start with everything expanded.
    }
  }, [privateMode, statusKnown]);

  const toggleAgentCollapsed = React.useCallback(
    (key: string) => {
      setCollapsedAgents((current) => {
        const next = new Set(current);
        if (!next.delete(key)) next.add(key);
        if (statusKnown && !privateMode) {
          setLocalStorageValue(COLLAPSED_AGENTS_KEY, JSON.stringify([...next]));
        }
        return next;
      });
    },
    [privateMode, statusKnown],
  );

  React.useEffect(() => {
    if (!statusKnown || privateMode) return;
    const params = new URLSearchParams(window.location.search);
    if (!params.has("c")) {
      const saved = getLocalStorageValue(LAST_CONVERSATION_KEY);
      updateQuery({ c: saved && /^[1-9]\d*$/.test(saved) ? saved : "" }, "replace");
    }
  }, [privateMode, statusKnown]);
  React.useEffect(() => {
    if (!statusKnown) return;
    if (privateMode) {
      removeLocalStorageValue(LAST_CONVERSATION_KEY);
      return;
    }
    if (selectedId !== null) setLocalStorageValue(LAST_CONVERSATION_KEY, String(selectedId));
    else removeLocalStorageValue(LAST_CONVERSATION_KEY);
  }, [privateMode, selectedId, statusKnown]);

  const selected = React.useMemo(() => convs.find((c) => c.id === selectedId) ?? null, [convs, selectedId]);
  const agentByKey = React.useMemo(() => new Map(agents.map((agent) => [agent.key, agent])), [agents]);
  const filteredConversations = React.useMemo(
    () => (agentFilter === null ? convs : convs.filter((conversation) => conversation.agent_key === agentFilter)),
    [convs, agentFilter],
  );
  const visibleConversations = React.useMemo(
    () => filteredConversations.slice(0, visibleConversationCount),
    [filteredConversations, visibleConversationCount],
  );
  // Pinned rows stay a flat block above the groups (server order = pinned_at DESC);
  // everything else is bucketed per agent, most-recently-active agent first.
  const pinnedConversations = React.useMemo(
    () => visibleConversations.filter(conversationIsPinned),
    [visibleConversations],
  );
  const agentGroups = React.useMemo(
    () =>
      groupByAgent(
        visibleConversations.filter((c) => !conversationIsPinned(c)),
        agentByKey,
      ),
    [visibleConversations, agentByKey],
  );
  // conversation agents: custom agents + conversational built-ins (role=assistant,
  // e.g. Auto / penetration testing). The orchestration built-ins (goals/planner/mainagent/worker)
  // are task-specific and stay hidden from the chat page.
  const chatAgents = React.useMemo(() => agents.filter((a) => !a.builtin || a.role === "assistant"), [agents]);
  const agentFilterOptions = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const conversation of convs) {
      counts.set(conversation.agent_key, (counts.get(conversation.agent_key) ?? 0) + 1);
    }
    // Include historical sources even if their Agent has since been disabled or deleted.
    const keys = new Set([...chatAgents.map((agent) => agent.key), ...counts.keys()]);
    if (agentFilter !== null) keys.add(agentFilter);
    return [...keys]
      .map((key) => ({ key, name: agentByKey.get(key)?.name || key, count: counts.get(key) ?? 0 }))
      .sort((a, b) => a.name.localeCompare(b.name, intlLocale));
  }, [convs, chatAgents, agentByKey, agentFilter]);
  const conversationCountLabel =
    agentFilter === null ? t("{count} total", { count: convs.length }) : `${filteredConversations.length} / ${convs.length}`;

  function changeAgentFilter(key: string | null) {
    setAgentFilter(key);
    if (selectedId !== null && nextSelectedIdForAgentFilter(selectedId, convs, key) === null) {
      selectConversation(null);
    }
    setVisibleConversationCount(CONVERSATION_LIST_PAGE);
    setSelectedConversationIds(new Set());
    setBulkDeleteOpen(false);
    setRenamingId(null);
  }

  const selectedConversationCount = selectedConversationIds.size;
  const allConversationsSelected =
    filteredConversations.length > 0 && selectedConversationCount === filteredConversations.length;
  const someConversationsSelected = selectedConversationCount > 0 && !allConversationsSelected;
  let conversationHeaderChecked: boolean | "indeterminate" = false;
  if (allConversationsSelected) conversationHeaderChecked = true;
  else if (someConversationsSelected) conversationHeaderChecked = "indeterminate";

  const toggleConversationSelected = React.useCallback((id: number, checked: boolean) => {
    setSelectedConversationIds((current) => {
      const next = new Set(current);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  function toggleAllConversations(checked: boolean) {
    setSelectedConversationIds(
      checked ? new Set(filteredConversations.map((conversation) => conversation.id)) : new Set(),
    );
  }

  function exitSelectionMode() {
    setSelectionMode(false);
    setSelectedConversationIds(new Set());
  }

  const del = React.useCallback(
    async (id: number) => {
      try {
        await api.deleteConversation(id);
        setSelectedId((current) => (current === id ? null : current));
        setSelectedConversationIds((current) => {
          if (!current.has(id)) return current;
          const next = new Set(current);
          next.delete(id);
          return next;
        });
        void reloadConvs();
      } catch (e) {
        toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
      }
    },
    [reloadConvs],
  );

  async function deleteSelectedConversations() {
    const ids = [...selectedConversationIds];
    if (ids.length === 0 || bulkDeleting) return;
    setBulkDeleting(true);
    const deleted = new Set<number>();
    const failed: { id: number; error: string }[] = [];
    try {
      for (let offset = 0; offset < ids.length; offset += 100) {
        const result = await api.deleteConversations(ids.slice(offset, offset + 100));
        for (const item of result.items) {
          if (item.ok) deleted.add(item.id);
          else failed.push({ id: item.id, error: item.error ?? t("conversation not found") });
        }
      }
      if (deleted.has(selectedId ?? -1)) selectConversation(null);
      setSelectedConversationIds((current) => {
        const next = new Set(current);
        for (const id of deleted) next.delete(id);
        return next;
      });
      if (deleted.size > 0) toast.success(t("Deleted {count} conversations", { count: deleted.size }));
      if (failed.length > 0) {
        const details = failed
          .slice(0, 3)
          .map((item) => `#${item.id} (${item.error})`)
          .join("; ");
        toast.error(
          t("Failed to delete {count} conversations: {details}", {
            count: failed.length,
            details: failed.length > 3 ? t("{items} etc.", { items: details }) : details,
          }),
        );
      }
      setBulkDeleteOpen(false);
      // Fully successful → return to the clean list; keep selection mode on if
      // some failed so the user can retry the remaining ones.
      if (failed.length === 0) setSelectionMode(false);
      void reloadConvs();
    } catch (error) {
      toast.error(t("Bulk delete failed: {error}", { error: (error as Error).message }));
      void reloadConvs();
    } finally {
      setBulkDeleting(false);
    }
  }

  const togglePinned = React.useCallback(
    async (conversation: Conversation) => {
      const pinned = conversationIsPinned(conversation);
      try {
        await api.pinConversation(conversation.id, !pinned);
        void reloadConvs();
      } catch (e) {
        const error = (e as Error).message;
        toast.error(pinned ? t("Failed to unpin: {error}", { error }) : t("Failed to pin: {error}", { error }));
      }
    },
    [reloadConvs],
  );

  const startRename = React.useCallback((c: Conversation) => {
    setRenamingId(c.id);
    setRenameText(c.title || "");
  }, []);
  const commitRename = React.useCallback(
    async (id: number, value: string) => {
      const title = value.trim();
      setRenamingId(null);
      if (!title) return;
      try {
        await api.renameConversation(id, title);
        void reloadConvs();
      } catch (e) {
        toast.error(t("Rename failed: {error}", { error: (e as Error).message }));
      }
    },
    [reloadConvs],
  );
  const cancelRename = React.useCallback(() => setRenamingId(null), []);

  return (
    <ProfileAdditions value={lookForAddedProfiles}>
    <div
      data-content-padding="false"
      className="flex h-[calc(100svh-3rem)] min-w-0 flex-col overflow-hidden p-3 sm:p-4 md:h-[calc(100svh-4rem)] md:p-6"
    >
      {disconnected && (
        <div
          role="alert"
          data-testid="chat-disconnect-banner"
          className="mb-3 flex shrink-0 items-center gap-2 rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-destructive text-xs font-medium"
        >
          <AlertTriangle className="size-4 shrink-0" aria-hidden="true" />
          <span>{DISCONNECT_BANNER_TEXT}</span>
        </div>
      )}
      <div className="grid min-h-0 min-w-0 flex-1 grid-cols-1 grid-rows-[minmax(10rem,15rem)_minmax(0,1fr)] gap-3 md:grid-cols-[18rem_minmax(0,1fr)] md:grid-rows-[minmax(0,1fr)] md:gap-4">
        {/* left: conversation list */}
        <div className="bg-card flex flex-col overflow-hidden rounded-lg border">
          <div className="flex flex-col gap-2 border-b p-2">
            <Button size="sm" className="w-full" onClick={() => { setDraftGeneration((current) => current + 1); selectConversation(null); }}>
              <PlusIcon /> {t("New conversation")}
            </Button>
            <Select
              value={agentFilter === null ? "all" : `agent:${agentFilter}`}
              onValueChange={(value) => changeAgentFilter(value === "all" ? null : value.slice(6))}
              disabled={bulkDeleting}
            >
              <SelectTrigger size="sm" className="w-full min-w-0" aria-label={t("Filter conversations by agent")}>
                <Bot />
                <SelectValue placeholder={t("All agents")} />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="all">{t("All agents")}</SelectItem>
                  {agentFilterOptions.map((agent) => (
                    <SelectItem key={agent.key} value={`agent:${agent.key}`}>
                      {agent.name} ({agent.count})
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
            {convs.length > 0 &&
              (selectionMode ? (
                <div className="flex items-center gap-2 px-1">
                  <Checkbox
                    checked={conversationHeaderChecked}
                    onCheckedChange={(checked) => toggleAllConversations(checked === true)}
                    aria-label={t("Select all conversations matching the current filter")}
                    disabled={filteredConversations.length === 0 || bulkDeleting}
                  />
                  <span className="text-muted-foreground min-w-0 flex-1 text-xs tabular-nums">
                    {selectedConversationCount > 0
                      ? t("{count} selected", { count: selectedConversationCount })
                      : conversationCountLabel}
                  </span>
                  {selectedConversationCount > 0 && (
                    <Button
                      size="sm"
                      variant="destructive"
                      disabled={bulkDeleting}
                      onClick={() => setBulkDeleteOpen(true)}
                    >
                      <Trash2Icon data-icon="inline-start" />
                      {t("Delete")}
                    </Button>
                  )}
                  <Button size="sm" variant="ghost" onClick={exitSelectionMode}>
                    {t("Done")}
                  </Button>
                </div>
              ) : (
                <div className="flex items-center gap-2 px-1">
                  <span className="text-muted-foreground min-w-0 flex-1 text-xs tabular-nums">
                    {conversationCountLabel}
                  </span>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="text-muted-foreground"
                    onClick={() => setSelectionMode(true)}
                    disabled={filteredConversations.length === 0}
                  >
                    <ListChecksIcon data-icon="inline-start" />
                    {t("Select")}
                  </Button>
                </div>
              ))}
          </div>
          <ScrollArea
            key={agentFilter === null ? "all" : `agent:${agentFilter}`}
            type="auto"
            className="min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!"
          >
            <div className="flex min-w-0 flex-col gap-0.5 p-2">
              {filteredConversations.length === 0 && (
                <p className="text-muted-foreground px-2 py-6 text-center text-xs">
                  {agentFilter === null ? t("No conversations yet") : t("No conversations for this agent")}
                </p>
              )}
              {pinnedConversations.map((c) => (
                <ConversationItem
                  key={c.id}
                  conv={c}
                  agent={agentByKey.get(c.agent_key)}
                  active={selectedId === c.id}
                  renaming={renamingId === c.id}
                  renameText={renamingId === c.id ? renameText : ""}
                  onSelect={selectConversation}
                  onStartRename={startRename}
                  onRenameText={setRenameText}
                  onCommitRename={commitRename}
                  onCancelRename={cancelRename}
                  onTogglePinned={togglePinned}
                  onDelete={del}
                  selectionMode={selectionMode}
                  selectedForDelete={selectedConversationIds.has(c.id)}
                  onSelectedForDeleteChange={toggleConversationSelected}
                />
              ))}
              {agentGroups.map((group) => {
                const collapsed = collapsedAgents.has(group.key);
                return (
                  <React.Fragment key={group.key}>
                    <AgentGroupHeader
                      group={group}
                      collapsed={collapsed}
                      hasActive={group.conversations.some((c) => c.id === selectedId)}
                      onToggle={toggleAgentCollapsed}
                    />
                    {!collapsed &&
                      group.conversations.map((c) => (
                        <ConversationItem
                          key={c.id}
                          conv={c}
                          agent={agentByKey.get(c.agent_key)}
                          showAgent={false}
                          active={selectedId === c.id}
                          renaming={renamingId === c.id}
                          renameText={renamingId === c.id ? renameText : ""}
                          onSelect={selectConversation}
                          onStartRename={startRename}
                          onRenameText={setRenameText}
                          onCommitRename={commitRename}
                          onCancelRename={cancelRename}
                          onTogglePinned={togglePinned}
                          onDelete={del}
                          selectionMode={selectionMode}
                          selectedForDelete={selectedConversationIds.has(c.id)}
                          onSelectedForDeleteChange={toggleConversationSelected}
                        />
                      ))}
                  </React.Fragment>
                );
              })}
              {visibleConversationCount < filteredConversations.length && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="mt-1 w-full"
                  onClick={() => setVisibleConversationCount((count) => count + CONVERSATION_LIST_PAGE)}
                >
                  {t("Load more")}
                </Button>
              )}
            </div>
          </ScrollArea>
        </div>

        {/* right: chat view */}
        <div className="bg-card flex min-w-0 flex-col overflow-hidden rounded-lg border">
          {profileStatus !== "ready" ? (
            <div className="flex items-center gap-3 p-4">
              <p role="status">{profileStatus === "loading" ? t("Loading…") : t("No matching LLM profiles")}</p>
              {profileStatus === "error" && <Button variant="outline" size="sm" onClick={reloadProfiles}>{t("Retry")}</Button>}
            </div>
          ) : selected ? (
            <SelectedChat
              key={conversationReactKey(sessionId, selected.id)}
              conv={selected}
              agents={agents}
              profiles={profiles}
              initial={pendingByConv[selected.id]}
              onTitleMaybeChanged={reloadConvs}
              studioDrafts={studioDrafts.current}
              agentDrafts={agentDrafts.current}
              profileVersions={profileVersions.current}
              retryProfiles={reloadProfiles}
              privateMode={privateMode}
              statusKnown={statusKnown}
              disconnected={disconnected}
              onConnectionLost={handleChatConnectionLost}
              onPollSuccess={handleChatPollSuccess}
              onWipeAndLogout={handleWipeAndLogout}
              onProfileSaved={(conversationId, id) => {
                conversationListSeq.current++;
                setConvs((items) => items.map((item) => item.id === conversationId ? { ...item, llm_profile_id: id ?? undefined } : item));
                void reloadConvs();
              }}
            />
          ) : sourceRequested || (selectedId !== null && !convsLoaded) ? (
            <div role="status" className="p-6 text-sm text-muted-foreground">
              {convsLoaded ? t("The conversation has been deleted") : t("Loading the conversation…")}
            </div>
          ) : (
            <DraftChat
              key={draftGeneration}
              studioDrafts={studioDrafts.current}
              retryProfiles={reloadProfiles}
              agents={chatAgents}
              profiles={profiles}
              defaultAgentKey={agentFilter}
              onStarted={(c, pending) => {
                if (agentFilter !== null && agentFilter !== c.agent_key) changeAgentFilter(null);
                // Insert the new conversation immediately so `selected` resolves to
                // it on this render (switching to ChatView right away, before the
                // async reloadConvs lands); reloadConvs then reconciles titles etc.
                if (pending) setPendingByConv((p) => ({ ...p, [c.id]: pending }));
                setConvs((prev) => {
                  if (prev.some((item) => item.id === c.id)) return prev;
                  const firstUnpinned = prev.findIndex((item) => !conversationIsPinned(item));
                  const insertAt = firstUnpinned < 0 ? prev.length : firstUnpinned;
                  return [...prev.slice(0, insertAt), c, ...prev.slice(insertAt)];
                });
                setSelectedId(c.id);
                void reloadConvs();
              }}
            />
          )}
        </div>
      </div>
      <AlertDialog open={bulkDeleteOpen} onOpenChange={setBulkDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("Delete {count} selected conversations?", { count: selectedConversationCount })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("Conversation messages and execution records will be deleted with them. This action cannot be undone.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={bulkDeleting}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={bulkDeleting || selectedConversationCount === 0}
              onClick={(event) => {
                event.preventDefault();
                void deleteSelectedConversations();
              }}
            >
              {bulkDeleting && <Loader2Icon data-icon="inline-start" className="animate-spin" />}
              {bulkDeleting ? t("Deleting") : t("Confirm delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
    </ProfileAdditions>
  );
}
