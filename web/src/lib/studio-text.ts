export type StudioProfile = { id: string; name: string; model: string; format: "openai" };

export type StudioMessage = { role: "user" | "assistant"; text: string };
export type StudioChatRole = "auto" | "reporter";
export type StudioTextRequest = { profile_id: number; expected_model?: string; text_role?: "reporter"; messages: StudioMessage[] };

export function studioChatRole(agentKey: string): StudioChatRole | null {
  return agentKey === "auto" || agentKey === "reporter" ? agentKey : null;
}
export type StudioTurn = StudioMessage & { id: number; model?: string; created_at?: string };
export type StudioArchivePair = {
  request_id: string;
  after: number;
  user_text: string;
  assistant_text: string;
  model: string;
};

function utcTimeParts(value: string): [number, number] {
  const fraction = /\.(\d{1,9})(?=Z$|[+-]\d{2}:\d{2}$)/i.exec(value);
  if (!fraction) return [Date.parse(value), 0];
  const nanoseconds = fraction[1].padEnd(9, "0");
  const milliseconds = Date.parse(value.replace(fraction[0], `.${nanoseconds.slice(0, 3)}`));
  return [milliseconds, Number(nanoseconds.slice(3))];
}

export function studioTimeline<T extends { ts: string }>(ordinary: T[], manual: StudioTurn[]) {
  const groups: ({ kind: "ordinary"; items: T[] } | { kind: "studio"; items: StudioTurn[] })[] = [];
  let position = 0;
  function addTurn(turn: StudioTurn) {
    const last = groups[groups.length - 1];
    if (last?.kind === "studio") last.items.push(turn);
    else groups.push({ kind: "studio", items: [turn] });
  }
  for (const row of ordinary) {
    const [rowMs, rowNs] = utcTimeParts(row.ts);
    while (position < manual.length) {
      const [turnMs, turnNs] = utcTimeParts(manual[position].created_at ?? "");
      if (!(turnMs < rowMs || (turnMs === rowMs && turnNs < rowNs))) break;
      addTurn(manual[position++]);
    }
    const last = groups[groups.length - 1];
    if (last?.kind === "ordinary") last.items.push(row);
    else groups.push({ kind: "ordinary", items: [row] });
  }
  while (position < manual.length) addTurn(manual[position++]);
  return groups;
}

export function archiveContainsPair(turns: StudioTurn[], pair: StudioArchivePair) {
  const user = turns[pair.after];
  const assistant = turns[pair.after + 1];
  return user?.role === "user" && user.text === pair.user_text &&
    assistant?.role === "assistant" && assistant.text === pair.assistant_text && assistant.model === pair.model;
}

const studioModels = new Set(["deepseek-studio", "deepseek-studio-turbo", "deepseek-studio-1m", "mimo-studio", "mimo-studio-1m"]);

export function miMoStudioModel(model: string) {
  return /^mimo-studio(?:-|$)/i.test(model.trim());
}

function studioTextModel(model: string) {
  return /^deepseek-studio(?:-|$)/i.test(model.trim());
}

// The profile list to show after a quiet look at the server: the shown profiles
// as they are, followed by the ones the page does not know yet. Whatever a chat
// on screen resolves to through a shown profile stays as it is; a removed or
// edited profile and a moved default arrive with the page's own load, together
// with agents and conversations. Without additions the shown list is returned
// itself.
export function profilesWithAdditions<T extends { id: string | number }>(shown: T[], server: T[]): T[] {
  const known = new Set(shown.map((item) => String(item.id)));
  const added = server.filter((item) => !known.has(String(item.id)));
  return added.length > 0 ? [...shown, ...added] : shown;
}

type ChatProfile = { id: string; model: string; is_default: boolean };

export function chatProfileRoute<T extends ChatProfile>(
  profiles: T[], selected: number | null, agent: { key?: string; llm_profile_id?: number | null } | undefined,
) {
  const isStudio = (profile: T) => studioTextModel(profile.model) || (agent?.key === "auto" && studioModels.has(profile.model) && miMoStudioModel(profile.model));
  const find = (id: number) => profiles.find((item) => Number(item.id) === id);
  const explicit = selected === null ? undefined : find(selected);
  if (explicit && isStudio(explicit)) return { mode: "studio", profile: explicit } as const;
  if (!agent || (selected !== null && !explicit)) return { mode: "unavailable" } as const;
  const profile = agent.llm_profile_id != null
    ? find(agent.llm_profile_id)
    : explicit ?? profiles.find((item) => item.is_default);
  if (!profile?.model.trim()) return { mode: "unavailable" } as const;
  if (isStudio(profile)) return { mode: "studio", profile } as const;
  return { mode: "agent" } as const;
}

// A persisted Auto/MiMo selection wins over older per-tab text selections.
// Other providers retain their existing legacy session-selection behavior.
export function conversationProfileSelection(
  profiles: ChatProfile[], current: number | null | undefined, remembered: number | null, agentKey: string,
) {
  const model = profiles.find((profile) => Number(profile.id) === current)?.model;
  return agentKey === "auto" && model && studioModels.has(model) && miMoStudioModel(model) ? current ?? null : remembered ?? current ?? null;
}

const STUDIO_SELECTION_PREFIX = "artex_studio_text_profile:";

export function studioSelectionKey(conversationId: number) {
  return `${STUDIO_SELECTION_PREFIX}${conversationId}`;
}

function studioStorageSuppressed(): boolean {
  const flags = globalThis as { __artexPrivateMode?: boolean; __artexStorageSuppressed?: boolean };
  return flags.__artexPrivateMode === true || flags.__artexStorageSuppressed !== false;
}

export function getStudioSelection(conversationId: number): number | null {
  if (typeof sessionStorage === "undefined" || studioStorageSuppressed()) return null;
  try {
    const id = Number(sessionStorage.getItem(studioSelectionKey(conversationId)));
    return Number.isSafeInteger(id) && id > 0 ? id : null;
  } catch {
    return null;
  }
}

export function setStudioSelection(conversationId: number, profileId: number | string | null): void {
  if (typeof sessionStorage === "undefined" || studioStorageSuppressed()) return;
  try {
    if (profileId === null) {
      sessionStorage.removeItem(studioSelectionKey(conversationId));
      return;
    }
    sessionStorage.setItem(studioSelectionKey(conversationId), String(profileId));
  } catch {
    // The server also stores the selected profile.
  }
}

export function clearStudioSelections(): void {
  if (typeof sessionStorage === "undefined") return;
  try {
    if (typeof sessionStorage.length === "number" && typeof sessionStorage.key === "function") {
      for (let i = sessionStorage.length - 1; i >= 0; i--) {
        const key = sessionStorage.key(i);
        if (key?.startsWith(STUDIO_SELECTION_PREFIX)) {
          sessionStorage.removeItem(key);
        }
      }
    }
  } catch {
    // Storage unavailable in restricted contexts.
  }
}

export function studioProfiles(profiles: StudioProfile[]) {
  return profiles.filter((profile) => {
    const id = Number(profile.id);
    return Number.isSafeInteger(id) && id > 0 && profile.format === "openai" && studioModels.has(profile.model);
  });
}

export function preferredStudioProfile(profiles: StudioProfile[]) {
  return profiles.find((profile) => profile.model === "deepseek-studio-1m") ?? profiles[0];
}

const studioMessageBytes = 8 * 1024 * 1024;
const studioRequestBytes = 16 * 1024 * 1024;
const studioMessageCount = 256;
const studioEncoder = new TextEncoder();

function fitsStudioMessage(text: string) {
  return text.length <= studioMessageBytes && studioEncoder.encode(text).byteLength <= studioMessageBytes;
}

export function studioContext(profileId: number, expectedModel: string, previous: StudioMessage[], draft: string, role: StudioChatRole = "auto") {
  if (!fitsStudioMessage(draft)) throw new RangeError("Your message exceeds the 8 MiB limit.");
  const latest: StudioMessage = { role: "user", text: draft };
  const request = { profile_id: profileId, expected_model: expectedModel, ...(role === "reporter" ? { text_role: role } : {}), messages: [latest] };
  let bytes = studioEncoder.encode(JSON.stringify(request)).byteLength;
  if (bytes > studioRequestBytes) throw new RangeError("Your encoded message exceeds the 16 MiB request limit.");

  let start = previous.length;
  while (start >= 2 && previous.length - start + 3 <= studioMessageCount) {
    const user = previous[start - 2];
    const assistant = previous[start - 1];
    if (user.role !== "user" || assistant.role !== "assistant" || !fitsStudioMessage(user.text) || !fitsStudioMessage(assistant.text)) break;
    // Each prefixed message adds its exact JSON object and one ASCII comma.
    const userBytes = studioEncoder.encode(JSON.stringify({ role: user.role, text: user.text })).byteLength;
    const assistantBytes = studioEncoder.encode(JSON.stringify({ role: assistant.role, text: assistant.text })).byteLength;
    if (bytes + userBytes + assistantBytes + 2 > studioRequestBytes) break;
    bytes += userBytes + assistantBytes + 2;
    start -= 2;
  }
  request.messages = previous.slice(start).map(({ role, text }) => ({ role, text }));
  request.messages.push(latest);
  return { request, omitted: start };
}

export function studioRequest(profileId: number, expectedModel: string, previous: StudioMessage[], draft: string) {
  return studioContext(profileId, expectedModel, previous, draft).request;
}
