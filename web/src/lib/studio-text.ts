export type StudioProfile = { id: string; name: string; model: string; format: "openai" };

export type StudioMessage = { role: "user" | "assistant"; text: string };

const studioModels = new Set(["deepseek-studio", "deepseek-studio-turbo", "deepseek-studio-1m"]);

type ChatProfile = { id: string; model: string; is_default: boolean };

export function chatProfileRoute<T extends ChatProfile>(
  profiles: T[], selected: number | null, agent: { llm_profile_id?: number | null } | undefined,
) {
  const isStudio = (profile: T) => /^deepseek-studio(?:-|$)/i.test(profile.model.trim());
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

export function studioSelectionKey(conversationId: number) {
  return `artex_studio_text_profile:${conversationId}`;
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

export function studioRequest(profileId: number, expectedModel: string, previous: StudioMessage[], draft: string) {
  const messages: StudioMessage[] = previous.map(({ role, text }) => ({ role, text }));
  messages.push({ role: "user", text: draft });
  return { profile_id: profileId, expected_model: expectedModel, messages };
}
