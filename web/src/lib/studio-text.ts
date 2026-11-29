export type StudioProfile = { id: string; name: string; model: string; format: "openai" };

export type StudioMessage = { role: "user" | "assistant"; text: string };

const studioModels = new Set(["deepseek-studio", "deepseek-studio-turbo", "deepseek-studio-1m"]);

export function studioProfiles(profiles: StudioProfile[]) {
  return profiles.filter((profile) => {
    const id = Number(profile.id);
    return Number.isSafeInteger(id) && id > 0 && profile.format === "openai" && studioModels.has(profile.model);
  });
}

export function preferredStudioProfile(profiles: StudioProfile[]) {
  return profiles.find((profile) => profile.model === "deepseek-studio-1m") ?? profiles[0];
}

export function studioRequest(profileId: number, previous: StudioMessage[], draft: string) {
  const messages: StudioMessage[] = previous.map(({ role, text }) => ({ role, text }));
  messages.push({ role: "user", text: draft });
  return { profile_id: profileId, messages };
}
