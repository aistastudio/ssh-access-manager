import type { ServerProfile, Target } from "./connect";

type Destination = Target & { alias: string | null };

// A history entry is never a connection target. Match it to a current,
// eligible profile, including the account and port, even if an alias was reused.
export function matchTerminalProfile(profiles: ServerProfile[], entry: Destination) {
  return profiles.find(p => p.alias === entry.alias && p.host === entry.host &&
    p.port === entry.port && p.user === entry.user);
}

export function recentTerminalProfiles(profiles: ServerProfile[], entries: Destination[]) {
  const recent = new Set<ServerProfile>();
  for (const entry of entries) {
    const profile = matchTerminalProfile(profiles, entry);
    if (profile) recent.add(profile);
    if (recent.size === 5) break;
  }
  return [...recent];
}
