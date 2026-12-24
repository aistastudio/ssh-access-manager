const pageKey = "ssh-access.workspace-page.v1";
const tabsKey = "ssh-access.workspace-tabs.v1";
const railKey = "ssh-access.sidebar-collapsed.v1";

export function readCollapsedSidebar() {
  try { return localStorage.getItem(railKey) === "1"; } catch { return false; }
}

export function saveCollapsedSidebar(collapsed: boolean) {
  try {
    if (collapsed) localStorage.setItem(railKey, "1");
    else localStorage.removeItem(railKey);
  } catch { /* Storage is optional. */ }
}

export const workspacePages = ["servers", "starred", "access", "sessions", "history", "keys", "agent"] as const;
export type WorkspacePage = (typeof workspacePages)[number];
export const sessionLimit = 12;
export type SavedTab = { key: number; profileId: string };
export type SavedTabs = { tabs: SavedTab[]; active: number };

export function readWorkspacePage(): WorkspacePage {
  try {
    const page = localStorage.getItem(pageKey);
    if (workspacePages.some((value) => value === page)) return page as WorkspacePage;
  } catch { /* Storage is optional. */ }
  return "servers";
}

export function saveWorkspacePage(page: WorkspacePage) {
  try { localStorage.setItem(pageKey, page); } catch { /* Storage is optional. */ }
}

export function readSessionTabs(): SavedTabs {
  const empty = { tabs: [], active: 0 };
  try {
    const value = JSON.parse(localStorage.getItem(tabsKey) ?? "null");
    if (!value || !Array.isArray(value.tabs)) return empty;
    const keys = new Set<number>();
    const tabs: SavedTab[] = [];
    for (const tab of value.tabs) {
      if (tabs.length >= sessionLimit) break;
      if (!tab || !Number.isSafeInteger(tab.key) || tab.key < 1 || tab.key >= Number.MAX_SAFE_INTEGER - sessionLimit ||
          typeof tab.profileId !== "string" || !tab.profileId || keys.has(tab.key)) continue;
      keys.add(tab.key);
      tabs.push({ key: tab.key, profileId: tab.profileId });
    }
    return { tabs, active: keys.has(value.active) ? value.active : 0 };
  } catch { return empty; }
}

export function saveSessionTabs({ tabs, active }: SavedTabs) {
  try {
    localStorage.setItem(tabsKey, JSON.stringify({
      tabs: tabs.map(({ key, profileId }) => ({ key, profileId })), active,
    }));
  } catch { /* Storage is optional. */ }
}
