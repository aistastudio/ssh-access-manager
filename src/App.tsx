import { LanguagePicker } from "./components/LanguagePicker";
import { useContext, useCallback, useEffect, useRef, useState } from "react";
import {
  Server,
  Star,
  History,
  KeyRound,
  Layers,
  SquareTerminal,
  Settings,
  Monitor,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  RefreshCw,
  Presentation,
  ChevronRight,
  ShieldAlert,
  ArrowLeft,
  Tag,
  Check,
  LockKeyhole,
  ClipboardCheck,
} from "lucide-react";
import { AccessContext } from "./lib/appLock";
import { AppMark } from "./components/AppMark";
import { ThemeToggle } from "./components/ThemePicker";
import { ConnectionHistory } from "./components/ConnectionHistory";
import { SettingsDialog, terminalLabel, terminalCatalog, type TerminalCatalog } from "./components/SettingsDialog";
import { defaultAppearance } from "./lib/terminalAppearance";
import { useAgentTask } from "./components/AgentPanel";
import { ConnectWizard } from "./components/ConnectWizard";
import { FirstRun } from "./components/FirstRun";
import { KeyCreatePanel } from "./components/KeyCreatePanel";
import { MyKeysScreen } from "./components/MyKeysScreen";
import { Sessions, useSessionTabs } from "./components/Sessions";
import { ServerCard } from "./components/ServerCard";
import { AccessMatrixScreen } from "./components/AccessMatrixScreen";
import { Modal, SearchField, describeError, endpoint } from "./components/Ui";
import { t, type MessageKey } from "./i18n";
import { listProfiles, type ServerProfile } from "./lib/connect";
import { fallbackDataset } from "./lib/demo";
import { isDesktop } from "./lib/keys";
import { readCollapsedSidebar, readWorkspacePage, saveCollapsedSidebar, saveWorkspacePage } from "./lib/workspaceState";

const sections = [
  ["servers", Server],
  ["starred", Star],
  ["access", ClipboardCheck],
  ["sessions", SquareTerminal],
  ["history", History],
  ["keys", KeyRound],
  ["agent", Layers],
] as const;
type Page = (typeof sections)[number][0];
type Preference = { star?: boolean; tag?: string };
type Prefs = Record<string, Preference>;
const prefKey = "ssh-access.preferences.v1";
function readPrefs(): Prefs {
  try {
    return JSON.parse(localStorage.getItem(prefKey) ?? "{}") ?? {};
  } catch {
    return {};
  }
}
const examples: ServerProfile[] = fallbackDataset.servers.map((row) => ({
  id: "demo-" + row.alias,
  is_demo: true,
  name: row.alias,
  alias: row.alias,
  host: row.host_name,
  user: row.user,
  port: row.port,
  method: "password",
  identity_path: null,
  host_key_fingerprint: null,
  host_key_verified: false,
  created_at_ms: 0,
  last_checked_ms: Date.parse(row.last_login),
}));
export default function App() {
  const desktop = isDesktop();
  const access = useContext(AccessContext);
  const [demo, setDemo] = useState(!desktop);
  const [collapsed, setCollapsed] = useState(readCollapsedSidebar);
  const sidebarAction = t(collapsed ? "nav.expand" : "nav.collapse");
  const operation = useAgentTask(demo || access.status.locked);
  const [catalog, setCatalog] = useState<TerminalCatalog>();
  const chosen = catalog?.apps.find((app) => app.id === catalog.selected && app.selectable);
  useEffect(() => {
    if (demo) return;
    let active = true;
    terminalCatalog()
      .then((items) => {
        if (active) setCatalog(items);
      })
      .catch(() => {
        // Settings show the error and lets the user retry.
        if (active) setCatalog(undefined);
      });
    return () => {
      active = false;
    };
  }, [demo]);
  const [realPage, setRealPage] = useState<Page>(() => desktop ? readWorkspacePage() : "servers");
  const [demoPage, setDemoPage] = useState<Page>("servers");
  const page = demo ? demoPage : realPage;
  const setPage = demo ? setDemoPage : setRealPage;
  useEffect(() => {
    if (desktop && !demo && !access.status.locked) saveWorkspacePage(realPage);
  }, [desktop, demo, access.status.locked, realPage]);
  const [profiles, setProfiles] = useState<ServerProfile[]>([]);
  const [prefs, setPrefs] = useState<Prefs>(readPrefs);
  const [query, setQuery] = useState("");
  const [pending, setPending] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState(false);
  const [modal, setModal] = useState<"connect" | "create" | "settings" | null>(null);
  useEffect(() => {
    if (access.status.locked && modal === "settings") setModal(null);
  }, [access.status.locked, modal]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState<MessageKey | "">("");
  const [loading, setLoading] = useState(desktop);
  const [revision, setRevision] = useState(0);
  const mac = catalog ? catalog.platform === "macos" : access.status.mac;
  const sessions = useSessionTabs(profiles, revision > 0 && !loading && !error, desktop && !demo && !access.status.locked, mac);
  const [identity, setIdentity] = useState("");
  const [keyPath, setKeyPath] = useState("");
  const [locked, setLocked] = useState(false);
  const seq = useRef(0);
  const reload = useCallback(async () => {
    if (!desktop || demo) return;
    const call = ++seq.current;
    setError("");
    setLoading(true);
    try {
      const data = await listProfiles();
      if (call === seq.current) {
        setProfiles(data);
        setRevision((n) => n + 1);
      }
    } catch (e) {
      if (call === seq.current) setError(describeError(e));
    } finally {
      if (call === seq.current) setLoading(false);
    }
  }, [desktop, demo]);
  useEffect(() => {
    void reload();
    return () => {
      seq.current++;
    };
  }, [reload]);
  const servers = demo ? examples : profiles;
  const starred = servers.filter((s) => prefs[s.id]?.star);
  const group = page === "starred" ? starred : servers;
  const needle = query.trim().toLowerCase();
  const results = group.filter(
    (s) =>
      (!pending || !s.last_checked_ms) &&
      [
        s.alias,
        s.name,
        s.host,
        s.user,
        endpoint(s),
        s.identity_path,
        s.host_key_fingerprint,
        prefs[s.id]?.tag,
      ].some((v) => v?.toLowerCase().includes(needle)),
  );
  const current = results.find((s) => s.id === selected) ?? results[0];
  function reset() {
    setQuery("");
    setPending(false);
    setDetail(false);
  }
  function navigate(name: Page) {
    setPage(name);
    reset();
    setNotice("");
    setKeyPath("");
    setSelected(null);
  }
  function update(id: string, value?: Preference) {
    const next = { ...prefs };
    if (value) next[id] = value;
    else delete next[id];
    setPrefs(next);
    if (!demo) {
      const real = Object.fromEntries(
        Object.entries(next).filter(([id]) => !id.startsWith("demo-")),
      );
      try {
        localStorage.setItem(prefKey, JSON.stringify(real));
      } catch {
        setNotice("home.localFailure");
      }
    }
  }
  function saved(profile: ServerProfile) {
    seq.current++;
    setLoading(false);
    setError("");
    setModal(null);
    navigate("servers");
    setProfiles((old) => [profile, ...old.filter((p) => p.id !== profile.id)]);
    setSelected(profile.id);
    setDetail(true);
    setNotice(profile.last_checked_ms ? "home.verified" : "home.ready");
    // A single saved profile is not a complete list for workspace restoration.
    if (revision === 0) void reload();
  }
  function toggleDemo() {
    setDemo(!demo);
    setDemoPage("servers");
    reset();
    setNotice("");
    setKeyPath("");
    setSelected(null);
  }
  function add() {
    setIdentity("");
    setNotice("");
    setModal("connect");
  }
  const keys = page === "keys" || page === "agent";
  return (
    <div className="workspace" data-collapsed={collapsed}>
      <aside className="rail">
        <div className="brand">
          <AppMark />
          <span>SSH Access</span>
          <button type="button" className="rail-toggle" aria-label={sidebarAction} title={sidebarAction}
            aria-expanded={!collapsed} aria-controls="workspace-nav"
            onMouseDown={event => {
              // Keep typing in the active terminal after resizing the sidebar.
              if (document.activeElement?.closest(".session-screen")) event.preventDefault();
            }}
            onClick={() => {
              setCollapsed(!collapsed);
              saveCollapsedSidebar(!collapsed);
            }}>
            {collapsed ? <PanelLeftOpen size={18} /> : <PanelLeftClose size={18} />}
          </button>
        </div>
        <nav id="workspace-nav" aria-label={t("app.title")}>
          {sections.map(([key, Icon]) => demo && (key === "sessions" || key === "history") ? null : (
            <button
              key={key}
              className={key === "keys" ? "key-section" : undefined}
              disabled={locked}
              onClick={() => navigate(key)}
              aria-current={page === key ? "page" : undefined}
              aria-label={t(`nav.${key}` as const)}
              title={t(`nav.${key}` as const)}
            >
              <Icon size={18} />
              <span>{t(`nav.${key}` as const)}</span>
              {key === "sessions" && <small>{sessions.tabs.length}</small>}
              {key === "agent" && !demo && operation.task && <small>…</small>}
              {(key === "servers" || key === "starred") && (
                <small>{key === "servers" ? servers.length : starred.length}</small>
              )}
            </button>
          ))}
        </nav>
        <div className="rail-bottom">
          <ThemeToggle />
          {access.status.enabled && <button onClick={access.lock} title={t("security.lock")} aria-label={t("security.lock")}>
            <LockKeyhole size={18}/><span>{t("security.lock")}</span>
          </button>}
          {!demo && (
            <button
              disabled={locked}
              aria-label={t("settings.title")}
              title={t("settings.title")}
              onClick={() => setModal("settings")}
            >
              <Settings size={18} />
              <span>{t("settings.title")}</span>
            </button>
          )}
          {desktop && (
            <button
              disabled={locked}
              title={demo ? t("nav.exit") : t("nav.demo")}
              aria-label={demo ? t("nav.exit") : t("nav.demo")}
              onClick={toggleDemo}
            >
              <Presentation size={18} />
              <span>{demo ? t("nav.exit") : t("nav.demo")}</span>
            </button>
          )}
          <div className="device" title={desktop ? t("nav.noSync") : t("nav.browser")}>
            <Monitor size={15} />
            <span>{desktop ? t("nav.local") : t("nav.browser")}</span>
          </div>
        </div>
      </aside>
      <main className="workspace-main">
        {demo && (
          <div className="demo-banner">
            <Presentation size={17} />
            <span>{desktop ? t("nav.demoHint") : t("nav.browserHint")}</span>
            <LanguagePicker />
            {desktop && (
              <button className="link" onClick={toggleDemo}>
                {t("nav.exit")}
              </button>
            )}
          </div>
        )}
        {notice === "home.removed" && (
          <div role="status" className="feedback row-between">
            {t(notice)}
            <button className="link" onClick={() => setNotice("")}>
              {t("common.close")}
            </button>
          </div>
        )}
        {desktop && (sessions.tabs.length > 0 || page === "sessions") && (
          <Sessions
            model={sessions}
            appearance={catalog?.appearance ?? defaultAppearance}
            settingsOpen={modal === "settings"}
            profiles={profiles}
            mac={mac}
            profilesLoading={loading}
            profilesError={error}
            retryProfiles={reload}
            visible={!demo && page === "sessions"}
            onServers={() => navigate("servers")}
          />
        )}
        {page === "access" ? (
          <AccessMatrixScreen key={String(demo)} demo={demo} profiles={servers} onLock={setLocked} onOpen={(id, latest) => {
            if (latest) {
              seq.current++;
              setProfiles(latest);
              setRevision((n) => n + 1);
              setLoading(false);
              setError("");
            }
            navigate("servers");
            setSelected(id);
            setDetail(true);
          }} />
        ) : !demo && page === "history" ? <ConnectionHistory /> : page === "sessions" ? null : keys ? (
          <MyKeysScreen
            operation={operation}
            key={String(demo) + page + keyPath}
            demo={demo}
            agentOnly={page === "agent"}
            created={keyPath}
            onCreateKey={() => setModal("create")}
            onConnect={(path) => {
              setIdentity(path);
              setModal("connect");
            }}
            onLock={setLocked}
            profiles={servers}
          />
        ) : !demo && page === "servers" && !profiles.length && !error && !loading ? (
          <FirstRun
            connect={add}
            find={() => navigate("keys")}
            create={() => setModal("create")}
            demo={toggleDemo}
          />
        ) : (
          <div className={"panes " + (detail && current ? "detail-open" : "")}>
            <section className="server-list">
              <div className="list-tools">
                <div className="row-between">
                  <h1>{page === "starred" ? t("nav.starred") : t("servers.title")}</h1>
                  {!demo && (
                    <div className="actions">
                      <button
                        aria-label={t("home.refresh")}
                        title={t("home.refresh")}
                        className="icon-btn"
                        disabled={locked || loading}
                        onClick={() => {
                          setNotice("");
                          void reload();
                        }}
                      >
                        <RefreshCw size={16} className={loading ? "animate-spin" : ""} />
                      </button>
                      <button className="btn" disabled={locked} onClick={add}>
                        <Plus size={16} />
                        {t("home.add")}
                      </button>
                    </div>
                  )}
                </div>
                <fieldset disabled={locked}>
                  <SearchField
                    value={query}
                    onChange={(v) => {
                      setQuery(v);
                      setDetail(false);
                      setNotice("");
                    }}
                    label={t("home.searchMore")}
                    placeholder={t("home.search")}
                  />
                </fieldset>
                <div className="filters" role="group" aria-label={t("home.filter")}>
                  <button
                    disabled={locked}
                    aria-pressed={!pending}
                    onClick={() => setPending(false)}
                  >
                    {t("home.all")} <small>{group.length}</small>
                  </button>
                  <button disabled={locked} aria-pressed={pending} onClick={() => setPending(true)}>
                    {t("home.pending")}{" "}
                    <small>{group.filter((s) => !s.last_checked_ms).length}</small>
                  </button>
                </div>
              </div>
              {error && !demo && (
                <p role="alert" className="feedback error">
                  {error}{" "}
                  <button className="link" disabled={locked || loading} onClick={() => void reload()}>
                    {t("state.retry")}
                  </button>
                </p>
              )}
              {!demo && loading && !profiles.length ? (
                <div className="empty" role="status">
                  {t("state.loading")}
                </div>
              ) : !results.length && !error ? (
                <div className="empty">
                  {page === "starred" && !group.length ? (
                    <>
                      <Star />
                      {t("home.emptyStar")}
                      <button className="link" onClick={() => navigate("servers")}>
                        {t("home.all")}
                      </button>
                    </>
                  ) : (
                    <>
                      <p>{t("home.none")}</p>
                      <button className="link" onClick={reset}>
                        {t("home.clear")}
                      </button>
                    </>
                  )}
                </div>
              ) : (
                <ul className="server-rows">
                  {results.map((p) => {
                    const pref = prefs[p.id];
                    const mark = pref?.star ? t("home.unstar") : t("home.star");
                    return (
                      <li key={p.id} data-selected={current?.id === p.id}>
                        <button
                          className="pick"
                          disabled={locked}
                          aria-current={current?.id === p.id ? "true" : undefined}
                          onClick={() => {
                            setSelected(p.id);
                            setDetail(true);
                            setNotice("");
                          }}
                        >
                          <span className="host-icon">
                            <Server size={19} />
                          </span>
                          <span className="row-name">
                            <b>{p.name}</b>
                            <code>{endpoint(p)}</code>
                            <small>
                              {!p.host_key_verified && !demo ? (
                                <span className="warning">
                                  <ShieldAlert size={13} />
                                  {t("home.unverified")}
                                </span>
                              ) : (
                                <>
                                  <LockKeyhole size={12} />
                                  {t(
                                    p.method === "key"
                                      ? "home.key"
                                      : p.method === "new-key"
                                        ? "home.install"
                                        : "home.password",
                                  )}
                                </>
                              )}
                              {pref?.tag && <span className="tag">{pref.tag}</span>}
                            </small>
                          </span>
                          <ChevronRight className="narrow-only" size={16} />
                        </button>
                        <button
                          className="icon-btn favorite"
                          disabled={locked}
                          title={mark}
                          aria-label={mark + " · " + p.name}
                          aria-pressed={!!pref?.star}
                          onClick={() => update(p.id, { ...pref, star: !pref?.star })}
                        >
                          <Star size={17} fill={pref?.star ? "currentColor" : "none"} />
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>
            <section className="profile-pane" key={(current?.id ?? "empty") + revision}>
              {notice && notice !== "home.removed" && (
                <p role="status" className="feedback">
                  {t(notice)}
                </p>
              )}
              {current ? (
                <>
                  <div className="row-between pane-top">
                    <button
                      className="link narrow-only"
                      disabled={locked}
                      onClick={() => setDetail(false)}
                    >
                      <ArrowLeft size={16} />
                      {t("common.back")}
                    </button>
                    <span className="crumb">
                      {t(page === "starred" ? "nav.starred" : "servers.title")} <ChevronRight size={14} /> {current.alias}
                    </span>
                    <TagEditor
                      disabled={locked}
                      tag={prefs[current.id]?.tag ?? ""}
                      onSave={(tag) => update(current.id, { ...prefs[current.id], tag })}
                    />
                  </div>
                  <ServerCard
                    profile={current}
                    receiptNavigationKey={`${page}:${detail}`}
                    refreshing={loading}
                    canEmbed={sessions.restored && !sessions.full && (catalog?.platform === "macos" || !!current.identity_path)}
                    onEmbed={() => {
                      sessions.open(current);
                      navigate("sessions");
                    }}
                    terminalName={chosen && chosen.id !== "system" ? terminalLabel(chosen) : undefined}
                    onLock={(value) => {
                      if (value) setDetail(true);
                      setLocked(value);
                    }}
                    onChanged={(p) => {
                      setNotice("");
                      if (p.last_checked_ms) setPending(false);
                      setSelected(p.id);
                      setProfiles((prev) => prev.map((row) => (row.id === p.id ? p : row)));
                    }}
                    onRemoved={() => {
                      update(current.id);
                      setProfiles((old) => old.filter((row) => row.id !== current.id));
                      setNotice("home.removed");
                      reset();
                      setPage("servers");
                    }}
                  />
                </>
              ) : (
                <div className="empty">
                  <Server />
                  {t("home.choose")}
                </div>
              )}
            </section>
          </div>
        )}
      </main>
      {modal === "settings" && (
        <SettingsDialog onClose={() => setModal(null)} onCatalog={setCatalog} />
      )}
      {modal === "connect" && (
        <Modal titleId="connect-title">
          <ConnectWizard
            initialIdentity={identity}
            onClose={() => setModal(null)}
            onSaved={saved}
          />
        </Modal>
      )}
      {modal === "create" && (
        <Modal titleId="keygen-title">
          <KeyCreatePanel
            onClose={() => setModal(null)}
            onCreated={(path) => {
              setModal(null);
              navigate("keys");
              setKeyPath(path);
            }}
          />
        </Modal>
      )}
    </div>
  );
}

function TagEditor({
  tag,
  onSave,
  disabled,
}: {
  tag: string;
  onSave: (v: string) => void;
  disabled: boolean;
}) {
  const [edit, setEdit] = useState(false);
  return edit ? (
    <form
      className="actions"
      onSubmit={(e) => {
        e.preventDefault();
        onSave(String(new FormData(e.currentTarget).get("tag")).trim());
        setEdit(false);
      }}
    >
      <input
        autoFocus
        className="tag-input"
        disabled={disabled}
        defaultValue={tag}
        maxLength={24}
        aria-label={t("home.tag")}
        name="tag"
        placeholder={t("home.tagHint")}
        onKeyDown={(e) => {
          if (e.key === "Escape") setEdit(false);
        }}
      />
      <button className="icon-btn" disabled={disabled} aria-label={t("home.save")}>
        <Check size={18} />
      </button>
    </form>
  ) : (
    <button
      className="link"
      disabled={disabled}
      onClick={() => setEdit(true)}
      title={t("home.tagEdit")}
    >
      <Tag size={14} />
      {tag || t("home.tag")}
    </button>
  );
}
