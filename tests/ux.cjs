// Run from the repo root after npm run build, with playwright-core and Chromium available.
// Set CHROMIUM_PATH for a locally installed browser. All HTTP and Tauri calls stay mocked.
const { chromium } = require("playwright-core");
const fs = require("fs");
(async () => {
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.CHROMIUM_PATH,
  });
  try {
    const p = await browser.newPage();
    p.setDefaultTimeout(3000);
    await p.route("**/*", (r) =>
      r.request().url() === "http://localhost/"
        ? r.fulfill({
            contentType: "text/html",
            body: '<!doctype html><html lang="ru"><body><div id="root"></div></body></html>',
          })
        : r.abort(),
    );
    await p.route(/^http:\/\/localhost\/assets\/[\w-]+\.woff2$/, (r) =>
      r.fulfill({ path: "dist" + new URL(r.request().url()).pathname, contentType: "font/woff2" }),
    );
    const pageErrors = [];
    p.on("pageerror", (e) => pageErrors.push(e.message));
    const boot = async (mode = "normal", keepStorage = false) => {
      await p.goto("http://localhost/");
      await p.evaluate(({ mode, keepStorage }) => {
        if (!keepStorage) {
          localStorage.removeItem("ssh-access.workspace-page.v1");
          localStorage.removeItem("ssh-access.workspace-tabs.v1");
          localStorage.removeItem("ssh-access.sidebar-collapsed.v1");
        }
        window.delayProfiles = mode === "restoreDelayed";
        window.profilesError = mode === "restoreError";
        window.calls = [];
        window.clipboardReads = 0;
        Object.defineProperty(navigator, "clipboard", {
          value: {
            readText: async () => {
              window.clipboardReads++;
              throw Error("Unexpected renderer clipboard read");
            },
            read: async () => {
              window.clipboardReads++;
              throw Error("Unexpected renderer clipboard read");
            },
            writeText: async (text) => {
              window.copied = text;
            },
          },
        });
        const base = {
          file_name: "id_review",
          path: "/demo/id_review",
          private_present: true,
          link_status: "VerifiedPair",
          encrypted: true,
          public_part: "/demo/id_review.pub",
          fingerprint: "SHA256:fixture",
          is_private_file: true,
          mode: 384,
        };
        const mocks = (window.mocks = {
          access_request: "request",
          plan_profile_change: { plan_id: "change", diff: "diff", alias: "home" },
          key_settings: { key_directories: ["/demo"], default_directory: "/demo" },
          inventory_keys: [
            base,
            {
              ...base,
              is_private_file: false,
              file_name: "id_review.pub",
              path: "/demo/id_review.pub",
              encrypted: null,
              fingerprint: "SHA256:fixture",
            },
          ],
          agent_state: { identities: [], availability: "Empty" },
          list_profiles: [
            {
              id: "p1",
              name: "ReviewHost",
              alias: "review",
              host: "home.example",
              port: 22,
              user: "alex",
              method: "password",
              host_key_verified: false,
            },
          ],
          read_public_key: "fixture-A",
          plan_install_own_key: { diff: "+fixture-A", plan_id: "install", already_present: false },
          apply_install_own_key: { verified: false, message: "probe" },
          parse_target: { host: "home.example", port: 22, user: null },
          connection_plan: {
            alias: "home",
            name: "home",
            host: "home.example",
            port: 22,
            user: "",
            command: "ssh home.example",
          },
          observe_host_key: {
            observed: true,
            observed_fingerprints: ["ssh-ed25519 SHA256:server", "ssh-rsa SHA256:other"],
            fingerprint: "SHA256:test",
            changed: true,
          },
          host_trust: { status: "Compromised" },
          resolve_host_addresses: [],
          first_contact_steps: [],
          include_in_main_config_plan: { plan: { already_included: true } },
          ssh_command_for: "ssh vps",
          delete_profile: true,
        });
        const p1 = {
          ...mocks.list_profiles[0],
          name: "Домашний сервер",
          alias: "home",
          host: "home.example",
          method: "key",
          identity_path: "/demo/id_review",
          last_checked_ms: Date.now() - 6200000,
          host_key_verified: true,
          host_key_fingerprint: "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk",
        };
        if (mode === "longAudit") {
          p1.name = "С".repeat(64);
          p1.host = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61)].join(".");
        }
        const p2 = {
          ...p1,
          id: "p2",
          alias: "web",
          name: "Рабочий VPS",
          host: "2001:db8::1",
          port: 2222,
          method: "password",
          identity_path: null,
          last_checked_ms: null,
        };
        Object.assign(mocks, {
          list_profiles:
            mode === "empty" || mode === "winProbe"
              ? []
              : [
                  p1,
                  p2,
                  {
                    ...mocks.list_profiles[0],
                    id: "p3",
                    name: "Резервная копия",
                    host: "192.0.2.10",
                  },
                ],
          host_trust: { status: mode === "bad" ? "Compromised" : "Verified" },
          apply_profile_change: p2,
          verify_profile_login: { ...p2, last_checked_ms: Date.now() },
          plan_keygen: { preflight: { issues: [] } },
          generate_key_without_passphrase: { private_path: base.path },
          terminal_fonts: ["0xProto Nerd Font", "0xProto Nerd Font Mono", "0xProto Nerd Font Propo", "Menlo", "Courier New", "Arial"],
          terminal_catalog: {
            selected: "system",
            platform: mode === "winProbe" ? "windows" : "macos",
            apps: [
              { id: "system", name: "Terminal", selectable: true },
              { id: "iterm2", name: "iTerm2", selectable: true },
              { id: "warp", name: "Warp", selectable: false },
            ],
          },
          open_terminal_ssh: null,
          agent_add_key_in_terminal: { id: "a" },
          agent_terminal_status: "ok",
          read_clipboard_public_key: {
            public_line: "ssh-ed25519 test",
            fingerprint: "SHA256:fixture",
          },
          read_clipboard_fingerprint: "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk",
          import_public_key: { path: "/demo/key.pub" },
        });
        mocks.inventory_keys[1].key_type = "ssh-ed25519";
        mocks.inventory_keys[1].comment = "alex@laptop";
        mocks.agent_state.socket = "/tmp/example.socket";
        mocks.plan_install_own_key.fingerprint = "SHA256:fixture";
        mocks.plan_install_own_key.command_preview =
          "alex@home.example:22 · ~/.ssh/authorized_keys";
        mocks.inventory_keys[0].fingerprint = mocks.inventory_keys[1].fingerprint =
          "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk";
        window.fixtureRestrictions = {
          context_id: "a".repeat(64), keys_command_user: "root", principals_command_user: "specified",
          disable_forwarding: "yes", agent_forwarding: "yes", x11_forwarding: "no",
          tcp_forwarding: "local", streamlocal_forwarding: "remote", gateway_ports: null,
          permit_tty: "no", user_rc: "no", force_command: "internal-sftp",
        };
        mocks.audit_access = {
          profile_key_fingerprint: "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk",
          stored: true,
          checked_ms: Date.now(),
          previous_ms: null,
          added: [],
          removed: [],
          coverage_lost: false,
          comparable: false,
          report: {
            user: "alex",
            uid: 1000,
            groups: ["alex", "adm"],
            keys_state: "ok",
            keys: [
              {
                fingerprint: "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk",
                algorithm: "ssh-ed25519",
                line: 1,
                restricted: false,
              },
              {
                fingerprint: "SHA256:f81IzzpDAbfNxYsm0DqyAN4SVFkgiqF2VXprRN7upZI",
                algorithm: "ssh-rsa",
                line: 3,
                restricted: true,
                options: ["restrict", "pty", "no-pty", "from", "command", "from"],
              },
            ],
            file_mode: "0664",
            dir_mode: "0700",
            file_owner_ok: true,
            dir_owner_ok: true,
            policy: {
              password: "no",
              keyboard: "yes",
              root: "prohibit-password",
              pubkey: "yes",
              methods: "configured",
              authorized_file: "other",
              keys_command: null,
              ca: false,
            },
            sessions: [
              { tty: "pts/1", source: "192.0.2.10", time: "2026-12-20 10:00" },
            ],
            recent: null,
          },
        };
        if (mode === "matrix") {
          const first = mocks.audit_access.report.keys[0];
          const second = mocks.audit_access.report.keys[1];
          const variant = { ...first, fingerprint: first.fingerprint.replace("/CUr", "/cUr"), line: 4 };
          const p3 = mocks.list_profiles[2];
          const p4 = { ...p1, id: "p4", alias: "home-alt", name: "Домашний (второй профиль)" };
          const p5 = { ...p1, id: "p5", alias: "stage", name: "Тестовый сервер", host: "192.0.2.22" };
          const p6 = { ...p1, id: "p6", alias: "lab", name: "Лаборатория", host: "192.0.2.23" };
          const p7 = { ...p1, id: "p7", alias: "archive", name: "Архив", host: "192.0.2.24", method: "password", identity_path: null };
          mocks.list_profiles = [p1, { ...p2, method: "key", identity_path: p1.identity_path }, p3, p4, p5, p6, p7];
          const { stored, checked_ms, coverage_lost, comparable, added, removed, report } = mocks.audit_access;
          const { sessions, recent, groups, ...summary } = report;
          const makeSnapshot = (keys_state, keys, extra = {}) => ({
            stored, checked_ms, coverage_lost, comparable, added, removed,
            report: { ...summary, keys_state, keys }, ...extra,
          });
          const snapshots = [
            makeSnapshot("ok", [first, { ...first, restricted: true, line: 2, options: ["cert-authority", "principals"] }, second], {
              login_summary: { who: { count: 2, quality: "partial" }, last: { count: 10, quality: "limited" } },
              comparable: true, added: [second.fingerprint], option_changes: [
                { fingerprint: first.fingerprint, before: [[]], after: [[], ["cert-authority", "principals"]] },
              ],
            }),
            makeSnapshot("partial", [first, variant], { stored: false, coverage_lost: true, option_changes: null,
              login_summary: { who: { count: 0, quality: "read" }, last: { count: 0, quality: "read" } } }),
            null,
            makeSnapshot("missing", [], { comparable: true, removed: [second.fingerprint], option_changes: [],
              login_summary: { who: { count: 1, quality: "legacy" }, last: { count: null, quality: "unavailable" } } }),
            makeSnapshot("unavailable", [], { coverage_lost: true }),
            null, null,
          ];
          const policyDetails = {
            source: "sshd_t", use_pam: "yes", empty_passwords: "no", strict_modes: "yes",
            principals_file: false, principals_command: false, revoked_keys: false,
            standard_keys: true, chains: null,
            restrictions: { ...window.fixtureRestrictions, keys_command_user: null, principals_command_user: null, gateway_ports: "no" },
          };
          const passwordPolicy = {
            password: "yes", keyboard: "no", root: "prohibit-password", pubkey: "yes",
            methods: "any", authorized_file: "standard", keys_command: false, ca: false,
            details: policyDetails,
          };
          Object.assign(snapshots[0].report, {
            home_mode: "0775", home_owner_ok: true, file_mode: "0600", policy: passwordPolicy,
          });
          snapshots[0].comparison = {
            policy_scope: "context", policy_status: "compared", changes: [
              { field: "home_mode", before: "0755", after: "0775", previous_ms: checked_ms - 7200000 },
              { field: "password", before: "no", after: "yes", previous_ms: checked_ms - 3600000 },
            ],
          };
          Object.assign(snapshots[1].report, {
            home_mode: "0755", home_owner_ok: true, file_mode: "0600",
            policy: { ...passwordPolicy, authorized_file: "other", details: {
              ...policyDetails, source: "sshd_global", strict_modes: null,
              restrictions: { ...policyDetails.restrictions, context_id: null },
            } },
          });
          snapshots[1].comparison = {
            policy_scope: "global", policy_status: "compared", changes: [
              { field: "strict_modes", before: "yes", after: null, previous_ms: checked_ms - 10800000 },
            ],
          };
          Object.assign(snapshots[3].report, { file_mode: null, file_owner_ok: null });
          Object.assign(snapshots[4].report, {
            uid: 0, home_mode: null, home_owner_ok: null, file_mode: null, file_owner_ok: null,
            dir_mode: null, dir_owner_ok: null, policy: null,
          });
          snapshots[4].comparison = { policy_scope: "unavailable", policy_status: "unavailable", policy_lost: false, changes: [] };
          mocks.access_matrix = {
            storage: "protected", revision: "matrix-v1",
            rows: mocks.list_profiles.map(({ id, host, user, port, alias, name }, index) => ({
              id, host, user, port, alias, name,
              state: index === 2 ? "untrusted" : index === 5 ? "unchecked" : index === 6 ? "unsupported" : "available",
              snapshot: snapshots[index],
            })),
          };
          mocks.inventory_keys.push({
            ...mocks.inventory_keys[1], fingerprint: variant.fingerprint,
            link_status: "InvalidPair", path: "/demo/invalid.pub", comment: "secret-test-comment",
          });
          mocks.agent_state = { availability: "Available", identities: [{ fingerprint: first.fingerprint, comment: "secret-agent-comment" }], socket: "/demo/agent.sock" };
        }
        let cachedAudit = null;
        let nextAudit = 0;
        const preparedAudits = new Map();
        let runningAudit = null;
        const pinChanged = { code: "HostKeyChanged", message: "Ключ хоста не подтверждён, изменился или отозван. Сверьте его независимо." };
        let nextSession = 0;
        const readers = new Map();
        window.outputSession = (id, text) => readers.get(id)({ data: btoa(String.fromCharCode(...new TextEncoder().encode(text))), exit: null });
        window.finishSession = (id, exit) => readers.get(id)({ data: "", exit });
        const lockedAtLaunch = ["locked","autoTouch","passwordOnly"].includes(mode);
        let protection = {enabled:lockedAtLaunch, locked:lockedAtLaunch, manual:false, minutes:5, blur:false,
          mac:!["winLock","winProbe"].includes(mode), touch:lockedAtLaunch && mode !== "passwordOnly", revision:0};
        window.touchPrompts = 0;
        window.allowTouch = mode === "autoTouch";
        window.lockTest = (manual = false) => {
          protection = {...protection, locked:true, manual, revision:protection.revision+1};
          window.lockListener?.({payload:protection});
        };
        window.__TAURI_EVENT_PLUGIN_INTERNALS__ = {unregisterListener: () => {}};
        window.__TAURI_INTERNALS__ = {
          transformCallback: handler => { window.lockListener = handler; return 1; },
          invoke: async (cmd, args) => {
            if (cmd === "plugin:event|listen") return 1;
            if (cmd === "plugin:event|unlisten") return;
            if (cmd === "app_lock_status") {
              if (mode === "brokenLock") throw Error("Нет доступа к настройкам");
              return {...protection};
            }
            if (cmd === "app_activity") return;
            if (cmd === "touch_available") return mode !== "noTouch";
            if (cmd === "lock_app") {window.lockTest(true); return {...protection};}
            if (cmd === "app_unlock") {
              if (args.password === null) {
                window.touchPrompts++;
                const revision = protection.revision;
                if (window.holdTouch) await new Promise(resolve => {window.finishTouch = resolve;});
                if (revision !== protection.revision) throw Error("Состояние блокировки изменилось");
              }
              if (args.password === null ? !window.allowTouch : args.password !== "local sample phrase")
                throw Error(args.password === null ? "Touch ID отменён" : "Неверный пароль приложения.");
              protection = {...protection,locked:false,manual:false,revision:protection.revision+1};
              return {...protection};
            }
            if (protection.locked) throw {code:"AppLocked"};
            if (cmd === "save_app_lock") {
              if (protection.enabled && args.current !== "local sample phrase") throw Error("Неверный пароль приложения.");
              protection = {...protection,...args.options,revision:protection.revision+1};
              window.savedLockOptions = args.options;
              return {...protection};
            }
            calls.push([cmd, args]);
            if (cmd === "observe_host_key" && window.probeError) throw window.probeError;
            if (cmd === "plan_profile_change" && window.planChangeError) throw window.planChangeError;
            if (cmd === "apply_profile_change" && window.applyChangeError) throw window.applyChangeError;
            if (cmd === "session_secret_saved") return mode === "savedLogin" && !window.forgotLogin;
            if (cmd === "forget_session_secret") { window.forgotLogin = true; return; }
            if (cmd === "read_clipboard_fingerprint") {
              const error = { code: "InvalidInput", message: "secret clipboard IPC detail" };
              if (window.delayClipboardFingerprint) return new Promise((resolve, reject) => {
                window.finishClipboardFingerprint = fail => {
                  if (fail) reject(error);
                  else resolve(mocks.read_clipboard_fingerprint);
                };
              });
              if (window.clipboardFingerprintError) throw error;
              return mocks.read_clipboard_fingerprint;
            }
            if (cmd === "key_settings" && window.delayKeySettings) return new Promise(resolve => {
              window.finishKeySettings = () => resolve(mocks.key_settings);
            });
            if (cmd === "terminal_font_face" && args.family === "Fixture Mono") {
              return fetch(window.fixtureFont).then((response) => response.arrayBuffer());
            }
            if (cmd === "terminal_fonts") return mocks.terminal_fonts.map(name => ({
              name, monospace: !name.endsWith("Propo") && name !== "Arial",
            }));
            if (cmd === "list_profiles") {
              if (window.delayProfiles) return new Promise(resolve => { window.finishProfiles = () => resolve(mocks.list_profiles); });
              if (window.profilesError) throw Error("Список профилей недоступен");
              return mocks.list_profiles;
            }
            if (cmd === "open_access_report") {
              const selected = structuredClone(window.reportArchive[args.checked]);
              const old = window.reportArchive[args.before];
              if (!selected) throw Error("Нет снимка");
              if (old) {
                selected.previous_ms = old.checked_ms;
                selected.comparable = true;
                selected.comparison = { policy_status: "unavailable", policy_scope: "unavailable", policy_lost: true,
                  changes: [{ field: "file_mode", before: "0644", after: "0600", previous_ms: old.checked_ms }] };
              }
              return {selected, previous: old ? { report: old.report, checked_ms: old.checked_ms, scan_key: old.profile_key_fingerprint } : null};
            }
            if (cmd === "preview_access_report") return {
              text: args.format + " · " + (args.full ? "home.example" : "host-1"), revision: args.format + "-" + args.full
            };
            if (cmd === "export_access_report") return "/fixture/exports/audit-1.json";
            if (cmd === "last_access_audit") {
              if (mode === "cachePinChanged") throw pinChanged;
              if (window.delayAuditCache) return new Promise(resolve => { window.finishAuditCache = resolve; });
              return args.shown.id === "p1" ? cachedAudit : null;
            }
            if (cmd === "access_matrix") {
              if (!mocks.access_matrix) {
                return { storage: "empty", revision: "empty", rows: [] };
              }
              if (window.matrixError) throw Error("mock matrix unavailable");
              const matrix = structuredClone(mocks.access_matrix);
              if (matrix.storage === "unavailable" || matrix.storage === "conflict") {
                matrix.watched = [];
                for (const row of matrix.rows) {
                  if (row.snapshot?.stored) {
                    row.snapshot = null;
                    if (row.state === "available") row.state = "unchecked";
                  }
                }
              }
              return matrix;
            }
            if (cmd === "update_watched_fingerprint") {
              const matrix = mocks.access_matrix;
              if (args.revision !== matrix.revision || !["empty", "protected"].includes(matrix.storage)) throw Error("stale revision");
              const watched = matrix.watched ?? [];
              matrix.watched = args.add
                ? [...watched, {fingerprint: args.fingerprint, added_ms: Date.now()}]
                : watched.filter(item => item.fingerprint !== args.fingerprint);
              matrix.revision += "-watch";
              matrix.storage = matrix.has_snapshots || matrix.watched.length ? "protected" : "empty";
              const { revision, storage, has_snapshots } = matrix;
              return { revision, storage, has_snapshots, watched: matrix.watched };
            }
            if (cmd === "clear_access_audits") {
              if (args.revision !== mocks.access_matrix.revision) throw Error("stale revision");
              mocks.access_matrix.storage = mocks.access_matrix.watched?.length ? "protected" : "empty";
              mocks.access_matrix.has_snapshots = false;
              mocks.access_matrix.revision = "matrix-v2";
              for (const row of mocks.access_matrix.rows) {
                row.snapshot = null;
                if (row.state === "available") row.state = "unchecked";
              }
              cachedAudit = null;
              return;
            }
            if (cmd === "prepare_access_audit") {
              const ticket = "audit-" + ++nextAudit;
              preparedAudits.set(ticket, {
                manualPolicy: args.manualPolicy,
                journalHours: args.journalHours,
                checkRoot: args.checkRoot === true, checkSudo: args.checkSudo === true,
                checkAccounts: args.checkAccounts === true,
                compareAddress: args.compareAddress === true, compareAddressSudo: args.compareAddressSudo === true,
              });
              if (window.waitPrepare) return new Promise(resolve => {
                window.finishPrepare = () => resolve(ticket);
                window.preparedTicket = ticket;
              });
              return ticket;
            }
            if (cmd === "audit_access") {
              const consent = preparedAudits.get(args.ticket);
              if (!preparedAudits.delete(args.ticket)) throw {code: "InvalidInput", message: "Проверка отменена."};
              if (window.auditPinChanged) {
                mocks.host_trust.status = "Compromised";
                throw pinChanged;
              }
              if (window.auditError) throw {code: "AuthRejected", message: "Вход отклонён"};
              if (window.waitAudit) return new Promise((resolve, reject) => { runningAudit = { ticket: args.ticket, reject }; });
              cachedAudit = structuredClone(mocks.audit_access);
              if (!consent.journalHours) delete cachedAudit.report.ssh_journal;
              if (mocks.audit_access.report.ssh_journal && mocks.access_matrix) {
                const snapshot = mocks.access_matrix.rows.find(row => row.id === args.shown.id).snapshot;
                snapshot.checked_ms = cachedAudit.checked_ms;
                const journal = cachedAudit.report.ssh_journal;
                if (journal) {
                  journal.hours = consent.journalHours;
                  const summary = {hours: journal.hours, status: journal.status, accepted: 0, failed: 0, partial: 0};
                  for (const event of journal.events) summary[event.outcome]++;
                  snapshot.journal_summary = summary;
                } else delete snapshot.journal_summary;
              }
              if (!consent.checkAccounts) delete cachedAudit.report.accounts;
              if (mocks.audit_access.report.accounts && mocks.access_matrix) {
                const snapshot = mocks.access_matrix.rows.find(row => row.id === args.shown.id).snapshot;
                snapshot.checked_ms = cachedAudit.checked_ms;
                if (consent.checkAccounts) snapshot.report.accounts = structuredClone(cachedAudit.report.accounts);
                else delete snapshot.report.accounts;
              }
              if (consent.checkRoot) {
                cachedAudit.report.root_policy = structuredClone(window.rootPolicyResult ?? { source: "unavailable", permit_root_login: null });
              } else {
                delete cachedAudit.report.root_policy;
              }
              if (consent.manualPolicy) {
                cachedAudit.report.sudo_policy = "manual";
              } else if (consent.checkSudo) {
                cachedAudit.report.sudo_policy = window.sudoPolicyResult ?? (cachedAudit.report.uid === 0 ? "uid_zero" : "not_needed");
              } else {
                delete cachedAudit.report.sudo_policy;
              }
              if (!consent.compareAddress) delete cachedAudit.report.address_probe;
              else if (cachedAudit.report.sudo_policy === "ok" && !consent.compareAddressSudo) {
                cachedAudit.report.address_probe = { status: "no_context" };
              }
              if (mocks.audit_access.report.address_probe && mocks.access_matrix) {
                const snapshot = mocks.access_matrix.rows.find(row => row.id === args.shown.id).snapshot;
                snapshot.checked_ms = cachedAudit.checked_ms;
                for (const field of ["policy", "address_probe", "sudo_policy"]) {
                  if (field in cachedAudit.report) snapshot.report[field] = structuredClone(cachedAudit.report[field]);
                  else delete snapshot.report[field];
                }
              }
              return cachedAudit;
            }
            if (cmd === "cancel_access_audit") {
              preparedAudits.delete(args.ticket);
              if (runningAudit?.ticket === args.ticket) {
                runningAudit.reject({code: "InvalidInput", message: "Проверка отменена."});
                runningAudit = null;
              }
              window.waitAudit = false;
              return;
            }
            if (cmd === "save_transcript") {
              if (window.failSave) throw Error("Storage unavailable");
              window.savedText = args.text;
              return;
            }
            if (cmd === "read_transcript") return window.savedText;
            if (cmd === "delete_transcript") { window.savedText = undefined; return; }
            if (cmd === "connection_history") {
              if (window.logError) throw Error("Нет доступа к журналу");
              const started = Date.now() - 15000;
              const base = { started, ended: started + 1800, port:22, host:"home.example", alias:"home", user:"alex", error:null, exit:null };
              const entries = [
                {...base, id:"8", status:"done", kind:"audit_extended"},
                {...base, id:"7", status:"done", kind:"audit"},
                {...base, id:"6", status:"running", kind:"embedded", ended:null},
                {...base, id:"5", status:"failed", kind:"embedded", exit:255},
                {...base, id:"4", status:"handed_off", kind:"external", host:"2001:db8::1"},
                {...base, id:"3", status:"done", kind:"draft", alias:null},
                {...base, id:"2", status:"unknown", kind:"install_key", ended:null},
                {...base, id:"1", recorded:!!window.savedText, started:started-3720000, status:"stopped", kind:"embedded"},
              ];
              if (args.terminals && window.emptyLog) return {entries:[], more:false, skipped:0};
              if (args.terminals) {
                const rows = args.before
                  ? [{...base, id:"0", status:"exited", kind:"embedded", exit:0}]
                  : entries.filter(e => ["embedded", "external"].includes(e.kind));
                return {
                  entries: rows.filter(e => (args.terminals === "all" || e.kind === args.terminals)
                    && (!args.problems || ["failed","unknown"].includes(e.status)) && e.host.includes(args.query)),
                  more: !args.before && args.terminals === "all" && !args.query && !args.problems, skipped: 0,
                };
              }
              if (args.before) return {entries:[{...base,id:"0",kind:"pin",error:"HostKeyChanged",status:"failed",user:null}], more:false, skipped:1};
              return {entries:entries.filter(e=>(!args.problems || ["failed","unknown"].includes(e.status)) && e.host.includes(args.query)), more: !args.problems && !args.query, skipped:0};
            }
            if (cmd === "session_copy_text") {
              if (window.copyFails) throw Error("mock clipboard failure");
              window.copied = args.text;
              return;
            }
            if (cmd === "session_open") return "session-" + ++nextSession;
            if (cmd === "session_write" || cmd === "session_resize") return;
            if (cmd === "session_read") {
              if (!readers.has(args.id)) {
                readers.set(args.id, null);
                return { data: btoa("welcome " + args.id + " \x1b]8;;https://example.com\x07example\x1b]8;;\x07\r\n$ "), exit: null };
              }
              return new Promise((resolve) => readers.set(args.id, resolve));
            }
            if (cmd === "session_close") {
              readers.get(args.id)?.({ data: "", exit: 0 });
              return;
            }
            if (cmd === "save_terminal_settings") {
              if (
                args.id && !mocks.terminal_catalog.apps.some((item) => item.id === args.id && item.selectable)
              )
                throw Error("Терминал недоступен");
              if (args.id) mocks.terminal_catalog.selected = args.id;
              if (args.appearance) mocks.terminal_catalog.appearance = args.appearance;
              return;
            }
            if (cmd === "read_public_key" && calls.filter((c) => c[0] === cmd).length > 1)
              return "fixture-B";
            if (cmd in mocks) return mocks[cmd];
            throw Error("test mock: " + cmd);
          },
        };
      }, { mode, keepStorage });
      const dir = process.cwd() + "/dist/assets/";
      await p.addStyleTag({ path: dir + fs.readdirSync(dir).find((x) => x.endsWith(".css")) });
      await p.addScriptTag({ path: dir + fs.readdirSync(dir).find((x) => x.endsWith(".js")) });
    };
    const assert = require("node:assert/strict");
    const button = (name) => p.getByRole("button", { name });
    await p.setViewportSize({ width: 1200, height: 800 });
    const click = async (name) => button(name).click();
    const exact = (name) => p.getByRole("button", { name, exact: true });
    const fill = async (label, text) => p.getByLabel(label, { exact: true }).fill(text);
    const last = async (cmd) =>
      await p.evaluate((cmd) => calls.filter((v) => v[0] === cmd).at(-1)?.[1], cmd);
    const input = p.getByPlaceholder("SHA256:…");
    const escape = () => p.keyboard.press("Escape");
    const openSessionTab = async (name = /Домашний сервер/) => {
      await exact("Новая вкладка").click();
      await p.getByRole("option", {name}).click();
    };
    const noOverflow = async () =>
      assert.deepEqual(
        await p.evaluate(() =>
          Array.from(
            document.querySelectorAll(
              "dialog[open],.workspace-main,.terminal-history,.sessions,.server-list,.profile-pane,.keys-page,.matrix-page,.matrix-auth-summary,.auth-summary,.line-policy[open],.line-policy[open] .line-policy-setting",
            ),
          )
            .filter((e) => e.scrollWidth > e.clientWidth + 1)
            .map((e) => e.className),
        ),
        [],
      );
    await boot("winProbe");
    await click("Подключиться к серверу");
    await fill("Адрес или user@host", "home.example");
    await fill("Имя пользователя", "alex");
    await p.keyboard.press("Enter");
    await click("Далее");
    await p.evaluate(() => {
      window.probeError = { code:"Io", message:"Сервер отклонил соединение. Проверьте номер порта и состояние службы SSH." };
    });
    await click("Проверить ключ сервера");
    await p.getByRole("alert").filter({hasText:"Сервер отклонил соединение"}).waitFor();
    assert(await button("Показать изменения").isDisabled());
    const hostPin = "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk";
    await p.evaluate(fp => {
      window.probeError = null;
      mocks.observe_host_key.changed = false;
      mocks.observe_host_key.scan_complete = false;
      mocks.observe_host_key.observed_fingerprints = ["ssh-ed25519 " + fp];
      mocks.host_trust.status = "Unverified";
    }, hostPin);
    await click("Проверить ключ сервера");
    await p.getByText(/Сервер ответил не на все запросы ключей/).waitFor();
    assert(await button("Показать изменения").isDisabled());
    await input.fill("256 " + hostPin + " host (ED25519)");
    await p.evaluate(() => {
      window.planChangeError = { code:"Io", message:"Сервер не ответил вовремя. Проверьте адрес, порт и подключение к сети." };
    });
    await click("Показать изменения");
    await p.getByRole("alert").filter({hasText:"Сервер не ответил вовремя"}).waitFor();
    assert.equal(await input.inputValue(), hostPin);
    await p.evaluate(() => { window.planChangeError = null; });
    await click("Показать изменения");
    assert.equal((await last("plan_profile_change")).fingerprint, hostPin);
    assert.equal((await last("plan_profile_change")).hostKeyType, "ssh-ed25519");
    await p.evaluate(() => {
      window.applyChangeError = {
        code:"HostKeyChanged",
        message:"Ключ хоста не подтверждён, изменился или отозван. Сверьте его независимо.",
      };
    });
    await click("Сохранить профиль");
    await p.getByRole("alert").filter({hasText:"Ключ хоста не подтверждён"}).waitFor();
    assert(await button("Показать изменения").isDisabled());
    assert.equal(await input.count(), 0);
    await p.evaluate(() => { window.applyChangeError = null; });
    await click("Проверить ключ сервера");
    await input.fill("ssh-ed25519 " + hostPin);
    await click("Показать изменения");
    await click("Сохранить профиль");
    assert.deepEqual(await last("apply_profile_change"), { planId:"change" });
    // The card verifies the same canonical fingerprint without signing in.
    await button("Сверить и показать план").waitFor();
    await input.fill("SHA256:short");
    assert(await button("Сверить и показать план").isDisabled());
    await input.fill("256 " + hostPin + " host (ED25519)");
    await click("Сверить и показать план");
    assert.deepEqual(await last("plan_profile_change"), {
      draft: null, alias: "web", fingerprint: hostPin, verifyIdentity: undefined, source: undefined,
      hostKeyType: undefined,
    });
    await p.evaluate(fp => {
      mocks.host_trust.status = "Verified";
      mocks.apply_profile_change = { ...mocks.apply_profile_change, host_key_verified: true, host_key_fingerprint: fp };
    }, hostPin);
    await click("Сохранить отпечаток");
    await p.getByText("Ключ сервера сверен").first().waitFor();
    assert.equal(await last("open_terminal_ssh"), undefined);
    assert.equal(await last("verify_profile_login"), undefined);
    console.log("PASS Windows partial scan, retries, stale fingerprint and saving from the wizard and server card");
    for (const encrypted of [true, false]) {
      await boot("winProbe");
      await p.evaluate(({encrypted, hostPin}) => {
        mocks.inventory_keys[0].encrypted = encrypted;
        mocks.inventory_keys[0].fingerprint = "SHA256:fixture";
        mocks.observe_host_key.changed = false;
        mocks.observe_host_key.observed_fingerprints = ["ssh-ed25519 " + hostPin];
      }, { encrypted, hostPin });
      await click("Подключиться к серверу");
      await fill("Адрес или user@host", "home.example");
      await fill("Имя пользователя", "alex");
      await p.keyboard.press("Enter");
      await p.getByRole("radio", { name: /У меня уже есть ключ/ }).check();
      await p.getByLabel("Ключ на этом устройстве").selectOption("/demo/id_review");
      await click("Проверить ключ сервера");
      await input.waitFor();
      const loginCheck = p.getByRole("checkbox", { name: /Проверить вход выбранным ключом/ });
      if (!encrypted) {
        assert(await loginCheck.isChecked());
        await loginCheck.uncheck();
      }
      const next = exact("Показать изменения");
      assert(await next.isDisabled());
      await input.fill(hostPin);
      if (encrypted) await p.getByText(/Этот ключ защищён парольной фразой/).waitFor();
      await next.click();
      const unchecked = await last("plan_profile_change");
      assert.equal(unchecked.verifyIdentity, undefined);
      await p.getByText(/Профиль будет сохранён без подтверждения входа/).waitFor();
      if (encrypted) continue;
      await click("Назад");
      await loginCheck.check();
      await click("Проверить вход и показать план");
      const plan = await last("plan_profile_change");
      assert.equal(plan.fingerprint, hostPin);
      assert.equal(plan.verifyIdentity, "SHA256:fixture");
      await p.getByText(/Вход подтверждён выбранным ключом/).waitFor();
    }
    console.log("PASS Windows distinguishes host verification, a protected key and a tested sign-in");
    await boot("empty");
    await click("Подключиться к серверу");
    await fill("Адрес или user@host", "home.example");
    await fill("Имя пользователя", "alex");
    await p.keyboard.press("Enter");
    await click("Далее");
    await click("Проверить ключ сервера");
    await p.getByText(/Ключ сервера изменился/).waitFor();
    assert(await button("Показать изменения").isDisabled());
    await p.evaluate(() => (mocks.observe_host_key.changed = false));
    await click("Проверить заново");
    await input.fill("SHA256:wrong");
    assert(await button("Показать изменения").isDisabled());
    await input.fill("SHA256:other");
    await click("Показать изменения");
    assert.equal((await last("plan_profile_change")).draft.name, "home.example");
    await click("Сохранить профиль");
    assert.deepEqual(await last("apply_profile_change"), { planId: "change" });
    await click("Проверить вход");
    await p.getByText(/Вы вошли как alex/).waitFor();
    assert.deepEqual(await last("verify_profile_login"), { alias: "web" });
    console.log("PASS create, host mismatch, fingerprint selection, password verification");
    await click("Установить свой ключ");
    await click("Подготовить план");
    await exact("Установить").click();
    await p.getByText("probe").waitFor();
    assert.deepEqual(await last("apply_install_own_key"), { planId: "install" });
    assert.equal(await button(/Использовать проверенный/).count(), 0);
    await escape();
    await click("Удалить профиль");
    await click("Отмена");
    assert.equal(
      await p.evaluate(() => calls.filter((v) => v[0] === "apply_profile_change").length),
      1,
    );
    console.log("PASS single-use IPC, unverified login, cancel delete");
    await boot();
    await click(/В избранное · Домашний/);
    await click("Метка");
    await fill("Метка", "Личное");
    await p.keyboard.press("Enter");
    await boot();
    await exact("Избранное").click();
    assert.equal(await p.locator(".pick").count(), 1);
    await exact("Серверы").click();
    await p.keyboard.press("Control+k");
    await p.keyboard.type("home.example");
    assert.equal(await p.locator(".pick").count(), 1);
    await p.getByRole("searchbox").fill("личное");
    assert.equal(await p.locator(".pick").count(), 1);
    await p.getByRole("searchbox").fill("zzzzz");
    await click("Сбросить фильтры");
    await click("Без проверки входа");
    assert.equal(await p.locator(".pick").count(), 2);
    console.log("PASS favorite, tag, persistence, search and filter");
    await exact("Мои ключи").click();
    await p.locator(".key-entry").waitFor();
    assert.equal(await p.locator(".key-entry").count(), 1);
    await click("Скопировать .pub");
    assert.equal(await p.evaluate(() => window.copied), "fixture-A");
    await click("Импортировать .pub");
    assert(await p.locator("textarea").evaluate((n) => n.readOnly));
    await click("Вставить из буфера");
    await fill("Имя файла без .pub", "external");
    await exact("Импортировать").click();
    await p.getByText(/Ключ импортирован/).waitFor();
    await click("Создать ключ");
    await p.getByText("Без парольной фразы", { exact: true }).click();
    const create = p.getByRole("dialog").getByRole("button", { name: "Создать ключ" });
    assert(await create.isDisabled());
    await p.getByRole("checkbox").check();
    await create.click();
    await p.getByText(/Ключ сохранён/).waitFor();
    console.log(
      "PASS combined files, copy, import, explicit acknowledgement, refresh after create",
    );
    await click("Подключиться с ключом");
    await fill("Адрес или user@host", "home.example");
    await fill("Имя пользователя", "alex");
    await exact("Далее").click();
    await p.getByRole("dialog").locator("select").waitFor();
    assert.equal(await p.getByRole("dialog").locator("select").inputValue(), "/demo/id_review");
    await escape();
    console.log("PASS direct key selection");
    await exact("SSH-агент").click();
    await p.locator("select").selectOption("300");
    await click("Загрузить");
    await p.evaluate(() => {
      mocks.agent_state = {
        availability: "Available",
        identities: [{ fingerprint: mocks.inventory_keys[0].fingerprint, known_ttl_seconds: 300 }],
      };
      mocks.agent_remove_key = true;
    });
    await exact("Серверы").click();
    await p.waitForTimeout(1400);
    await exact("SSH-агент").click();
    await button("Выгрузить").waitFor({ timeout: 5000 });
    assert.equal((await last("agent_add_key_in_terminal")).ttlSeconds, 300);
    await click("Выгрузить");
    await p.getByText(/Ключ выгружен/).waitFor();
    console.log("PASS TTL and unload");
    await click("Деморежим");
    await p.evaluate(() => (calls = []));
    await click(/^vps/);
    await exact("Мои ключи").click();
    await exact("SSH-агент").click();
    assert.deepEqual(await p.evaluate(() => calls), []);
    console.log("PASS demo isolation");
    await boot("bad");
    await p.getByText(/Доверие к серверу не/).waitFor();
    assert(await button("Открыть в терминале").isDisabled());
    assert.equal(await button("Установить свой ключ").count(), 0);
    assert(await exact("Проверить безопасность").isDisabled());
    assert.equal(await last("last_access_audit"), undefined);
    assert.equal(await last("audit_access"), undefined);
    console.log("PASS compromised");
    await boot("empty");
    await click("Подключиться к серверу");
    await fill("Адрес или user@host", "home.example");
    await click("Далее");
    await p.locator("select").selectOption({ index: 1 });
    await click("Попросить доступ");
    await click("Скопировать запрос");
    assert.equal(await p.evaluate(() => window.copied), "request");
    await click("Указать логин");
    await fill("Имя пользователя", "alex");
    await click("Далее");
    await p.getByText("Создать новый ключ", { exact: true }).click();
    await exact("Создать ключ").click();
    await escape();
    assert.equal(await p.locator("dialog[open]").count(), 1);
    console.log("PASS access request without user, preserve wizard after nested escape");
    await boot();
    await p.setViewportSize({ width: 720, height: 480 });
    await p.emulateMedia({ colorScheme: "dark" });
    await p.getByRole("searchbox").fill("2001");
    await click(/^Рабочий/);
    await noOverflow();
    await click("Установить свой ключ");
    await noOverflow();
    await escape();
    await click("Назад");
    assert.equal(await p.getByRole("searchbox").inputValue(), "2001");
    await click("Добавить сервер");
    await noOverflow();
    console.log("PASS responsive 720x480, filter preserved");
    await boot();
    await exact("Настройки").click();
    await exact("Внешний терминал").click();
    await p.getByRole("radio", { name: "iTerm2" }).check();
    await p.getByText(/iTerm2 откроет новую вкладку/).waitFor();
    assert.equal(await p.getByRole("radio").count(), 2);
    await noOverflow();
    await escape();
    assert.equal(await last("save_terminal_settings"), undefined);
    await exact("Настройки").click();
    await exact("Внешний терминал").click();
    await p.getByRole("radio", { name: "iTerm2" }).check();
    await exact("Сохранить").click();
    assert.deepEqual(await last("save_terminal_settings"), { id: "iterm2", appearance: null });
    await click(/^Домашний сервер/);
    await click("Открыть в iTerm2");
    assert.deepEqual(await last("open_terminal_ssh"), { alias: "home" });
    await exact("Настройки").click();
    await exact("Внешний терминал").click();
    await p.getByRole("radio", { name: /iTerm2/ }).waitFor();
    assert(await p.getByRole("radio", { name: /iTerm2/ }).isChecked());
    await p.evaluate(() => mocks.terminal_catalog.apps.splice(1, 1));
    await click("Обновить список");
    await p.getByText(/Выбранный терминал недоступен/).waitFor();
    assert(await exact("Сохранить").isDisabled());
    await p.getByRole("radio", { name: "Terminal" }).check();
    await exact("Сохранить").click();
    assert.deepEqual(await last("save_terminal_settings"), { id: "system", appearance: null });
    console.log("PASS terminal selection, cancel, launch, disappearance, reset");
    await p.evaluate(
      () =>
        (mocks.terminal_catalog = {
          platform: "windows",
          selected: "system",
          apps: [
            { id: "system", name: "Системная консоль", selectable: true },
            { id: "wt", name: "Windows Terminal", selectable: true },
            { id: "pwsh", name: "PowerShell 7", selectable: false },
          ],
        }),
    );
    await exact("Настройки").click();
    await exact("Внешний терминал").click();
    await p.getByText(/PowerShell 7/).waitFor();
    await p.getByRole("radio", { name: "Windows Terminal" }).check();
    await p.evaluate(() => mocks.terminal_catalog.apps.splice(1, 1));
    await exact("Сохранить").click();
    await p.getByText("Терминал недоступен", { exact: true }).waitFor();
    await escape();
    await exact("Открыть в терминале").waitFor();
    console.log("PASS Windows catalog and failed save");
    await boot("empty");
    await p.evaluate(() => {
      mocks.import_ssh_config = {
        config: { entries: [{ patterns: ["prod", "other", "*"] }], risks: [] },
      };
      mocks.import_host = {
        source: { alias: "prod", file: "/demo/.ssh/servers.conf", revision: "v1" },
        host: "home.example",
        user: "alex",
        port: "2222",
        explicit: true,
        keys: [
          {
            path: "/demo/nested/work.pem",
            public_part: "/demo/nested/work.pem.pub",
            fingerprint: "SHA256:work",
          },
          { path: "/demo/other", public_part: null, fingerprint: "SHA256:other" },
        ],
        warnings: [],
      };
      mocks.plan_profile_change = {
        plan_id: "import", alias: "prod", config_source: "/demo/.ssh/servers.conf",
        updating: false, diff: "not a managed file",
      };
      mocks.parse_target.port = 2222;
      mocks.observe_host_key.changed = false;
      mocks.observe_host_key.trusted_fingerprint = "SHA256:other";
    });
    await click("Подключиться к серверу");
    await click("Импорт из ~/.ssh/config");
    const aliases = p.getByLabel("Импортируемый профиль");
    await aliases.selectOption("prod");
    await p.getByText("Выбран ключ для входа", { exact: false }).waitFor();
    assert.equal(await p.getByLabel("Порт", { exact: true }).inputValue(), "2222");
    assert.equal(await p.getByLabel("Имя пользователя", { exact: true }).inputValue(), "alex");
    assert.equal(await last("observe_host_key"), undefined);
    await click("Далее");
    const pick = p.getByLabel("Ключ на этом устройстве");
    assert.equal(await pick.inputValue(), "/demo/nested/work.pem");
    await click("Скопировать .pub");
    assert.deepEqual(await last("read_public_key"), { path: "/demo/nested/work.pem.pub" });
    await pick.selectOption("/demo/other");
    assert.equal(await button("Скопировать .pub").count(), 0);
    await click("Проверить ключ сервера");
    await p.getByText(/Отпечаток совпал с записью/).waitFor();
    assert.equal(await input.inputValue(), "SHA256:other");
    assert.equal(await p.getByText("Вставьте SHA256 из консоли провайдера").count(), 0);
    assert.equal(await last("plan_profile_change"), undefined);
    await click("Проверить вход и показать план");
    const verified = await last("plan_profile_change");
    assert.deepEqual(verified.source, { alias: "prod", file: "/demo/.ssh/servers.conf", revision: "v1" });
    assert.equal(verified.verifyIdentity, "SHA256:other");
    assert.equal(verified.hostKeyType, "ssh-rsa");
    await p.getByText(/Запись Host уже есть/).waitFor();
    await p.getByText("/demo/.ssh/servers.conf").waitFor();
    assert.equal(await p.locator(".wizard pre").count(), 0);
    assert.equal(verified.draft.method.identity_path, "/demo/other");
    await p.getByText(/Вход подтверждён выбранным/).waitFor();
    await noOverflow();
    await click("Назад");
    await click("Назад");
    await click("Назад");
    await p.evaluate(() => {
      mocks.import_host.keys = [];
      mocks.import_host.source.alias = "other";
    });
    await aliases.selectOption("other");
    await click("Далее");
    assert.equal(await pick.inputValue(), "");
    assert(await exact("Далее").isDisabled());
    await click("Назад");
    await p.evaluate(() => {
      mocks.import_host.source.alias = "prod";
      mocks.import_host.keys = [{ path: "/demo/key", fingerprint: "SHA256:work" }];
      mocks.plan_profile_change.updating = true;
      Object.assign(mocks.apply_profile_change, {
        name: "Новое название", alias: "prod", config_source: "/demo/.ssh/servers.conf",
        host: "home.example", method: "key", identity_path: "/demo/key",
        last_checked_ms: Date.now(),
      });
    });
    await aliases.selectOption("prod");
    await p.getByText("Выбран ключ для входа", { exact: false }).waitFor();
    await fill("Название сервера", "Новое название");
    await click("Далее");
    await click("Проверить ключ сервера");
    await click("Проверить вход и показать план");
    assert.equal((await last("plan_profile_change")).source.alias, "prod");
    await p.getByText(/Обновится существующая карточка/).waitFor();
    await noOverflow();
    await click("Обновить профиль");
    await p.getByText("Настройки OpenSSH").click();
    await p.getByText(/Профиль импортирован/).waitFor();
    assert.equal(await button("Посмотреть план Include").count(), 0);
    await click("Удалить профиль");
    await p.getByText(/Из списка исчезнет только карточка/).waitFor();
    await click("Отмена");
    console.log("PASS config path, ordered keys, known host, explicit verification, reset after alias change");
    console.log("PASS local import, reimport with renamed card, no managed file or Include, local removal");
    await boot();
    await p.evaluate(() => {
      mocks.inventory_keys = [
        {
          ...mocks.inventory_keys[0],
          file_name: "work.pem",
          path: "/demo/work.pem",
          link_status: "PrivateOnly",
          public_part: null,
          fingerprint: "SHA256:fixture",
        },
      ];
    });
    await exact("Мои ключи").click();
    await click("Импортировать .pub");
    await click("Вставить из буфера");
    await p.getByText(/Найден подходящий/).waitFor();
    assert.equal(await p.getByLabel("Имя файла без .pub").inputValue(), "work.pem");
    await noOverflow();
    await escape();
    await p.evaluate(() => {
      mocks.inventory_keys[0].link_status = "InvalidPair";
      mocks.inventory_keys[0].public_part = "/demo/work.pem.pub";
      mocks.inventory_keys[0].fingerprint = null;
    });
    await exact("Обновить").click();
    await p.getByText(/Соседний .pub не совпадает/).waitFor();
    assert.equal(await button("Подключиться с ключом").count(), 0);
    console.log("PASS suggested public sibling and mismatched key");
    await boot();
    await p.evaluate(() => {
      const [privateFile, publicFile] = mocks.inventory_keys;
      const metadata = { owner_is_current_user: true, directory_mode: 0o700,
        directory_owner_is_current_user: true, hard_links: 1 };
      mocks.inventory_keys = [
        { ...privateFile, ...metadata, mode: 0o644 },
        { ...publicFile, ...metadata, mode: 0o666, hard_links: 2 },
        { ...publicFile, ...metadata, path: "/demo/ordinary.pub", file_name: "ordinary.pub",
          fingerprint: "SHA256:ordinary", mode: 0o644, link_status: "PublicOnly" },
        { ...privateFile, ...metadata, path: "/demo/unknown", file_name: "unknown",
          public_part: null, fingerprint: null, encrypted: null, mode: null, directory_mode: null,
          link_status: "PrivateOnly" },
        { ...privateFile, ...metadata, path: "/demo/mismatch", file_name: "mismatch",
          public_part: "/demo/mismatch.pub", fingerprint: "SHA256:private", mode: 0o600,
          link_status: "InvalidPair" },
        { ...publicFile, ...metadata, path: "/demo/mismatch.pub", file_name: "mismatch.pub",
          fingerprint: "SHA256:public", mode: 0o644, link_status: "InvalidPair" },
      ];
    });
    await exact("Мои ключи").click();
    await exact("Все файлы (6)").waitFor();
    assert.equal(await p.locator(".key-entry").count(), 5);
    const pair = p.locator(".key-entry").filter({has: p.getByRole("heading", {name: "id_review", exact: true})});
    const pairFiles = pair.locator(".protection-file");
    assert.equal(await pairFiles.count(), 2);
    await pairFiles.nth(0).getByText(/разрешают чтение/).waitFor();
    await pairFiles.nth(1).getByText(/несколько жёстких ссылок/).waitFor();
    assert.equal(await pairFiles.nth(1).getByText(/разрешают чтение/).count(), 0);
    const ordinary = p.locator(".key-entry").filter({has: p.getByRole("heading", {name: "ordinary.pub"})});
    await ordinary.getByText("По доступным сведениям замечаний нет.").waitFor();
    assert(await pair.getByRole("button", {name:"Подключиться с ключом"}).isDisabled());
    await exact("Риск чтения (1)").click();
    await p.getByRole("searchbox").fill("alex@laptop");
    assert.equal(await p.locator(".key-entry").count(), 1);
    await p.getByRole("searchbox").fill("");
    await exact("Риск записи (1)").click();
    assert.equal(await p.locator(".key-entry").count(), 1);
    await exact("Неполные сведения (1)").click();
    await p.getByText("Шифрование неизвестно").waitFor();
    assert.equal(await p.locator(".key-entry").count(), 1);
    await exact("Требуют внимания (2)").click();
    await p.evaluate(() => {
      navigator.clipboard.writeText = async () => { throw Error("Нет доступа к буферу"); };
    });
    await pair.getByRole("button", {name: "Скопировать .pub"}).click();
    await p.getByRole("alert").getByText(/Нет доступа к буферу/).waitFor();
    await exact("Риск чтения (1)").waitFor();
    await exact("Обновить").click();
    await exact("Требуют внимания (2)").waitFor();
    await p.setViewportSize({ width: 1200, height: 900 });
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/protection.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await noOverflow();
    if (process.env.UX_SCREEN) {
      await pair.locator(".protection-details").evaluate(node => node.scrollIntoView({block: "start"}));
      await p.screenshot({path: process.env.UX_SCREEN + "/protection-compact.png", animations: "disabled"});
    }
    await exact("Риск чтения (1)").click();
    await p.getByRole("searchbox").fill("id_review");
    await click("Импортировать .pub");
    await click("Вставить из буфера");
    await fill("Имя файла без .pub", "key");
    await p.evaluate(() => {
      const publicFile = mocks.inventory_keys.find(entry => entry.file_name === "ordinary.pub");
      mocks.inventory_keys.push({ ...publicFile, path: "/demo/key.pub", file_name: "key.pub", fingerprint: "SHA256:imported" });
    });
    await exact("Импортировать").click();
    await p.getByText(/Ключ импортирован/).waitFor();
    await p.getByRole("heading", {name: "key.pub", exact: true}).waitFor();
    assert.equal(await exact("Все файлы (7)").getAttribute("aria-pressed"), "true");
    assert.equal(await p.getByRole("searchbox").inputValue(), "");

    await p.locator(".folders summary").click();
    await p.locator(".folders").getByText("/demo", {exact: true}).waitFor();
    await p.evaluate(() => { delete mocks.key_settings; });
    await exact("Обновить").click();
    await p.getByRole("alert").waitFor();
    assert.equal(await p.locator(".folders").getByText("/demo", {exact: true}).count(), 0);
    assert(await exact("Импортировать .pub").isDisabled());
    assert.equal(await p.locator(".key-entry").count(), 0);
    await p.evaluate(() => {
      mocks.key_settings = { key_directories: ["/demo"], default_directory: "/demo" };
    });
    await exact("Обновить").click();
    await exact("Все файлы (7)").waitFor();

    await p.evaluate(() => { delete mocks.inventory_keys; });
    await exact("Обновить").click();
    await p.getByRole("alert").waitFor();
    assert.equal(await p.locator(".key-entry").count(), 0);
    assert.equal(await exact("Требуют внимания (2)").count(), 0);
    await p.evaluate(() => { window.delayKeySettings = true; });
    await exact("Обновить").click();
    await p.waitForFunction(() => !!window.finishKeySettings);
    await exact("Импортировать .pub").and(p.locator("button:disabled")).waitFor();
    assert(await exact("Импортировать .pub").isDisabled());
    await exact("Серверы").click();
    await p.locator(".keys-page").waitFor({state: "detached"});
    const callsAfterLeaving = await p.evaluate(async () => {
      const before = calls.length;
      window.finishKeySettings();
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      return calls.slice(before).map(([cmd]) => cmd);
    });
    assert(!callsAfterLeaving.includes("inventory_keys"));
    assert(!callsAfterLeaving.includes("agent_state"));
    console.log("PASS local key protection, pair details, filters, import reset, unknown and refresh failure");
    await p.setViewportSize({ width: 1200, height: 800 });
    await p.emulateMedia({ colorScheme: "light" });
    await boot();
    const auditPanel = p.locator(".audit-panel");
    const openAudit = exact("Проверить безопасность");
    const againAudit = exact("Повторить проверку безопасности");
    const report = p.locator(".audit-report");
    const startAudit = exact("Подключиться и проверить");
    const runDetailedAudit = async () => {
      await startAudit.click();
      await report.getByText("Отчёт проверки", {exact: true}).waitFor();
      await exact("Развернуть отчёт").click();
    };
    const auditCalls = () =>
      p.evaluate(() => calls.filter(([cmd]) => cmd === "audit_access").length);
    await openAudit.click();
    await p.getByText(/Подключение может оставить записи/).waitFor();
    const scopeDetails = p.locator(".audit-confirm-scope summary");
    assert(!(await p.locator(".audit-scope").isVisible()));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/audit-start.png"});
    await scopeDetails.click();
    await p.getByText(/Защищённый отчёт сохраняется локально.*IP-адреса.*время сеансов.*Очистить снимки/).waitFor();
    await p.getByText(/включая методы входа, источники авторизации, принудительную команду, терминал и переадресации/).waitFor();
    await p.getByText(/правилах AllowUsers, DenyUsers, AllowGroups и DenyGroups/).waitFor();
    assert.equal(await auditCalls(), 0);
    await noOverflow();
    await escape();
    assert.equal(await auditCalls(), 0);
    await openAudit.click();
    await exact("Отмена").click();
    assert.equal(await auditCalls(), 0);
    assert.equal(await last("prepare_access_audit"), undefined);

    const refreshProfiles = exact("Обновить список");
    const retryProfiles = exact("Повторить");
    await p.evaluate(() => { window.delayProfiles = true; });
    await refreshProfiles.click();
    await p.waitForFunction(() => !!window.finishProfiles);
    assert(await openAudit.isDisabled());
    await p.evaluate(() => {
      window.delayProfiles = false;
      window.finishProfiles();
      window.profilesError = true;
    });
    await refreshProfiles.click();
    await p.getByText(/Список профилей недоступен/).waitFor();
    await p.evaluate(() => { window.waitPrepare = true; });
    await openAudit.click();
    await p.getByRole("checkbox", { name: /Проверить правила для root/ }).check();
    await p.getByRole("checkbox", { name: "Разрешить один запрос sudo" }).check();
    await startAudit.click();
    await p.waitForFunction(() => !!window.finishPrepare);
    assert(await retryProfiles.isDisabled());
    // The automatically selected desktop card must stay reachable after narrowing the window.
    await p.setViewportSize({ width: 720, height: 480 });
    assert(await p.locator(".profile-pane").isVisible());
    await exact("Остановить проверку").click();
    await p.getByText("Останавливаю проверку…", {exact:true}).waitFor();
    assert.equal(await auditCalls(), 0);
    assert.equal(await last("cancel_access_audit"), undefined);
    await p.evaluate(() => { window.waitPrepare = false; window.finishPrepare(); });
    await p.getByText("Проверка отменена.", { exact:true }).waitFor();
    assert.equal(await auditCalls(), 0);
    assert.equal((await last("cancel_access_audit")).ticket, await p.evaluate(() => window.preparedTicket));
    assert.deepEqual((await last("cancel_access_audit")).shown, (await last("prepare_access_audit")).shown);
    assert.equal((await last("prepare_access_audit")).checkRoot, true);
    assert.equal((await last("prepare_access_audit")).checkSudo, true);
    assert(!Object.hasOwn(await last("cancel_access_audit"), "checkRoot"));
    assert(!Object.hasOwn(await last("cancel_access_audit"), "checkSudo"));
    await p.setViewportSize({ width: 1200, height: 800 });
    await p.evaluate(() => { window.profilesError = false; });
    await retryProfiles.click();
    console.log("PASS narrow card during preparation, early cancellation ticket, blocked retry and slow refresh");

    await p.evaluate(() => {
      window.waitAudit = true;
    });
    await openAudit.click();
    assert(!(await p.getByRole("checkbox", {name: /Проверить правила для root/}).isChecked()));
    await startAudit.click();
    await p.getByText(/Проверяю доступ по SSH/).waitFor();
    assert.deepEqual(
      (await last("audit_access")).shown,
      await p.evaluate(() => mocks.list_profiles[0]),
    );
    assert.equal(await auditCalls(), 1);
    assert(await exact("Серверы").isDisabled());
    await exact("Остановить проверку").click();
    await p.getByText("Проверка отменена.", { exact: true }).waitFor();
    assert.deepEqual(
      await last("cancel_access_audit"),
      await last("audit_access"),
    );
    await openAudit.click();
    await startAudit.click();
    await report.getByText("Отчёт проверки", { exact: true }).waitFor();
    assert.equal(await auditCalls(), 2);
    const brief = report.locator(".review-summary");
    await brief.waitFor();
    assert.equal(await report.locator(".review-content:visible").count(), 0);
    for (const kind of ["ok", "attention", "gap"]) {
      await brief.locator('[data-verdict="' + kind + '"] h3').waitFor();
    }
    await brief.locator('[data-verdict="ok"]').getByText(/Ключ профиля найден/).waitFor();
    await brief.locator('[data-verdict="gap"]').getByText("Правила SSH для этого пользователя").waitFor();
    await report.evaluate(e => e.scrollIntoView({block: "start"}));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/audit-brief.png"});
    await brief.getByText("Небезопасные права · ~/.ssh/authorized_keys", {exact: true}).waitFor();
    await brief.locator('[data-verdict="attention"] .review-action').first().focus();
    await p.keyboard.press("Enter");
    await report.locator('#review-keys .server-risk').waitFor();
    assert.equal(await report.locator(".profile-key-badge").count(), 1);
    assert(!(await report.locator(".key-access").isVisible()));
    assert.equal(await report.locator(".review-content:visible").count(), 1);
    await report.locator('.review-topic > button[aria-controls="review-keys"]:focus').waitFor();
    await p.keyboard.press("Enter");
    assert.equal(await report.locator(".review-content:visible").count(), 0);
    assert.equal(await auditCalls(), 2);
    await exact("Развернуть отчёт").click();
    await report.getByText(/Обнаружен риск подмены/).waitFor();
    const profileRisk = report.locator(".server-risk");
    assert.equal(await profileRisk.count(), 1);
    assert.equal(await profileRisk.getAttribute("data-tamper"), "true");
    assert.equal(await profileRisk.getAttribute("data-incomplete"), "true");
    await profileRisk.getByText("Часть сведений недоступна.", { exact: true }).waitFor();
    await profileRisk.locator(".audit-path").first().getByText(/владелец неизвестен/).waitFor();
    const authorizedPath = profileRisk.locator(".audit-path").last();
    await authorizedPath.getByText("0664", { exact: true }).waitFor();
    await authorizedPath.getByText("Запись разрешена группе", { exact: true }).waitFor();
    assert.equal(await profileRisk.getByText("Запись разрешена прочим", { exact: true }).count(), 0);
    await profileRisk.getByText(/утечка и использование ключей не проверялись/).waitFor();
    await profileRisk.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/server-risk.png", animations: "disabled"});
    const reportAuthSummary = report.locator(".auth-summary");
    assert.equal(await report.getByText("Политика входа неизвестна", { exact: true }).count(), 0);
    await reportAuthSummary.getByText("Требования к шагам неизвестны", { exact: true }).waitFor();
    await reportAuthSummary.getByText(/Старый снимок без подтверждённого контекста/).waitFor();
    assert.equal(await report.getByText(/Пароль через PAM не исключён|Пароль может быть единственным методом/).count(), 0);
    assert.equal(await reportAuthSummary.locator(".auth-summary-flags span").count(), 0);
    await report.getByText("Права на пути к ключам известны частично", { exact: true }).waitFor();
    await report.locator(".audit-policy-evidence summary").click();
    const legacyEvidence = report.locator(".audit-evidence-body");
    assert.equal(await legacyEvidence.getByText(/в контексте этого подключения/).count(), 0);
    assert.equal(await legacyEvidence.getByText(/PermitRootLogin получен в контексте текущей учётной записи/).count(), 0);
    await report.getByText("Область сравнения политики неизвестна", { exact: true }).waitFor();
    await report.getByText(/Параметры переадресаций, терминала и запуска команд неизвестны/).waitFor();
    assert.equal(await report.getByText("AuthorizedKeysCommandUser", { exact: true }).locator("xpath=following-sibling::dd[1]").innerText(), "Неизвестно");
    await report
      .getByText(/prohibit-password \(ключевой вход может быть разрешён\)/)
      .waitFor();
    assert.equal(
      await report.getByText("192.0.2.10", { exact: true }).count(),
      1,
    );
    const fingerprint = await p.evaluate(
      () => mocks.audit_access.report.keys[0].fingerprint,
    );
    const searchAudit = report.getByRole("searchbox", {
      name: "Поиск по отпечатку SHA256",
    });
    await searchAudit.fill(fingerprint);
    assert.equal(await report.locator(".audit-key-list li").count(), 1);
    await report
      .getByText("Совпадений в прочитанных строках — 1 из 2", { exact: true })
      .waitFor();
    await searchAudit.fill("unknown");
    await report.getByText(/В прочитанных строках совпадений нет/).waitFor();
    await searchAudit.fill("");
    assert.equal(await report.locator(".audit-key-list li").count(), 2);
    const optionRows = report.locator(".audit-key-list li");
    assert.deepEqual(await optionRows.nth(1).locator(".key-option-names code").allTextContents(), ["restrict", "pty", "no-pty", "from", "command", "from"]);
    await optionRows.first().getByText("Обычная строка ключа").waitFor();
    assert.equal(await optionRows.first().locator(".line-policy").count(), 0);
    await optionRows.nth(1).locator('[data-line-incomplete="true"]').getByText("Не все данные известны", { exact: true }).waitFor();
    const keyPolicy = report.locator(".key-access");
    assert.equal(await keyPolicy.count(), 1);
    await keyPolicy.getByRole("heading", { name: "Роль ~/.ssh/authorized_keys в политике SSH", exact: true }).waitFor();
    assert.equal(await keyPolicy.getAttribute("data-key-access"), "unknown");
    await keyPolicy.getByText(/В снимке отсутствует подтверждённый контекст политики учётной записи/).waitFor();
    await report.getByText("Нет сопоставимых полных списков имён опций").waitFor();
    await report.evaluate((e) => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN)
      await p.screenshot({ path: process.env.UX_SCREEN + "/audit.png" });
    await p.setViewportSize({ width: 720, height: 480 });
    await p.emulateMedia({ colorScheme: "dark" });
    assert(await p.locator(".profile-pane").isVisible());
    await report.evaluate((e) => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN)
      await p.screenshot({ path: process.env.UX_SCREEN + "/audit-compact.png" });
    await p.setViewportSize({ width: 1200, height: 800 });
    await p.emulateMedia({ colorScheme: "light" });
    await exact("Свернуть отчёт").click();
    assert.equal(await report.locator(".review-content:visible").count(), 0);
    assert(await brief.isVisible());
    assert.equal(await auditCalls(), 2);
    await exact("Развернуть отчёт").click();
    assert.equal(await report.locator(".review-content:visible").count(), 5);
    assert.equal(await auditCalls(), 2);
    console.log(
      "PASS explicit read-only audit, cancellation, permissions, policy, account logins and fingerprint search",
    );
    // Extended policy and home permissions, with alternative authentication chains.
    await p.evaluate(() => {
      const a = mocks.audit_access;
      a.checked_ms += 1000;
      a.comparable = true;
      a.previous_ms = a.checked_ms - 1000;
      const first = a.report.keys[0];
      first.restricted = true;
      first.options = ["restrict", "from", "from"];
      a.report.keys.push({ ...first, line: 4, options: ["no-pty"] });
      a.report.keys[1].options = ["cert-authority", "principals"];
      a.option_changes = [{
        fingerprint: first.fingerprint,
        before: [["restrict", "from"], ["restrict", "from"]],
        after: [["no-pty"], ["restrict", "from", "from"]],
      }];
      a.comparison = {
        policy_scope: "context", policy_status: "compared", changes: [
          { field: "home_mode", before: "0755", after: "0775", previous_ms: a.checked_ms - 7200000 },
          { field: "home_owner_ok", before: "false", after: "true", previous_ms: a.checked_ms - 3600000 },
          { field: "methods", before: "any", after: "publickey,password publickey,publickey,keyboard-interactive:pam", previous_ms: a.checked_ms - 3600000 },
          { field: "gateway_ports", before: "no", after: null, previous_ms: a.checked_ms - 10800000 },
        ],
      };
      Object.assign(a.report, {
        home_mode: "0775", home_owner_ok: true, file_mode: "0600",
        policy: {
          password: "yes", keyboard: "yes", root: "prohibit-password", pubkey: "yes",
          methods: "configured", authorized_file: "other", keys_command: true, ca: false,
          details: {
            source: "sshd_g", use_pam: "yes", empty_passwords: "no", strict_modes: "no",
            principals_file: true, principals_command: true, revoked_keys: true,
            standard_keys: true,
            chains: [["publickey", "password"], ["publickey", "publickey", "keyboard-interactive:pam"]],
            restrictions: { ...window.fixtureRestrictions },
          },
        },
      });
    });
    await againAudit.click();
    await runDetailedAudit();
    const policy = report.locator(".audit-policy-summary");
    const findings = policy.locator(".audit-findings");
    const diff = report.locator(".audit-comparison");
    const optionDiff = report.locator(".key-options-changes");
    await keyPolicy.getByText("Вход по ключу требует дополнительных шагов", { exact: true }).waitFor();
    await keyPolicy.getByText("publickey → password", { exact: true }).waitFor();
    await keyPolicy.getByText("Стандартный файл указан в AuthorizedKeysFile.", { exact: true }).waitFor();
    await keyPolicy.getByText("В настройках есть нестандартная запись пути, команда получения ключей или правила доверия сертификатам.", { exact: true }).waitFor();
    await report.locator(".audit-key-list").getByText("Ключ центра сертификации (CA)", { exact: true }).waitFor();
    assert.equal(await keyPolicy.count(), 1);
    await keyPolicy.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/key-access.png", animations: "disabled"});
    await optionDiff.getByText("Было (по строкам)", { exact: true }).waitFor();
    assert.deepEqual(await optionDiff.getByRole("list", { name: "Было (по строкам)" }).getByRole("listitem").evaluateAll(rows => rows.map(row => [...row.querySelectorAll("code")].map(c => c.textContent))), [["restrict", "from"], ["restrict", "from"]]);
    assert.deepEqual(await optionDiff.getByRole("list", { name: "Стало (по строкам)" }).getByRole("listitem").evaluateAll(rows => rows.map(row => [...row.querySelectorAll("code")].map(c => c.textContent))), [["no-pty"], ["restrict", "from", "from"]]);
    assert.equal(await report.locator(".audit-key-list").getByText("Различаются опции повторных строк в профиле").count(), 2);
    await diff.getByText("Политика в контексте подключения", { exact: true }).waitFor();
    await diff.getByText("Изменения · 3", { exact: true }).waitFor();
    await diff.getByText("Потеря видимости · 1", { exact: true }).waitFor();
    await diff.locator("summary").click();
    assert.equal(await diff.locator(".audit-diff-list li").count(), 4);
    await diff.getByText("publickey → password / publickey → publickey → keyboard-interactive:pam", { exact: true }).waitFor();
    await diff.getByText("Проверка владельца ~", { exact: true }).waitFor();
    await diff.getByText("другой владелец", { exact: true }).waitFor();
    await diff.locator(".audit-diff-lost").getByText("Значение неизвестно", { exact: true }).waitFor();
    assert.equal(await diff.locator(".audit-diff-list time").count(), 8);
    const previousDates = await diff.locator(".audit-diff-list li time").evaluateAll(nodes => nodes.map(n => n.dateTime));
    assert.notEqual(previousDates[0], previousDates[2]);
    await diff.evaluate(e => e.scrollIntoView({block: "start"}));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/diff.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await p.emulateMedia({ colorScheme: "dark" });
    await diff.evaluate(e => e.scrollIntoView({block: "start"}));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/diff-compact.png", animations: "disabled"});
    await p.setViewportSize({ width: 1200, height: 800 });
    await p.emulateMedia({ colorScheme: "light" });
    await diff.locator("summary").click();
    await findings.getByText("Задана цепочка с паролем после ключа", { exact: true }).waitFor();
    assert.equal(await findings.getByText("Пароль может быть единственным методом", { exact: true }).count(), 0);
    await findings.getByText("Есть цепочка с требованием разных ключей", { exact: true }).waitFor();
    await findings.getByText("Пароль через PAM не исключён после ключа", { exact: true }).waitFor();
    await reportAuthSummary.getByText("Требуется несколько шагов", { exact: true }).waitFor();
    await reportAuthSummary.getByText("Пароль в многошаговой цепочке", { exact: true }).waitFor();
    await reportAuthSummary.getByText("Возможен запрос пароля через PAM", { exact: true }).waitFor();
    assert.equal(await reportAuthSummary.getByText("Пароль как единственный шаг", { exact: true }).count(), 0);
    assert.equal(await reportAuthSummary.getAttribute("data-auth-incomplete"), "false");
    await findings.getByText("Риск подмены авторизации", { exact: true }).waitFor();
    await findings.getByText("Стандартный файл указан, в AuthorizedKeysFile есть нестандартная запись пути.", { exact: true }).waitFor();
    await findings.getByText("Настроены дополнительные правила авторизации ключей или сертификатов", { exact: true }).waitFor();
    const homePermissions = report.locator(".audit-path").first();
    await homePermissions.getByText("~", { exact: true }).waitFor();
    await homePermissions.getByText("0775", { exact: true }).waitFor();
    assert.equal(await policy.locator(".audit-chain-path").count(), 2);
    assert.deepEqual(await policy.locator(".audit-chain-path").nth(1).locator("code").allTextContents(), ["publickey", "publickey", "keyboard-interactive:pam"]);
    assert(!(await policy.locator(".audit-evidence-body").isVisible()));
    await policy.locator("summary").click();
    await policy.getByText(/sshd -G -C · только конфигурация/).waitFor();
    await policy.getByText(/в контексте этого подключения/).waitFor();
    await policy.getByText(/PermitRootLogin получен в контексте текущей учётной записи/).waitFor();
    await policy.getByText("RevokedKeys", { exact: true }).waitFor();
    const evidence = policy.locator(".audit-evidence-body");
    await evidence.getByText("AuthorizedKeysCommandUser", { exact: true }).waitFor();
    await evidence.getByText("AuthorizedPrincipalsCommandUser", { exact: true }).waitFor();
    await evidence.getByText("Указан root", { exact: true }).waitFor();
    await evidence.getByText("Пользователь указан", { exact: true }).waitFor();
    await evidence.getByText("ForceCommand", { exact: true }).waitFor();
    await evidence.getByText("internal-sftp", { exact: true }).waitFor();
    await evidence.getByText("Только локальная", { exact: true }).waitFor();
    await evidence.getByText("Только удалённая", { exact: true }).waitFor();
    await evidence.getByText(/DisableForwarding при включении запрещает переадресацию/).waitFor();
    assert(!(await report.innerText()).includes("a".repeat(64)));
    await policy.getByText(/Несколько шагов сами по себе не подтверждают MFA/).waitFor();
    await policy.locator("summary").click();
    await policy.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/policy.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await p.emulateMedia({ colorScheme: "dark" });
    await policy.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/policy-compact.png", animations: "disabled"});
    await p.setViewportSize({ width: 1200, height: 800 });
    await p.emulateMedia({ colorScheme: "light" });
    // Alternative chains can permit either a single password or multiple steps.
    await p.evaluate(() => {
      const a = mocks.audit_access;
      window.savedAuthPolicy = structuredClone(a.report.policy);
      a.checked_ms += 1000;
      a.report.policy.details.chains.push(["password"]);
    });
    await againAudit.click();
    await runDetailedAudit();
    await reportAuthSummary.getByText("Один или несколько шагов на выбор", { exact: true }).waitFor();
    await reportAuthSummary.getByText("Пароль как единственный шаг", { exact: true }).waitFor();
    await reportAuthSummary.getByText("Пароль в многошаговой цепочке", { exact: true }).waitFor();
    await reportAuthSummary.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/auth-methods.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await noOverflow();
    await p.setViewportSize({ width: 1200, height: 800 });
    await p.evaluate(() => {
      const a = mocks.audit_access;
      a.checked_ms += 1000;
      a.report.policy.methods = "any";
      a.report.policy.details.chains = null;
      a.report.policy.password = "no";
      a.report.policy.keyboard = "no";
    });
    await againAudit.click();
    await runDetailedAudit();
    await reportAuthSummary.getByText("Допускается один шаг", { exact: true }).waitFor();
    await reportAuthSummary.getByText("Нет включённой цепочки с методом password", { exact: true }).waitFor();
    await p.evaluate(() => {
      const a = mocks.audit_access;
      a.checked_ms += 1000;
      a.report.policy.keyboard = "yes";
      a.report.policy.details.use_pam = "no";
    });
    await againAudit.click();
    await runDetailedAudit();
    await reportAuthSummary.getByText("Допускается один шаг", { exact: true }).waitFor();
    await findings.getByText("Интерактивный метод может требовать пароль", { exact: true }).waitFor();
    await reportAuthSummary.getByText("Нет включённой цепочки с методом password", { exact: true }).waitFor();
    assert.equal(await reportAuthSummary.getByText("Возможен запрос пароля через PAM", { exact: true }).count(), 0);
    await p.evaluate(() => {
      const a = mocks.audit_access;
      a.checked_ms += 1000;
      a.report.policy.pubkey = "no";
      a.report.policy.keyboard = "no";
    });
    await againAudit.click();
    await runDetailedAudit();
    await reportAuthSummary.getByText("Требования к шагам неизвестны", { exact: true }).waitFor();
    await reportAuthSummary.getByText("Данные о методах неполные.", { exact: true }).waitFor();
    assert.equal(await reportAuthSummary.locator(".auth-summary-flags span").count(), 0);
    await p.evaluate(() => {
      mocks.audit_access.report.policy = window.savedAuthPolicy;
    });
    await p.evaluate(() => {
      const a = mocks.audit_access;
      a.checked_ms += 1000;
      a.option_changes = [];
      a.report.policy.details.source = "sshd_global";
      a.report.policy.details.use_pam = "no";
      a.report.policy.details.restrictions.context_id = null;
      a.comparison = { policy_scope: "global", policy_status: "different_context", changes: [] };
    });
    await againAudit.click();
    await runDetailedAudit();
    assert.equal(await findings.getByText("Общие настройки без Match. Правила для этой учётной записи неизвестны.", { exact: true }).count(), 0);
    await reportAuthSummary.getByText("Требования к шагам неизвестны", { exact: true }).waitFor();
    await reportAuthSummary.getByText("Общая конфигурация. Правила Match для учётной записи неизвестны.", { exact: true }).waitFor();
    assert.equal(await reportAuthSummary.locator(".auth-summary-flags span").count(), 0);
    await keyPolicy.getByText(/Доступна общая конфигурация без подтверждения правил Match для учётной записи/).waitFor();
    assert.equal(await keyPolicy.getAttribute("data-key-access"), "unknown");
    await diff.getByText("Общая политика без Match · правила пользователя неизвестны", { exact: true }).waitFor();
    await diff.getByText(/Область или контекст изменились/).waitFor();
    await optionDiff.getByText("Названия опций совпадающих ключей не изменились", { exact: true }).waitFor();
    assert.equal(await diff.locator("summary").count(), 0);
    assert.equal(await findings.getByText("Задана цепочка с паролем после ключа", { exact: true }).count(), 0);
    assert.equal(await findings.getByText("Пароль может быть единственным методом", { exact: true }).count(), 0);
    await policy.getByText("Есть явно отключённый метод", { exact: true }).waitFor();
    await policy.locator("summary").click();
    await policy.getByText(/sshd -G · общая конфигурация/).waitFor();
    await policy.getByText(/Общие настройки с диска без Match/).waitFor();
    assert.equal(await policy.getByText(/Значение для имени root может отличаться/).count(), 0);
    await noOverflow();
    console.log("PASS policy alternatives, home permissions, contextual and global sources and limits");
    // Coverage and file declarations stay separate from the effective policy.
    const policyGap = policy.locator(".policy-gap");
    await policyGap.locator("strong", { hasText: "Общая конфигурация" }).waitFor();
    await p.evaluate(() => {
      window.savedGapReport = structuredClone(mocks.audit_access.report);
      window.gapFixture = {
        reason: "probe", test: "no_host_keys", contextual: "unsupported", global: "ok",
        file: { status: "read", include: true, match_block: true,
          password: "no", keyboard: null, pubkey: "yes", root: "no" },
      };
    });
    const showGap = async (stage) => {
      await p.evaluate(stage => {
        const a = mocks.audit_access;
        a.report = structuredClone(window.savedGapReport);
        a.checked_ms += 1000;
        if (stage === "legacy") {
          a.report.policy = null;
        } else if (stage === "context") {
          a.report.policy.details.source = "sshd_g";
          a.report.policy.details.restrictions.context_id = window.fixtureRestrictions.context_id;
        } else {
          a.report.policy_gap = structuredClone(window.gapFixture);
          if (stage !== "global") {
            a.report.policy = null;
            a.report.policy_gap.global = "failed";
          }
          if (stage === "unavailable") a.report.policy_gap.file = { status: "unsafe" };
          if (stage === "empty_file") {
            a.report.policy_gap.test = "dns";
            a.report.policy_gap.contextual = null;
            a.report.policy_gap.global = null;
            Object.assign(a.report.policy_gap.file, { password: null, keyboard: null, pubkey: null, root: null });
          }
          if (stage === "uid_zero" || stage === "invalid_context") {
            if (stage === "uid_zero") a.report.uid = 0;
            a.report.policy_gap = { reason: stage, test: null, contextual: null, global: null, file: null };
          }
        }
      }, stage);
      await againAudit.click();
      await runDetailedAudit();
      const coverage = ["uid_zero", "invalid_context"].includes(stage) ? "unavailable" :
        stage === "empty_file" ? "file" : stage;
      await policy.locator(`[data-policy-coverage="${coverage}"]`).waitFor();
    };
    await showGap("global");
    await policyGap.locator('[data-probe="global"][data-result="ok"]').waitFor();
    await showGap("file");
    await policyGap.getByText("Только основной файл", { exact: true }).waitFor();
    await policyGap.locator('[data-probe="test"][data-result="no_host_keys"]').waitFor();
    await policyGap.locator('[data-probe="contextual"][data-result="unsupported"]').waitFor();
    await policyGap.locator('[data-probe="global"][data-result="failed"]').waitFor();
    assert.equal(await policyGap.getByText("KbdInteractiveAuthentication", { exact: true }).count(), 0);
    await policyGap.getByText(/Строки файла не подтверждают действующие настройки/).waitFor();
    await policyGap.getByText(/При чтении основного файла проверка не переходит по Include/).waitFor();
    assert.equal(await reportAuthSummary.count(), 0);
    assert.equal(await keyPolicy.getAttribute("data-key-access"), "unknown");
    await policyGap.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/policy-gap.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await noOverflow();
    assert(await policyGap.evaluate(e => e.scrollWidth <= e.clientWidth + 1));
    await showGap("empty_file");
    await policyGap.getByText("Среди проверяемых параметров таких строк нет.", { exact: true }).waitFor();
    await policyGap.getByText("Вывод не использован из-за UseDNS yes", { exact: true }).waitFor();
    assert.equal(await policyGap.locator(".policy-gap-file code").count(), 0);
    assert.equal(await policyGap.locator(".policy-gap-file dl").count(), 0);
    await policyGap.locator('[data-probe="global"][data-result="skipped"]').waitFor();
    await noOverflow();
    await p.setViewportSize({ width: 1200, height: 800 });
    await showGap("unavailable");
    await policyGap.getByText(/не прошли проверку безопасности чтения/).waitFor();
    await showGap("uid_zero");
    await policyGap.getByText(/UID 0 пропущена/).waitFor();
    assert.equal(await policyGap.locator("[data-probe]").count(), 0);
    await showGap("invalid_context");
    await policyGap.getByText(/Не удалось подтвердить параметры текущего подключения/).waitFor();
    await showGap("legacy");
    await policyGap.getByText("Нет данных о покрытии", { exact: true }).waitFor();
    await showGap("context");
    await policyGap.getByText("Контекст входа", { exact: true }).waitFor();
    assert.equal(await policyGap.locator("[data-probe]").count(), 0);
    await p.evaluate(() => { mocks.audit_access.report = window.savedGapReport; });
    await againAudit.click();
    await runDetailedAudit();
    await policy.locator('[data-policy-coverage="global"]').waitFor();
    // A one-time sudo request has a result independent of the ordinary policy coverage.
    const sudoOutcome = policy.locator(".sudo-policy-outcome");
    assert.equal(await sudoOutcome.count(), 0);
    await p.evaluate(() => { window.savedSudoComparison = structuredClone(mocks.audit_access.comparison); });
    for (const [result, label] of [
      ["ok", "Через sudo получена политика входа"],
      ["not_needed", "sudo не потребовался"],
      ["uid_zero", "sudo пропущен для UID 0"],
      ["invalid_context", "sudo пропущен из-за неподтверждённого контекста"],
      ["skipped", "sudo пропущен по результатам обычной проверки"],
      ["unsafe", "sudo не выполнен из-за проверки безопасности"],
      ["missing", "Команда sudo или sshd недоступна"],
      ["password_required", "sudo требует пароль"],
      ["denied", "sudo отказал в доступе"],
      ["timeout", "Истекло время проверки sudo"],
      ["limit", "Превышен допустимый объём вывода sudo"],
      ["invalid_output", "Вывод проверки sudo не прошёл валидацию"],
      ["dns", "Вывод проверки sudo не использован из-за UseDNS yes"],
      ["failed", "Проверка sudo завершилась с ошибкой"],
    ]) {
      await p.evaluate(result => {
        window.sudoPolicyResult = result;
        const a = mocks.audit_access;
        a.report = structuredClone(window.savedGapReport);
        a.checked_ms += 1000;
        if (result === "ok" || result === "not_needed") {
          a.report.policy.details.source = result === "ok" ? "sshd_t" : "sshd_g";
          a.report.policy.details.restrictions.context_id = window.fixtureRestrictions.context_id;
          a.comparison = { policy_scope: "context", policy_status: "compared", changes: [] };
        } else if (result === "uid_zero" || result === "invalid_context") {
          if (result === "uid_zero") a.report.uid = 0;
          a.report.policy = null;
          a.report.policy_gap = { reason: result, test: null, contextual: null, global: null, file: null };
          a.comparison = { policy_scope: "unavailable", policy_status: "unavailable", changes: [] };
        } else {
          a.report.policy_gap = { reason: "probe", test: "denied", contextual: result === "skipped" ? "timeout" : "failed", global: "ok", file: { status: "unreadable" } };
          a.comparison = { policy_scope: "global", policy_status: "compared", changes: [] };
        }
      }, result);
      await againAudit.click();
      await p.getByRole("checkbox", { name: "Разрешить один запрос sudo" }).check();
      await runDetailedAudit();
      await sudoOutcome.locator("strong", {hasText: label}).waitFor();
      assert.equal(await sudoOutcome.getAttribute("data-sudo-policy"), result);
      assert.equal(await sudoOutcome.getByText("Сохранён результат обычной проверки.", {exact: true}).count(), result === "ok" ? 0 : 1);
      await sudoOutcome.getByText(/Работающий sshd может использовать другие настройки/).waitFor();
      if (result === "ok" || result === "not_needed") {
        assert.equal(await policy.locator(".policy-gap > strong").count(), 0);
        assert.equal(await policy.locator(".policy-gap .sudo-policy-outcome").count(), 1);
      }
      if (result === "ok") {
        await policy.locator(".audit-policy-evidence summary").click();
        await policy.getByText(/sudo · sshd -T -C · конфигурация для контекста входа/).waitFor();
        await policy.getByText("Права на другие команды sudo и фактический вход root не проверялись.", {exact: true}).waitFor();
        assert.equal(await policy.getByText("Повышение привилегий и фактический прямой вход root не проверены.", {exact: true}).count(), 0);
        await policy.locator(".audit-policy-evidence summary").click();
        await sudoOutcome.evaluate(e => e.scrollIntoView({block: "start"}));
        if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/sudo-policy.png", animations: "disabled"});
        await p.setViewportSize({width: 720, height: 480});
        await noOverflow();
        await p.setViewportSize({width: 1200, height: 800});
        // A failed new SSH connection must retain the successful previous result and its date.
        const checkedBefore = await report.locator(".audit-overview time").getAttribute("dateTime");
        await p.evaluate(() => {
          window.auditError = true;
          window.sudoPolicyResult = "failed";
          mocks.audit_access.checked_ms += 1000;
        });
        await againAudit.click();
        const retryRootConsent = p.getByRole("checkbox", { name: "Проверить правила для root" });
        const retrySudoConsent = p.getByRole("checkbox", { name: "Разрешить один запрос sudo" });
        await retryRootConsent.check();
        await retrySudoConsent.check();
        await startAudit.click();
        await auditPanel.getByText("Вход отклонён", {exact: true}).waitFor();
        await report.getByText("Предыдущий отчёт", {exact: true}).waitFor();
        await report.getByRole("button", {name: "Развернуть отчёт", exact: true}).click();
        await sudoOutcome.locator("strong", {hasText: label}).waitFor();
        assert.equal(await sudoOutcome.getAttribute("data-sudo-policy"), "ok");
        assert.equal(await report.locator(".audit-overview time").getAttribute("dateTime"), checkedBefore);
        await p.evaluate(() => { window.auditError = false; });
        await againAudit.click();
        assert(!(await retryRootConsent.isChecked()));
        assert(!(await retrySudoConsent.isChecked()));
        await exact("Отмена").click();
      }
    }
    await p.evaluate(() => {
      delete window.sudoPolicyResult;
      mocks.audit_access.report = window.savedGapReport;
      mocks.audit_access.comparison = window.savedSudoComparison;
    });
    await againAudit.click();
    await runDetailedAudit();
    await sudoOutcome.waitFor({state: "detached"});
    await policy.locator('[data-policy-coverage="global"]').waitFor();
    console.log("PASS profile sudo result codes, retained coverage and source");
    console.log("PASS diagnostics coverage, separate file evidence and recovery");
    // Account login rules use the existing context only, independently of authentication and root policy.
    const loginRules = report.locator(".login-rules");
    const loginPath = report.locator("details.login-path");
    await loginPath.getByText("Не хватает данных", { exact: true }).waitFor();
    assert.equal(await loginPath.getAttribute("data-status"), "unknown");
    assert(!(await loginPath.locator(".login-path-body").isVisible()));
    await loginRules.getByText("Данные о списках отсутствуют", { exact: true }).waitFor();
    assert.equal(await loginRules.locator("[data-rule]").count(), 0);
    await p.evaluate(() => {
      window.savedLoginRulesReport = structuredClone(mocks.audit_access.report);
      window.fixtureLoginRules = { allow_users: "absent", deny_users: "absent", allow_groups: "absent", deny_groups: "absent" };
    });
    const showLoginRules = async (rules, source = "sshd_g", uid = 1000) => {
      await p.evaluate(({ rules, source, uid }) => {
        const a = mocks.audit_access;
        a.checked_ms += 1000;
        a.report.uid = uid;
        a.report.policy.details.source = source;
        a.report.policy.details.restrictions = { ...window.fixtureRestrictions, context_id: source === "sshd_global" ? null : window.fixtureRestrictions.context_id };
        a.report.policy.details.login_rules = { ...window.fixtureLoginRules, ...rules };
      }, { rules, source, uid });
      await againAudit.click();
      await runDetailedAudit();
      await loginRules.waitFor();
    };
    await showLoginRules({ allow_users: "match", allow_groups: "no_match", deny_groups: "unknown" });
    await loginRules.getByText("Ограничение по правилам входа", { exact: true }).waitFor();
    await loginRules.locator('[data-rule="allow_users"][data-rule-state="match"]').getByText("Есть совпадение", { exact: true }).waitFor();
    await loginRules.locator('[data-rule="allow_groups"]').getByText("Совпадений нет", { exact: true }).waitFor();
    await loginRules.locator('[data-rule="deny_groups"]').getByText("Недостаточно данных", { exact: true }).waitFor();
    await loginRules.locator('[data-rule="allow_groups"]').getByText("Ограничивает вход", { exact: true }).waitFor();
    assert.equal(await loginRules.locator(".login-rule-block").count(), 1);
    // The local path summary explains each independent check, even when a rule blocks the path.
    assert.equal(await loginPath.getAttribute("data-status"), "blocked");
    assert.equal(await loginPath.locator("[data-check=rules]").getAttribute("data-state"), "blocked");
    const pathCallCount = await p.evaluate(() => calls.length);
    await loginPath.locator("summary").focus();
    await p.keyboard.press("Enter");
    await loginPath.locator(".login-path-body").waitFor({ state: "visible" });
    assert.deepEqual(await loginPath.locator(".login-path-step").evaluateAll(nodes => nodes.map(n => n.dataset.check)),
      ["scope", "rules", "method", "source", "keys", "permissions", "revocation"]);
    await loginPath.getByText(/Совпадение с конкретным ключом/i).waitFor();
    const pathRules = loginPath.locator('[data-check="rules"]');
    assert.equal(await pathRules.locator('[data-directives="blocked"] code').innerText(), "AllowGroups");
    assert.equal(await pathRules.locator('[data-directives="unknown"] code').innerText(), "DenyGroups");
    await loginPath.evaluate(e => e.scrollIntoView({ block: "start" }));
    assert(await loginPath.evaluate(e => e.scrollWidth <= e.clientWidth + 1));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/login-path.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await loginPath.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    assert(await loginPath.evaluate(e => e.scrollWidth <= e.clientWidth + 1));
    await loginPath.locator("summary").focus();
    await p.keyboard.press("Enter");
    assert(!(await loginPath.locator(".login-path-body").isVisible()));
    assert.equal(await p.evaluate(() => calls.length), pathCallCount);
    await p.setViewportSize({ width: 1200, height: 800 });
    console.log("PASS profile login path status, all checks, keyboard disclosure, narrow layout and no IPC");
    await loginRules.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/login-rules.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await loginRules.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    assert(await loginRules.evaluate(e => e.scrollWidth <= e.clientWidth + 1));
    await p.setViewportSize({ width: 1200, height: 800 });
    await showLoginRules({ deny_users: "match", allow_users: "match", allow_groups: "unknown", deny_groups: "match" });
    await loginRules.locator('[data-rule="deny_users"][data-rule-state="match"]').waitFor();
    assert.equal(await loginRules.getAttribute("data-login-rules"), "blocked");
    await loginRules.locator('[data-rule="deny_users"]').getByText("Ограничивает вход", { exact: true }).waitFor();
    await loginRules.locator('[data-rule="deny_groups"]').getByText("Ограничивает вход", { exact: true }).waitFor();
    assert.equal(await loginRules.locator(".login-rule-block").count(), 2);
    assert.equal(await pathRules.locator('[data-directives="blocked"] code').textContent(), "DenyUsers, DenyGroups");
    assert.equal(await pathRules.locator('[data-directives="unknown"] code').textContent(), "AllowGroups");
    await showLoginRules({ allow_users: "match", deny_groups: "unknown" });
    await loginRules.getByText("Соответствие правилам неизвестно", { exact: true }).waitFor();
    assert.equal(await pathRules.locator('[data-directives="blocked"]').count(), 0);
    assert.equal(await pathRules.locator('[data-directives="unknown"] code').textContent(), "DenyGroups");
    await showLoginRules({ allow_users: "match", deny_groups: "no_match" });
    await loginRules.getByText("Условия настроенных списков выполнены", { exact: true }).waitFor();
    await showLoginRules({});
    await loginRules.getByText("Списки не заданы", { exact: true }).waitFor();
    await showLoginRules({ allow_users: "configured" }, "sshd_global");
    await loginRules.getByText("Только общие настройки списков", { exact: true }).waitFor();
    assert.equal(await pathRules.locator("[data-directives]").count(), 0);
    await loginRules.getByText(/Соответствие учётной записи правилам неизвестно/).waitFor();
    assert.equal(await loginRules.locator('[data-rule-state="match"], [data-rule-state="no_match"]').count(), 0);
    assert.equal(await loginRules.locator(".login-rule-block").count(), 0);
    await showLoginRules({ allow_users: "match" }, "sshd_g", 0);
    await loginRules.getByText("Данные о списках отсутствуют", { exact: true }).waitFor();
    assert.equal(await pathRules.locator("[data-directives]").count(), 0);
    await p.evaluate(() => {
      window.savedLoginComparison = structuredClone(mocks.audit_access.comparison);
    });
    const showRuleChanges = async (changes, source = "sshd_g", status = "compared") => {
      await p.evaluate(({ changes, source, status }) => {
        const a = mocks.audit_access;
        const global = source === "sshd_global";
        a.comparison = {
          policy_scope: global ? "global" : "context", policy_status: status,
          changes: changes.map(([field, before, after], i) => ({
            field, before, after, previous_ms: a.checked_ms - (i + 1) * 3600000,
          })),
        };
      }, { changes, source, status });
      await showLoginRules(Object.fromEntries(changes.map(([field, , after]) => [field, after ?? "unknown"])), source);
    };
    const openRuleDiff = async () => {
      await diff.locator("summary").waitFor();
      if (await diff.locator("details").getAttribute("open") === null) await diff.locator("summary").click();
    };
    await showRuleChanges([
      ["allow_users", "match", "no_match"],
      ["deny_users", "match", "absent"],
      ["allow_groups", "match", null],
      ["deny_groups", "absent", "no_match"],
    ]);
    await diff.getByText("Изменения · 3", { exact: true }).waitFor();
    await openRuleDiff();
    for (const [kind, message] of [
      ["restricted", "Теперь это правило ограничивает вход"],
      ["relaxed", "Это правило больше не ограничивает вход"],
      ["lost", "Текущий результат по этому списку неизвестен"],
      ["changed", "Условие изменилось, ограничение не выявлено ни ранее, ни сейчас"],
    ]) await diff.locator(`[data-rule-change="${kind}"]`).filter({ hasText: message }).waitFor();
    assert.equal(await diff.locator(".audit-diff-list time").count(), 8);
    const newRestriction = diff.locator(".audit-diff-list li").filter({ hasText: "AllowUsers" });
    assert.deepEqual(await newRestriction.locator("dd").allTextContents(), ["Есть совпадение", "Совпадений нет"]);
    assert.deepEqual(await diff.locator(".audit-diff-list li").filter({ hasText: "AllowGroups" }).locator("dd").allTextContents(), ["Есть совпадение", "Значение неизвестно"]);
    const dates = await diff.locator(".audit-diff-list time").evaluateAll(nodes => nodes.map(n => n.dateTime));
    assert.notEqual(dates[0], dates[2]);
    assert.equal(dates[1], dates[3]);
    await diff.getByText(/На результат группового правила также влияет состав групп/).waitFor();
    await diff.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/rule-changes.png", animations: "disabled"});
    await showRuleChanges([["allow_users", "absent", "configured"]], "sshd_global");
    await openRuleDiff();
    await diff.locator('[data-rule-change="global"]').waitFor();
    await diff.getByText("Список задан", { exact: true }).waitFor();
    assert.equal(await diff.locator('[data-rule-change="restricted"], [data-rule-change="relaxed"]').count(), 0);
    await showRuleChanges([], "sshd_g", "different_context");
    await diff.getByText(/Область или контекст изменились/).waitFor();
    assert.equal(await diff.locator("[data-rule-change]").count(), 0);
    await showRuleChanges([], "sshd_g", "legacy");
    await diff.getByText("Сравнение политики недоступно для прежнего формата.", { exact: true }).waitFor();
    assert.equal(await diff.locator("[data-rule-change]").count(), 0);
    await p.evaluate(() => { mocks.audit_access.comparison = window.savedLoginComparison; });
    await p.evaluate(() => { mocks.audit_access.report = window.savedLoginRulesReport; });
    console.log("PASS contextual login rules, independent user/group blocks, ambiguous evidence, global scope and compact display");
    // The fingerprint path uses only matching lines, including duplicates of different roles.
    await p.evaluate(() => {
      const a = mocks.audit_access;
      window.savedFingerprintPathReport = structuredClone(a.report);
      a.checked_ms += 1000;
      const plain = { ...a.report.keys[0], fingerprint: "SHA256:TestKey", line: 1, restricted: false, options: [] };
      Object.assign(a.report, {
        uid: 1000, home_mode: "0755", home_owner_ok: true,
        dir_mode: "0700", dir_owner_ok: true, file_mode: "0644", file_owner_ok: true,
        keys_state: "ok", keys: [
          plain,
          { ...plain, line: 2, restricted: true, options: ["cert-authority"] },
          { ...plain, fingerprint: "SHA256:testKey", line: 3, restricted: true, options: ["cert-authority"] },
          { ...plain, fingerprint: "SHA256:Restricted", line: 4, restricted: true, options: ["from"] },
          { ...plain, fingerprint: "SHA256:Legacy", line: 5, restricted: true, options: null },
          { ...plain, fingerprint: "SHA256:testKey", line: 6, restricted: true, options: ["cert-authority", "principals"] },
        ],
      });
      Object.assign(a.report.policy, { pubkey: "yes", methods: "any", authorized_file: "standard" });
      Object.assign(a.report.policy.details, {
        source: "sshd_g", strict_modes: "yes", standard_keys: true, revoked_keys: false, chains: null,
        restrictions: { ...window.fixtureRestrictions }, login_rules: { ...window.fixtureLoginRules },
      });
    });
    await againAudit.click();
    await runDetailedAudit();
    const fingerprintPaths = report.locator(".audit-key-list details.fingerprint-path");
    await fingerprintPaths.locator("summary").first().waitFor();
    assert.equal(await profileRisk.getAttribute("data-tamper"), "false");
    assert.equal(await profileRisk.getAttribute("data-incomplete"), "false");
    await profileRisk.getByText("0644", { exact: true }).waitFor();
    assert.equal(await profileRisk.locator(".warning").count(), 0);
    assert.equal(await fingerprintPaths.count(), 4);
    assert.deepEqual(await fingerprintPaths.evaluateAll(nodes => nodes.map(n => n.dataset.status)),
      ["clear", "blocked", "conditional", "unknown"]);
    assert.equal(await fingerprintPaths.locator(".login-path-body").count(), 0);
    const fingerprintPathCalls = await p.evaluate(() => calls.length);
    await searchAudit.fill("SHA256:TestKey");
    assert.equal(await fingerprintPaths.count(), 1);
    await fingerprintPaths.locator("summary").focus();
    await p.keyboard.press("Enter");
    await fingerprintPaths.locator(".login-path-body").waitFor({ state: "visible" });
    assert.deepEqual(await fingerprintPaths.locator(".fingerprint-path-lines [data-line]").evaluateAll(nodes =>
      nodes.map(n => [n.dataset.line, n.dataset.kind])), [["1", "plain"], ["2", "ca"]]);
    await fingerprintPaths.getByText(/Есть обычная строка с этим отпечатком без опций/).waitFor();
    await fingerprintPaths.getByText(/Опции разных строк не объединяются/).waitFor();
    await fingerprintPaths.getByText(/Фактический вход, приватная часть ключа и отзыв этого ключа не проверялись/).waitFor();
    await fingerprintPaths.evaluate(e => e.scrollIntoView({ block: "start" }));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/fingerprint-path.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await noOverflow();
    assert(await fingerprintPaths.evaluate(e => e.scrollWidth <= e.clientWidth + 1));
    await fingerprintPaths.locator("summary").focus();
    await p.keyboard.press("Enter");
    await fingerprintPaths.locator(".login-path-body").waitFor({ state: "detached" });
    await searchAudit.fill("SHA256:testKey");
    assert.equal(await fingerprintPaths.getAttribute("data-status"), "blocked");
    await fingerprintPaths.locator("summary").click();
    await fingerprintPaths.getByText(/Все строки с этим отпечатком содержат сертификаты или ключи центров сертификации/).waitFor();
    assert.deepEqual(await fingerprintPaths.locator(".fingerprint-path-lines [data-line]").evaluateAll(nodes =>
      nodes.map(n => [n.dataset.line, n.dataset.kind])), [["3", "ca"], ["6", "ca"]]);
    await fingerprintPaths.getByText(/может не подойти ни одна из этих строк/).waitFor();
    await searchAudit.fill("SHA256:missing");
    assert.equal(await fingerprintPaths.count(), 0);
    assert.equal(await p.evaluate(() => calls.length), fingerprintPathCalls);
    await p.setViewportSize({ width: 1200, height: 800 });
    await p.evaluate(() => { mocks.audit_access.report = window.savedFingerprintPathReport; });
    console.log("PASS fingerprint path roles, duplicate grouping, case-sensitive search, keyboard and no IPC");
    // Compare explicit options using the account policy from a synthetic snapshot.
    await p.evaluate(() => {
      const a = mocks.audit_access;
      window.savedLinePolicyReport = structuredClone(a.report);
      a.checked_ms += 1000;
      const policy = a.report.policy;
      policy.details.source = "sshd_g";
      policy.details.restrictions = { ...window.fixtureRestrictions, disable_forwarding: "no", user_rc: null, force_command: "other" };
      a.report.keys[0].options = ["restrict", "pty", "command", "user-rc"];
      a.report.keys[2].options = ["pty", "no-pty"];
    });
    await againAudit.click();
    await runDetailedAudit();
    const linePolicies = report.locator(".audit-key-list .line-policy");
    const conflictLine = linePolicies.filter({ hasText: "Сервер ограничивает опции" });
    await conflictLine.getByText(/Приоритет команды сервера/).waitFor();
    assert.equal(await linePolicies.count(), 2);
    assert.equal(await conflictLine.getAttribute("data-line-conflict"), "true");
    assert.equal(await conflictLine.getAttribute("data-line-incomplete"), "true");
    await conflictLine.locator("summary").focus();
    await p.keyboard.press("Enter");
    await conflictLine.getByText("PermitTTY no", { exact: true }).waitFor();
    await conflictLine.getByText("ForceCommand · другая команда", { exact: true }).waitFor();
    assert(!/ForceCommand other|internal-sftp/.test(await conflictLine.innerText()));
    await conflictLine.getByText("Опция разрешает, политика сервера запрещает.", { exact: true }).waitFor();
    await conflictLine.getByText("ForceCommand имеет приоритет над command. Содержимое команд неизвестно.", { exact: true }).waitFor();
    await conflictLine.getByText("Данных для вывода недостаточно.", { exact: true }).waitFor();
    const groupedDenial = conflictLine.locator('[data-line-state="keyDenied"]');
    assert.equal(await groupedDenial.count(), 1);
    await groupedDenial.getByText("restrict", { exact: true }).waitFor();
    await groupedDenial.getByText(/Удалённая переадресация Unix-сокетов/).waitFor();
    assert.equal(await conflictLine.locator(".line-policy-item").first().getAttribute("data-line-state"), "serverDenied");
    const keyDenied = linePolicies.filter({ hasText: "Сопоставлено" });
    assert.equal(await keyDenied.getAttribute("data-line-conflict"), null);
    await keyDenied.locator("summary").click();
    await keyDenied.getByText("Запрещено опцией строки.", { exact: true }).waitFor();
    await conflictLine.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/line-policy.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await conflictLine.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    await p.setViewportSize({ width: 1200, height: 800 });
    await p.evaluate(() => { mocks.audit_access.report = window.savedLinePolicyReport; });
    console.log("PASS explicit key options compared with account policy, conflict, priority, gaps and compact view");
    const logins = report.locator(".audit-login-evidence");
    await logins.getByText("Качество не уточнено", { exact: false }).waitFor();
    await logins.getByText("Нет доступа к источнику или не удалось разобрать записи.", { exact: true }).waitFor();
    await p.evaluate(() => {
      const a = mocks.audit_access;
      a.checked_ms += 1000;
      a.report.login_quality = { who: "read", last: "partial" };
      a.report.recent = [
        { tty: "pts/2", source: "2001:db8::5", time: "2026-12-19 10:00:00",
          history: { utc_offset: "+03:00", status: "ended", end_time: "2026-12-19 11:00:00", end_utc_offset: "+02:00" } },
        { tty: "pts/1", source: "192.0.2.10", time: "2026-12-20 10:00:00",
          history: { utc_offset: "+00:00", status: "still_logged_in", end_time: null, end_utc_offset: null } },
        { tty: "tty1", source: null, time: "2026-12-19 08:00:00",
          history: { utc_offset: "-05:00", status: "unknown", end_time: null, end_utc_offset: null } },
      ];
    });
    await againAudit.click();
    await runDetailedAudit();
    await logins.getByText("Видимых записей · 1 · Прочитано", { exact: true }).waitFor();
    await logins.getByText("Видимых записей · 3 · Частично", { exact: true }).waitFor();
    await logins.getByText("Начало · 2026-12-19 10:00:00 UTC+03:00", { exact: true }).waitFor();
    await logins.getByText("Окончание · 2026-12-19 11:00:00 UTC+02:00", { exact: true }).waitFor();
    await logins.getByText("Ещё открыт по last на дату снимка", { exact: true }).waitFor();
    await logins.getByText("Окончание неизвестно по last", { exact: true }).waitFor();
    assert.equal(await logins.getByText("Время сервера, часовой пояс неизвестен.", { exact: true }).count(), 1);
    const loginSearch = logins.getByRole("searchbox", { name: "Фильтр по IP или терминалу" });
    assert.equal(await loginSearch.getAttribute("placeholder"), "pts/1 или 192.0.2.1");
    await logins.getByRole("heading", { name: "Сеансы на момент проверки · who", exact: true }).waitFor();
    await logins.getByText("Дата проверки (местное время)", { exact: false }).waitFor();
    const expectedLoginDate = await p.evaluate(() => new Date(mocks.audit_access.checked_ms).toISOString());
    assert.equal(await logins.locator("time").getAttribute("datetime"), expectedLoginDate);
    assert.equal(await logins.locator("time").innerText(), await report.locator(".audit-overview time").innerText());
    const callsBefore = await p.evaluate(() => calls.length);
    await loginSearch.fill("2001:db8");
    assert.equal(await logins.locator("li").count(), 1);
    await logins.getByText("Среди видимых записей совпадений нет.", { exact: true }).waitFor();
    await logins.getByText("Видимых записей · 1 · Прочитано", { exact: true }).waitFor();
    await loginSearch.fill("pts/1");
    assert.equal(await logins.locator("li").count(), 2);
    await loginSearch.fill("");
    assert.equal(await p.evaluate(() => calls.length), callsBefore);
    await logins.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/logins.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await p.emulateMedia({ colorScheme: "dark" });
    await logins.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/logins-compact.png", animations: "disabled"});
    await p.setViewportSize({ width: 1200, height: 800 });
    await p.emulateMedia({ colorScheme: "light" });
    await loginSearch.fill("not-in-snapshot");
    assert.equal(await logins.locator("li").count(), 0);
    console.log("PASS login records, offsets, quality, status, local filtering");
    await p.evaluate(() => {
      const a = mocks.audit_access;
      Object.assign(a, {
        previous_ms: a.checked_ms,
        checked_ms: a.checked_ms + 1000,
        coverage_lost: true,
        option_changes: null,
      });
      a.comparison = { policy_scope: "unavailable", policy_status: "unavailable", policy_lost: true, changes: [
        { field: "home_mode", before: "0775", after: null, previous_ms: a.previous_ms },
        { field: "home_owner_ok", before: "true", after: null, previous_ms: a.previous_ms },
      ] };
      Object.assign(a.report, {
        keys_state: "partial",
        keys: [a.report.keys[0]],
        file_mode: "0600",
        file_owner_ok: true,
        home_mode: null,
        home_owner_ok: null,
        policy: null,
        sessions: null,
        recent: [],
        login_quality: { who: "unavailable", last: "read" },
      });
    });
    await againAudit.click();
    await runDetailedAudit();
    await report.getByText(/Потеря покрытия/).waitFor();
    await logins.getByText("Нет доступа к источнику или не удалось разобрать записи.", { exact: true }).waitFor();
    await logins.getByText("В доступных записях ничего не найдено.", { exact: true }).waitFor();
    await logins.getByText("Видимых записей · 0 · Прочитано", { exact: true }).waitFor();
    assert.equal(await loginSearch.inputValue(), "");
    assert.notEqual(await logins.locator("time").getAttribute("datetime"), expectedLoginDate);
    assert.equal(await logins.locator("time").innerText(), await report.locator(".audit-overview time").innerText());
    await diff.getByText(/Потеря видимости всей политики/).waitFor();
    assert.equal(await diff.getByText(/Различий в сопоставимых значениях не выявлено/).count(), 0);
    await report.getByText(/Частичное чтение/).waitFor();
    await report
      .getByText(
        /Политика аутентификации и источники ключей для проверенной учётной записи неизвестны/,
      )
      .waitFor();
    assert.equal(
      await report.getByText("Исчезли · 0", { exact: true }).count(),
      0,
    );
    await p.evaluate(() => {
      const a = mocks.audit_access;
      Object.assign(a, { checked_ms: a.checked_ms + 1000 });
      Object.assign(a.report, { keys_state: "unavailable", keys: [], file_mode:"0600", file_owner_ok:true });
    });
    await againAudit.click();
    await runDetailedAudit();
    await report.getByText(/Чтение недоступно · содержимое неизвестно/).waitFor();
    await report.getByText(/Недостаточно данных для оценки риска подмены/).waitFor();
    assert.equal(await profileRisk.getAttribute("data-tamper"), "false");
    assert.equal(await profileRisk.getAttribute("data-incomplete"), "true");
    await report.getByText(/Потеря покрытия/).waitFor();
    await p.evaluate(() => {
      const a = mocks.audit_access;
      a.checked_ms += 1000;
      a.comparison = null;
      Object.assign(a.report, {
        home_mode: "0755", home_owner_ok: true,
        dir_mode: "0702", dir_owner_ok: true,
        file_mode: "0644", file_owner_ok: false,
      });
    });
    await againAudit.click();
    await runDetailedAudit();
    await profileRisk.locator(".audit-path").nth(1).getByText("Запись разрешена прочим", { exact: true }).waitFor();
    await profileRisk.locator(".audit-path").last().getByText(/другой владелец/).waitFor();
    assert.equal(await profileRisk.getAttribute("data-tamper"), "true");
    assert.equal(await profileRisk.getAttribute("data-incomplete"), "true");
    assert.equal(await profileRisk.getByText("Запись разрешена группе", { exact: true }).count(), 0);
    await p.evaluate(() => {
      const a = mocks.audit_access;
      const previousCheckedMs = a.checked_ms;
      Object.assign(a, {
        checked_ms: a.checked_ms + 1000,
        coverage_lost: false,
        comparable: true,
        option_changes: [],
        removed: [
          mocks.inventory_keys[0].fingerprint,
          "SHA256:f81IzzpDAbfNxYsm0DqyAN4SVFkgiqF2VXprRN7upZI",
        ],
      });
      a.comparison = { policy_scope: "unavailable", policy_status: "unavailable", policy_lost: false, changes: [
        { field: "file_mode", before: a.report.file_mode, after: null, previous_ms: previousCheckedMs },
        { field: "file_owner_ok", before: String(a.report.file_owner_ok), after: null, previous_ms: previousCheckedMs },
      ] };
      Object.assign(a.report, { keys_state: "missing", keys: [], file_mode:null, file_owner_ok:null });
    });
    await againAudit.click();
    await runDetailedAudit();
    await report.getByText("Файл отсутствует", { exact: true }).waitFor();
    await report.getByText("Исчезли · 2", { exact: true }).waitFor();
    await optionDiff.getByText("Нет общих отпечатков для сравнения опций", { exact: true }).waitFor();
    assert.equal(
      await report
        .locator(".audit-changes")
        .getByText(fingerprint, { exact: true })
        .count(),
      1,
    );
    await p.evaluate(() => {
      window.auditError = true;
    });
    await againAudit.click();
    await startAudit.click();
    await auditPanel.getByText("Вход отклонён", { exact: true }).waitFor();
    await report.getByText("Предыдущий отчёт", { exact: true }).waitFor();
    await p.locator(".pick").nth(1).click();
    assert(await openAudit.isDisabled());
    assert.equal(await p.locator(".audit-report").count(), 0);
    // An earlier cache response arrives after the selected profile has changed.
    await p.evaluate(() => {
      window.delayAuditCache = true;
    });
    await p.locator(".pick").first().click();
    await p.waitForFunction(() => !!window.finishAuditCache);
    assert(await openAudit.isDisabled());
    await p.locator(".pick").nth(1).click();
    await p.evaluate(() => {
      window.delayAuditCache = false;
      window.finishAuditCache(mocks.audit_access);
    });
    assert.equal(await report.count(), 0);
    await p.locator(".pick").first().click();
    await report.getByText("Предыдущий отчёт", { exact: true }).waitFor();
    assert.equal(await report.locator(".review-content:visible").count(), 0);
    assert(await brief.isVisible());
    await exact("Развернуть отчёт").click();
    await report.getByText("Файл отсутствует", { exact: true }).waitFor();
    assert.equal(await keyPolicy.getAttribute("data-key-access"), "unknown");
    await keyPolicy.getByText(/Политика SSH в снимке недоступна/).waitFor();
    assert.equal(await reportAuthSummary.count(), 0);
    assert.equal(await report.getByText("Политика входа неизвестна", { exact: true }).count(), 0);
    await report.getByText(/Конфигурация или контекст недоступны/).waitFor();
    const beforeDemo = await auditCalls();
    await exact("Деморежим").click();
    assert.equal(await p.locator("#audit-title").count(), 0);
    assert.equal(await p.locator(".clipboard-key-search").count(), 0);
    assert.equal(await auditCalls(), beforeDemo);
    console.log(
      "PASS partial and missing data, coverage loss, comparison, stale cache, failed scan and demo isolation",
    );
    const assertTrustWithdrawn = async () => {
      await p.getByText(/Ключ хоста не подтверждён/).waitFor();
      assert.equal(await p.getByText("Ключ сервера сверен", {exact:true}).count(), 0);
      assert(await openAudit.isDisabled());
      assert(await exact("Открыть в приложении").isDisabled());
      assert.equal(await report.count(), 0);
      await p.waitForFunction(() => calls.filter(([cmd]) => cmd === "host_trust").length >= 2);
    };
    // A cached audit can fail pin validation even if a separate local hostTrust read returns Verified.
    await boot("cachePinChanged");
    await assertTrustWithdrawn();
    await p.waitForTimeout(150);
    assert.equal(await p.evaluate(() => calls.filter(([cmd]) => cmd === "last_access_audit").length), 1);
    assert.equal(await p.evaluate(() => calls.filter(([cmd]) => cmd === "host_trust").length), 2);
    await boot();
    await p.evaluate(() => { window.auditPinChanged = true; });
    await openAudit.click();
    await startAudit.click();
    await assertTrustWithdrawn();
    console.log("PASS host trust invalidation and recheck from audit and cached report");
    await boot();
    const rootConsent = p.getByRole("checkbox", { name: "Проверить правила для root" });
    const journalPeriod = p.getByRole("combobox", { name: "Журнал SSH", exact: true });
    const sudoConsent = p.getByRole("checkbox", { name: "Разрешить один запрос sudo" });
    const accountsConsent = p.getByRole("checkbox", { name: "Показать локальных пользователей" });
    const addressConsent = p.getByRole("checkbox", { name: "Сравнить правила для другого IP" });
    const addressSudoConsent = p.getByRole("checkbox", { name: "Разрешить второй запрос sudo для сравнения" });
    const rootPolicy = report.locator(".root-policy");
    await openAudit.click();
    assert(!(await rootConsent.isChecked()));
    assert(!(await sudoConsent.isChecked()));
    assert(!(await accountsConsent.isChecked()));
    await accountsConsent.check();
    await rootConsent.check();
    await sudoConsent.check();
    await escape();
    await openAudit.click();
    assert(!(await accountsConsent.isChecked()));
    assert(!(await rootConsent.isChecked()));
    assert(!(await sudoConsent.isChecked()));
    await rootConsent.check();
    await sudoConsent.check();
    await exact("Отмена").click();
    await openAudit.click();
    assert(!(await rootConsent.isChecked()));
    assert(!(await sudoConsent.isChecked()));
    await startAudit.click();
    await report.getByText("Отчёт проверки", { exact: true }).waitFor();
    assert.equal((await last("prepare_access_audit")).checkRoot, false);
    assert.equal((await last("prepare_access_audit")).checkSudo, false);
    assert.equal((await last("prepare_access_audit")).checkAccounts, false);
    assert.equal((await last("prepare_access_audit")).compareAddress, false);
    assert.equal((await last("prepare_access_audit")).compareAddressSudo, false);
    assert.equal(await rootPolicy.count(), 0);
    await p.evaluate(() => {
      mocks.audit_access.report.policy.root = "no";
      window.rootPolicyResult = { source: "sshd_t", permit_root_login: "yes" };
      mocks.audit_access.checked_ms++;
    });
    await p.setViewportSize({ width: 720, height: 480 });
    await againAudit.click();
    assert(!(await rootConsent.isChecked()));
    assert(!(await sudoConsent.isChecked()));
    await rootConsent.check();
    await sudoConsent.check();
    await p.getByText("/usr/bin/sudo -n -k -u root -- /usr/sbin/sshd -T -C <контекст>", { exact: true }).waitFor();
    await p.getByText(/Подключение и sudo могут оставить записи/).waitFor();
    await rootConsent.focus();
    await noOverflow();
    const dialog = p.getByRole("dialog");
    const warning = dialog.locator(".feedback.warning");
    const scope = dialog.getByRole("region", {name: "Сведения для проверки"});
    const assertNarrowAuditDialog = async () => {
      for (const control of [exact("Отмена"), startAudit, warning, rootConsent, sudoConsent, accountsConsent, addressConsent, scope,
        ...await addressSudoConsent.all()]) {
        assert(await control.isVisible());
        assert(await control.evaluate(el => {
          const rect = el.getBoundingClientRect();
          const dialogRect = el.closest("dialog").getBoundingClientRect();
          return rect.top >= dialogRect.top && rect.bottom <= dialogRect.bottom && rect.bottom <= innerHeight;
        }));
      }
      assert(await scope.evaluate(el =>
        el.clientHeight >= 4 * parseFloat(getComputedStyle(el).fontSize) &&
        el.scrollWidth <= el.clientWidth + 1
      ));
    };
    await assertNarrowAuditDialog();
    await p.keyboard.press("Tab");
    assert(await sudoConsent.evaluate(el => el === document.activeElement));
    await p.keyboard.press("Tab");
    assert(await accountsConsent.evaluate(el => el === document.activeElement));
    await p.keyboard.press("Tab");
    assert(await addressConsent.evaluate(el => el === document.activeElement));
    await p.keyboard.press("Tab");
    assert(await exact("Отмена").evaluate(el => el === document.activeElement));
    await p.keyboard.press("Tab");
    assert(await startAudit.evaluate(el => el === document.activeElement));
    await p.keyboard.press("Shift+Tab");
    await p.keyboard.press("Shift+Tab");
    assert(await addressConsent.evaluate(el => el === document.activeElement));
    await p.keyboard.press("Shift+Tab");
    assert(await accountsConsent.evaluate(el => el === document.activeElement));
    await p.keyboard.press("Shift+Tab");
    assert(await sudoConsent.evaluate(el => el === document.activeElement));
    await p.keyboard.press("Shift+Tab");
    assert(await rootConsent.evaluate(el => el === document.activeElement));
    if (process.env.UX_SCREEN) {
      await p.screenshot({path: process.env.UX_SCREEN + "/root-check.png"});
      await p.screenshot({path: process.env.UX_SCREEN + "/sudo-consent.png"});
    }
    await runDetailedAudit();
    await rootPolicy.getByText("yes", {exact: true}).waitFor();
    assert.equal((await last("prepare_access_audit")).checkRoot, true);
    assert.equal((await last("prepare_access_audit")).checkSudo, true);
    assert.deepEqual(Object.keys(await last("prepare_access_audit")).sort(),
      ["checkAccounts", "checkRoot", "checkSudo", "compareAddress", "compareAddressSudo", "shown"]);
    assert(!Object.hasOwn(await last("audit_access"), "checkRoot"));
    assert(!Object.hasOwn(await last("audit_access"), "checkSudo"));
    await rootPolicy.getByText(/PermitRootLogin в политике проверенной учётной записи может отличаться/).waitFor();
    await noOverflow();
    if (process.env.UX_SCREEN) {
      await rootPolicy.scrollIntoViewIfNeeded();
      await p.screenshot({path: process.env.UX_SCREEN + "/root-report.png"});
    }
    await p.setViewportSize({ width: 1200, height: 800 });
    await p.locator(".pick").nth(1).click();
    await p.locator(".pick").first().click();
    await report.getByText("Предыдущий отчёт", {exact: true}).waitFor();
    await exact("Развернуть отчёт").click();
    await rootPolicy.getByText("yes", {exact: true}).waitFor();
    for (const [source, value] of [
      ["sshd_g", "no"], ["sshd_t", "prohibit-password"], ["sshd_g", "forced-commands-only"], ["unavailable", null]
    ]) {
      await p.evaluate(({source, value}) => {
        window.rootPolicyResult = {source, permit_root_login: value};
        mocks.audit_access.checked_ms++;
      }, {source, value});
      await againAudit.click();
      assert(!(await rootConsent.isChecked()));
      assert(!(await sudoConsent.isChecked()));
      await rootConsent.check();
      await runDetailedAudit();
      await report.locator(`.root-policy[data-root-policy="${value ?? "unavailable"}"]`).waitFor();
      assert.equal((await last("prepare_access_audit")).checkSudo, false);
    }
    await p.evaluate(() => {
      mocks.audit_access.report.policy = null;
      mocks.audit_access.checked_ms++;
      window.rootPolicyResult = { source: "sshd_t", permit_root_login: "no" };
    });
    await againAudit.click();
    await rootConsent.check();
    await runDetailedAudit();
    await report.getByText(/Политика аутентификации и источники ключей для проверенной учётной записи неизвестны/).waitFor();
    await rootPolicy.getByText("Директива запрещает вход root.", {exact: true}).waitFor();
    await p.evaluate(() => {
      mocks.audit_access.report.uid = 0;
      mocks.audit_access.checked_ms++;
      window.rootPolicyResult = { source: "unavailable", permit_root_login: null };
    });
    await againAudit.click();
    await rootConsent.check();
    await runDetailedAudit();
    await rootPolicy.getByText(/У проверенной учётной записи UID 0/).waitFor();
    assert.equal(await rootPolicy.getAttribute("data-root-policy"), "unavailable");
    await p.evaluate(() => { window.auditError = true; });
    await againAudit.click();
    await rootConsent.check();
    await sudoConsent.check();
    await startAudit.click();
    await auditPanel.getByText("Вход отклонён", {exact: true}).waitFor();
    await p.evaluate(() => { window.auditError = false; mocks.audit_access.checked_ms++; });
    await againAudit.click();
    assert(!(await rootConsent.isChecked()));
    assert(!(await sudoConsent.isChecked()));
    await sudoConsent.check();
    await startAudit.click();
    await report.getByText("Отчёт проверки", {exact: true}).waitFor();
    assert.equal(await rootPolicy.count(), 0);
    assert.equal((await last("prepare_access_audit")).checkRoot, false);
    assert.equal((await last("prepare_access_audit")).checkSudo, true);
    await p.setViewportSize({ width: 720, height: 480 });
    await boot("longAudit");
    await p.locator(".pick").filter({hasText: "С".repeat(64)}).click();
    await openAudit.click();
    await scope.getByText("С".repeat(64), {exact: true}).waitFor();
    assert.equal(await scope.locator("code").innerText(), await p.evaluate(() => {
      const profile = mocks.list_profiles[0];
      return profile.user + "@" + profile.host + ":" + profile.port;
    }));
    await scopeDetails.click();
    assert(await scope.evaluate(el => el.scrollHeight > el.clientHeight));
    await assertNarrowAuditDialog();
    await scope.focus();
    await p.keyboard.press("End");
    await p.waitForFunction(() => {
      const area = document.querySelector(".audit-confirm-scope");
      return area.scrollTop > 0;
    });
    await p.keyboard.press("Tab");
    assert(await journalPeriod.evaluate(el => el === document.activeElement));
    await p.keyboard.press("Tab");
    assert(await scopeDetails.evaluate(el => el === document.activeElement));
    await p.keyboard.press("Tab");
    assert(await rootConsent.evaluate(el => el === document.activeElement));
    await p.keyboard.press("Tab");
    assert(await sudoConsent.evaluate(el => el === document.activeElement));
    await p.keyboard.press("Tab");
    assert(await accountsConsent.evaluate(el => el === document.activeElement));
    await p.keyboard.press("Tab");
    assert(await addressConsent.evaluate(el => el === document.activeElement));
    await p.keyboard.press("Tab");
    assert(await exact("Отмена").evaluate(el => el === document.activeElement));
    await p.keyboard.press("Tab");
    assert(await startAudit.evaluate(el => el === document.activeElement));
    await assertNarrowAuditDialog();
    await escape();
    console.log("PASS independent root simulation and one-time sudo consent, reset, cached report, narrow keyboard navigation and long profile dialog");
    // The local access matrix covers each profile once, including aliases sharing an address.
    await p.setViewportSize({ width: 1200, height: 800 });
    await p.emulateMedia({ colorScheme: "light" });
    await boot("matrix");
    await p.waitForFunction(() => calls.some(([cmd]) => cmd === "last_access_audit"));
    await p.evaluate(() => { calls = []; });
    await exact("Доступ").click();
    const matrix = p.locator(".matrix-page");
    const openDetailedMatrix = async () => {
      await exact("Доступ").click();
      await exact("Подробный вид").click();
    };
    const shortRows = matrix.locator(".review-profiles > li");
    await shortRows.first().waitFor();
    assert.equal(await shortRows.count(), 7);
    assert.equal(await shortRows.nth(2).locator(".review-advice").count(), 0);
    assert.equal(await matrix.locator(".matrix-row").count(), 0);
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-brief.png"});
    await shortRows.first().locator("summary").click();
    assert((await shortRows.first().locator(".review-advice:visible").count()) > 1);
    const briefFilter = matrix.getByRole("combobox", {name: "Фильтр сводки"});
    await briefFilter.selectOption("attention");
    const filteredCount = await shortRows.count();
    assert(filteredCount > 0 && filteredCount < 7);
    await exact("Подробный вид").click();
    assert.equal(await matrix.locator(".matrix-row").count(), filteredCount);
    await exact("Краткий вид").click();
    assert.equal(await briefFilter.inputValue(), "attention");
    await briefFilter.selectOption("all");
    await exact("По отпечаткам").click();
    const placementDetails = matrix.locator(".matrix-key-group > details").first();
    assert(!(await placementDetails.locator(".matrix-placements").isVisible()));
    await placementDetails.locator(":scope > summary").click();
    assert(await placementDetails.locator(".matrix-placements").isVisible());
    await exact("По профилям").click();
    await exact("Подробный вид").click();
    await matrix.getByText("Полное покрытие стандартного файла — 2 из 7 профилей", { exact: false }).waitFor();
    assert.deepEqual(await p.evaluate(() => calls), [["access_matrix", {}]]);
    assert.equal(await matrix.locator(".matrix-row").count(), 7);
    await matrix.getByText("Файл отсутствует", { exact: true }).waitFor();
    await matrix.getByText("Нет общих отпечатков для сравнения опций", { exact: true }).waitFor();
    await matrix.getByText("Чтение недоступно · содержимое неизвестно", { exact: true }).waitFor();
    await matrix.getByText("Частичное чтение · часть строк пропущена", { exact: true }).waitFor();
    await matrix.getByText("Ключ хоста не подтверждён", { exact: true }).waitFor();
    await matrix.getByText("Нужен ключ для SSH-входа", { exact: true }).waitFor();
    await matrix.getByText("Нет доступного отчёта", { exact: true }).waitFor();
    await matrix.getByText("Только в памяти до выхода", { exact: true }).waitFor();
    const policyRows = matrix.locator(".matrix-row");
    const firstPolicy = policyRows.nth(0).locator(".matrix-policy");
    const globalPolicy = policyRows.nth(1).locator(".matrix-policy");
    await firstPolicy.locator(".audit-findings").getByText("Пароль может быть единственным методом", { exact: true }).waitFor();
    await globalPolicy.locator(".audit-findings").getByText("Общие настройки без Match. Правила для этой учётной записи неизвестны.", { exact: true }).waitFor();
    assert.equal(await globalPolicy.locator(".auth-summary-incomplete").count(), 0);
    assert.equal(await globalPolicy.getByText("Пароль может быть единственным методом", { exact: true }).count(), 0);
    await policyRows.nth(4).getByText("Учётная запись с UID 0", { exact: true }).waitFor();
    const legacyPolicy = policyRows.nth(3).locator(".matrix-policy");
    await legacyPolicy.locator(".audit-findings").getByText("Политика входа неизвестна", { exact: true }).waitFor();
    await legacyPolicy.locator('[data-auth-scope="legacy"][data-auth-incomplete="true"]').waitFor();
    assert.equal(await legacyPolicy.getByText("Пароль может быть единственным методом", { exact: true }).count(), 0);
    await globalPolicy.locator(".audit-policy-evidence summary").click();
    await globalPolicy.getByText(/sshd -G · общая конфигурация/).waitFor();
    assert.equal(await globalPolicy.getByText("Не применимо", { exact: true }).count(), 2);
    const globalMatrixEvidence = globalPolicy.locator(".audit-evidence-body");
    assert.equal(await globalMatrixEvidence.getByText(/в контексте этого подключения/).count(), 0);
    assert.equal(await globalMatrixEvidence.getByText(/PermitRootLogin получен в контексте текущей учётной записи/).count(), 0);
    await noOverflow();
    await globalPolicy.locator(".audit-policy-evidence summary").click();
    await legacyPolicy.locator(".audit-policy-evidence summary").click();
    const legacyMatrixEvidence = legacyPolicy.locator(".audit-evidence-body");
    await legacyMatrixEvidence.getByText(/Предыдущий формат снимка · источник не уточнён/).waitFor();
    assert.equal(await legacyMatrixEvidence.getByText(/в контексте этого подключения/).count(), 0);
    assert.equal(await legacyMatrixEvidence.getByText(/PermitRootLogin получен в контексте текущей учётной записи/).count(), 0);
    await noOverflow();
    await legacyPolicy.locator(".audit-policy-evidence summary").click();
    await firstPolicy.locator(".audit-policy-evidence summary").click();
    const accountMatrixEvidence = firstPolicy.locator(".audit-evidence-body");
    await accountMatrixEvidence.getByText(/в контексте этого подключения/).waitFor();
    await accountMatrixEvidence.getByText(/PermitRootLogin получен в контексте текущей учётной записи/).waitFor();
    await noOverflow();
    await firstPolicy.locator(".audit-policy-evidence summary").click();
    await noOverflow();
    assert.equal(await exact("Доступ").getAttribute("aria-current"), "page");
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix.png", animations: "disabled"});
    const matrixFilter = matrix.getByRole("combobox", { name: "Фильтр сводки" });
    const matrixAuthSummary = matrix.locator(".matrix-auth-summary");
    const authButton = filter => matrixAuthSummary.locator(`[data-auth-filter="${filter}"]`);
    const authCounts = async () => (await matrixAuthSummary.locator("strong").allTextContents()).map(Number);
    const authSearch = matrix.getByRole("searchbox", { name: "Профиль, адрес, логин или SHA256" });
    const policyCount = status => matrix.locator(`[data-policy-count="${status}"] strong`);
    const policyCounts = async () => Promise.all(
      ["context", "global", "file", "unavailable", "legacy", "missing"].map(async status => Number(await policyCount(status).innerText())));
    assert.equal(await matrixFilter.locator('option[value="policyLegacy"]').innerText(), "Нет данных о покрытии");
    assert.deepEqual(await policyCounts(), [1, 1, 0, 0, 2, 3]);
    assert.equal(await matrix.locator(".matrix-sudo-counts").count(), 0);
    assert.equal(await matrixFilter.locator('option[value="sudoRequested"]').count(), 1);
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      window.savedCoverageRows = structuredClone(rows);
      rows[5].state = "available";
      rows[5].snapshot = structuredClone(rows[3].snapshot);
      rows[3].snapshot.report.policy = null;
      const gap = {
        reason: "probe", test: "no_host_keys", contextual: "unsupported", global: "unsupported",
        file: { status: "read", include: true, match_block: true,
          password: "yes", keyboard: null, pubkey: "no", root: null },
      };
      rows[3].snapshot.report.policy_gap = gap;
      rows[2].snapshot = structuredClone(rows[3].snapshot);
      rows[4].snapshot.report.policy_gap = {
        reason: "uid_zero", test: null, contextual: null, global: null, file: null,
      };
      window.policyRefreshStart = calls.length;
    });
    await exact("Обновить сводку").click();
    await policyCount("file").filter({hasText: "1"}).waitFor();
    assert.deepEqual(await policyCounts(), [1, 1, 1, 1, 1, 2]);
    for (const [filter, status] of [
      ["policyContext", "context"], ["policyGlobal", "global"], ["policyFile", "file"],
      ["policyUnavailable", "unavailable"], ["policyLegacy", "legacy"], ["policyMissing", "missing"],
    ]) {
      await matrixFilter.selectOption(filter);
      assert.equal(await policyRows.count(), status === "missing" ? 2 : 1);
      assert.equal(await matrix.locator(`.matrix-policy-gap[data-policy-status="${status}"]`).count(), status === "missing" ? 0 : 1);
    }
    assert.equal(await matrix.locator(".matrix-policy-gap").count(), 0);
    await matrixFilter.selectOption("policyFile");
    const fileGap = matrix.locator('[data-policy-status="file"]');
    const fileProfile = await policyRows.locator(".matrix-profile > b").innerText();
    await authSearch.fill("no_host_keys");
    assert.equal(await policyRows.count(), 0);
    await authSearch.fill(fileProfile);
    assert.equal(await policyRows.count(), 1);
    await authSearch.fill("");
    await p.setViewportSize({ width: 720, height: 480 });
    await fileGap.locator("summary svg.lucide-chevron-down").waitFor({state: "visible"});
    assert.equal(await fileGap.getAttribute("open"), null);
    await fileGap.locator("summary").focus();
    await p.keyboard.press("Enter");
    await fileGap.locator('[data-policy-coverage="file"]').waitFor({state: "visible"});
    assert.notEqual(await fileGap.getAttribute("open"), null);
    await fileGap.getByText("PasswordAuthentication", {exact: true}).waitFor({state: "visible"});
    await fileGap.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-policy-gap.png", animations: "disabled"});
    assert(!/Пароль может быть единственным методом/.test(await policyRows.innerText()));
    await p.evaluate(() => { mocks.access_matrix.rows[3].state = "untrusted"; });
    await exact("Обновить сводку").click();
    await policyCount("file").filter({hasText: "0"}).waitFor();
    assert.equal(await matrixFilter.inputValue(), "policyFile");
    assert.equal(await policyRows.count(), 0);
    assert.deepEqual(await policyCounts(), [1, 1, 0, 1, 1, 3]);
    await matrix.getByRole("button", { name: "По отпечаткам", exact: true }).click();
    assert.equal(await matrixFilter.locator('option[value="policyFile"]').count(), 0);
    assert.equal(await matrix.locator(".matrix-policy-counts").count(), 0);
    await matrix.getByRole("button", { name: "По профилям", exact: true }).click();
    assert.deepEqual(await p.evaluate(() => calls.slice(window.policyRefreshStart).map(([cmd]) => cmd)), ["access_matrix", "access_matrix"]);
    await p.evaluate(() => { mocks.access_matrix.rows = window.savedCoverageRows; });
    await exact("Обновить сводку").click();
    await policyCount("file").filter({hasText: "0"}).waitFor();
    await matrixFilter.selectOption("all");
    await p.setViewportSize({ width: 1200, height: 800 });
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      window.savedSudoRows = structuredClone(rows);
      rows[0].snapshot.report.sudo_policy = "ok";
      rows[0].snapshot.report.policy.details.source = "sshd_t";
      rows[1].snapshot.report.sudo_policy = "password_required";
      rows[1].snapshot.report.policy_gap = { reason: "probe", test: "denied", contextual: "failed", global: "ok", file: { status: "unreadable" } };
      rows[4].snapshot.report.sudo_policy = "uid_zero";
      rows[4].snapshot.report.policy_gap = { reason: "uid_zero", test: null, contextual: null, global: null, file: null };
      rows[3].snapshot.report.sudo_policy = "not_needed";
      rows[3].snapshot.report.policy = structuredClone(rows[0].snapshot.report.policy);
      rows[2].snapshot = structuredClone(rows[0].snapshot); // hidden by the row state
    });
    await exact("Обновить сводку").click();
    await matrix.locator('[data-sudo-count="sudoRequested"] strong', {hasText: "4"}).waitFor();
    for (const [filter, count] of [["sudoRequested",4], ["sudoSuccess",1], ["sudoNotNeeded",1], ["sudoNoResult",2]]) {
      assert.equal(await matrix.locator(`[data-sudo-count="${filter}"] strong`).innerText(), String(count));
      await matrixFilter.selectOption(filter);
      assert.equal(await policyRows.count(), count);
      assert.equal(await matrix.locator("[data-sudo-policy]").count(), count);
    }
    await matrix.locator('[data-sudo-policy="password_required"]').getByText("Сохранён результат обычной проверки.", {exact:true}).waitFor();
    await matrix.locator('[data-sudo-policy="uid_zero"]').waitFor();
    await matrixFilter.selectOption("sudoRequested");
    const sudoMatrixEvidence = policyRows.filter({has: p.locator('[data-sudo-policy="ok"]')}).locator(".audit-policy-evidence");
    await sudoMatrixEvidence.locator("summary").click();
    await sudoMatrixEvidence.getByText("Права на другие команды sudo и фактический вход root не проверялись.", {exact: true}).waitFor();
    assert.equal(await sudoMatrixEvidence.getByText("Повышение привилегий и фактический прямой вход root не проверены.", {exact: true}).count(), 0);
    await sudoMatrixEvidence.locator("summary").click();
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-sudo-policy.png", animations:"disabled"});
    await p.setViewportSize({width:720,height:480});
    await noOverflow();
    await matrix.getByRole("button", { name: "По отпечаткам", exact: true }).click();
    assert.equal(await matrixFilter.locator('option[value="sudoRequested"]').count(), 0);
    assert.equal(await matrix.locator(".matrix-sudo-counts").count(), 0);
    await matrix.getByRole("button", { name: "По профилям", exact: true }).click();
    await p.evaluate(() => { mocks.access_matrix.rows = window.savedSudoRows; });
    await exact("Обновить сводку").click();
    await matrixFilter.selectOption("all");
    await matrix.locator(".matrix-sudo-counts").waitFor({state: "detached"});
    await p.setViewportSize({width:1200,height:800});
    console.log("PASS matrix sudo filters exclude hidden, missing and ordinary snapshots");
    console.log("PASS matrix policy coverage groups, legacy, concealed snapshots, search, refresh and compact disclosure");
    const loginRulesCoverage = count => matrix.getByText(`Правила входа для проверенной учётной записи определены по ${count} из 7 профилей на дату снимков.`, { exact: true });
    await loginRulesCoverage(0).waitFor();
    await matrixFilter.selectOption("loginRulesMissing");
    assert.equal(await policyRows.count(), 7);
    assert.equal(await matrix.locator('[data-login-rules="missing"]').count(), 4);
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      window.savedLoginRulesRows = structuredClone(rows);
      const absent = { allow_users: "absent", deny_users: "absent", allow_groups: "absent", deny_groups: "absent" };
      rows[0].snapshot.report.policy.details.login_rules = { ...absent, deny_groups: "match", allow_users: "unknown" };
      rows[1].snapshot.report.policy.details.login_rules = { ...absent, allow_users: "configured" };
      rows[2].snapshot = structuredClone(rows[0].snapshot);
      rows[3].snapshot.report.policy = structuredClone(rows[0].snapshot.report.policy);
      rows[3].snapshot.report.policy.details.login_rules = { ...absent, allow_groups: "match", deny_users: "no_match" };
      rows[4].snapshot.report.uid = 1000;
      rows[4].snapshot.report.policy = structuredClone(rows[0].snapshot.report.policy);
      rows[4].snapshot.report.policy.details.login_rules = absent;
      window.loginRulesMatrixCallStart = calls.length;
    });
    await exact("Обновить сводку").click();
    await loginRulesCoverage(3).waitFor();
    assert.equal(await policyRows.count(), 3);
    await matrix.getByText("Ключ хоста не подтверждён", { exact: true }).waitFor();
    assert.equal(await matrix.locator("[data-login-rules]").count(), 0);
    for (const [filter, status] of [["loginRulesBlocked", "blocked"], ["loginRulesMatched", "matched"], ["loginRulesAbsent", "absent"], ["loginRulesGlobal", "global"]]) {
      await matrixFilter.selectOption(filter);
      assert.equal(await policyRows.count(), 1);
      await matrix.locator(`[data-login-rules="${status}"]`).waitFor();
    }
    await matrix.locator('[data-login-rules="global"] summary').click();
    await matrix.locator('[data-login-rules="global"] [data-rule-state="configured"]').waitFor();
    assert.equal(await matrix.locator('[data-login-rules="global"] [data-rule-state="match"]').count(), 0);
    await matrixFilter.selectOption("loginRulesBlocked");
    await authSearch.fill("Рабочий VPS");
    assert.equal(await policyRows.count(), 0);
    await authSearch.fill("Домашний сервер");
    assert.equal(await policyRows.count(), 1);
    await authSearch.fill("");
    const loginRulesDetail = matrix.locator('[data-login-rules="blocked"]');
    await p.setViewportSize({ width: 720, height: 480 });
    await loginRulesDetail.locator("summary").focus();
    await p.keyboard.press("Enter");
    await loginRulesDetail.locator('[data-rule="deny_groups"][data-rule-state="match"]').waitFor({ state: "visible" });
    await loginRulesDetail.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-login-rules.png", animations: "disabled"});
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      rows[0].snapshot.report.policy.details.login_rules.deny_groups = "unknown";
      delete rows[3].snapshot.report.policy.details.login_rules;
    });
    await exact("Обновить сводку").click();
    await loginRulesCoverage(1).waitFor();
    assert.equal(await matrixFilter.inputValue(), "loginRulesBlocked");
    assert.equal(await policyRows.count(), 0);
    await matrixFilter.selectOption("loginRulesUnknown");
    assert.equal(await policyRows.count(), 1);
    await matrix.locator('[data-login-rules="unknown"]').waitFor();
    await matrixFilter.selectOption("loginRulesMissing");
    assert.equal(await policyRows.count(), 4);
    assert.equal(await matrix.locator('[data-login-rules="missing"]').count(), 1);
    await matrix.getByRole("button", { name: "По отпечаткам", exact: true }).click();
    assert.equal(await matrixFilter.locator('option[value="loginRulesBlocked"]').count(), 0);
    assert.equal(await matrix.locator("[data-login-rules]").count(), 0);
    assert.deepEqual(await p.evaluate(() => calls.slice(window.loginRulesMatrixCallStart).map(([cmd]) => cmd)), ["access_matrix", "access_matrix"]);
    await matrix.getByRole("button", { name: "По профилям", exact: true }).click();
    await p.evaluate(() => { mocks.access_matrix.rows = window.savedLoginRulesRows; });
    await exact("Обновить сводку").click();
    await loginRulesCoverage(0).waitFor();
    await matrixFilter.selectOption("all");
    await p.setViewportSize({ width: 1200, height: 800 });
    console.log("PASS login rules matrix coverage, filters, stale untrusted snapshots, search, replacement and compact disclosure");
    const ruleChangesCounts = (changed, restricted, relaxed, lost) => matrix.getByText(
      `Профили по сравнению списков · изменения ${changed} · новые ограничения ${restricted} · снятые ограничения ${relaxed} · потеря результата ${lost}. Группы могут пересекаться.`,
      { exact: true });
    await ruleChangesCounts(0, 0, 0, 0).waitFor();
    await matrixFilter.selectOption("loginRulesChanged");
    assert.equal(await policyRows.count(), 0);
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      window.savedLoginChangesRows = structuredClone(rows);
      const first = rows[0].snapshot;
      const change = (field, before, after) => ({ field, before, after, previous_ms: first.checked_ms - 3600000 });
      first.comparison.changes.push(
        change("allow_users", "absent", "no_match"),
        change("deny_users", "no_match", "match"),
        change("allow_groups", "no_match", "match"),
        change("deny_groups", "match", null));
      first.report.policy.details.login_rules = { allow_users: "no_match", deny_users: "match", allow_groups: "match", deny_groups: "unknown" };
      rows[1].snapshot.comparison.changes.push(change("allow_users", "absent", "configured"));
      rows[1].snapshot.report.policy.details.login_rules = { allow_users: "configured", deny_users: "absent", allow_groups: "absent", deny_groups: "absent" };
      rows[2].snapshot = structuredClone(first);
      rows[3].snapshot.comparison = {
        policy_scope: "context", policy_status: "different_context",
        changes: [change("deny_groups", "absent", "match")],
      };
      rows[4].snapshot.comparison.policy_lost = true;
      window.loginChangesCallStart = calls.length;
    });
    await exact("Обновить сводку").click();
    await ruleChangesCounts(2, 1, 1, 1).waitFor();
    assert.equal(await matrixFilter.inputValue(), "loginRulesChanged");
    assert.equal(await policyRows.count(), 2);
    assert.equal(await matrixFilter.locator('option[value="loginRulesRestricted"]').textContent(), "Новые ограничения по спискам · 1");
    for (const filter of ["loginRulesRestricted", "loginRulesRelaxed", "loginRulesLost"]) {
      await matrixFilter.selectOption(filter);
      assert.equal(await policyRows.count(), 1);
      await policyRows.first().getByText("Домашний сервер", { exact: true }).waitFor();
    }
    await authSearch.fill("Рабочий VPS");
    assert.equal(await policyRows.count(), 0);
    await authSearch.fill("Домашний сервер");
    assert.equal(await policyRows.count(), 1);
    await authSearch.fill("");
    await matrixFilter.selectOption("changed");
    assert.equal(await policyRows.count(), 2);
    await matrixFilter.selectOption("visibilityLost");
    assert.equal(await policyRows.count(), 3);
    await matrixFilter.selectOption("loginRulesRestricted");
    const ruleChangesDetail = policyRows.first().locator(".audit-diff-details");
    await p.setViewportSize({ width: 720, height: 480 });
    await ruleChangesDetail.locator("summary").focus();
    await p.keyboard.press("Enter");
    await ruleChangesDetail.locator(".audit-diff-list").getByText("AllowUsers", { exact: true }).waitFor({ state: "visible" });
    await ruleChangesDetail.getByText("DenyGroups", { exact: true }).waitFor({ state: "visible" });
    assert.equal(await ruleChangesDetail.locator('[data-rule-change="restricted"]').count(), 2);
    assert.equal(await ruleChangesDetail.locator('[data-rule-change="relaxed"]').count(), 1);
    assert.equal(await ruleChangesDetail.locator('[data-rule-change="lost"]').count(), 1);
    await ruleChangesDetail.getByText("AllowUsers", { exact: true }).evaluate(e => e.closest("li").scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-rule-changes.png", animations: "disabled"});
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      rows[0].snapshot.comparison.changes = [];
    });
    await exact("Обновить сводку").click();
    await ruleChangesCounts(1, 0, 0, 0).waitFor();
    assert.equal(await matrixFilter.inputValue(), "loginRulesRestricted");
    assert.equal(await policyRows.count(), 0);
    await matrix.getByRole("button", { name: "По отпечаткам", exact: true }).click();
    assert.equal(await matrixFilter.locator('option[value="loginRulesRestricted"]').count(), 0);
    assert.equal(await matrix.locator(".matrix-login-changes").count(), 0);
    await matrix.getByRole("button", { name: "По профилям", exact: true }).click();
    assert.deepEqual(await p.evaluate(() => calls.slice(window.loginChangesCallStart).map(([cmd]) => cmd)), ["access_matrix", "access_matrix"]);
    await p.evaluate(() => { mocks.access_matrix.rows = window.savedLoginChangesRows; });
    await exact("Обновить сводку").click();
    await ruleChangesCounts(0, 0, 0, 0).waitFor();
    await matrixFilter.selectOption("all");
    await p.setViewportSize({ width: 1200, height: 800 });
    console.log("PASS login rule changes matrix counts, overlapping categories, hidden snapshots, search and refresh");
    // The path belongs to the account snapshot, including when a hidden row retains a snapshot.
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      window.savedLoginPathRows = structuredClone(rows);
      const clear = structuredClone(rows[0].snapshot.report);
      Object.assign(clear, {
        uid: 1000, home_mode: "0755", home_owner_ok: true,
        dir_mode: "0700", dir_owner_ok: true, file_mode: "0600", file_owner_ok: true,
        keys_state: "ok", keys: [{ ...clear.keys[0], restricted: false, options: [] }],
      });
      clear.policy.details.login_rules = {
        allow_users: "absent", deny_users: "absent", allow_groups: "absent", deny_groups: "absent",
      };
      rows[0].snapshot.report = clear;
      rows[1].snapshot.report = structuredClone(clear);
      rows[1].snapshot.report.policy.pubkey = "no";
      rows[3].snapshot.report = structuredClone(clear);
      rows[3].snapshot.report.policy.methods = "configured";
      rows[3].snapshot.report.policy.details.chains = [["publickey", "password"]];
      rows[4].snapshot.report = structuredClone(clear);
      rows[4].snapshot.report.policy.details.source = "sshd_global";
      rows[4].snapshot.report.policy.details.restrictions.context_id = null;
      rows[2].snapshot = structuredClone(rows[1].snapshot);
      rows[5].snapshot = structuredClone(rows[4].snapshot);
      rows[0].snapshot.report.keys.push(
        { ...clear.keys[0], line: 2, restricted: true, options: ["from"] },
        { ...clear.keys[0], fingerprint: "SHA256:fixture-only-ca", line: 3, restricted: true, options: ["cert-authority"] });
      rows[2].snapshot.report.keys.push({ ...clear.keys[0], fingerprint: "SHA256:fixture-hidden-key", line: 4 });
      window.loginPathMatrixCallStart = calls.length;
    });
    await exact("Обновить сводку").click();
    await matrix.locator('.login-path[data-status="clear"] summary').waitFor();
    assert.equal(await matrix.locator(".login-path").count(), 4);
    for (const [filter, status] of [["loginPathBlocked", "blocked"], ["loginPathUnknown", "unknown"], ["loginPathConditional", "conditional"], ["loginPathClear", "clear"]]) {
      await matrixFilter.selectOption(filter);
      assert.equal(await policyRows.count(), 1);
      await policyRows.locator(`.login-path[data-status="${status}"] summary`).waitFor();
    }
    await authSearch.fill("Рабочий VPS");
    assert.equal(await policyRows.count(), 0);
    await authSearch.fill("Домашний сервер");
    assert.equal(await policyRows.count(), 1);
    await authSearch.fill("");
    await matrixFilter.selectOption("loginPathBlocked");
    const loginPathDetail = policyRows.locator(".login-path");
    await p.setViewportSize({ width: 720, height: 480 });
    await loginPathDetail.locator("summary").focus();
    await p.keyboard.press("Enter");
    assert.equal(await loginPathDetail.getAttribute("open"), "");
    await loginPathDetail.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-login-path.png", animations: "disabled"});
    await matrix.getByRole("button", { name: "По отпечаткам", exact: true }).click();
    assert.equal(await matrixFilter.locator('option[value="loginPathBlocked"]').count(), 0);
    assert.equal(await matrix.locator(".login-path").count(), 0);
    await matrixFilter.selectOption("all");
    const fingerprintPathGroups = matrix.locator(".matrix-key-group");
    const fingerprintPathShared = fingerprintPathGroups.filter({ hasText: "Рабочий VPS" });
    assert.equal(await fingerprintPathGroups.count(), 2);
    assert.equal(await matrix.locator(".fingerprint-path").count(), 5);
    assert.equal(await fingerprintPathShared.locator(".fingerprint-path").count(), 4);
    assert.equal(await matrix.getByText("SHA256:fixture-hidden-key", { exact: true }).count(), 0);
    for (const [filter, status, groups] of [["fingerprintPathBlocked", "blocked", 2], ["fingerprintPathUnknown", "unknown", 1], ["fingerprintPathConditional", "conditional", 1], ["fingerprintPathClear", "clear", 1]]) {
      await matrixFilter.selectOption(filter);
      assert.equal(await fingerprintPathGroups.count(), groups);
      assert.equal(await matrix.locator(`.fingerprint-path[data-status="${status}"]`).count(), groups);
      assert.equal(await fingerprintPathShared.locator(".matrix-context-placement").count(), 3);
    }
    await authSearch.fill("Рабочий VPS");
    assert.equal(await fingerprintPathGroups.count(), 0);
    await authSearch.fill("SHA256:fixture-only-ca");
    assert.equal(await fingerprintPathGroups.count(), 0);
    await authSearch.fill("Домашний сервер");
    assert.equal(await fingerprintPathGroups.count(), 1);
    const fingerprintPathDetail = fingerprintPathShared.locator('.fingerprint-path[data-status="clear"]');
    await fingerprintPathDetail.locator("summary").focus();
    await p.keyboard.press("Enter");
    assert.equal(await fingerprintPathDetail.getAttribute("open"), "");
    await fingerprintPathDetail.locator('[data-line="1"][data-kind="plain"]').waitFor();
    await fingerprintPathDetail.locator('[data-line="2"][data-kind="options"]').waitFor();
    assert.equal(await fingerprintPathDetail.locator('[data-line="3"]').count(), 0);
    assert((await fingerprintPathDetail.boundingBox()).width > 450);
    await fingerprintPathDetail.locator("summary").evaluate(e => e.scrollIntoView({ block: "center" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-fingerprint-path.png", animations: "disabled"});
    await matrixFilter.selectOption("fingerprintPathBlocked");
    assert.equal(await fingerprintPathGroups.count(), 1);
    await fingerprintPathGroups.getByText("SHA256:fixture-only-ca", { exact: true }).waitFor();
    await authSearch.fill("");
    await matrixFilter.selectOption("all");
    await matrix.getByRole("button", { name: "По профилям", exact: true }).click();
    assert.equal(await matrixFilter.locator('option[value="fingerprintPathBlocked"]').count(), 0);
    assert.equal(await matrix.locator(".fingerprint-path").count(), 0);
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      const legacy = structuredClone(rows[0].snapshot.report);
      delete legacy.policy.details.restrictions;
      delete legacy.policy.details.login_rules;
      rows[4].snapshot.report = legacy;
    });
    await exact("Обновить сводку").click();
    await matrixFilter.selectOption("loginPathUnknown");
    const legacyPathRow = policyRows.filter({hasText: "Тестовый сервер"});
    const legacyPath = legacyPathRow.locator('.login-path[data-status="unknown"]');
    await legacyPathRow.locator('.key-access[data-key-access="single"] summary')
      .getByText("Ключ может быть единственным шагом", {exact: true}).waitFor();
    await legacyPath.locator("summary").click();
    await legacyPath.getByText(/Без идентификатора контекста отдельные сохранённые настройки могут быть видны, но их недостаточно для общей оценки/).waitFor();
    assert.equal(await policyRows.count(), 1);
    assert.deepEqual(await p.evaluate(() => calls.slice(window.loginPathMatrixCallStart).map(([cmd]) => cmd)), ["access_matrix", "access_matrix"]);
    await p.evaluate(() => { mocks.access_matrix.rows = window.savedLoginPathRows; });
    await exact("Обновить сводку").click();
    await matrixFilter.selectOption("all");
    await p.setViewportSize({ width: 1200, height: 800 });
    console.log("PASS matrix login path statuses, hidden snapshots, search and compact disclosure");
    console.log("PASS matrix fingerprint path statuses, scoped duplicates and CA, context placements, search and compact disclosure");
    // The optional calculation is scoped to the visible snapshot and independent of the audited UID.
    const rootMatrixCoverage = count => matrix.getByText(`Значение PermitRootLogin в имитации для root известно по ${count} из 7 профилей на дату снимков.`, { exact: true });
    await rootMatrixCoverage(0).waitFor();
    assert.equal(await matrix.locator(".root-policy").count(), 0);
    await matrixFilter.selectOption("rootMissing");
    assert.equal(await policyRows.count(), 7);
    await matrixFilter.selectOption("uidZero");
    assert.equal(await policyRows.count(), 1);
    assert.equal(await matrix.locator(".root-policy").count(), 0);
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      window.savedRootRows = structuredClone(rows);
      rows[0].snapshot.report.policy.root = "no";
      rows[0].snapshot.report.root_policy = { source: "sshd_t", permit_root_login: "yes" };
      rows[1].snapshot.report.root_policy = { source: "sshd_g", permit_root_login: "no" };
      rows[2].snapshot = structuredClone(rows[0].snapshot);
      rows[2].snapshot.report.uid = 0;
      rows[3].snapshot.report.root_policy = { source: "sshd_t", permit_root_login: "prohibit-password" };
      rows[4].snapshot.report.root_policy = { source: "unavailable", permit_root_login: null };
      window.rootMatrixCallStart = calls.length;
    });
    await exact("Обновить сводку").click();
    await rootMatrixCoverage(3).waitFor();
    assert.equal(await policyRows.count(), 1);
    await matrix.locator('[data-root-policy="unavailable"]').waitFor();
    for (const [filter, value] of [
      ["rootYes", "yes"], ["rootNo", "no"], ["rootProhibitPassword", "prohibit-password"], ["rootUnavailable", "unavailable"],
    ]) {
      await matrixFilter.selectOption(filter);
      assert.equal(await policyRows.count(), 1);
      await matrix.locator(`[data-root-policy="${value}"]`).waitFor();
    }
    await matrixFilter.selectOption("rootMissing");
    assert.equal(await policyRows.count(), 3);
    await matrix.getByText("Ключ хоста не подтверждён", { exact: true }).waitFor();
    assert.equal(await matrix.locator(".root-policy").count(), 0);
    await matrixFilter.selectOption("rootYes");
    await authSearch.fill("Рабочий VPS");
    assert.equal(await policyRows.count(), 0);
    await authSearch.fill("Домашний сервер");
    assert.equal(await policyRows.count(), 1);
    await authSearch.fill("");
    const rootMatrixDetail = matrix.locator('[data-root-policy="yes"]');
    await p.setViewportSize({ width: 720, height: 480 });
    await rootMatrixDetail.locator("summary").focus();
    await p.keyboard.press("Enter");
    await rootMatrixDetail.getByText(/PermitRootLogin в политике проверенной учётной записи может отличаться/).waitFor({state: "visible"});
    await rootMatrixDetail.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/root-matrix.png", animations: "disabled"});
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      delete rows[0].snapshot.report.root_policy;
      rows[1].snapshot.report.root_policy = { source: "sshd_g", permit_root_login: "forced-commands-only" };
    });
    await exact("Обновить сводку").click();
    await rootMatrixCoverage(2).waitFor();
    assert.equal(await matrixFilter.inputValue(), "rootYes");
    assert.equal(await policyRows.count(), 0);
    await matrixFilter.selectOption("rootForcedCommands");
    assert.equal(await policyRows.count(), 1);
    const forcedMatrixDetail = matrix.locator('[data-root-policy="forced-commands-only"]');
    await forcedMatrixDetail.locator("summary").click();
    await forcedMatrixDetail.getByText(/заданной принудительной командой/).waitFor({state: "visible"});
    await noOverflow();
    await matrixFilter.selectOption("rootMissing");
    assert.equal(await policyRows.count(), 4);
    assert.deepEqual(await p.evaluate(() => calls.slice(window.rootMatrixCallStart).map(([cmd]) => cmd)), ["access_matrix", "access_matrix"]);
    await matrix.getByRole("button", { name: "По отпечаткам", exact: true }).click();
    assert.equal(await matrixFilter.locator('option[value="rootYes"]').count(), 0);
    assert.equal(await matrix.locator(".root-policy").count(), 0);
    await matrix.getByRole("button", { name: "По профилям", exact: true }).click();
    await p.evaluate(() => { mocks.access_matrix.rows = window.savedRootRows; });
    await exact("Обновить сводку").click();
    await rootMatrixCoverage(0).waitFor();
    await matrixFilter.selectOption("all");
    await p.setViewportSize({ width: 1200, height: 800 });
    console.log("PASS root matrix simulation filters, observed coverage, UID independence, stale snapshot, search and compact disclosure");
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      window.savedAuthRows = structuredClone(rows);
      const policy = rows[0].snapshot.report.policy;
      Object.assign(policy, { methods: "configured", keyboard: "yes" });
      policy.details.chains = [["password"], ["publickey", "password"], ["publickey", "keyboard-interactive:pam"]];
      rows[3].snapshot.report.policy = structuredClone(policy);
      rows[3].snapshot.report.policy.details.chains = [["publickey", "password"]];
      rows[4].snapshot.report.uid = 1000;
      rows[4].snapshot.report.policy = { ...policy, details: null };
      // Stale data must never leak into an untrusted profile's summary.
      rows[2].snapshot = structuredClone(rows[0].snapshot);
      window.authRefreshCallStart = calls.length;
    });
    await exact("Обновить сводку").click();
    await authButton("authAlternative").getByText("1", { exact: true }).waitFor();
    assert.deepEqual(await authCounts(), [1, 2, 1, 1, 1, 5]);
    await firstPolicy.locator('[data-auth-steps="alternative"][data-auth-incomplete="false"]').waitFor();
    assert.equal(await matrix.locator(".auth-summary--compact .auth-summary-flags").count(), 0);
    const firstAuthFindings = firstPolicy.locator(".audit-findings");
    for (const finding of ["Пароль может быть единственным методом", "Задана цепочка с паролем после ключа", "Пароль через PAM не исключён после ключа"]) {
      await firstAuthFindings.getByText(finding, { exact: true }).waitFor();
      assert.equal(await firstPolicy.getByText(finding, { exact: true }).count(), 1);
    }
    await policyRows.nth(1).locator('[data-auth-scope="global"][data-auth-incomplete="true"]').waitFor();
    await policyRows.nth(4).locator('[data-auth-scope="legacy"][data-auth-incomplete="true"]').waitFor();
    assert.equal(await policyRows.nth(2).locator("[data-auth-steps]").count(), 0);
    await authButton("authPasswordChain").click();
    assert.equal(await matrixFilter.inputValue(), "authPasswordChain");
    assert.equal(await policyRows.count(), 2);
    await authSearch.fill("home-alt");
    assert.equal(await policyRows.count(), 1);
    assert.deepEqual(await authCounts(), [1, 2, 1, 1, 1, 5]);
    await matrixFilter.selectOption("authAlternative");
    assert.equal(await authButton("authAlternative").getAttribute("aria-pressed"), "true");
    assert.equal(await policyRows.count(), 0);
    await authSearch.fill("");
    await authButton("authAlternative").focus();
    await p.keyboard.press("Space");
    assert.equal(await matrixFilter.inputValue(), "all");
    await authButton("authIncomplete").click();
    assert.equal(await policyRows.count(), 5);
    await matrixAuthSummary.getByRole("button", { name: "Сбросить фильтр" }).click();
    assert.equal(await policyRows.count(), 7);
    await matrixAuthSummary.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-methods.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await matrixAuthSummary.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-methods-compact.png", animations: "disabled"});
    await p.setViewportSize({ width: 1200, height: 800 });
    await authButton("authRequired").click();
    assert.equal(await policyRows.count(), 1);
    await p.evaluate(() => { mocks.access_matrix.rows[3].snapshot = null; });
    await exact("Обновить сводку").click();
    await authButton("authRequired").getByText("0", { exact: true }).waitFor();
    assert.deepEqual(await authCounts(), [1, 1, 1, 0, 1, 6]);
    assert.equal(await matrixFilter.inputValue(), "authRequired");
    assert.equal(await policyRows.count(), 0);
    assert.deepEqual(await p.evaluate(() => calls.slice(window.authRefreshCallStart).map(([cmd]) => cmd)), ["access_matrix", "access_matrix"]);
    await p.evaluate(() => { mocks.access_matrix.rows = window.savedAuthRows; });
    await exact("Обновить сводку").click();
    await matrixAuthSummary.waitFor();
    await matrixFilter.selectOption("all");
    console.log("PASS auth methods matrix counts, filters, search intersection, refresh and compact layout");
    await matrixFilter.selectOption("accessUnknown");
    assert.equal(await policyRows.count(), 6);
    assert.equal(await matrix.locator(".matrix-access-gap").count(), 3);
    assert.equal(await policyRows.filter({ hasText: "Рабочий VPS" }).locator('[data-key-access="unknown"]').count(), 1);
    await matrix.getByText("Роль стандартного файла определена по 1 из 7 профилей", { exact: false }).waitFor();
    assert.equal(await policyRows.filter({ hasText: "Рабочий VPS" }).count(), 1);
    await matrixFilter.selectOption("accessSingle");
    assert.equal(await policyRows.count(), 1);
    await policyRows.getByText("Домашний сервер", { exact: true }).waitFor();
    await matrixFilter.selectOption("all");
    await p.evaluate(() => {
      const snapshot = mocks.access_matrix.rows[4].snapshot;
      snapshot.report.uid = 1000;
      snapshot.comparison.policy_lost = true;
    });
    await exact("Обновить сводку").click();
    await firstPolicy.getByText("Изменения · 2", { exact: true }).waitFor();
    await globalPolicy.getByText("Потеря видимости · 1", { exact: true }).waitFor();
    await policyRows.nth(4).getByText(/Потеря видимости всей политики/).waitFor();
    await policyRows.nth(3).getByText("Сравнение политики недоступно для прежнего формата.", { exact: true }).waitFor();
    await matrixFilter.selectOption("changed");
    assert.equal(await policyRows.count(), 1);
    await firstPolicy.locator(".audit-diff-details summary").click();
    await firstPolicy.locator(".audit-diff-list").getByText("PasswordAuthentication", { exact: true }).waitFor();
    await firstPolicy.locator(".audit-diff-list").getByText("0775", { exact: true }).waitFor();
    await noOverflow();
    await matrixFilter.selectOption("visibilityLost");
    assert.equal(await policyRows.count(), 2);
    await policyRows.first().getByText("Изменения · 0", { exact: true }).waitFor();
    await policyRows.first().locator(".audit-diff-details summary").click();
    await policyRows.first().locator(".audit-diff-lost").getByText("StrictModes", { exact: true }).waitFor();
    await policyRows.first().locator(".audit-diff-lost").getByText("Значение неизвестно", { exact: true }).waitFor();
    await policyRows.nth(1).getByText(/Сравнение политики сейчас невозможно/).waitFor();
    await p.setViewportSize({ width: 720, height: 480 });
    await noOverflow();
    await p.setViewportSize({ width: 1200, height: 800 });
    console.log("PASS policy and permission changes, per-field loss, whole-policy loss, and separate matrix filters");
    await matrixFilter.selectOption("all");
    await p.evaluate(() => {
      const snapshot = mocks.access_matrix.rows[4].snapshot;
      snapshot.report.uid = 0;
      snapshot.comparison.policy_lost = false;
    });
    await exact("Обновить сводку").click();
    await policyRows.nth(4).getByText("Учётная запись с UID 0", { exact: true }).waitFor();
    await matrixFilter.selectOption("complete");
    assert.equal(await matrix.locator(".matrix-row").count(), 2);
    await matrixFilter.selectOption("unknown");
    assert.equal(await matrix.locator(".matrix-row").count(), 4);
    await matrixFilter.selectOption("attention");
    assert.equal(await matrix.locator(".matrix-row").count(), 2);
    await policyRows.getByText("Домашний сервер", { exact: true }).waitFor();
    await policyRows.getByText("Тестовый сервер", { exact: true }).waitFor();
    await matrixFilter.selectOption("uncertain");
    assert.equal(await matrix.locator(".matrix-row").count(), 6);
    assert.equal(await policyRows.getByText("Домашний сервер", { exact: true }).count(), 0);
    await policyRows.getByText("Домашний (второй профиль)", { exact: true }).waitFor();
    await matrix.getByText("Общие настройки без Match. Правила для этой учётной записи неизвестны.", { exact: true }).waitFor();
    // Both command users are null in the otherwise complete fixture, where the commands are disabled.
    // A single unknown restriction is sufficient to include the first profile in the uncertainty filter.
    await p.evaluate(() => {
      const snapshot = mocks.access_matrix.rows[0].snapshot;
      window.originalFirstPolicy = structuredClone(snapshot.report);
      window.originalFirstComparison = structuredClone(snapshot.comparison);
      snapshot.comparison.changes = [];
      snapshot.report.home_mode = "0755";
      snapshot.report.policy.details.restrictions.gateway_ports = null;
    });
    await exact("Обновить сводку").click();
    await matrix.getByText("Показано профилей — 7 из 7", { exact: false }).waitFor();
    await policyRows.first().getByText("Часть параметров sshd неизвестна", { exact: true }).waitFor();
    await p.evaluate(() => {
      const snapshot = mocks.access_matrix.rows[0].snapshot;
      delete snapshot.report.policy.details.restrictions;
      snapshot.comparison = { policy_scope: "legacy", policy_status: "legacy", changes: [] };
    });
    await exact("Обновить сводку").click();
    await policyRows.first().getByText("Сравнение политики недоступно для прежнего формата.", { exact: true }).waitFor();
    await policyRows.first().getByText("Часть параметров sshd неизвестна", { exact: true }).waitFor();
    await p.evaluate(() => {
      const snapshot = mocks.access_matrix.rows[0].snapshot;
      snapshot.report = window.originalFirstPolicy;
      snapshot.comparison = window.originalFirstComparison;
    });
    await exact("Обновить сводку").click();
    await matrix.getByText("Показано профилей — 6 из 7", { exact: false }).waitFor();
    console.log("PASS missing restriction evidence, single unknown restriction and inapplicable command users");
    await p.evaluate(() => {
      const row = mocks.access_matrix.rows[0].snapshot.report.keys[1];
      window.savedKeyOptions = row.options;
      row.options = null;
    });
    await exact("Обновить сводку").click();
    await policyRows.first().getByText("Имена опций некоторых строк недоступны", { exact: true }).waitFor();
    await matrix.getByText("Показано профилей — 7 из 7", { exact: false }).waitFor();
    await p.evaluate(() => { mocks.access_matrix.rows[0].snapshot.report.keys[1].options = window.savedKeyOptions; });
    await exact("Обновить сводку").click();
    await matrix.getByText("Показано профилей — 6 из 7", { exact: false }).waitFor();
    // Unknown switches in an otherwise complete report also belong in the uncertainty filter.
    await p.evaluate(() => {
      const report = mocks.access_matrix.rows[0].snapshot.report;
      window.originalFirstPolicy = structuredClone(report);
      window.originalFirstComparison = structuredClone(mocks.access_matrix.rows[0].snapshot.comparison);
      mocks.access_matrix.rows[0].snapshot.comparison.changes = [];
      report.home_mode = "0755";
      Object.assign(report.policy, { methods: "configured", password: "no" });
      report.policy.details.chains = [["publickey", "hostbased"]];
    });
    await exact("Обновить сводку").click();
    await matrix.getByText("Есть цепочка с неизвестными переключателями методов", { exact: true }).waitFor();
    assert.equal(await policyRows.count(), 7);
    await p.evaluate(() => {
      const report = mocks.access_matrix.rows[0].snapshot.report;
      report.policy.methods = "any";
      report.policy.details.chains = null;
      report.policy.details.source = "sshd_global";
      report.policy.details.restrictions.context_id = null;
      mocks.access_matrix.rows[0].snapshot.comparison = { policy_scope: "global", policy_status: "different_context", changes: [] };
    });
    await exact("Обновить сводку").click();
    await policyRows.first().getByText("Общие настройки без Match. Правила для этой учётной записи неизвестны.", { exact: true }).waitFor();
    assert.equal(await policyRows.count(), 7);
    await p.evaluate(() => {
      mocks.access_matrix.rows[0].snapshot.report = window.originalFirstPolicy;
      mocks.access_matrix.rows[0].snapshot.comparison = window.originalFirstComparison;
    });
    await exact("Обновить сводку").click();
    await matrix.getByText("Показано профилей — 6 из 7", { exact: false }).waitFor();
    await p.setViewportSize({ width: 720, height: 480 });
    await noOverflow();
    await p.setViewportSize({ width: 1200, height: 800 });
    await matrixFilter.selectOption("all");
    const matrixSearch = matrix.getByRole("searchbox", { name: "Профиль, адрес, логин или SHA256" });
    await matrixFilter.selectOption("visibleSessions");
    assert.equal(await matrix.locator(".matrix-row").count(), 2);
    await matrix.getByText("who · 2 · Частично", { exact: true }).waitFor();
    await matrix.getByText("last · 10 · Лимит записей", { exact: true }).waitFor();
    await matrix.getByText("who · 1 · Качество не уточнено", { exact: true }).waitFor();
    await matrixFilter.selectOption("loginGaps");
    assert.equal(await matrix.locator(".matrix-row").count(), 6);
    await matrix.getByText("Нет сводки who / last", { exact: true }).waitFor();
    await matrix.getByText("who · 2 · Частично", { exact: true }).waitFor();
    assert.equal(await matrix.locator(".matrix-row").filter({ hasText: "Рабочий VPS" }).count(), 0);
    const homeLoginRow = matrix.locator(".matrix-row").filter({
      has: p.getByText("Домашний сервер", { exact: true }),
    });
    // Either gap must independently include this profile, with the other source read.
    await p.evaluate(() => {
      mocks.access_matrix.rows[0].snapshot.login_summary.last.quality = "read";
    });
    await exact("Обновить сводку").click();
    await homeLoginRow.getByText("last · 10 · Прочитано", { exact: true }).waitFor();
    await homeLoginRow.getByText("who · 2 · Частично", { exact: true }).waitFor();
    assert.equal(await matrix.locator(".matrix-row").count(), 6);
    await p.evaluate(() => {
      const summary = mocks.access_matrix.rows[0].snapshot.login_summary;
      summary.who.quality = "read";
      summary.last.quality = "limited";
    });
    await exact("Обновить сводку").click();
    await homeLoginRow.getByText("who · 2 · Прочитано", { exact: true }).waitFor();
    await homeLoginRow.getByText("last · 10 · Лимит записей", { exact: true }).waitFor();
    assert.equal(await matrix.locator(".matrix-row").count(), 6);
    await p.evaluate(() => {
      mocks.access_matrix.rows[0].snapshot.login_summary.who.quality = "partial";
    });
    await exact("Обновить сводку").click();
    await homeLoginRow.getByText("who · 2 · Частично", { exact: true }).waitFor();
    assert(!/pts\/1|2001:db8::5|2026-12-19 10:00:00/.test(await matrix.innerText()));
    await matrixFilter.selectOption("all");
    await matrixSearch.fill("home.example");
    assert.equal(await matrix.locator(".matrix-row").count(), 2);
    // A reimport can retain the profile id while changing its target.
    await p.evaluate(() => { mocks.list_profiles.find(profile => profile.id === "p4").host = "203.0.113.84"; });
    await matrix.getByRole("button", { name: "Открыть профиль · Домашний (второй профиль)", exact: true }).click();
    await matrix.getByText(/Адрес, логин, порт или алиас профиля изменились/).waitFor();
    assert.equal(await p.locator("#server-title").count(), 0);
    assert.equal(await last("host_trust"), undefined);
    await p.evaluate(() => { mocks.list_profiles.find(profile => profile.id === "p4").host = "home.example"; });
    // Both profiles share an address, but navigation must follow the chosen profile id.
    await matrix.getByRole("button", { name: "Открыть профиль · Домашний (второй профиль)", exact: true }).click();
    await p.getByRole("heading", { name: "Домашний (второй профиль)", exact: true }).waitFor();
    assert.equal((await last("host_trust")).profile.id, "p4");
    assert.equal(await last("audit_access"), undefined);
    await openDetailedMatrix();
    await matrix.getByRole("button", { name: "По отпечаткам", exact: true }).click();
    const keyGroups = matrix.locator(".matrix-key-group");
    await keyGroups.first().waitFor();
    assert.equal(await keyGroups.count(), 3);
    const mixed = keyGroups.filter({ hasText: "Повторы с опциями и без" });
    assert.equal(await mixed.locator(".matrix-placements > li").count(), 2);
    await mixed.getByText("Найден в 2 из 7 профилей", { exact: false }).waitFor();
    // The policy filter must match the same placement as the profile search.
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      window.savedAccessMatrixPolicies = [rows[0].snapshot.report.policy, rows[3].snapshot.report.policy].map(x => structuredClone(x));
      const first = rows[0].snapshot.report;
      first.policy = { ...first.policy, keyboard: "yes", methods: "configured", details: {
        ...first.policy.details, chains: [["publickey", "keyboard-interactive:pam"]],
      } };
      rows[3].snapshot.report.policy = { ...first.policy, pubkey: "no" };
    });
    await exact("Обновить сводку").click();
    await keyGroups.first().waitFor();
    await matrixFilter.selectOption("accessAdditional");
    assert.equal(await keyGroups.count(), 2);
    assert.equal(await mixed.locator(".matrix-context-placement").count(), 1);
    assert.equal(await mixed.locator(".matrix-placements > li").count(), 2);
    assert.equal(await mixed.locator('[data-key-access="additional"]').count(), 1);
    assert.equal(await mixed.locator('[data-key-access="unknown"]').count(), 1);
    await matrixSearch.fill("Рабочий VPS");
    assert.equal(await keyGroups.count(), 0);
    await matrixFilter.selectOption("accessUnknown");
    assert.equal(await keyGroups.count(), 2);
    await matrixSearch.fill("Домашний сервер");
    assert.equal(await keyGroups.count(), 0);
    await matrixFilter.selectOption("accessExcluded");
    assert.equal(await keyGroups.count(), 0);
    await matrixFilter.selectOption("accessAdditional");
    assert.equal(await keyGroups.count(), 2);
    await matrixSearch.fill("");
    const additionalAccess = mixed.locator('[data-key-access="additional"]');
    const additionalSummary = additionalAccess.locator("summary");
    const additionalChain = additionalAccess.getByText("publickey → keyboard-interactive:pam", { exact: true });
    await additionalSummary.click();
    await additionalChain.waitFor({ state: "visible" });
    await matrix.locator(".matrix-filters").evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-access.png", animations: "disabled"});
    await additionalSummary.click();
    await p.setViewportSize({ width: 720, height: 480 });
    await additionalSummary.click();
    await additionalChain.waitFor({ state: "visible" });
    await additionalAccess.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-access-compact.png", animations: "disabled"});
    await additionalSummary.click();
    await p.setViewportSize({ width: 1200, height: 800 });
    await matrix.getByRole("button", { name: "По профилям", exact: true }).click();
    await matrixFilter.selectOption("accessAdditional");
    assert.equal(await policyRows.count(), 1);
    await matrixFilter.selectOption("accessExcluded");
    assert.equal(await policyRows.count(), 1);
    await policyRows.getByText("Домашний (второй профиль)", { exact: true }).waitFor();
    await matrixFilter.selectOption("accessUnknown");
    assert.equal(await policyRows.count(), 5);
    await matrixFilter.selectOption("all");
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      rows[0].snapshot.report.policy = window.savedAccessMatrixPolicies[0];
      rows[3].snapshot.report.policy = window.savedAccessMatrixPolicies[1];
    });
    await exact("Обновить сводку").click();
    await matrix.getByRole("button", { name: "По отпечаткам", exact: true }).click();
    await matrixFilter.selectOption("accessSingle");
    await keyGroups.first().waitFor();
    assert.equal(await keyGroups.count(), 2);
    await matrixFilter.selectOption("all");
    console.log("PASS standard authorized_keys policy coverage and same-placement filtering");
    // Compare individual lines, including repeated fingerprints with different results.
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      window.savedLineMatrixReports = [rows[0].snapshot.report, rows[1].snapshot.report].map(x => structuredClone(x));
      const known = rows[0].snapshot.report;
      const global = rows[1].snapshot.report;
      const [first, , other] = known.keys;
      known.keys = [
        { ...first, line: 1, restricted: true, options: ["restrict", "pty"] },
        { ...first, line: 2, restricted: true, options: ["command"] },
        { ...first, line: 3, restricted: true, options: ["pty", "no-pty"] },
        { ...other, line: 4, restricted: false, options: [] },
      ];
      global.keys = [
        { ...global.keys[0], restricted: true, options: ["pty"] },
        { ...global.keys[1], restricted: false, options: [] },
      ];
    });
    await exact("Обновить сводку").click();
    await keyGroups.first().waitFor();
    await matrixFilter.selectOption("lineConflicts");
    assert.equal(await keyGroups.count(), 1);
    assert.equal(await keyGroups.locator(".matrix-context-placement").count(), 1);
    assert.equal(await keyGroups.locator(".matrix-option-line").count(), 4);
    assert.equal(await keyGroups.locator('[data-line-conflict="true"]').count(), 2);
    assert.equal(await keyGroups.locator('[data-line-incomplete="true"]').count(), 1);
    await matrixSearch.fill("Рабочий VPS");
    assert.equal(await keyGroups.count(), 0);
    await matrixFilter.selectOption("lineGaps");
    assert.equal(await keyGroups.count(), 1);
    await matrixSearch.fill("Домашний сервер");
    assert.equal(await keyGroups.count(), 0);
    await matrixFilter.selectOption("lineConflicts");
    assert.equal(await keyGroups.count(), 1);
    await matrixSearch.fill("");
    const matrixLineConflict = keyGroups.locator('[data-line-conflict="true"]').first();
    await matrixLineConflict.locator("summary").click();
    await matrix.locator(".matrix-filters").evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-line-policy.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    assert((await matrixLineConflict.boundingBox()).width > 400, "Expanded line policy must use the available width");
    await matrixLineConflict.evaluate(e => e.closest(".matrix-option-line").scrollIntoView({ block: "start" }));
    await matrixLineConflict.locator('[data-line-state="serverDenied"]').getByText("pty", { exact: true }).waitFor({ state: "visible" });
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-line-policy-compact.png", animations: "disabled"});
    await p.setViewportSize({ width: 1200, height: 800 });
    await matrixFilter.selectOption("all");
    await matrix.getByRole("button", { name: "По профилям", exact: true }).click();
    await matrixFilter.selectOption("lineConflicts");
    assert.equal(await policyRows.count(), 1);
    await policyRows.getByText("Строк с конфликтами · 2", { exact: true }).waitFor();
    const cleanFingerprint = await p.evaluate(() => mocks.access_matrix.rows[0].snapshot.report.keys[3].fingerprint);
    await matrixSearch.fill(cleanFingerprint);
    assert.equal(await policyRows.count(), 0);
    await matrixSearch.fill(fingerprint);
    assert.equal(await policyRows.count(), 1);
    await matrixFilter.selectOption("lineGaps");
    assert.equal(await policyRows.count(), 1);
    await policyRows.getByText("Строк с пробелами сопоставления · 1", { exact: true }).waitFor();
    await matrixSearch.fill(fingerprint.replace("/CUr", "/cUr"));
    assert.equal(await policyRows.count(), 0);
    await matrixSearch.fill("");
    await matrixFilter.selectOption("all");
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      rows[0].snapshot.report = window.savedLineMatrixReports[0];
      rows[1].snapshot.report = window.savedLineMatrixReports[1];
    });
    await exact("Обновить сводку").click();
    await matrix.getByRole("button", { name: "По отпечаткам", exact: true }).click();
    await keyGroups.first().waitFor();
    assert.equal(await keyGroups.count(), 3);
    console.log("PASS per-line policy conflicts and gaps, counts, same-line and same-placement filtering, compact details");
    await matrixFilter.selectOption("shared");
    assert.equal(await keyGroups.count(), 1);
    await matrixFilter.selectOption("duplicates");
    assert.equal(await keyGroups.count(), 1);
    const firstPlacement = mixed.locator(".matrix-placements > li").first();
    await firstPlacement.getByText("Ключ центра сертификации (CA)").waitFor();
    await firstPlacement.getByText("Различаются опции повторных строк в профиле").waitFor();
    await firstPlacement.getByText("Было (по строкам)").waitFor();
    await firstPlacement.getByText("Стало (по строкам)").waitFor();
    assert.deepEqual(await firstPlacement.getByRole("list", { name: "Стало (по строкам)" }).getByRole("listitem").evaluateAll(rows => rows.map(row => [...row.querySelectorAll("code")].map(c => c.textContent))), [[], ["cert-authority", "principals"]]);
    await matrix.getByText("Новый отпечаток, нет прежней строки для сравнения опций").waitFor({ state: "hidden" });
    for (const filter of ["differentOptions", "ca", "optionChanges"]) {
      await matrixFilter.selectOption(filter);
      assert.equal(await keyGroups.count(), 1);
      await matrixSearch.fill("Рабочий VPS");
      assert.equal(await keyGroups.count(), 0);
      await matrix.getByText(filter === "optionChanges" ? "Сравнение имён опций доступно по 2 из 7 профилей" : "Полные списки имён опций доступны по 2 из 7 профилей", { exact: true }).waitFor();
      await matrixSearch.fill("Домашний сервер");
      assert.equal(await keyGroups.count(), 1);
      await matrixSearch.fill("");
    }
    await mixed.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/options.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await p.emulateMedia({ colorScheme: "dark" });
    await mixed.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/options-compact.png", animations: "disabled"});
    await p.setViewportSize({ width: 1200, height: 800 });
    await p.emulateMedia({ colorScheme: "light" });
    // Distinct lists of two restricted rows belong in the filter, whereas identical lists
    // and differing lists confined to separate profiles do not.
    await matrixFilter.selectOption("differentOptions");
    await p.evaluate(() => {
      const snapshot = mocks.access_matrix.rows[0].snapshot;
      window.savedOptionSnapshot = structuredClone(snapshot);
      snapshot.report.keys[0].restricted = true;
      snapshot.report.keys[0].options = ["restrict"];
    });
    await exact("Обновить сводку").click();
    await keyGroups.first().waitFor();
    assert.equal(await keyGroups.count(), 1);
    await keyGroups.first().getByText("Различаются опции повторных строк в профиле").waitFor();
    await p.evaluate(() => {
      const snapshot = mocks.access_matrix.rows[0].snapshot;
      snapshot.report.keys[0].options = [...snapshot.report.keys[1].options];
    });
    await exact("Обновить сводку").click();
    await matrix.getByText("Полные списки имён опций доступны по 2 из 7 профилей").waitFor();
    assert.equal(await keyGroups.count(), 0);
    await p.evaluate(() => {
      const snapshot = mocks.access_matrix.rows[0].snapshot;
      snapshot.report.keys.splice(1, 1);
      snapshot.report.keys[0].options = null;
    });
    await exact("Обновить сводку").click();
    await matrix.getByText("Полные списки имён опций доступны по 1 из 7 профилей").waitFor();
    assert.equal(await keyGroups.count(), 0);
    await p.evaluate(() => {
      const snapshot = mocks.access_matrix.rows[0].snapshot;
      snapshot.report.keys[0].options = ["restrict"];
    });
    await exact("Обновить сводку").click();
    await matrix.getByText("Полные списки имён опций доступны по 2 из 7 профилей").waitFor();
    assert.equal(await keyGroups.count(), 0);
    await p.evaluate(() => { mocks.access_matrix.rows[0].snapshot = window.savedOptionSnapshot; });
    await exact("Обновить сводку").click();
    await mixed.waitFor();
    await matrixFilter.selectOption("all");
    await matrixSearch.fill(fingerprint.replace("/CUr", "/cUr"));
    assert.equal(await keyGroups.count(), 1);
    await matrixSearch.fill("/cUr");
    assert.equal(await keyGroups.count(), 1);
    await matrixSearch.fill("/CUr");
    assert.equal(await keyGroups.count(), 1);
    await matrixSearch.fill("");
    assert.equal(await keyGroups.count(), 3);
    await matrix.getByText("Новый отпечаток, нет прежней строки для сравнения опций").waitFor();
    await mixed.locator(".matrix-placements > li").nth(1).getByText("Нет сопоставимых полных списков имён опций").waitFor();
    assert.equal(await last("inventory_keys"), undefined);
    assert.equal(await last("agent_state"), undefined);
    assert.equal(await matrix.locator(".matrix-protection").count(), 0);
    const localRiskFilters = ["privateRead", "unencrypted", "privateUnknown", "bothRisks"];
    for (const filter of localRiskFilters) assert.equal(await matrixFilter.locator(`option[value="${filter}"]`).count(), 0);
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      window.matrixRiskReports = [structuredClone(rows[0].snapshot.report), structuredClone(rows[1].snapshot.report)];
      for (const row of rows.slice(0, 2)) Object.assign(row.snapshot.report, {
        home_mode: "0755", home_owner_ok: true, dir_mode: "0700", dir_owner_ok: true,
        file_mode: "0644", file_owner_ok: true,
      });
      rows[0].snapshot.report.home_mode = "0775";
      Object.assign(rows[1].snapshot.report, { home_mode: null, home_owner_ok: null });
    });
    await exact("Обновить сводку").click();
    await mixed.waitFor();
    await matrixFilter.selectOption("serverTamper");
    assert.equal(await keyGroups.count(), 2);
    assert.equal(await mixed.locator(".matrix-context-placement").count(), 1);
    await matrixSearch.fill("Рабочий VPS");
    assert.equal(await keyGroups.count(), 0);
    await matrixSearch.fill("");
    await matrixFilter.selectOption("serverIncomplete");
    assert.equal(await keyGroups.count(), 2);
    await matrixSearch.fill("Домашний сервер");
    assert.equal(await keyGroups.count(), 0);
    await matrixSearch.fill("");
    await matrix.getByRole("button", { name: "По профилям", exact: true }).click();
    await matrixFilter.selectOption("serverTamper");
    assert.equal(await matrix.locator(".matrix-row").count(), 1);
    assert.equal(await matrix.locator('.server-risk[data-tamper="true"][data-incomplete="false"]').count(), 1);
    await matrixFilter.selectOption("serverIncomplete");
    assert.equal(await matrix.locator(".matrix-row").count(), 3);
    assert.equal(await matrix.locator('.server-risk[data-incomplete="true"]').count(), 3);
    await matrixFilter.selectOption("all");
    assert.equal(await matrix.locator(".server-risk").count(), 4);
    await matrix.getByRole("button", { name: "По отпечаткам", exact: true }).click();
    await matrixFilter.selectOption("all");
    await p.evaluate(() => {
      const entries = mocks.inventory_keys;
      for (const entry of entries) {
        Object.assign(entry, {
          mode: entry.is_private_file ? 0o600 : 0o644,
          directory_mode: 0o700, owner_is_current_user: true,
          directory_owner_is_current_user: true, hard_links: 1,
        });
      }
      entries.push(
        { ...entries[0], mode: 0o644, path: "/demo/secret-copy", file_name: "secret-copy", public_part: null, encrypted: false, link_status: "PrivateOnly" },
        { ...entries[0], mode: null, path: "/demo/unknown-copy", file_name: "unknown-copy", public_part: null, encrypted: null, link_status: "PrivateOnly" },
        { ...entries[0], fingerprint: entries[2].fingerprint, mode: 0o666, path: "/demo/invalid", file_name: "invalid", public_part: "/demo/invalid.pub", link_status: "InvalidPair" }
      );
      window.matrixMatchCallStart = calls.length;
    });
    await exact("Сверить с устройством и агентом").click();
    await mixed.getByText(/Пара файлов сверена/).waitFor();
    await mixed.getByText("Совпадение в SSH-агенте", { exact: true }).waitFor();
    const variantGroup = keyGroups.filter({ has: p.getByText(fingerprint.replace("/CUr", "/cUr"), {exact:true}) });
    await variantGroup.getByText(/Публичный файл совпал · Есть несверенная пара/).waitFor();
    await variantGroup.getByText("В записях SSH-агента совпадений нет", {exact:true}).waitFor();
    assert.equal(await variantGroup.getByText(/Отпечаток приватного файла совпал|Пара файлов сверена/).count(), 0);
    await mixed.getByText("Оценка защиты · файлов 4", { exact: true }).waitFor();
    await mixed.getByText("Файлов с предупреждениями · 1", { exact: true }).waitFor();
    await mixed.getByText("Файлов с неполными данными · 1", { exact: true }).waitFor();
    assert.equal(await mixed.locator(".matrix-protection li").count(), 2);
    await variantGroup.getByText("Файлов с предупреждениями · 0", { exact: true }).waitFor();
    await variantGroup.getByText("Оценка защиты · файлов 1", { exact: true }).waitFor();
    await variantGroup.getByText("Защита приватного ключа неизвестна", { exact: true }).waitFor();
    assert.equal(await variantGroup.locator(".matrix-protection li").count(), 0);
    await matrix.getByText("Защита локальных файлов неизвестна", { exact: true }).waitFor();
    await matrix.getByText("Совпавшие файлы для оценки есть у 2 из 3 отпечатков", { exact: true }).waitFor();
    assert.deepEqual((await p.evaluate(() => calls.slice(window.matrixMatchCallStart).map(([cmd]) => cmd))).sort(),
      ["agent_state", "inventory_keys", "key_settings"]);
    assert.deepEqual(await last("inventory_keys"), { directories: ["/demo"] });
    assert(!/\/demo|secret-test-comment|secret-agent-comment/.test(await matrix.innerText()));
    for (const filter of ["privateRead", "unencrypted", "bothRisks"]) {
      await matrixFilter.selectOption(filter);
      assert.equal(await keyGroups.count(), 1);
      await mixed.waitFor();
    }
    await mixed.getByText("Приватных копий с риском чтения группой или прочими · 1", {exact: true}).waitFor();
    await mixed.getByText("Приватных копий без шифрования по заголовку · 1", {exact: true}).waitFor();
    await mixed.getByText("Оценка приватных копий неполна", {exact: true}).waitFor();
    await matrixSearch.fill("Рабочий VPS");
    assert.equal(await keyGroups.count(), 0);
    await matrixSearch.fill("Домашний сервер");
    assert.equal(await keyGroups.count(), 1);
    assert.equal(await mixed.locator(".matrix-context-placement").count(), 1);
    await matrixSearch.fill("");
    const tamperDetail = mixed.locator('.server-risk[data-tamper="true"]');
    await tamperDetail.locator("summary").click();
    await tamperDetail.getByText("0775", {exact: true}).waitFor();
    await tamperDetail.getByText("Запись разрешена группе", {exact: true}).waitFor();
    await mixed.locator(".matrix-local").scrollIntoViewIfNeeded();
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-risk.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await tamperDetail.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-risk-detail.png", animations: "disabled"});
    await p.setViewportSize({ width: 1200, height: 800 });
    await matrixFilter.selectOption("privateUnknown");
    assert.equal(await keyGroups.count(), 3);
    const zeroPrivateRisk = /Приватных копий (с риском чтения группой или прочими|без шифрования по заголовку) · 0/;
    const unmatchedGroup = keyGroups.filter({ has: p.getByText("SHA256:f81IzzpDAbfNxYsm0DqyAN4SVFkgiqF2VXprRN7upZI", {exact: true}) });
    for (const group of [variantGroup, unmatchedGroup]) {
      await group.getByText("Оценка приватных копий неполна", {exact: true}).waitFor();
      assert.equal(await group.getByText(zeroPrivateRisk).count(), 0);
    }
    await matrixFilter.selectOption("localWarnings");
    assert.equal(await keyGroups.count(), 1);
    await matrix.getByText("Неполная оценка защиты или нет подтверждённого приватного файла у 3 из 3 отпечатков", { exact: true }).waitFor();
    await mixed.locator(".matrix-local").scrollIntoViewIfNeeded();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/local-protection.png", animations: "disabled"});
    await matrixFilter.selectOption("bothRisks");
    await exact("Обновить сводку").click();
    await keyGroups.first().waitFor();
    assert.equal(await matrixFilter.inputValue(), "all");
    for (const filter of localRiskFilters) assert.equal(await matrixFilter.locator(`option[value="${filter}"]`).count(), 0);
    assert.equal(await matrix.locator(".matrix-protection").count(), 0);
    await exact("Сверить с устройством и агентом").click();
    await mixed.getByText("Файлов с предупреждениями · 1", { exact: true }).waitFor();
    await matrixFilter.selectOption("privateUnknown");
    await p.evaluate(() => { window.savedMatrixInventory = mocks.inventory_keys; delete mocks.inventory_keys; });
    await exact("Сверить с устройством и агентом").click();
    await matrix.getByText("Каталог ключей недоступен", { exact: true }).first().waitFor();
    assert.equal(await matrixFilter.inputValue(), "all");
    for (const filter of localRiskFilters) assert.equal(await matrixFilter.locator(`option[value="${filter}"]`).count(), 0);
    assert.equal(await keyGroups.count(), 3);
    assert.equal(await matrix.locator(".matrix-protection li").count(), 0);
    assert.equal(await matrix.getByText(zeroPrivateRisk).count(), 0);
    // A confirmed private file may have readable header metadata but no Unix permissions.
    // The agent-only fingerprint still contributes no evidence about private copies on disk.
    await p.evaluate(() => {
      const confirmed = window.savedMatrixInventory[0];
      mocks.inventory_keys = [{ ...confirmed, link_status: "PrivateOnly", public_part: null,
        encrypted: false, mode: null, directory_mode: null, owner_is_current_user: null,
        directory_owner_is_current_user: null, hard_links: null }];
      window.savedMatrixAgent = mocks.agent_state;
      mocks.agent_state = { ...mocks.agent_state, identities: [
        ...mocks.agent_state.identities,
        { fingerprint: "SHA256:f81IzzpDAbfNxYsm0DqyAN4SVFkgiqF2VXprRN7upZI", comment: "secret-agent-comment" }
      ] };
    });
    await exact("Сверить с устройством и агентом").click();
    await mixed.getByText("Приватных копий без шифрования по заголовку · 1", {exact: true}).waitFor();
    await mixed.getByText("Оценка приватных копий неполна", {exact: true}).waitFor();
    await unmatchedGroup.getByText("Совпадение в SSH-агенте", {exact: true}).waitFor();
    await unmatchedGroup.getByText("Оценка приватных копий неполна", {exact: true}).waitFor();
    assert.equal(await matrix.getByText(zeroPrivateRisk).count(), 0);
    // Complete private-file metadata can establish zero known indications.
    await p.evaluate(() => {
      mocks.inventory_keys = [{ ...window.savedMatrixInventory[0], link_status: "PrivateOnly", public_part: null }];
    });
    await exact("Сверить с устройством и агентом").click();
    await mixed.getByText("Приватных копий с риском чтения группой или прочими · 0", {exact: true}).waitFor();
    await mixed.getByText("Приватных копий без шифрования по заголовку · 0", {exact: true}).waitFor();
    assert.equal(await unmatchedGroup.getByText(zeroPrivateRisk).count(), 0);
    await p.evaluate(() => {
      mocks.inventory_keys = window.savedMatrixInventory;
      mocks.agent_state = window.savedMatrixAgent;
    });
    await exact("Сверить с устройством и агентом").click();
    await mixed.getByText("Файлов с предупреждениями · 1", { exact: true }).waitFor();
    await p.evaluate(() => {
      mocks.access_matrix.rows[0].snapshot.report = window.matrixRiskReports[0];
      mocks.access_matrix.rows[1].snapshot.report = window.matrixRiskReports[1];
    });
    console.log("PASS local protection aggregation, exact fingerprints, coverage, explicit match and reset");
    console.log("PASS matrix local reading, encryption and server tampering evidence, matching placements and reset");
    await p.setViewportSize({ width: 720, height: 480 });
    await p.emulateMedia({ colorScheme: "dark" });
    await matrix.locator(".matrix-toolbar").evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/matrix-compact.png", animations: "disabled"});
    await p.setViewportSize({ width: 1200, height: 800 });
    await p.emulateMedia({ colorScheme: "light" });
    // Watched public fingerprints are independent of profiles and cached snapshots.
    const watched = matrix.locator("details.watched-fingerprints");
    const watchedInput = watched.locator("#watched-fingerprint");
    const watchedAdd = watched.locator(".watched-add");
    const watchEntries = watched.locator(".watched-entry");
    const matchingWatch = watchEntries.filter({ has: p.getByText(fingerprint, { exact: true }) });
    const hiddenWatch = "SHA256:" + "A".repeat(43);
    const hiddenEntry = watchEntries.filter({ has: p.getByText(hiddenWatch, { exact: true }) });
    await p.evaluate(hidden => {
      window.savedWatchedMatrix = structuredClone(mocks.access_matrix);
      const matrix = mocks.access_matrix;
      matrix.has_snapshots = true;
      matrix.watched = [];
      // A stale/untrusted row must never be treated as a match.
      matrix.rows[2].snapshot = structuredClone(matrix.rows[0].snapshot);
      matrix.rows[2].snapshot.report.keys = [{ ...matrix.rows[2].snapshot.report.keys[0], fingerprint: hidden }];
      window.watchedCallStart = calls.length;
    }, hiddenWatch);
    await exact("Обновить сводку").click();
    await watched.locator("summary").waitFor();
    await watched.locator("summary").click();
    await watchedInput.fill("ssh-ed25519 invalid fixture comment");
    await watchedAdd.click();
    await watched.locator(".watched-error").waitFor();
    assert.equal(await watchedInput.inputValue(), "");
    assert.equal(await last("update_watched_fingerprint"), undefined);
    await watchedInput.fill(fingerprint);
    await watchedAdd.click();
    await matchingWatch.waitFor();
    assert.deepEqual(await last("update_watched_fingerprint"), { revision: "matrix-v1", fingerprint, add: true });
    await matchingWatch.getByText("Профилей с совпадением · 2", { exact: true }).waitFor();
    await watchedInput.fill(fingerprint);
    await watchedAdd.click();
    await watched.locator(".watched-error").waitFor();
    assert.equal(await p.evaluate(() => calls.filter(([cmd]) => cmd === "update_watched_fingerprint").length), 1);
    await watchedInput.fill(hiddenWatch);
    await watchedAdd.click();
    await hiddenEntry.waitFor();
    assert.deepEqual(await last("update_watched_fingerprint"), { revision: "matrix-v1-watch", fingerprint: hiddenWatch, add: true });
    assert.equal(await hiddenEntry.locator(".watched-match").count(), 0);
    assert.equal(await hiddenEntry.locator(".watched-coverage").count(), 1);
    assert.deepEqual(await p.evaluate(() => calls.slice(window.watchedCallStart).map(([cmd]) => cmd)),
      ["access_matrix", "update_watched_fingerprint", "update_watched_fingerprint"]);
    await matrixFilter.selectOption("ca");
    await matrixSearch.fill("not-a-match");
    assert.equal(await keyGroups.count(), 0);
    await matchingWatch.locator(".watched-match").click();
    assert.equal(await matrixFilter.inputValue(), "all");
    assert.equal(await matrixSearch.inputValue(), fingerprint);
    assert.equal(await keyGroups.count(), 1);
    assert.equal(await keyGroups.locator(".matrix-watched-label").count(), 1);
    await p.waitForFunction(() => document.activeElement?.classList.contains("matrix-key-groups"));
    await watched.locator("summary").click();
    await matrixSearch.fill("");
    await matrixFilter.selectOption("watched");
    assert.equal(await keyGroups.count(), 1);
    await matrixFilter.selectOption("all");
    await watched.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/watched-fingerprints.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await watched.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/watched-compact.png", animations: "disabled"});
    await p.setViewportSize({ width: 1200, height: 800 });
    await matchingWatch.locator(".watched-remove").click();
    await matchingWatch.locator(".watched-cancel").click();
    assert.equal(await watchEntries.count(), 2);
    await matchingWatch.locator(".watched-remove").click();
    await matchingWatch.locator(".watched-confirm").click();
    await matchingWatch.waitFor({state: "detached"});
    assert.deepEqual(await last("update_watched_fingerprint"), { revision: "matrix-v1-watch-watch", fingerprint, add: false });
    // Conflict refreshes state and never repeats the write.
    await matrixFilter.selectOption("watched");
    await p.evaluate(() => { mocks.access_matrix.revision = "external"; mocks.access_matrix.storage = "conflict"; });
    await hiddenEntry.locator(".watched-remove").click();
    await hiddenEntry.locator(".watched-confirm").click();
    await matrix.getByText(/Не удалось изменить наблюдение/).waitFor();
    async function assertWatchedUnavailable() {
      await watched.locator("summary").getByText("Наблюдаемые отпечатки · список недоступен", { exact: true }).waitFor();
      await matrix.getByText("Список наблюдаемых отпечатков недоступен. Проверьте состояние хранилища.", { exact: true }).waitFor();
      assert.equal(await matrixFilter.inputValue(), "all");
      assert(await matrixFilter.locator('option[value="watched"]').isDisabled());
      await watched.locator("summary").click();
      assert(await watchedAdd.isDisabled());
      assert.equal(await watched.getByText("Нет добавленных отпечатков.", { exact: true }).count(), 0);
      assert.equal(await watchEntries.count(), 0);
      assert.equal(await keyGroups.locator(".matrix-watched-label").count(), 0);
    }
    await assertWatchedUnavailable();
    await p.evaluate(() => { mocks.access_matrix.storage = "protected"; });
    await exact("Обновить сводку").click();
    await watched.locator("summary").getByText("Наблюдаемые отпечатки · 1", { exact: true }).waitFor();
    await matrixFilter.selectOption("watched");
    await p.evaluate(() => { mocks.access_matrix.storage = "unavailable"; });
    await exact("Обновить сводку").click();
    await assertWatchedUnavailable();
    // Protected observations without any snapshots or profiles remain writable.
    await p.evaluate(() => {
      Object.assign(mocks.access_matrix, { storage: "protected", rows: [], has_snapshots: false });
    });
    await exact("Обновить сводку").click();
    await watched.locator("summary").waitFor();
    await watched.locator("summary").click();
    assert(await matrix.getByRole("button", { name: "Очистить снимки", exact: true }).isDisabled());
    await hiddenEntry.locator(".watched-remove").click();
    await hiddenEntry.locator(".watched-confirm").click();
    await hiddenEntry.waitFor({state: "detached"});
    await watchedInput.fill(hiddenWatch);
    await watchedAdd.click();
    await hiddenEntry.waitFor();
    assert.equal(await hiddenEntry.locator(".watched-match").count(), 0);
    await p.evaluate(() => { mocks.access_matrix = window.savedWatchedMatrix; });
    await exact("Обновить сводку").click();
    await keyGroups.first().waitFor();
    console.log("PASS watched fingerprints, exact visible matches, validation, revision, removal, conflict and empty matrix");
    // Clear is revision-bound and only touches snapshots, after explicit confirmation.
    const clearSnapshots = matrix.getByRole("button", { name: "Очистить снимки", exact: true });
    await clearSnapshots.click();
    await exact("Отмена").click();
    assert.equal(await last("clear_access_audits"), undefined);
    await clearSnapshots.click();
    await p.evaluate(() => { mocks.access_matrix.revision = "matrix-updated"; });
    await p.getByRole("dialog").getByRole("button", { name: "Очистить снимки", exact: true }).click();
    await matrix.getByText(/Не удалось очистить снимки/).waitFor();
    assert.deepEqual(await last("clear_access_audits"), { revision: "matrix-v1" });
    await keyGroups.first().waitFor();
    await p.evaluate(() => { mocks.access_matrix.storage = "conflict"; });
    await exact("Обновить сводку").click();
    await matrix.getByText("Хранилище изменилось").waitFor();
    assert(await clearSnapshots.isDisabled());
    assert.equal(await keyGroups.count(), 2);
    await matrix.getByText(/Полное покрытие стандартного файла — 0 из 7 профилей/).waitFor();
    await p.evaluate(() => { mocks.access_matrix.storage = "unavailable"; });
    await exact("Обновить сводку").click();
    await matrix.getByText("Хранилище недоступно", {exact:true}).waitFor();
    assert(await clearSnapshots.isDisabled());
    assert.equal(await keyGroups.count(), 2);
    await matrix.getByRole("button", { name: "По профилям", exact: true }).click();
    assert.equal(await matrix.getByText("Нет доступного отчёта", { exact: true }).count(), 4);
    await matrix.getByText("Только в памяти до выхода", { exact: true }).waitFor();
    await p.evaluate(hidden => { mocks.access_matrix.storage = "protected"; mocks.access_matrix.watched = [{ fingerprint: hidden, added_ms: Date.now() }]; mocks.access_matrix.has_snapshots = true; }, hiddenWatch);
    await exact("Обновить сводку").click();
    await matrix.getByRole("button", { name: "По отпечаткам", exact: true }).click();
    await clearSnapshots.click();
    await p.getByRole("dialog").getByRole("button", { name: "Очистить снимки", exact: true }).click();
    await matrix.getByText(/Полное покрытие стандартного файла — 0 из 7 профилей/).first().waitFor();
    assert.deepEqual(await last("clear_access_audits"), { revision: "matrix-updated" });
    assert(await clearSnapshots.isDisabled());
    assert.equal(await keyGroups.count(), 0);
    await watched.locator("summary").click();
    await hiddenEntry.waitFor();
    assert.equal(await p.evaluate(() => mocks.list_profiles.length), 7);
    assert.equal(await last("delete_profile"), undefined);
    assert.equal(await last("prepare_access_audit"), undefined);
    await exact("Деморежим").click();
    await p.evaluate(() => { calls = []; });
    await exact("Доступ").click();
    await matrix.getByText("Учебные снимки").waitFor();
    assert.equal(await matrix.locator(".clipboard-key-search").count(), 0);
    await exact("По отпечаткам").click();
    assert.equal(await matrix.locator(".clipboard-key-search").count(), 0);
    await watched.locator("summary").click();
    assert(await watchedAdd.isDisabled());
    await exact("Сверить с устройством и агентом").click();
    await matrix.getByText(/Публичный файл совпал/).waitFor();
    assert.deepEqual(await p.evaluate(() => calls), []);
    console.log("PASS access matrix, coverage and identity, fingerprint grouping, local matching, storage and demo isolation");
    // Search by a public key reads only a fingerprint, on explicit user action.
    await boot("matrix");
    await p.waitForFunction(() => calls.some(([cmd]) => cmd === "last_access_audit"));
    await p.evaluate(hidden => {
      const report = mocks.audit_access.report;
      const first = report.keys[0];
      report.keys_state = "partial";
      report.keys.push(
        { ...first, line: 2, restricted: true, options: ["from"] },
        { ...first, line: 4, fingerprint: first.fingerprint.replace("/CUr", "/cUr") },
        { ...first, line: 5, fingerprint: first.fingerprint + "x" },
      );
      const rows = mocks.access_matrix.rows;
      // The untrusted snapshot and profile name must never be treated as key matches.
      rows[2].snapshot = structuredClone(rows[0].snapshot);
      rows[2].snapshot.report.keys = [{ ...first, fingerprint: hidden }];
      rows[0].name += " · " + hidden;
    }, hiddenWatch);
    const clipboardError = "Не удалось прочитать ключ из буфера. Скопируйте одну строку публичного ключа (.pub) без опций.";
    async function assertClipboardCalls(start, count) {
      assert.deepEqual(await p.evaluate(start => calls.slice(start), start),
        Array.from({ length: count }, () => ["read_clipboard_fingerprint", {}]));
      assert.equal(await p.evaluate(() => window.clipboardReads), 0);
      assert.equal(await p.evaluate(() => window.copied), undefined);
    }
    async function staleClipboardSearch(control, input, value, fail) {
      await p.evaluate(() => { window.delayClipboardFingerprint = true; });
      const start = await p.evaluate(() => calls.length);
      await control.click();
      await p.waitForFunction(() => !!window.finishClipboardFingerprint);
      assert(await control.isDisabled());
      await control.evaluate(e => e.click());
      await input.fill(value);
      await p.evaluate(fail => {
        window.delayClipboardFingerprint = false;
        window.finishClipboardFingerprint(fail);
        delete window.finishClipboardFingerprint;
      }, fail);
      await p.waitForFunction(() => !document.querySelector(".clipboard-key-search").disabled);
      assert.equal(await input.inputValue(), value);
      assert.equal(await p.getByRole("alert").filter({ hasText: clipboardError }).count(), 0);
      await assertClipboardCalls(start, 1);
    }
    await openAudit.click();
    await runDetailedAudit();
    await report.getByText("Отчёт проверки", { exact: true }).waitFor();
    const auditClipboard = report.getByRole("button", { name: "По ключу из буфера", exact: true });
    assert.equal(await report.locator(".clipboard-key-search").count(), 1);
    const reportKeyRows = report.locator(".audit-key-list li > code.fingerprint");
    assert.equal(await reportKeyRows.count(), 5);
    assert.equal(await p.evaluate(() => calls.filter(([cmd]) => cmd === "read_clipboard_fingerprint").length), 0);
    const auditClipboardStart = await p.evaluate(() => calls.length);
    await auditClipboard.focus();
    await p.keyboard.press("Enter");
    await report.getByText("Совпадений в прочитанных строках — 2 из 5", { exact: true }).waitFor();
    assert.equal(await searchAudit.inputValue(), fingerprint);
    assert.deepEqual(await reportKeyRows.allTextContents(), [fingerprint, fingerprint]);
    await p.waitForFunction(() => document.activeElement?.matches(".audit-key-list ul"));
    await p.setViewportSize({ width: 720, height: 480 });
    await noOverflow();
    assert(await report.locator(".audit-key-list").evaluate(e => e.scrollWidth <= e.clientWidth + 1));
    await p.setViewportSize({ width: 1200, height: 800 });
    const partialFingerprint = fingerprint.slice(0, -1);
    await searchAudit.fill(partialFingerprint);
    assert.equal(await reportKeyRows.count(), 3);
    await p.evaluate(() => { window.clipboardFingerprintError = true; });
    await auditClipboard.click();
    await report.getByRole("alert").filter({ hasText: clipboardError }).waitFor();
    assert.equal(await searchAudit.inputValue(), partialFingerprint);
    assert.equal(await reportKeyRows.count(), 3);
    assert(!/secret clipboard IPC detail/.test(await report.innerText()));
    await p.evaluate(hidden => {
      window.clipboardFingerprintError = false;
      mocks.read_clipboard_fingerprint = hidden;
    }, hiddenWatch);
    await auditClipboard.click();
    await report.getByText("В прочитанных строках совпадений нет.", { exact: true }).waitFor();
    await report.getByText(/Частичное чтение · часть строк пропущена/).waitFor();
    assert.equal(await searchAudit.inputValue(), hiddenWatch);
    assert.equal(await reportKeyRows.count(), 0);
    await p.evaluate(fp => { mocks.read_clipboard_fingerprint = fp; }, fingerprint);
    const caseVariant = fingerprint.replace("/CUr", "/cUr");
    await staleClipboardSearch(auditClipboard, searchAudit, caseVariant, false);
    assert.deepEqual(await reportKeyRows.allTextContents(), [caseVariant]);
    await assertClipboardCalls(auditClipboardStart, 4);
    // The matrix searches keys independent of profile names and conflicting filters.
    await openDetailedMatrix();
    await matrix.getByText(/Полное покрытие стандартного файла — 2 из 7 профилей/).waitFor();
    const matrixClipboard = matrix.getByRole("button", { name: "По ключу из буфера", exact: true });
    await matrixClipboard.waitFor();
    const matrixClipboardStart = await p.evaluate(() => calls.length);
    await exact("По отпечаткам").click();
    await matrixFilter.selectOption("watched");
    await exact("По профилям").click();
    await matrixFilter.selectOption("unknown");
    await matrixSearch.fill("not-a-match");
    await matrixClipboard.click();
    await matrix.getByRole("status").filter({ hasText: /Показано отпечатков — 1 из 3/ }).waitFor();
    assert.equal(await exact("По отпечаткам").getAttribute("aria-pressed"), "true");
    assert.equal(await matrixFilter.inputValue(), "all");
    assert.equal(await matrixSearch.inputValue(), fingerprint);
    assert.deepEqual(await keyGroups.locator(".matrix-key-heading code").allTextContents(), [fingerprint]);
    assert.equal(await keyGroups.locator(".matrix-placements > li").count(), 2);
    assert.equal(await keyGroups.locator(".matrix-option-line").count(), 3);
    await keyGroups.getByText(/Найден в 2 из 7 профилей/).waitFor();
    await p.waitForFunction(() => document.activeElement?.classList.contains("matrix-key-groups"));
    await matrix.locator(".matrix-filters").evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/public-key-search.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await matrix.locator(".matrix-filters").evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    assert(await matrix.locator(".matrix-filters").evaluate(e => e.scrollWidth <= e.clientWidth + 1));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/public-key-compact.png", animations: "disabled"});
    await p.setViewportSize({ width: 1200, height: 800 });
    await exact("По профилям").click();
    assert.equal(await matrixFilter.inputValue(), "all");
    assert.equal(await matrix.locator(".matrix-row").count(), 2);
    await matrixFilter.selectOption("lineConflicts");
    assert.equal(await matrix.locator(".matrix-row").count(), 0);
    await matrixFilter.selectOption("all");
    await exact("По отпечаткам").click();
    await matrixFilter.selectOption("duplicates");
    await p.evaluate(fp => { mocks.read_clipboard_fingerprint = fp; }, caseVariant);
    await matrixClipboard.click();
    await keyGroups.locator(".matrix-key-heading").getByText(caseVariant, { exact: true }).waitFor();
    assert.equal(await matrixFilter.inputValue(), "all");
    assert.equal(await keyGroups.count(), 1);
    await p.evaluate(() => { window.clipboardFingerprintError = true; });
    await matrixClipboard.click();
    await matrix.getByRole("alert").filter({ hasText: clipboardError }).waitFor();
    assert.equal(await matrixSearch.inputValue(), caseVariant);
    assert.equal(await keyGroups.count(), 1);
    assert(!/secret clipboard IPC detail/.test(await matrix.innerText()));
    await p.evaluate(hidden => {
      window.clipboardFingerprintError = false;
      mocks.read_clipboard_fingerprint = hidden;
    }, hiddenWatch);
    await matrixClipboard.click();
    await matrix.getByText(/В прочитанных строках подходящих отпечатков нет\. Полное покрытие стандартного файла — 2 из 7 профилей · Полное покрытие стандартного и дополнительных файлов — 1 из 7 профилей/).waitFor();
    assert.equal(await matrixSearch.inputValue(), hiddenWatch);
    assert.equal(await keyGroups.count(), 0);
    await exact("По профилям").click();
    await matrix.getByText(/Подходящих профилей нет\. Полное покрытие стандартного файла — 2 из 7 профилей · Полное покрытие стандартного и дополнительных файлов — 1 из 7 профилей/).waitFor();
    assert.equal(await matrix.locator(".matrix-row").count(), 0);
    await matrixFilter.selectOption("lineConflicts");
    assert.equal(await matrix.locator(".matrix-row").count(), 0);
    await matrixFilter.selectOption("all");
    await exact("По отпечаткам").click();
    assert.equal(await matrixSearch.inputValue(), hiddenWatch);
    assert.equal(await keyGroups.count(), 0);
    await matrixSearch.fill("");
    await matrixSearch.fill(hiddenWatch);
    assert.equal(await keyGroups.count(), 2);
    await staleClipboardSearch(matrixClipboard, matrixSearch, "Рабочий VPS", true);
    assert.equal(await keyGroups.count(), 2);
    await assertClipboardCalls(matrixClipboardStart, 5);
    console.log("PASS explicit clipboard fingerprint search, exact matches and duplicates, coverage, errors, focus, stale responses, no other IPC or renderer clipboard reads");
    // The same line number can occur in every file. An extra file is searchable
    // even if the primary file is missing, without inheriting its risk or changes.
    await boot("matrix");
    await p.waitForFunction(() => calls.some(([cmd]) => cmd === "last_access_audit"));
    const extraCertificate = "SHA256:" + "C".repeat(42) + "A";
    await p.evaluate(({ fp, certificate }) => {
      const { rows } = mocks.access_matrix;
      const primary = rows[0].snapshot.report;
      const policy = { ...primary.policy, authorized_file: "other" };
      const key = { fingerprint: fp, algorithm: "ssh-ed25519", line: 1, restricted: false, options: [] };
      const files = [
        { path: "~/.ssh/authorized_keys2", state: "ok", keys: [key, { ...primary.keys[0], line: 2 },
          { ...key, fingerprint: certificate, algorithm: "ssh-ed25519-cert-v01@openssh.com", line: 3 }] },
        { path: "/etc/ssh/authorized_keys/alex", state: "partial",
          keys: [{ ...key, restricted: true, options: ["cert-authority", "principals"] }] },
        { path: "~/.ssh/extra-" + "x".repeat(55), state: "unavailable", keys: [] },
        { path: "~/.ssh/old_keys", state: "missing", keys: [] },
      ];
      Object.assign(primary, { policy, extra_keys: { files, skipped: true } });
      Object.assign(mocks.audit_access.report, { policy, extra_keys: primary.extra_keys });
      // Only a second file exists in this profile. The untrusted row must stay invisible.
      Object.assign(rows[3].snapshot.report, {
        policy, extra_keys: { files: [{ ...files[0], keys: [key] }], skipped: false },
      });
      rows[2].snapshot = structuredClone(rows[0].snapshot);
      mocks.access_matrix.watched = [{ fingerprint: fp, added_ms: Date.now() }];
      mocks.read_clipboard_fingerprint = fp;
    }, { fp: hiddenWatch, certificate: extraCertificate });
    await openAudit.click();
    await runDetailedAudit();
    const additional = report.locator(".audit-extra-keys");
    await additional.waitFor();
    await additional.locator('[data-extra-coverage="partial"]').waitFor();
    for (const state of ["ok", "missing", "partial", "unavailable"]) {
      assert.equal(await additional.locator('[data-file-state="' + state + '"]').count(), 1);
    }
    await additional.getByText("/etc/ssh/authorized_keys/alex", { exact: true }).waitFor();
    await auditClipboard.click();
    await p.waitForFunction(fp => document.querySelector(".audit-key-list input")?.value === fp, hiddenWatch);
    assert.equal(await additional.getByText(hiddenWatch, { exact: true }).count(), 2);
    assert.equal(await additional.locator(".fingerprint-path, .server-risk").count(), 0);
    assert.equal(await report.locator(".audit-standard-keys li").count(), 0);
    await searchAudit.fill(extraCertificate);
    assert.equal(await additional.locator(".audit-key-rows li").count(), 1);
    await additional.getByText("Сертификат", { exact: true }).waitFor();
    assert.equal(await additional.getByText("Обычная строка ключа", { exact: true }).count(), 0);
    await searchAudit.fill("");
    await p.setViewportSize({ width: 720, height: 480 });
    await noOverflow();
    await additional.evaluate(e => e.scrollIntoView({ block: "start" }));
    assert(await additional.evaluate(e => e.scrollWidth <= e.clientWidth + 1));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/additional-compact.png", animations: "disabled"});
    await p.setViewportSize({ width: 1200, height: 800 });
    await openDetailedMatrix();
    await matrix.locator('.matrix-extra-keys [data-extra-coverage="partial"]').first().waitFor();
    await matrix.locator('.matrix-extra-keys [data-extra-coverage="complete"]').first().waitFor();
    const extraStart = await p.evaluate(() => calls.length);
    await matrixSearch.fill(hiddenWatch.slice(0, 27));
    assert.equal(await matrix.locator(".matrix-row").count(), 2);
    await matrixClipboard.click();
    await keyGroups.getByText(hiddenWatch, { exact: true }).waitFor();
    assert.equal(await keyGroups.count(), 1);
    assert.equal(await keyGroups.locator(".matrix-placements > li").count(), 2);
    assert.equal(await keyGroups.locator(".matrix-extra-lines .extra-key-file").count(), 3);
    assert.equal(await keyGroups.locator(".fingerprint-path, .server-risk, .key-access, .matrix-standard-lines").count(), 0);
    assert.deepEqual(await keyGroups.locator(".matrix-standard-state").allTextContents(),
      ["Стандартный файл · Файл прочитан", "Стандартный файл · Файл отсутствует"]);
    assert.equal(await keyGroups.locator(".matrix-watched-label").count(), 1);
    await matrix.getByRole("status").filter({ hasText: /Показано отпечатков — 1 из/ })
      .filter({ hasText: "Полное покрытие стандартного файла — 2 из 7 профилей · Полное покрытие стандартного и дополнительных файлов — 1 из 7 профилей" }).waitFor();
    await p.waitForFunction(() => document.activeElement?.classList.contains("matrix-key-groups"));
    if (process.env.UX_SCREEN) await p.setViewportSize({ width: 1200, height: 960 });
    await matrix.locator(".matrix-filters").evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/additional-key-files.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await noOverflow();
    await p.setViewportSize({ width: 1200, height: 800 });
    for (const filter of ["watched", "shared", "ca", "duplicates"]) {
      await matrixFilter.selectOption(filter);
      assert.equal(await keyGroups.count(), 1, filter);
    }
    for (const filter of ["optionChanges", "lineConflicts"]) {
      await matrixFilter.selectOption(filter);
      assert.equal(await keyGroups.count(), 0, filter);
    }
    await matrixFilter.selectOption("all");
    await matrixSearch.fill("not-a-match");
    assert.equal(await keyGroups.count(), 0);
    await matrix.getByText(/В прочитанных строках подходящих отпечатков нет\. Полное покрытие стандартного файла — 2 из 7 профилей · Полное покрытие стандартного и дополнительных файлов — 1 из 7 профилей/).waitFor();
    await matrixSearch.fill(extraCertificate);
    assert.equal(await keyGroups.count(), 1);
    await keyGroups.locator(".matrix-extra-lines").getByText("Сертификат", { exact: true }).waitFor();
    assert.equal(await keyGroups.getByText("Обычная строка ключа", { exact: true }).count(), 0);
    assert.equal(await keyGroups.locator(".fingerprint-path, .server-risk, .key-access, .matrix-standard-lines").count(), 0);
    await matrixSearch.fill(fingerprint);
    assert.equal(await keyGroups.locator(".matrix-extra-lines .extra-key-file").count(), 1);
    assert(await keyGroups.locator(".matrix-standard-lines").count() > 0);
    await assertClipboardCalls(extraStart, 1);
    console.log("PASS additional key files, cross-file duplicates, hidden rows, coverage, clipboard, watched and standard-only evidence");
    // The local inventory is opt-in. Filters work on one report, without a new SSH request.
    await boot("matrix");
    await p.waitForFunction(() => calls.some(([cmd]) => cmd === "last_access_audit"));
    await p.evaluate(() => {
      const root = { name: "root", uid: 0, gid: 0, primary_group: "root", groups: [], home: "/root", shell: "/bin/bash" };
      const accounts = { status: "read", groups_status: "read", users: [
        root, { ...root, name: "rescue", home: "/srv/rescue" },
        { name: "alex", uid: 1001, gid: 1001, primary_group: "staff", groups: ["projectops", "users"], home: "/home/alex", shell: "/bin/zsh" },
        { name: "backup", uid: 503, gid: 503, primary_group: "backup", groups: [], home: "/var/backups", shell: "/usr/sbin/nologin" },
      ] };
      mocks.audit_access.report.accounts = accounts;
      const { rows } = mocks.access_matrix;
      rows[1].snapshot.report.accounts = { status: "partial", groups_status: "unavailable",
        users: [{ ...root, name: "a".repeat(64), home: "/" + "f".repeat(255), shell: null, primary_group: null }] };
      rows[3].snapshot.report.accounts = { status: "unavailable", groups_status: "unavailable", users: [] };
    });
    await openAudit.click();
    assert(!(await accountsConsent.isChecked()));
    await accountsConsent.check();
    await runDetailedAudit();
    const localUsers = report.locator(".local-accounts");
    const accountSearch = localUsers.getByPlaceholder("Логин, UID или группа");
    await accountSearch.waitFor();
    const preparedInventory = await last("prepare_access_audit");
    assert(preparedInventory.checkAccounts && !preparedInventory.checkRoot && !preparedInventory.checkSudo);
    assert(!Object.hasOwn(await last("audit_access"), "checkAccounts"));
    assert.equal(await localUsers.locator(".local-account").count(), 4);
    assert.equal(await localUsers.locator(".local-account--uid-zero").count(), 2);
    await localUsers.getByText("/usr/sbin/nologin", { exact: true }).waitFor();
    const accountCalls = () => p.evaluate(() => calls.filter(([cmd]) =>
      ["prepare_access_audit", "audit_access", "last_access_audit", "access_matrix"].includes(cmd)).length);
    const beforeFiltering = await accountCalls();
    await localUsers.evaluate(e => e.scrollIntoView({ block: "start" }));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/account-inventory.png", animations: "disabled"});
    for (const [needle, name] of [["rescue", "rescue"], ["1001", "alex"], ["projectops", "alex"], ["staff", "alex"]]) {
      await accountSearch.fill(needle);
      const only = localUsers.locator(".local-account");
      assert.equal(await only.count(), 1);
      assert((await only.innerText()).includes(name));
    }
    await accountSearch.fill("not-in-snapshot");
    assert.equal(await localUsers.locator(".local-account").count(), 0);
    await accountSearch.fill("");
    assert.equal(await accountCalls(), beforeFiltering);
    await p.setViewportSize({ width: 720, height: 480 });
    await accountSearch.fill("projectops");
    await localUsers.evaluate(e => e.scrollIntoView({ block: "start" }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/accounts-compact.png", animations: "disabled"});
    await openDetailedMatrix();
    const inventories = matrix.locator(".matrix-accounts");
    await inventories.first().waitFor();
    assert.equal(await inventories.count(), 3);
    assert.equal(await inventories.locator(".local-accounts-body").count(), 0);
    const beforeSavedFilters = await accountCalls();
    for (const i of [0, 1, 2]) {
      const inventory = inventories.nth(i);
      await inventory.locator("summary").first().click();
      await inventory.locator(".local-accounts-body").waitFor();
      await inventory.locator('[data-source="passwd"][data-status="' + ["read", "partial", "unavailable"][i] + '"]').waitFor();
      await inventory.locator('[data-source="group"][data-status="' + (i === 0 ? "read" : "unavailable") + '"]').waitFor();
      if (i === 0) {
        await inventory.getByPlaceholder("Логин, UID или группа").fill("projectops");
        assert.equal(await inventory.locator(".local-account").count(), 1);
        assert((await inventory.locator(".local-account").innerText()).includes("/home/alex"));
        const toggle = inventory.locator("summary");
        await toggle.press("Enter");
        await inventory.locator(".local-accounts-body").waitFor({state: "detached"});
        await toggle.press("Enter");
        assert.equal(await inventory.getByPlaceholder("Логин, UID или группа").inputValue(), "projectops");
      } else {
        assert.equal(await inventory.locator(".local-account").count(), i === 1 ? 1 : 0);
      }
      await noOverflow();
      assert(await inventory.evaluate(e => e.scrollWidth <= e.clientWidth + 1));
    }
    assert.equal(await accountCalls(), beforeSavedFilters);
    await matrix.getByRole("button", { name: "Открыть профиль · Домашний сервер", exact: true }).click();
    await exact("Развернуть отчёт").click();
    await accountSearch.waitFor();
    await againAudit.click();
    assert(!(await accountsConsent.isChecked()));
    await p.evaluate(() => { mocks.audit_access.checked_ms++; });
    await startAudit.click();
    await localUsers.waitFor({state: "detached"});
    await report.getByText("Отчёт проверки", { exact: true }).waitFor();
    assert.equal((await last("prepare_access_audit")).checkAccounts, false);
    await openDetailedMatrix();
    await inventories.first().waitFor();
    assert.equal(await inventories.count(), 2);
    assert.equal(await matrix.locator(".matrix-row").first().locator(".matrix-accounts").count(), 0);
    console.log("PASS one-shot local account inventory, extra UID zero, local search, partial and unavailable snapshots, narrow layouts");
    // Compare two sshd contexts for the same profile. A second sudo must be explicitly requested.
    await p.setViewportSize({width: 720, height: 480});
    await boot("matrix");
    await click(/^Домашний сервер/);
    await p.waitForFunction(() => calls.some(([cmd]) => cmd === "last_access_audit"));
    await p.evaluate(() => {
      const rows = mocks.access_matrix.rows;
      const policy = structuredClone(rows[0].snapshot.report.policy);
      policy.details.restrictions.permit_tty = "yes";
      policy.details.restrictions.force_command = "none";
      policy.details.login_rules = { allow_users: "match", deny_users: "absent", allow_groups: "absent", deny_groups: "absent" };
      const other = structuredClone(policy);
      other.password = "no";
      other.methods = "configured";
      other.details.chains = [["publickey", "keyboard-interactive:pam"]];
      other.details.login_rules.allow_users = "no_match";
      Object.assign(other.details.restrictions, { context_id: "b".repeat(64), permit_tty: "no", force_command: "internal-sftp" });
      Object.assign(mocks.audit_access.report, {
        policy, address_probe: { status: "ok", address: "192.0.2.1", policy: other },
      });
      const equivalent = structuredClone(policy);
      equivalent.details.restrictions.context_id = "c".repeat(64);
      Object.assign(rows[3].snapshot.report, {
        policy, address_probe: { status: "ok", address: "2001:db8::1", policy: equivalent },
      });
      rows[1].snapshot.report.address_probe = { status: "no_context" };
    });
    const addressResult = report.locator(".address-probe");
    const addressStatus = status => report.locator('[data-address-probe="' + status + '"]');
    await openAudit.click();
    assert(!(await addressConsent.isChecked()));
    await addressConsent.check();
    assert.equal(await addressSudoConsent.count(), 0);
    await sudoConsent.check();
    assert(!(await addressSudoConsent.isChecked()));
    await addressSudoConsent.check();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/match-consent.png", animations: "disabled"});
    await assertNarrowAuditDialog();
    await noOverflow();
    for (const required of [addressConsent, sudoConsent]) {
      await required.uncheck();
      assert.equal(await addressSudoConsent.count(), 0);
      await required.check();
      assert(!(await addressSudoConsent.isChecked()));
      await addressSudoConsent.check();
    }
    await escape();
    await openAudit.click();
    assert(!(await addressConsent.isChecked()));
    await addressConsent.check();
    await runDetailedAudit();
    await addressStatus("ok").waitFor();
    assert.equal(await addressResult.getAttribute("data-address-sudo"), "false");
    assert.equal((await last("prepare_access_audit")).compareAddress, true);
    assert.equal((await last("prepare_access_audit")).compareAddressSudo, false);
    assert(!Object.hasOwn(await last("audit_access"), "compareAddress"));
    assert(!Object.hasOwn(await last("audit_access"), "compareAddressSudo"));
    await addressResult.getByText("192.0.2.1", {exact: true}).waitFor();
    for (const field of ["password", "methods", "allow_users", "permit_tty", "force_command"]) {
      await addressResult.locator('[data-address-field="' + field + '"][data-address-difference="changed"]').waitFor();
    }
    assert(!(await addressResult.innerText()).includes("b".repeat(64)));
    assert((await addressResult.innerText()).includes("keyboard-interactive:pam"));
    await addressResult.evaluate(e => e.scrollIntoView({block: "start"}));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/match-compact.png", animations: "disabled"});
    await p.setViewportSize({width: 1200, height: 900});
    await addressResult.evaluate(e => e.scrollIntoView({block: "start"}));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/match-address.png", animations: "disabled"});
    await p.evaluate(() => { window.sudoPolicyResult = "ok"; mocks.audit_access.checked_ms++; });
    await againAudit.click();
    assert(!(await addressConsent.isChecked()));
    await addressConsent.check();
    await sudoConsent.check();
    assert(!(await addressSudoConsent.isChecked()));
    await runDetailedAudit();
    await addressStatus("no_context").waitFor();
    assert.equal(await addressResult.locator("[data-address-field]").count(), 0);
    await p.evaluate(() => { mocks.audit_access.checked_ms++; });
    await againAudit.click();
    await sudoConsent.check();
    await addressConsent.check();
    await addressSudoConsent.check();
    await runDetailedAudit();
    await addressStatus("ok").waitFor();
    assert.equal((await last("prepare_access_audit")).compareAddressSudo, true);
    assert.equal(await addressResult.getAttribute("data-address-sudo"), "true");
    await addressResult.getByText(/второй запрос sudo/).waitFor();
    assert.equal(await auditCalls(), 3);
    await openDetailedMatrix();
    const savedProbe = matrix.locator(".address-probe--compact");
    await savedProbe.first().waitFor();
    assert.equal(await savedProbe.count(), 3);
    assert.equal(await matrix.locator("[data-address-differences-count]").getAttribute("data-address-differences-count"), "1");
    assert.equal(await savedProbe.locator("[data-address-field]").count(), 0);
    await savedProbe.getByText("2001:db8::1", {exact: true}).waitFor();
    const beforeAddressFilters = await accountCalls();
    await matrixFilter.selectOption("addressDifferences");
    assert.equal(await policyRows.count(), 1);
    assert.equal(await savedProbe.count(), 1);
    await savedProbe.locator("summary").press("Enter");
    await savedProbe.locator('[data-address-field="password"][data-address-difference="changed"]').waitFor();
    await p.setViewportSize({width: 720, height: 480});
    await noOverflow();
    assert(await savedProbe.evaluate(e => e.scrollWidth <= e.clientWidth + 1));
    await matrixSearch.fill("Рабочий VPS");
    assert.equal(await policyRows.count(), 0);
    await matrixSearch.fill("");
    assert.equal(await policyRows.count(), 1);
    await matrixFilter.selectOption("all");
    assert.equal(await accountCalls(), beforeAddressFilters);
    await matrix.getByRole("button", { name: "Открыть профиль · Домашний сервер", exact: true }).click();
    await exact("Развернуть отчёт").click();
    await addressStatus("ok").waitFor();
    await againAudit.click();
    assert(!(await addressConsent.isChecked()));
    assert(!(await sudoConsent.isChecked()));
    await p.evaluate(() => { mocks.audit_access.checked_ms++; });
    await startAudit.click();
    await report.getByText("Отчёт проверки", { exact: true }).waitFor();
    assert.equal(await addressResult.count(), 0);
    await openDetailedMatrix();
    await savedProbe.first().waitFor();
    assert.equal(await matrix.locator("[data-address-differences-count]").getAttribute("data-address-differences-count"), "0");
    await matrixFilter.selectOption("addressDifferences");
    assert.equal(await policyRows.count(), 0);
    console.log("PASS Match Address, independent comparison and sudo opt-ins, address policy differences, cache reset and profile filter");
    // Optional system journal is scoped to one audit, with aggregate-only matrix rows.
    await p.setViewportSize({ width: 720, height: 480 });
    await boot("matrix");
    await click(/^Домашний сервер/);
    await openAudit.click();
    assert.equal(await journalPeriod.inputValue(), "");
    await journalPeriod.selectOption("168");
    await journalPeriod.focus();
    await assertNarrowAuditDialog();
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/journal-consent.png", animations: "disabled"});
    await escape();
    await openAudit.click();
    assert.equal(await journalPeriod.inputValue(), "");
    const journalFingerprint = "SHA256:" + "Aa".repeat(21) + "A";
    const journalEnd = Date.parse("2026-12-20T08:00:00Z") / 1000;
    await p.evaluate(({ fp, end }) => {
      const row = { time_us: (end - 70) * 1_000_000 + 123456, source: "2001:db8::78", port: 43210,
        outcome: "accepted", method: "publickey", fingerprint: fp };
      mocks.audit_access.report.ssh_journal = { hours: 24, end_s: end, status: "limited", events: [
        row, { ...row, source: "198.51.100.87", port: 50212, outcome: "failed", method: "password", fingerprint: null },
        { ...row, time_us: row.time_us - 25_000_000, port: 42222, outcome: "partial", method: "keyboard-interactive:pam", fingerprint: null },
      ] };
      const rows = mocks.access_matrix.rows;
      rows[1].snapshot.journal_summary = { hours: 1, status: "unavailable", accepted: 0, failed: 0, partial: 0 };
      rows[3].snapshot.journal_summary = { hours: 168, status: "read", accepted: 3, failed: 0, partial: 0 };
    }, { fp: journalFingerprint, end: journalEnd });
    await journalPeriod.selectOption("24");
    await runDetailedAudit();
    const journal = report.locator(".ssh-journal");
    const journalEvents = journal.locator(".ssh-journal-event");
    const journalQuery = journal.locator("#ssh-journal-search");
    const journalOutcome = journal.locator("#ssh-journal-outcome");
    await journalQuery.waitFor();
    assert.equal(await journal.getAttribute("data-journal-status"), "limited");
    const preparedJournal = await last("prepare_access_audit");
    assert.equal(preparedJournal.journalHours, 24);
    assert(!preparedJournal.checkSudo && !preparedJournal.checkAccounts && !preparedJournal.compareAddress);
    assert(!Object.hasOwn(await last("audit_access"), "journalHours"));
    assert.equal(await journalEvents.count(), 3);
    await journalEvents.first().getByText("[2001:db8::78]:43210", {exact: true}).waitFor();
    await journalEvents.first().getByText(journalFingerprint, {exact: true}).waitFor();
    assert.equal(await journalEvents.locator('time[datetime="2026-12-20T07:58:50.123456Z"]').count(), 4);
    assert.equal(await journalEvents.locator(".fingerprint").count(), 1);
    const beforeJournalSearch = await accountCalls();
    await journalQuery.fill(journalFingerprint.toLowerCase());
    assert.equal(await journalEvents.count(), 0);
    await journalQuery.fill(journalFingerprint.slice(9));
    assert.equal(await journalEvents.count(), 1);
    await journalOutcome.selectOption("failed");
    assert.equal(await journalEvents.count(), 0);
    await journalQuery.fill("198.51.100");
    assert.equal(await journalEvents.count(), 1);
    assert.equal(await journalEvents.getAttribute("data-outcome"), "failed");
    await journal.evaluate(e => e.scrollIntoView({block: "start"}));
    await noOverflow();
    assert(await journal.evaluate(e => e.scrollWidth <= e.clientWidth + 1));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/journal-compact.png", animations: "disabled"});
    await journalQuery.fill("");
    await journalOutcome.selectOption("partial");
    assert.equal(await journalEvents.getAttribute("data-outcome"), "partial");
    await journalOutcome.selectOption("all");
    assert.equal(await accountCalls(), beforeJournalSearch);
    await p.setViewportSize({width: 1200, height: 900});
    await journal.evaluate(e => e.scrollIntoView({block: "start"}));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/ssh-journal.png", animations: "disabled"});
    await openDetailedMatrix();
    const journalSummaries = matrix.locator(".matrix-journal-summary");
    await journalSummaries.first().waitFor();
    assert.equal(await journalSummaries.count(), 3);
    assert.equal(await journalSummaries.locator('[data-outcome="failed"] strong').first().innerText(), "1");
    assert.equal(await matrix.locator('.matrix-journal-summary[data-journal-status="unavailable"] strong').count(), 0);
    for (const secret of [journalFingerprint, "2001:db8::78", "198.51.100.87", "07:58:50.123456"]) {
      assert(!(await matrix.innerText()).includes(secret));
    }
    const beforeJournalFilter = await accountCalls();
    await matrixFilter.selectOption("journalFailed");
    assert.equal(await policyRows.count(), 1);
    await matrixSearch.fill("Рабочий VPS");
    assert.equal(await policyRows.count(), 0);
    await matrixSearch.fill("");
    assert.equal(await policyRows.count(), 1);
    assert.equal(await accountCalls(), beforeJournalFilter);
    await matrix.getByRole("button", { name: "Открыть профиль · Домашний сервер", exact: true }).click();
    await exact("Развернуть отчёт").click();
    await journalQuery.waitFor();
    assert.equal(await journalEvents.count(), 3);
    await againAudit.click();
    assert.equal(await journalPeriod.inputValue(), "");
    await journalPeriod.selectOption("1");
    await p.evaluate(() => {
      const audit = mocks.audit_access;
      audit.checked_ms++;
      Object.assign(audit.report.ssh_journal, {status: "unavailable", events: []});
    });
    await runDetailedAudit();
    await report.locator('.ssh-journal[data-journal-status="unavailable"]').waitFor();
    assert.equal((await last("prepare_access_audit")).journalHours, 1);
    assert.equal(await journal.locator(".ssh-journal-counts, .ssh-journal-event").count(), 0);
    await againAudit.click();
    assert.equal(await journalPeriod.inputValue(), "");
    await p.evaluate(() => { mocks.audit_access.checked_ms++; });
    await startAudit.click();
    await report.getByText("Отчёт проверки", { exact: true }).waitFor();
    assert.equal(await journal.count(), 0);
    assert(!Object.hasOwn(await last("prepare_access_audit"), "journalHours"));
    await openDetailedMatrix();
    await journalSummaries.first().waitFor();
    assert.equal(await journalSummaries.count(), 2);
    await matrixFilter.selectOption("journalFailed");
    assert.equal(await policyRows.count(), 0);
    console.log("PASS SSH journal consent, UTC precision, local search and outcomes, matrix privacy, cache reset and gaps");
    // Session identities are independent of local inventory and direct root login policy.
    await p.setViewportSize({ width: 1200, height: 900 });
    await boot("matrix");
    await click(/^Домашний сервер/);
    await p.evaluate(() => {
      const { report } = mocks.audit_access;
      report.groups = ["alex", "docker", "private-session-name", "sudo"];
      report.session_groups = { complete: true, gid_zero: false, count: 4 };
      report.accounts = { status: "read", groups_status: "read", users: [
        { name: "alex", uid: 1000, gid: 1000, primary_group: "alex", groups: ["developers", "sudo"],
          home: "/home/alex", shell: "/bin/bash" },
      ] };
      window.rootPolicyResult = { source: "sshd_t", permit_root_login: "no" };
      const { rows } = mocks.access_matrix;
      const base = { complete: true, gid_zero: false, admin_group: false, root_group: false, docker_group: false };
      rows[0].snapshot.privilege_summary = { ...base, admin_group: true, docker_group: true };
      rows[0].snapshot.report.root_policy = window.rootPolicyResult;
      rows[1].snapshot.privilege_summary = { ...base, complete: false, gid_zero: true };
      rows[3].snapshot.privilege_summary = { ...base, complete: null, gid_zero: null };
      rows[4].snapshot.privilege_summary = base;
    });
    await openAudit.click();
    await accountsConsent.check();
    await rootConsent.check();
    await runDetailedAudit();
    const privileges = report.locator(".privilege-review");
    const privilegeFact = name => privileges.locator('[data-privilege-fact="' + name + '"][data-status="observed"]');
    await privileges.waitFor();
    assert.equal(await privileges.getAttribute("data-group-coverage"), "complete");
    assert.equal(await privileges.getAttribute("data-privilege-signals"), "true");
    for (const fact of ["admin-group", "docker-group"]) await privilegeFact(fact).waitFor();
    for (const fact of ["uid-zero", "gid-zero", "sudo"]) assert.equal(await privilegeFact(fact).count(), 0);
    assert.equal(await privileges.locator(".privilege-local-comparison").getAttribute("data-status"), "different");
    assert.match(await privileges.locator('[data-group-difference="session"]').innerText(), /private-session-name/);
    assert.match(await privileges.locator('[data-group-difference="local"]').innerText(), /developers/);
    const privilegeConsent = await last("prepare_access_audit");
    assert(privilegeConsent.checkRoot && privilegeConsent.checkAccounts && !privilegeConsent.checkSudo);
    assert(!Object.hasOwn(privilegeConsent, "journalHours"));
    await privileges.evaluate(e => e.scrollIntoView({block: "start"}));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/privileges.png", animations: "disabled"});
    await p.setViewportSize({ width: 720, height: 480 });
    await privileges.evaluate(e => e.scrollIntoView({block: "start"}));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/privileges-compact.png", animations: "disabled"});
    await openDetailedMatrix();
    const matrixPrivileges = matrix.locator(".matrix-privileges");
    await matrixPrivileges.first().waitFor();
    assert.equal(await matrixPrivileges.count(), 4);
    assert.equal(await matrix.locator('[data-privilege-count="privilegeSignals"] strong').innerText(), "3");
    assert.equal(await matrix.locator('[data-privilege-count="privilegeGaps"] strong').innerText(), "2");
    assert.equal(await matrix.locator('.matrix-privileges[data-group-coverage="legacy"]').count(), 1);
    assert.equal(await matrix.locator('.matrix-privileges[data-group-coverage="partial"]').count(), 1);
    assert(!(await matrix.innerText()).includes("private-session-name"));
    const privilegeCalls = await accountCalls();
    await matrixFilter.selectOption("privilegeSignals");
    assert.equal(await policyRows.count(), 3);
    await noOverflow();
    await matrixSearch.fill("Рабочий VPS");
    assert.equal(await policyRows.count(), 1);
    await matrixSearch.fill("");
    await matrixFilter.selectOption("privilegeGaps");
    assert.equal(await policyRows.count(), 2);
    assert.equal(await matrix.locator('.matrix-privileges[data-privilege-signals="true"]').count(), 1);
    assert.equal(await accountCalls(), privilegeCalls);
    await p.setViewportSize({width: 1200, height: 900});
    await matrixPrivileges.first().evaluate(e => e.scrollIntoView({block: "center"}));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/privileges-matrix.png", animations: "disabled"});
    await matrixFilter.selectOption("privilegeSignals");
    await matrix.getByRole("button", { name: "Открыть профиль · Домашний сервер", exact: true }).click();
    await exact("Развернуть отчёт").click();
    await privileges.waitFor();
    await againAudit.click();
    assert(!(await accountsConsent.isChecked()) && !(await sudoConsent.isChecked()));
    await p.evaluate(() => {
      const audit = mocks.audit_access;
      audit.checked_ms++;
      audit.report.groups = ["alex"];
      audit.report.session_groups = { complete: false, gid_zero: true, count: 2 };
    });
    await runDetailedAudit();
    await privilegeFact("gid-zero").waitFor();
    assert.equal(await privileges.getAttribute("data-group-coverage"), "partial");
    assert.equal(await privileges.locator(".privilege-local-comparison").getAttribute("data-status"), "unavailable");
    assert.equal(await privileges.locator("[data-group-difference]").count(), 0);
    assert.equal(await privileges.locator('[data-privilege-fact="docker-group"]').getAttribute("data-status"), "unknown");
    for (const fact of ["admin-group", "docker-group", "uid-zero"]) assert.equal(await privilegeFact(fact).count(), 0);
    console.log("PASS privilege signals, independent sources, incomplete and legacy groups, matrix privacy and filters");
    // Two successive snapshots of the same target, independent from the key baseline.
    await p.setViewportSize({ width: 1200, height: 900 });
    await boot("matrix");
    await click(/^Домашний сервер/);
    await p.evaluate(() => {
      const { rows } = mocks.access_matrix;
      const audit = mocks.audit_access;
      const previous_ms = audit.checked_ms - 86_400_000;
      audit.report.groups = ["alex", "team-now"];
      audit.report.session_groups = { complete: true, gid_zero: false, count: 2 };
      audit.group_changes = {
        previous_ms, previous_uid: 1000, previous_complete: true, previous_gid_zero: true,
        added: ["team-now"], removed: ["team-before"],
      };
      const base = { complete: true, gid_zero: false, admin_group: false, docker_group: false, root_group: false };
      const comparison = { previous_ms, uid_changed: false, previous_complete: true, gid_zero_changed: false,
        added_count: 0, removed_count: 0 };
      for (const id of [0, 1, 3, 4]) rows[id].snapshot.privilege_summary = { ...base };
      rows[0].snapshot.group_changes = { ...comparison, gid_zero_changed: true, added_count: 1, removed_count: 1 };
      rows[1].snapshot.privilege_summary.complete = false;
      rows[1].snapshot.group_changes = { ...comparison };
      rows[3].snapshot.group_changes = { ...comparison, uid_changed: true };
      rows[4].snapshot.privilege_summary.complete = false;
      rows[4].snapshot.group_changes = { ...comparison, gid_zero_changed: true };
      rows[2].snapshot = structuredClone(rows[0].snapshot); // unavailable profile must stay hidden
    });
    await openAudit.click();
    await runDetailedAudit();
    const sessionDiff = report.locator(".privilege-review .session-group-changes");
    await sessionDiff.waitFor();
    assert.equal(await sessionDiff.getAttribute("data-status"), "changed");
    assert.equal(await sessionDiff.getAttribute("data-gid-zero-changed"), "true");
    assert.match(await sessionDiff.locator('[data-group-change="added"]').innerText(), /team-now/);
    assert.match(await sessionDiff.locator('[data-group-change="removed"]').innerText(), /team-before/);
    await sessionDiff.evaluate(e => e.scrollIntoView({block: "center"}));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/groups-changes.png", animations: "disabled"});
    await openDetailedMatrix();
    const sessionSummaries = matrix.locator(".matrix-group-changes");
    await sessionSummaries.first().waitFor();
    assert.equal(await sessionSummaries.count(), 4);
    assert.doesNotMatch(await matrix.innerText(), /team-before|team-now/);
    const beforeGroupFilters = await accountCalls();
    await matrixFilter.selectOption("sessionGroupsChanged");
    assert.equal(await policyRows.count(), 3);
    assert.equal(await matrix.locator('.matrix-group-changes[data-uid-changed="true"]').count(), 1);
    await matrixSearch.fill("Рабочий VPS");
    assert.equal(await policyRows.count(), 0);
    await matrixSearch.fill("");
    await matrixFilter.selectOption("sessionGroupsLost");
    assert.equal(await policyRows.count(), 2);
    assert.equal(await matrix.locator('.matrix-group-changes[data-coverage-change="lost"]').count(), 2);
    assert.equal(await accountCalls(), beforeGroupFilters);
    await p.setViewportSize({ width: 720, height: 480 });
    await noOverflow();
    await matrixFilter.selectOption("sessionGroupsChanged");
    await matrix.getByRole("button", { name: "Открыть профиль · Домашний сервер", exact: true }).click();
    await exact("Развернуть отчёт").click();
    await sessionDiff.waitFor();
    await noOverflow();
    await againAudit.click();
    await p.evaluate(() => {
      const audit = mocks.audit_access;
      audit.group_changes = { previous_ms: audit.checked_ms, previous_uid: 1000, previous_complete: true,
        previous_gid_zero: false, added: [], removed: [] };
      audit.checked_ms++;
      audit.report.uid = 1001;
      audit.report.session_groups.gid_zero = true;
    });
    await runDetailedAudit();
    await report.locator('.session-group-changes[data-status="uid-changed"]').waitFor();
    assert.equal(await sessionDiff.getAttribute("data-membership-comparable"), "false");
    assert.equal(await sessionDiff.locator("[data-group-change]").count(), 1);
    assert.match(await sessionDiff.locator('[data-group-change="uid"]').innerText(), /1000.*1001/);
    assert.doesNotMatch(await sessionDiff.innerText(), /team-before|team-now/);
    console.log("PASS session group changes, numeric GID, UID replacement, losses, privacy and matrix filters");
    // Local account inventory across profiles. Counts and UID collisions are source-scoped.
    await p.setViewportSize({width: 1200, height: 900});
    await boot("matrix");
    await p.evaluate(() => {
      const { rows } = mocks.access_matrix;
      const user = (name, uid, primary_group, groups = []) => ({
        name, uid, gid: uid, primary_group, groups, home: "/home/" + name, shell: "/bin/bash",
      });
      rows[0].snapshot.report.accounts = { status: "read", groups_status: "read", users: [
        user("root", 0, "root"), user("rescue", 0, "root"),
        user("alex", 1000, "users", ["docker", "sudo"]), user("backup", 1010, "backup"),
      ] };
      rows[1].snapshot.report.accounts = { status: "read", groups_status: "partial", users: [
        user("alex", 1000, "docker"), user("monitor", 2222, null),
      ] };
      rows[2].snapshot = structuredClone(rows[0].snapshot);
      rows[2].snapshot.report.accounts.users = [user("hidden-inventory", 0, "root")];
      rows[3].snapshot.report.accounts = {status:"unavailable", groups_status:"unavailable", users:[]};
    });
    await exact("Доступ").click();
    const accountTab = matrix.getByRole("button", {name: "По учёткам", exact: true});
    await accountTab.click();
    const directory = matrix.locator(".account-matrix");
    const directoryRows = directory.locator(".account-matrix-row");
    const directoryQuery = directory.getByRole("searchbox");
    const directoryFilter = directory.getByRole("combobox");
    const directoryCount = directory.locator(".account-matrix-count");
    const allIpc = () => p.evaluate(() => calls.length);
    await directoryRows.first().waitFor();
    assert.equal(await accountTab.getAttribute("aria-pressed"), "true");
    assert.equal(await directoryRows.count(), 6);
    assert.equal(await directory.locator('[data-account-name="alex"]').count(), 2);
    assert.equal(await directory.locator('[data-shared-uid="true"]').count(), 2);
    assert.equal(await directory.locator('[data-account-name="hidden-inventory"]').count(), 0);
    for (const [kind, count] of Object.entries({noSnapshot: 3, notRequested: 1, unavailable: 1, partial: 1, read: 1})) {
      assert.equal(await directory.locator('[data-account-coverage-count="' + kind + '"] strong').innerText(), String(count));
    }
    const beforeDirectoryFilters = await allIpc();
    await directory.locator(".account-matrix-coverage-details summary").click();
    assert.equal(await directory.locator(".account-matrix-coverage-list .account-matrix-profile").count(), 7);
    assert.doesNotMatch(await directory.innerText(), /hidden-inventory/);
    await directory.locator(".account-matrix-coverage-details summary").click();
    await directory.evaluate(e => e.scrollIntoView({block: "start"}));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/accounts-matrix.png", animations: "disabled"});
    for (const [filter, count] of Object.entries({uidZero: 2, adminGroup: 3, dockerGroup: 2, sharedUid: 2})) {
      await directoryFilter.selectOption(filter);
      assert.equal(await directoryRows.count(), count);
    }
    await directoryQuery.fill("RESCUE");
    assert.equal(await directoryRows.count(), 1);
    assert.equal(await directoryRows.first().getAttribute("data-shared-uid"), "true");
    await directory.locator("[data-account-reset]").click();
    await directoryQuery.fill("uid:1000");
    assert.equal(await directoryRows.count(), 2);
    assert.equal(await directory.locator('[data-shared-uid="true"]').count(), 0);
    await directoryQuery.fill("Рабочий VPS");
    assert.equal(await directoryRows.count(), 2);
    await directoryFilter.selectOption("dockerGroup");
    assert.equal(await directoryRows.count(), 1);
    assert.equal(await directoryRows.first().getAttribute("data-account-name"), "alex");
    await p.setViewportSize({width:720, height:480});
    await directory.locator(".account-matrix-controls").evaluate(e => e.scrollIntoView({block:"start"}));
    await directoryRows.first().waitFor({state: "visible"});
    await p.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    assert(await directoryRows.first().evaluate(e => {
      const bounds = e.getBoundingClientRect();
      return bounds.height > 0 && bounds.top >= 0 && bounds.bottom <= innerHeight;
    }));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/accounts-tab-compact.png", animations: "disabled"});
    await exact("По профилям").click();
    assert.equal(await matrixSearch.inputValue(), "");
    await accountTab.click();
    assert.equal(await directoryFilter.inputValue(), "all");
    assert.equal(await directoryQuery.inputValue(), "");
    assert.equal(await allIpc(), beforeDirectoryFilters);
    await exact("По отпечаткам").click();
    await p.evaluate(() => { window.delayKeySettings = true; });
    await exact("Сверить с устройством и агентом").click();
    await p.waitForFunction(() => !!window.finishKeySettings);
    await accountTab.click();
    assert(await directoryQuery.isEnabled());
    await directoryQuery.fill("rescue");
    await directoryFilter.selectOption("sharedUid");
    assert.equal(await directoryRows.count(), 1);
    await p.evaluate(() => {
      window.delayKeySettings = false;
      window.finishKeySettings();
    });
    await p.getByRole("button", { name: "Обновить сводку" }).waitFor();
    await p.waitForFunction(() => !document.querySelector(".matrix-header button").disabled);
    assert.equal(await directoryQuery.inputValue(), "rescue");
    assert.equal(await directoryFilter.inputValue(), "sharedUid");
    await directory.locator("[data-account-reset]").click();
    await p.evaluate(() => {
      const { rows } = mocks.access_matrix;
      for (let i = 0; i < 46; i++) rows.push({
        ...rows[5], id: "more-" + i, name: "Ещё профиль " + i, alias: "more-" + i,
      });
      rows[0].snapshot.report.accounts.users.push(...Array.from({length: 49}, (_, index) => ({
        name: "test" + index, uid: 3000 + index, gid: 3100, primary_group: "users", groups: [],
        home: "/srv/demo", shell: "/bin/false",
      })));
    });
    await directoryQuery.fill("backup");
    await exact("Обновить сводку").click();
    await directory.locator('[data-account-total="55"]').waitFor();
    assert.equal(await directoryQuery.inputValue(), "");
    assert.equal(await directoryRows.count(), 25);
    await directory.locator(".account-matrix-coverage-details summary").click();
    await directory.locator('[data-account-pagination="coverage"] [data-page-action="next"]').click();
    assert.equal(await directory.locator(".account-matrix-coverage-list:focus").count(), 1);
    const firstItemVisible = list => list.evaluate(e => {
      const bounds = e.firstElementChild.getBoundingClientRect();
      const viewport = e.closest(".matrix-page").getBoundingClientRect();
      return bounds.top >= viewport.top - 1 && bounds.top < viewport.bottom;
    });
    assert.equal(await directory.locator(".account-matrix-coverage-list .account-matrix-profile").count(), 25);
    assert(await firstItemVisible(directory.locator(".account-matrix-coverage-list")));
    await directory.locator(".account-matrix-coverage-details summary").click();
    await directory.locator('[data-account-pagination="records"] [data-page-action="next"]').click();
    assert.equal(await directoryRows.count(), 25);
    assert.equal(await directory.locator(".account-matrix-results:focus").count(), 1);
    assert(await firstItemVisible(directory.locator(".account-matrix-results")));
    await directory.locator('[data-account-pagination="records"] [data-page-action="next"]').click();
    assert.equal(await directoryRows.count(), 5);
    await directoryQuery.focus();
    await noOverflow();
    await directoryQuery.fill("test0");
    assert(await directoryQuery.evaluate(e => e === document.activeElement));
    assert.equal(await directoryCount.getAttribute("data-account-matched"), "1");
    assert.equal(await directoryRows.count(), 1);
    await p.evaluate(() => { mocks.access_matrix.storage = "conflict"; });
    await exact("Обновить сводку").click();
    await directory.locator('[data-account-total="2"]').waitFor();
    assert.doesNotMatch(await directory.innerText(), /rescue|test0|hidden-inventory/);
    await directory.locator(".account-matrix-results").getByRole("button", {name:"Открыть профиль · Рабочий VPS", exact:true}).click();
    await openAudit.waitFor();
    assert.equal(await auditCalls(), 0);
    await exact("Деморежим").click();
    await p.evaluate(() => { calls = []; });
    await exact("Доступ").click();
    await accountTab.click();
    await directory.locator('[data-account-total="3"]').waitFor();
    assert.equal(await directory.locator('[data-account-name="monitor"]').count(), 0);
    await noOverflow();
    assert.equal(await allIpc(), 0);
    console.log("PASS account matrix, independent profiles, partial coverage, UID search, privacy, pagination and navigation");
    await p.setViewportSize({ width: 1200, height: 800 });
    await boot("bad");
    await p.getByText(/Доверие к серверу не/).waitFor();
    assert(await exact("Открыть в приложении").isDisabled());
    await boot();
    await click("Открыть в приложении");
    const terminal = p.locator(".session-screen:visible");
    await terminal.getByText(/welcome session-1/).first().waitFor();
    assert.equal(await terminal.locator("a").count(), 0);
    const start = await last("session_open");
    assert.equal(start.shown.alias, "home");
    assert.equal(start.shown.id, "p1");
    assert(start.cols > 40 && start.rows > 8);
    await p.keyboard.type("id");
    await p.keyboard.press("Enter");
    await p.waitForFunction(() => calls.filter(([cmd]) => cmd === "session_write").length === 3);
    const typed = await p.evaluate(() => calls.filter(([cmd]) => cmd === "session_write").flatMap(([,a]) => a.data));
    assert.deepEqual(typed, [105,100,13]);
    await openSessionTab();
    await terminal.getByText(/welcome session-2/).first().waitFor();
    assert.equal(await p.getByRole("tab").count(), 2);
    await p.keyboard.press("Control+c");
    assert.deepEqual(await last("session_write"), { id: "session-2", data: [3] });
    const settings = () => exact("Настройки").click();
    const field = (name) => p.getByRole(name === "Мигание курсора" ? "checkbox" : "combobox", { name, exact: true });
    const checkScreen = async () => {
      await p.waitForFunction(() => {
        const row = document.querySelector(".session-screen:not([hidden]) .xterm-rows");
        return row && getComputedStyle(row).fontSize === "18px" &&
          getComputedStyle(row).fontFamily.includes("JetBrains") &&
          document.fonts.check('18px "JetBrains Mono Variable"', 'WШ');
      });
      assert.equal(await terminal.evaluate((e) => getComputedStyle(e).backgroundColor), "rgb(251, 252, 254)");
    };
    await settings();
    await p.emulateMedia({ colorScheme: "light" });
    const font = field("Шрифт");
    const chooseFont = async (label) => {
      await font.click();
      await p.getByRole("option", {name: label, exact: true}).click();
    };
    await chooseFont("JetBrains Mono");
    await field("Размер текста").selectOption("17");
    await exact("Увеличить текст").click();
    await field("Высота строки").selectOption("130");
    await field("Форма курсора").selectOption("bar");
    await field("Мигание курсора").uncheck();
    await field("Строк в буфере прокрутки").selectOption("5000");
    await p.getByText("Бумага", { exact: true }).click();
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/settings.png"});
    await exact("Внешний терминал").click();
    await p.getByRole("radio", { name: "iTerm2" }).check();
    await exact("Обновить список").click();
    await exact("Встроенный терминал").click();
    assert.equal(await field("Размер текста").inputValue(), "18");
    await exact("Тема приложения").click();
    assert.equal(await exact("Готово").count(),0);
    await exact("Сохранить").click();
    assert.deepEqual(await last("save_terminal_settings"), {id:"iterm2", appearance:{
      font:"jetbrains",size:18,line_height:130,cursor:"bar",blink:false,scrollback:5000,scheme:"paper",
    }});
    await checkScreen();
    await p.keyboard.type("x");
    await p.waitForFunction(() => calls.some(([cmd,a]) => cmd === "session_write" && a.id === "session-2" && a.data[0] === 120));
    await settings();
    assert.equal(await font.inputValue(), "JetBrains Mono");
    await exact("Сбросить оформление").click();
    assert.equal(await field("Размер текста").inputValue(), "14");
    await exact("Отмена").click();
    await checkScreen();
    await p.getByRole("tab").first().click();
    await checkScreen();
    assert.equal(await last("session_close"), undefined);
    console.log("PASS appearance, packaged font, external app, live update, reset and cancel");
    await terminal.getByText(/welcome session-1/).first().waitFor();
    await settings();
    await font.fill("0Xproto mono");
    assert.equal(await p.locator(".font-options [role=option]").count(), 1);
    await font.press("Enter");
    assert.equal(await font.inputValue(), "0xProto Nerd Font Mono");
    assert(await p.locator(".terminal-sample").evaluate((e) => getComputedStyle(e).fontFamily.includes("0xProto Nerd Font Mono")));
    // Optional real-font smoke test on a host with the 0xProto NF Mono family installed.
    const checkRenderedFont = async (selector) => {
      if (!process.env.UX_CHECK_0XPROTO) return;
      const session = await p.context().newCDPSession(p);
      try {
        await session.send("DOM.enable");
        await session.send("CSS.enable");
        const usesExpectedFont = (fonts) => fonts.some((f) =>
          f.glyphCount > 0 && f.familyName === "0xProto Nerd Font Mono");
        let fonts = [];
        const deadline = Date.now() + 3000;
        do {
          try {
            // xterm can replace the row between DOM.querySelector and the font query.
            const { root } = await session.send("DOM.getDocument");
            const { nodeId } = await session.send("DOM.querySelector", {nodeId: root.nodeId, selector});
            if (nodeId) {
              ({ fonts } = await session.send("CSS.getPlatformFontsForNode", {nodeId}));
              if (usesExpectedFont(fonts)) break;
            }
          } catch (error) {
            if (!/Could not find node with given id|No node with given id found/i.test(error.message)) throw error;
          }
          await new Promise(resolve => setTimeout(resolve, 50));
        } while (Date.now() < deadline);
        assert(usesExpectedFont(fonts),
          selector + " rendered using " + JSON.stringify(fonts));
        console.log("PASS actual 0xProto Nerd Font Mono glyphs", selector);
      } finally {
        await session.detach();
      }
    };
    await checkRenderedFont(".terminal-sample span");
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/font-selected.png"});
    await exact("Сохранить").click();
    assert.equal((await last("save_terminal_settings")).appearance.font, "local:0xProto Nerd Font Mono");
    await p.waitForFunction(() => getComputedStyle(document.querySelector(".session-screen:not([hidden]) .xterm-rows")).fontFamily.includes("0xProto Nerd Font Mono"));
    await checkRenderedFont(".session-screen:not([hidden]) .xterm-rows > div:first-child span");
    await settings();
    assert.equal(await font.inputValue(), "0xProto Nerd Font Mono");
    await font.click();
    await font.fill("0xproto");
    assert.equal(await p.locator(".font-options [role=option]").count(), 3);
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/font-menu.png"});
    await font.press("Escape");
    assert.equal(await font.inputValue(), "0xProto Nerd Font Mono");
    await p.evaluate(() => { mocks.terminal_fonts = ["Menlo", "Arial"]; });
    await exact("Обновить список шрифтов").click();
    await font.press("Escape");
    await p.getByText(/Выбранный шрифт отсутствует/).waitFor();
    await p.evaluate(() => { mocks.terminal_fonts.push("0xProto Nerd Font Mono"); });
    await exact("Обновить список шрифтов").click();
    await p.getByRole("option", {name:"0xProto Nerd Font Mono"}).waitFor();
    await font.fill("no matches 9999");
    await p.getByText("Шрифты не найдены").waitFor();
    await font.press("Escape");
    await exact("Отмена").click();
    assert.equal(await last("session_close"), undefined);
    console.log("PASS installed fonts, multiword search, persistence, refresh, fallback, ESC, no reconnect");
    const fallbackFont = fs.readdirSync("dist/assets").find((name) => name.startsWith("fira-code-latin-wght-"));
    await p.evaluate((asset) => {
      mocks.terminal_fonts.push("Fixture Mono");
      window.fixtureFont = "/assets/" + asset;
    }, fallbackFont);
    await settings();
    await chooseFont("Fixture Mono");
    await p.waitForFunction(() => Array.from(document.fonts).some((f) =>
      f.family.includes("SSHFont-46-69-78") && f.status === "loaded"));
    assert.deepEqual(await last("terminal_font_face"), { family: "Fixture Mono" });
    await exact("Отмена").click();
    await p.waitForFunction(() => !Array.from(document.fonts).some((f) => f.family.includes("SSHFont-46-69-78")));
    assert.equal(await last("session_close"), undefined);
    console.log("PASS local font loading for WebKit and release on cancelled preview");
    await exact("Журнал").click();
    await p.getByText("Код SSH 255", {exact:false}).waitFor();
    await p.getByText("Проверка безопасности", {exact:true}).waitFor();
    await p.getByText("Проверка с запросом sudo", {exact:true}).waitFor();
    await p.getByText("alex@[2001:db8::1]:22", {exact:true}).waitFor();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/history.png"});
    await exact("Старее").click();
    await p.getByText("Ключ не подтверждён", {exact:true}).waitFor();
    assert.equal((await last("connection_history")).before,"1");
    await exact("Новее").click();
    const problems = p.getByLabel("Ошибки и неизвестные результаты");
    await problems.check();
    await p.waitForFunction(()=>document.querySelectorAll(".connection-log tbody tr").length === 2);
    await p.getByText("Результат неизвестен", {exact:true}).waitFor();
    assert.equal(await p.locator(".connection-log tbody tr").count(),2);
    await problems.uncheck();
    await fill("Сервер, логин или порт","db8");
    await p.waitForFunction(()=>document.querySelectorAll(".connection-log tbody tr").length === 1);
    await p.getByText("Передано в терминал",{exact:true}).waitFor();
    assert.equal(await p.locator(".connection-log tbody tr").count(),1);
    await fill("Сервер, логин или порт","missing");
    await p.getByText("Подходящих записей нет").waitFor();
    await p.evaluate(()=>window.logError=true);
    await exact("Обновить").click();
    await p.getByText("Нет доступа к журналу").waitFor();
    await p.evaluate(()=>window.logError=false);
    await fill("Сервер, логин или порт","");
    await p.getByText("Остановлено",{exact:true}).waitFor();
    await p.setViewportSize({width:720,height:480});
    await p.emulateMedia({ colorScheme: "dark" });
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/history-compact.png"});
    assert.equal(await last("session_close"), undefined);
    await p.setViewportSize({width:1200,height:800});
    console.log("PASS connection history, filters, recovery, pages, active session and compact layout");
    await exact("Серверы").click();
    assert.equal(await terminal.count(), 0);
    await exact("Терминалы").click();
    await terminal.getByText(/welcome session-1/).first().waitFor();
    assert.equal(await p.evaluate(() => calls.filter(([cmd]) => cmd === "session_open").length), 2);
    await p.evaluate(() => outputSession("session-1", "\r\n".repeat(100) + "fixture@host:/work$ "));
    const checkLastRow = async () => {
      await terminal.locator(".xterm-rows > div:last-child").filter({hasText:"fixture@host"}).waitFor();
      await p.waitForFunction(() => {
        const panel = document.querySelector(".session-screen:not([hidden])");
        const bounds = panel.getBoundingClientRect();
        const last = panel.querySelector(".xterm-rows > div:last-child").getBoundingClientRect();
        const screen = panel.querySelector(".xterm-screen").getBoundingClientRect();
        return last.bottom <= bounds.bottom - 11 && screen.right <= bounds.right - 5;
      });
    };
    await checkLastRow();
    await p.setViewportSize({ width: 720, height: 480 });
    await p.waitForFunction(() => calls.some(([cmd,a]) => cmd === "session_resize" && a.id === "session-1"));
    await checkLastRow();
    if (process.env.UX_SCREEN) await terminal.screenshot({path: process.env.UX_SCREEN + "/terminal-bottom.png"});
    console.log("PASS terminal prompt fits with bottom clearance after scrolling and resizing");
    await noOverflow();
    await settings();
    await p.emulateMedia({ colorScheme: "dark" });
    await field("Размер текста").selectOption("30");
    await chooseFont("Fira Code");
    await p.evaluate(() => document.fonts.ready);
    assert(await p.evaluate(() => document.fonts.check('30px "Fira Code Variable"', 'W')));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/compact.png"});
    await exact("Сбросить оформление").click();
    await exact("Сохранить").click();
    assert.equal((await last("save_terminal_settings")).id, null);
    assert.equal((await last("save_terminal_settings")).appearance.size, 14);
    assert.equal(await p.evaluate(() => mocks.terminal_catalog.selected), "iterm2");
    await click("Закрыть вкладку home #1");
    await click("Отмена");
    assert.equal(await last("session_close"), undefined);
    await p.keyboard.type("x");
    await p.waitForFunction(() => calls.some(([cmd,a]) => cmd === "session_write" && a.id === "session-1" && a.data[0] === 120));
    await click("Закрыть вкладку home #1");
    await click("Завершить сеанс");
    assert.deepEqual(await last("session_close"), { id: "session-1" });
    await p.evaluate(() => finishSession("session-2", 255));
    await p.getByText(/SSH завершился с кодом 255/).waitFor();
    await click("Подключиться снова");
    await terminal.getByText(/welcome session-3/).first().waitFor();
    await p.evaluate(() => finishSession("session-3", 0));
    await p.locator(".session-meta:visible").getByText("Сеанс завершён").waitFor();
    await click("Закрыть вкладку home #3");
    await p.getByText("Нет открытых вкладок").waitFor();
    console.log("PASS SSH tabs, typing, resize, navigation, close confirmation, exit and reconnect");
    await p.setViewportSize({width:1200,height:800});
    await boot();
    await exact("Открыть в приложении").click();
    await terminal.getByText(/welcome session-1/).first().waitFor();
    await openSessionTab(/Рабочий VPS/);
    await terminal.getByText(/welcome session-2/).first().waitFor();
    await openSessionTab();
    await terminal.getByText(/welcome session-3/).first().waitFor();
    await p.getByRole("tab").nth(1).click();
    await exact("Мои ключи").click();
    const workspacePageKey = "ssh-access.workspace-page.v1";
    const workspaceTabsKey = "ssh-access.workspace-tabs.v1";
    const savedWorkspace = {tabs:[{key:1,profileId:"p1"},{key:2,profileId:"p2"},{key:3,profileId:"p1"}], active:2};
    await p.waitForFunction(([page, tabs]) => localStorage.getItem(page) === "keys" && JSON.parse(localStorage.getItem(tabs)).active === 2, [workspacePageKey, workspaceTabsKey]);
    assert.deepEqual(await p.evaluate(key => JSON.parse(localStorage.getItem(key)), workspaceTabsKey), savedWorkspace);
    await boot("normal", true);
    await p.locator('nav [aria-current="page"][aria-label="Мои ключи"]').waitFor();
    await exact("Деморежим").click();
    await exact("Мои ключи").click();
    const restoredKeySearch = p.getByLabel("Файл, комментарий или отпечаток", {exact:true});
    await restoredKeySearch.fill("demo search");
    await p.locator(".rail").getByRole("button", {name:"Выйти из демо"}).click();
    await p.locator('nav [aria-current="page"][aria-label="Мои ключи"]').waitFor();
    assert.equal(await restoredKeySearch.inputValue(), "");
    await exact("Терминалы").click();
    await p.getByText("Не подключено", {exact:true}).waitFor();
    const restoredTabs = p.getByRole("tab");
    assert.deepEqual(await restoredTabs.evaluateAll(els => els.map(el=>el.id)), ["tab-1","tab-2","tab-3"]);
    assert.deepEqual(await restoredTabs.evaluateAll(els => els.map(el=>el.querySelector("span").textContent)), ["home","web","home"]);
    assert.equal(await restoredTabs.nth(1).getAttribute("aria-selected"), "true");
    assert.deepEqual(await p.locator(".paused-session button").evaluateAll(buttons => buttons.map(b => b.disabled)), [true,false,true]);
    assert.equal(await p.locator(".session-screen .xterm").count(), 0);
    assert.deepEqual(await p.evaluate(() => calls.filter(([cmd])=>cmd.startsWith("session_") || cmd === "save_transcript")), []);
    await exact("Деморежим").click();
    await exact("SSH-агент").click();
    assert.equal(await p.evaluate(key => localStorage.getItem(key),workspacePageKey), "sessions");
    assert.deepEqual(await p.evaluate(key => JSON.parse(localStorage.getItem(key)),workspaceTabsKey), savedWorkspace);
    await p.locator(".rail").getByRole("button", {name:"Выйти из демо"}).click();
    await p.getByText("Не подключено", {exact:true}).waitFor();
    assert.equal(await last("session_open"), undefined);
    await exact("Подключиться").click();
    await terminal.getByText(/welcome session-1/).first().waitFor();
    assert.equal((await last("session_open")).shown.id, "p2");
    assert.equal(await restoredTabs.nth(1).getAttribute("id"), "tab-2");
    assert.equal(await p.evaluate(() => calls.filter(([cmd]) => cmd === "session_open").length), 1);
    await exact("Закрыть вкладку home #1").click();
    assert.equal(await p.getByRole("dialog").count(), 0);
    await p.waitForFunction(key => JSON.parse(localStorage.getItem(key)).tabs.length === 2,workspaceTabsKey);
    // Missing and unverified profile IDs are pruned only once the real profile list is ready.
    const invalidWorkspace = {tabs:[...savedWorkspace.tabs,{key:4,profileId:"p3"},{key:5,profileId:"demo-vps"},{key:6,profileId:"deleted"}],active:6};
    await p.evaluate(([key, value]) => localStorage.setItem(key,JSON.stringify(value)), [workspaceTabsKey, invalidWorkspace]);
    await boot("restoreDelayed", true);
    await p.waitForFunction(() => !!window.finishProfiles);
    assert.deepEqual(await p.evaluate(key => JSON.parse(localStorage.getItem(key)),workspaceTabsKey), invalidWorkspace);
    assert.equal(await last("session_open"), undefined);
    await p.evaluate(() => { mocks.list_profiles = mocks.list_profiles.filter(p=>p.id!=="p2"); window.delayProfiles=false; window.finishProfiles(); });
    await p.getByText("Не подключено", {exact:true}).waitFor();
    assert.deepEqual(await restoredTabs.evaluateAll(els => els.map(el=>el.id)), ["tab-1","tab-3"]);
    assert.equal(await restoredTabs.first().getAttribute("aria-selected"),"true");
    await p.waitForFunction(key => JSON.parse(localStorage.getItem(key)).tabs.length === 2,workspaceTabsKey);
    const validWorkspace = {tabs:[{key:1,profileId:"p1"},{key:3,profileId:"p1"}],active:1};
    assert.deepEqual(await p.evaluate(key => JSON.parse(localStorage.getItem(key)),workspaceTabsKey), validWorkspace);
    await boot("restoreError", true);
    await p.getByText("Список профилей недоступен", {exact:false}).waitFor();
    assert.equal(await p.locator(".sessions").getByText("Загружаю данные",{exact:true}).count(),0);
    assert.deepEqual(await p.evaluate(key => JSON.parse(localStorage.getItem(key)),workspaceTabsKey),validWorkspace);
    await p.evaluate(() => window.profilesError=false);
    await exact("Повторить").click();
    await p.getByText("Не подключено", {exact:true}).waitFor();
    assert.equal(await last("session_open"),undefined);
    await exact("Серверы").click();
    await p.evaluate(() => { mocks.list_profiles = mocks.list_profiles.map(p => p.id === "p1" ? {...p,host:"updated.example"} : p); });
    await exact("Обновить список").click();
    await p.locator(".server-list").getByText(/updated.example/).waitFor();
    await exact("Терминалы").click();
    await terminal.getByText("alex@updated.example:22", {exact:true}).waitFor();
    await exact("Подключиться").click();
    await terminal.getByText(/welcome session-1/).first().waitFor();
    assert.equal((await last("session_open")).shown.host,"updated.example");
    await boot("locked", true);
    await p.getByText("Touch ID отменён").waitFor();
    assert.deepEqual(await p.evaluate(() => calls),[]);
    assert.deepEqual(await p.evaluate(key => JSON.parse(localStorage.getItem(key)),workspaceTabsKey),validWorkspace);
    await fill("Пароль приложения", "local sample phrase");
    await exact("Разблокировать").click();
    await p.getByText("Не подключено", {exact:true}).waitFor();
    assert.equal(await last("session_open"),undefined);
    await boot("empty", true);
    await p.getByText("Нет открытых вкладок").waitFor();
    assert.equal(await last("session_open"),undefined);
    // Saving a profile after an initial list error must reload the full list
    // before allowing terminal actions or pruning previously stored tabs.
    await p.evaluate(([page,tabs,workspace]) => {
      localStorage.setItem(page,"servers");
      localStorage.setItem(tabs,JSON.stringify(workspace));
    },[workspacePageKey,workspaceTabsKey,validWorkspace]);
    await boot("restoreError",true);
    await p.getByText("Список профилей недоступен",{exact:false}).waitFor();
    await exact("Добавить сервер").click();
    await fill("Адрес или user@host","home.example");
    await fill("Имя пользователя","alex");
    await p.keyboard.press("Enter");
    await exact("Далее").click();
    await p.evaluate(() => { mocks.observe_host_key.changed=false; });
    await exact("Проверить ключ сервера").click();
    await input.fill("SHA256:other");
    await exact("Показать изменения").click();
    await p.evaluate(() => { window.profilesError=false; window.delayProfiles=true; });
    await exact("Сохранить профиль").click();
    await p.waitForFunction(() => !!window.finishProfiles);
    assert.deepEqual(await p.evaluate(key => JSON.parse(localStorage.getItem(key)),workspaceTabsKey),validWorkspace);
    assert(await exact("Открыть в приложении").isDisabled());
    await p.evaluate(() => { window.delayProfiles=false; window.finishProfiles(); });
    await p.waitForFunction(() => Array.from(document.querySelectorAll("button")).some(b => b.textContent.includes("Открыть в приложении") && !b.disabled));
    await exact("Открыть в приложении").click();
    await terminal.getByText(/welcome session-1/).first().waitFor();
    assert.deepEqual(await restoredTabs.evaluateAll(els => els.map(el=>el.id)),["tab-1","tab-3","tab-4"]);
    assert.equal((await last("session_open")).shown.id,"p2");
    await p.evaluate(([key,workspace]) => localStorage.setItem(key,JSON.stringify(workspace)), [workspaceTabsKey,{
      tabs:Array.from({length:12},(_,i)=>({key:i+1,profileId:"p1"})),active:12,
    }]);
    await boot("restoreDelayed",true);
    await p.setViewportSize({width:720,height:480});
    await p.waitForFunction(() => !!window.finishProfiles);
    await p.evaluate(() => {
      mocks.list_profiles[0] = {...mocks.list_profiles[0],host:["a".repeat(63),"b".repeat(63),"c".repeat(63),"d".repeat(61)].join(".")};
      window.delayProfiles=false;
      window.finishProfiles();
    });
    await p.getByText("Не подключено",{exact:true}).waitFor();
    const pausedPanel = p.locator(".paused-session:visible");
    assert.equal(await restoredTabs.count(),12);
    const resumeButton = pausedPanel.getByRole("button",{name:"Подключиться"});
    await resumeButton.scrollIntoViewIfNeeded();
    assert(await pausedPanel.evaluate(el=>el.scrollWidth <= el.clientWidth + 1));
    await noOverflow();
    await resumeButton.click();
    await terminal.getByText(/welcome session-1/).first().waitFor();
    assert.equal(await p.evaluate(() => calls.filter(([cmd])=>cmd==="session_open").length),1);
    console.log("PASS workspace section and SSH tab restoration, explicit resume, duplicates, demo, invalid profiles, errors and app lock");
    await boot();
    await exact("Терминалы").click();
    await exact("История").click();
    const historyPanel = p.locator(".terminal-history");
    const historyRows = historyPanel.locator("tbody tr");
    const filterTerminal = historyPanel.getByLabel("Тип терминала");
    await historyPanel.getByText("Передано в терминал", {exact:true}).waitFor();
    assert.equal(await historyRows.count(), 4);
    assert.equal((await last("connection_history")).terminals, "all");
    assert.equal(await last("session_open"), undefined);
    await historyPanel.getByText("1 ч 2 мин").waitFor();
    const oldTarget = historyRows.filter({hasText:"2001:db8::1"});
    await oldTarget.getByText("Нет подходящего профиля").waitFor();
    assert.equal(await oldTarget.getByRole("button").count(), 0);
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/terminal-history.png"});
    await exact("Старее").click();
    await historyPanel.getByText("Сеанс завершён").waitFor();
    assert.equal((await last("connection_history")).before, "1");
    await filterTerminal.selectOption("external");
    await oldTarget.waitFor();
    assert.equal((await last("connection_history")).before, null);
    assert.equal(await historyRows.count(), 1);
    await filterTerminal.selectOption("embedded");
    await historyPanel.getByText("В процессе").waitFor();
    assert.equal(await historyRows.count(), 3);
    await historyPanel.getByLabel("Ошибки и неизвестные результаты").check();
    await p.waitForFunction(() => document.querySelectorAll(".terminal-history tbody tr").length === 1);
    await fill("Сервер, логин или порт", "missing");
    await historyPanel.getByText("Подходящих записей нет").waitFor();
    await fill("Сервер, логин или порт", "home");
    await historyPanel.getByRole("button", {name:/Новая вкладка/}).click();
    await terminal.getByText(/welcome session-1/).first().waitFor();
    assert.deepEqual((await last("session_open")).shown, await p.evaluate(() => mocks.list_profiles[0]));
    await p.setViewportSize({width:720,height:480});
    await p.emulateMedia({colorScheme:"dark"});
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/terminal-tabs-small.png"});
    await exact("История").click();
    await historyPanel.getByText("Остановлено").waitFor();
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/terminal-history-small.png"});
    await exact("К вкладкам").click();
    await terminal.getByText(/welcome session-1/).first().waitFor();
    assert.equal(await last("session_close"), undefined);
    assert.equal(await p.evaluate(() => calls.filter(([cmd]) => cmd === "session_open").length), 1);
    await exact("История").click();
    await exact("Журнал").click();
    await p.getByText("Проверка с запросом sudo", {exact:true}).waitFor();
    assert.equal((await last("connection_history")).terminals, null);
    await exact("Терминалы").click();
    await terminal.getByText(/welcome session-1/).first().waitFor();
    await p.setViewportSize({width:1200,height:800});
    await p.emulateMedia({colorScheme:"light"});
    for (let i = 1; i < 12; i++) await openSessionTab();
    await terminal.getByText(/welcome session-12/).first().waitFor();
    await exact("История").click();
    await historyPanel.getByText(/Открыто 12 вкладок/).waitFor();
    const atLimit = historyPanel.getByRole("button", {name:/Новая вкладка/});
    await atLimit.first().waitFor();
    assert.equal(await atLimit.count(), 3);
    assert(await atLimit.evaluateAll(buttons => buttons.every(b => b.disabled)));
    await boot("empty");
    await p.evaluate(() => { window.emptyLog = true; });
    await exact("Терминалы").click();
    await exact("История").click();
    await historyPanel.getByText("Терминалы из приложения ещё не запускались").waitFor();
    await p.evaluate(() => { window.emptyLog = false; });
    await exact("Обновить").click();
    await historyPanel.getByText("В процессе").waitFor();
    assert.equal(await historyPanel.getByRole("button", {name:/Новая вкладка/}).count(), 0);
    assert.equal(await last("session_open"), undefined);
    console.log("PASS terminal history, filter before pagination, safe new tab, no session disruption, narrow layout and full log");
    await boot("matrix");
    await click(/^Домашний сервер/);
    await p.evaluate(() => {
      const audit = mocks.audit_access;
      const r = audit.report;
      r.keys = [r.keys[0]];
      Object.assign(r, { home_owner_ok: true, home_mode: "0755", file_mode: "0600", policy: null,
        session_groups: { complete: true, gid_zero: false, count: 2 },
        login_quality: { who: "read", last: "read" }, recent: [],
        policy_gap: { reason: "probe", test: "no_host_keys", contextual: "denied", global: "failed", file: {status: "unreadable"} },
      });
    });
    await exact("Проверить безопасность").click();
    await exact("Подключиться и проверить").click();
    const verdict = p.locator(".review-summary");
    const assurance = report.locator(".login-assurance");
    await assurance.locator('[data-check="password"][data-status="unknown"]').waitFor();
    assert.equal(await assurance.locator('[data-status="unknown"]').count(), 2);
    await verdict.locator('[data-verdict="ok"]').getByText(/В authorized_keys только ключ профиля/).waitFor();
    await verdict.locator('[data-verdict="gap"]').getByText(/разовым запросом sudo/).waitFor();
    assert.equal(await verdict.locator('[data-verdict="attention"] button').count(), 0);
    await p.locator(".audit-report").evaluate(e => e.scrollIntoView({block: "start"}));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/audit-verdict.png", animations: "disabled"});
    await verdict.getByText(/В authorized_keys только ключ профиля/).click();
    await p.locator(".profile-key-badge").waitFor();
    assert(!(await p.locator(".key-access").isVisible()));
    assert.equal(await p.locator(".audit-key-rows > li").count(), 1);
    await report.locator(".fingerprint-path summary").getByText("Правила SSH не проверены").waitFor();
    assert.equal(await report.locator(".fingerprint-path summary").getByText("Не хватает данных").count(), 0);
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/audit-key.png", animations: "disabled"});
    await p.setViewportSize({width:720,height:480});
    await p.emulateMedia({colorScheme:"dark"});
    await p.locator(".audit-report").evaluate(e => e.scrollIntoView({block: "start"}));
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/audit-verdict-small.png", animations: "disabled"});
    await report.locator(".audit-key-list input").fill("no-such-key");
    assert.equal(await p.locator(".profile-key-badge").count(), 0);
    await verdict.getByText(/В authorized_keys только ключ профиля/).click();
    await report.locator(".profile-key-badge:focus").waitFor();
    await verdict.locator('[data-verdict="gap"] .review-action').first().click();
    await report.locator(".audit-policy-summary").waitFor();
    await p.setViewportSize({width:1200,height:800});
    await p.locator(".pick").nth(1).click();
    await p.locator(".pick").first().click();
    await verdict.getByText(/Текущий ключ профиля найден в снимке/).waitFor();
    assert.equal(await p.evaluate(() => calls.filter(([cmd]) => cmd === "audit_access").length), 1);
    await p.emulateMedia({colorScheme:"light"});
    console.log("PASS single matching profile key when SSH policy is unavailable, independent verdicts and jump to file without IPC");
    await p.setViewportSize({width:1200,height:950});
    await p.evaluate(() => {
      const audit = mocks.audit_access;
      audit.checked_ms++;
      delete audit.report.policy_gap;
      audit.report.policy = {
        password: "no", keyboard: "no", root: "prohibit-password", pubkey: "yes", methods: "any",
        authorized_file: "standard", keys_command: false, ca: false,
        details: {
          source: "sshd_t", hostbased: "no", gssapi: "no", use_pam: "yes", empty_passwords: "no",
          strict_modes: "yes", standard_keys: true, revoked_keys: false, chains: null,
          principals_file: false, principals_command: false,
          restrictions: { ...window.fixtureRestrictions, force_command: "none", permit_tty: "yes", gateway_ports: "no" },
          login_rules: { allow_users: "absent", deny_users: "absent", allow_groups: "absent", deny_groups: "absent" },
        },
      };
    });
    await againAudit.click();
    await startAudit.click();
    await assurance.locator('[data-check="password"][data-status="off"]').getByText("Отключён").waitFor();
    const sole = assurance.locator('[data-check="key"][data-status="only"]');
    await sole.getByText("Да, по настройкам").waitFor();
    await report.evaluate(e => e.scrollIntoView({block: "start"}));
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/access-check.png", animations: "disabled"});
    await sole.locator("summary").click();
    await sole.getByText(/Во всех настроенных файлах/).waitFor();
    assert.equal(await p.evaluate(() => calls.filter(([cmd]) => cmd === "audit_access").length), 2);
    await p.evaluate(() => { mocks.audit_access.checked_ms++; mocks.audit_access.report.policy.password = "yes"; });
    await againAudit.click();
    await startAudit.click();
    await assurance.locator('[data-check="password"][data-status="allowed"]').waitFor();
    await assurance.locator('[data-check="key"][data-status="alternative"]').waitFor();
    console.log("PASS separate password and profile-only checks with unknown, verified and alternative methods");
    await boot();
    await click("Открыть в приложении");
    await terminal.getByText(/welcome session-1/).first().waitFor();
    await exact("Записать сеанс").click();
    await exact("Отмена").click();
    assert.equal(await last("save_transcript"), undefined);
    await exact("Записать сеанс").click();
    await exact("Начать запись").click();
    await p.waitForFunction(() => window.savedText?.includes("welcome"));
    assert.deepEqual((await last("save_transcript")).create, true);
    await p.keyboard.type("never-echo");
    await p.waitForFunction(() => calls.some(([cmd]) => cmd === "session_write"));
    const longLine = "web.service - Web application (active) · worker pool online · public endpoint ready · background tasks running · last health check passed · no pending jobs";
    await p.evaluate(line => outputSession("session-1", "systemctl status web --no-pager\r\n" + line +
      "\r\n$ pwd\r\n/home/alex\r\n$ echo ok\r\n\x1b[32mok\x1b[0m\r\n$ "), longLine);
    await terminal.getByText(/home\/alex/).first().waitFor();
    await p.evaluate(() => finishSession("session-1", 0));
    await exact("Текст сохранён").waitFor();
    const recorded = await last("save_transcript");
    assert.equal(recorded.id, "session-1");
    assert.equal(recorded.create, false);
    assert(recorded.text.includes(longLine));
    assert(recorded.text.includes("pwd\n/home/alex\n$ echo ok\nok"));
    assert(!recorded.text.includes("never-echo") && !recorded.text.includes("\x1b"));
    await click("Закрыть вкладку home #1");
    await exact("История").click();
    assert.equal(await last("read_transcript"), undefined);
    await exact("Открыть запись").click();
    const transcript = p.locator(".transcript-view");
    await transcript.locator("pre").waitFor();
    assert.equal(await transcript.locator("pre").textContent(), recorded.text);
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/transcript.png"});
    await fill("Поиск по строкам", "HOME");
    assert.equal(await transcript.locator("pre").textContent(), "/home/alex");
    await exact("Удалить запись").click();
    await exact("Отмена").click();
    assert.equal(await last("delete_transcript"), undefined);
    await exact("Удалить запись").click();
    await exact("Удалить запись").click();
    await transcript.waitFor({state:"detached"});
    assert.equal((await last("delete_transcript")).id, "1");
    await p.getByText("Остановлено", {exact:true}).waitFor();
    await exact("Открыть запись").waitFor({state:"detached"});
    assert.equal(await p.evaluate(() => window.savedText), undefined);
    await exact("К вкладкам").click();
    await openSessionTab();
    await terminal.getByText(/welcome session-2/).first().waitFor();
    await p.evaluate(() => {window.failSave = true; finishSession("session-2",0);});
    await exact("Сохранить текст").click();
    await p.getByRole("dialog").getByRole("button", {name:"Сохранить текст"}).click();
    await exact("Не сохранено · Повторить").waitFor();
    await p.evaluate(() => window.failSave = false);
    await exact("Не сохранено · Повторить").click();
    await exact("Текст сохранён").waitFor();
    assert((await last("save_transcript")).text.includes("session-2"));
    await openSessionTab();
    await terminal.getByText(/welcome session-3/).first().waitFor();
    await exact("Записать сеанс").click();
    await exact("Начать запись").click();
    await p.evaluate(() => outputSession("session-3", "first command\r\n\x1b]52;;SGVsbG8gdG11eCA0Mg==\x07\x1b[?1049halternate screen\r\n\x1b[?1049l$ "));
    await p.getByRole("group",{name:"Скопировать текст с сервера?"}).getByRole("button",{name:"Отмена"}).click();
    await terminal.getByText(/first command/).first().waitFor();
    await exact("● Остановить запись").click();
    await exact("Текст сохранён").waitFor();
    await p.evaluate(() => outputSession("session-3", "after stop\r\n"));
    await terminal.getByText(/after stop/).first().waitFor();
    await p.evaluate(() => finishSession("session-3",0));
    await p.locator(".session-meta:visible").getByText("Сеанс завершён").waitFor();
    const stoppedRecording = (await last("save_transcript")).text;
    assert(stoppedRecording.includes("first command"));
    assert(!stoppedRecording.includes("Hello tmux 42") && !stoppedRecording.includes("SGVsbG8gdG11eCA0Mg=="));
    assert(!stoppedRecording.includes("alternate screen") && !stoppedRecording.includes("after stop"));
    console.log("PASS protected session opt-in, rendered lines only, no hidden input, after-exit retry, search and delete");
    await boot();
    await exact("Проверить безопасность").click();
    await exact("sudo с паролем").click();
    const beginManual = exact("Подключиться и проверить");
    assert(await beginManual.isDisabled());
    await p.getByRole("dialog").getByRole("button", {name:"Скопировать команду"}).click();
    await exact("Скопировано").waitFor();
    const helperCommand = await p.evaluate(() => window.copied);
    assert(helperCommand.startsWith("/usr/bin/python3 -I -B -S -c '"));
    assert(!helperCommand.includes("home.example"));
    const helperSource = fs.readFileSync("src-tauri/src/manual_policy.py", "utf8");
    assert.equal(helperCommand, "/usr/bin/python3 -I -B -S -c '" + helperSource.replaceAll("'", "'\\''") + "' " + helperCommand.slice(-32));
    const token = helperCommand.slice(-32);
    assert.match(token, /^[a-f0-9]{32}$/);
    if (process.env.UX_SCREEN) await p.screenshot({path: process.env.UX_SCREEN + "/manual-policy.png"});
    await p.setViewportSize({width:720,height:480});
    await p.getByText("Что выполняется на сервере").click();
    await noOverflow();
    await p.getByLabel("Терминал сообщил «Готово»").check();
    await p.setViewportSize({width:1200,height:800});
    await beginManual.click();
    await p.getByText("Правила SSH получены из отдельного сеанса этого пользователя.", {exact:true}).first().waitFor();
    const manualRequest = await last("prepare_access_audit");
    assert.equal(manualRequest.manualPolicy, token);
    assert(!manualRequest.checkSudo && !manualRequest.compareAddressSudo && !manualRequest.compareAddress);
    await exact("Повторить проверку безопасности").click();
    await exact("sudo с паролем").click();
    await p.getByRole("dialog").getByRole("button", {name:"Скопировать команду"}).click();
    await exact("Скопировано").waitFor();
    assert.notEqual((await p.evaluate(() => window.copied)).slice(-32), token);
    await exact("Обычная проверка").click();
    await beginManual.click();
    await p.waitForFunction(() => calls.filter(([cmd]) => cmd === "prepare_access_audit").length === 2);
    assert.equal((await last("prepare_access_audit")).manualPolicy, undefined);
    console.log("PASS manual policy one-use command, explicit consent, no automatic sudo or permission carryover");
    // Report archive
    await p.setViewportSize({width:1200,height:800});
    await boot();
    const [newest, middleMs, sudoMs] = await p.evaluate(() => {
      const current = mocks.audit_access;
      const ms = Date.UTC(2026, 11, 20, 11, 8, 6);
      current.checked_ms = ms;
      const old = structuredClone(current);
      old.checked_ms = ms - 12000;
      old.report.sudo_policy = "manual";
      old.report.file_mode = "0644";
      old.report.policy = { ...old.report.policy, password:"no", keyboard:"no",
        details: { ...old.report.policy?.details, source:"sshd_t", restrictions: {...window.fixtureRestrictions,context_id:"b".repeat(64)} } };
      current.report.policy = null;
      const other = structuredClone(current);
      other.checked_ms = ms - 6000;
      window.reportArchive = { [ms]: structuredClone(current), [other.checked_ms]:other, [old.checked_ms]:old };
      current.history = [other,old].map(({checked_ms,report:r}) => ({checked_ms,sudo_policy:r.sudo_policy,has_policy:!!r.policy,uid:r.uid}));
      return [ms,other.checked_ms,old.checked_ms];
    });
    await exact("Проверить безопасность").click();
    await exact("Подключиться и проверить").click();
    const archive = p.locator(".report-history");
    await archive.getByText(/Последний отчёт с sudo/).click();
    await p.getByText("Архивный отчёт", {exact:true}).waitFor();
    assert.equal((await last("open_access_report")).checked,sudoMs);
    assert(await archive.getByLabel("Сравнить с").isDisabled());
    await archive.getByLabel("Показать отчёт").selectOption(String(middleMs));
    await archive.getByLabel("Сравнить с").selectOption(String(sudoMs));
    await archive.getByText("Сравнение отчётов", {exact:true}).waitFor();
    assert.equal((await last("open_access_report")).checked,middleMs);
    await exact("К последнему отчёту").click();
    await archive.getByLabel("Сравнить с").selectOption(String(sudoMs));
    await archive.getByText("Сравнение отчётов", {exact:true}).waitFor();
    await archive.locator("summary").click();
    await archive.getByText(/0644 → 0600/).waitFor();
    await archive.locator("summary").click();
    await archive.evaluate(el => el.scrollIntoView({block:"start"}));
    if (process.env.UX_SCREEN) await p.screenshot({path:process.env.UX_SCREEN+"/audit-history.png",animations:"disabled"});
    await exact("Экспорт").click();
    const exportDialog = p.getByRole("dialog");
    await exportDialog.getByText("markdown · host-1").waitFor();
    assert.equal(await last("export_access_report"),undefined);
    await exportDialog.getByLabel("Формат файла").selectOption("json");
    await exportDialog.getByRole("checkbox").check();
    await exportDialog.getByText("json · home.example").waitFor();
    await exportDialog.getByRole("checkbox").uncheck();
    await exportDialog.getByText("json · host-1").waitFor();
    await exact("Сохранить файл").click();
    await exportDialog.getByText("/fixture/exports/audit-1.json").waitFor();
    const written = await last("export_access_report");
    assert.equal(written.checked,newest);
    assert.equal(written.before,sudoMs);
    assert.equal(written.revision,"json-false");
    await exportDialog.getByRole("button",{name:"Закрыть"}).click();
    await p.setViewportSize({width:720,height:540});
    await noOverflow();
    await exact("Завершить сравнение").click();
    await archive.getByText(/Последний отчёт с sudo/).waitFor();
    assert.equal(await p.evaluate(() => calls.filter(([cmd]) => cmd === "audit_access").length),1);
    console.log("PASS history, sudo shortcut, arbitrary pair, masked export preview and no reconnect");
    // The global theme applies to the lock screen as well, independently of xterm.
    const expectTheme = async value => {
      await p.waitForFunction(theme => document.documentElement.dataset.theme === theme, value);
      assert.equal(await p.evaluate(() => getComputedStyle(document.documentElement).colorScheme), value);
    };
    await p.setViewportSize({width:720,height:480});
    await p.emulateMedia({ colorScheme: "light" });
    await boot();
    await expectTheme("light");
    await p.emulateMedia({ colorScheme: "dark" });
    await expectTheme("dark");
    await exact("Переключить на светлую тему").click();
    await expectTheme("light");
    await exact("Переключить на тёмную тему").click();
    await p.emulateMedia({ colorScheme: "light" });
    await expectTheme("dark");
    await boot("passwordOnly", true);
    await p.getByText("Приложение заблокировано",{exact:true}).waitFor();
    await expectTheme("dark");
    assert.deepEqual(await p.evaluate(() => calls), []);
    await boot("normal", true);
    await exact("Настройки").click();
    await exact("Тема приложения").click();
    const themeChoice = name => p.getByRole("radio", { name, exact:true });
    assert(await themeChoice("Тёмная").isChecked());
    await themeChoice("Тёмная").focus();
    await p.keyboard.press("ArrowLeft");
    assert(await themeChoice("Светлая").isChecked());
    await expectTheme("light");
    await themeChoice("Как в системе").click();
    await p.emulateMedia({ colorScheme: "dark" });
    await expectTheme("dark");
    assert(await themeChoice("Как в системе").isChecked());
    assert.equal(await last("save_terminal_settings"), undefined);
    await noOverflow();
    await exact("Готово").click();
    await p.emulateMedia({ colorScheme: "light" });
    await expectTheme("light");
    console.log("PASS theme quick toggle, persistence, settings keyboard navigation, OS changes and lock screen");
    // App lock
    await p.setViewportSize({width:1200,height:800});
    await boot("brokenLock");
    await p.getByText("Защита приложения недоступна").waitFor();
    assert.deepEqual(await p.evaluate(() => calls), []);
    await boot("passwordOnly");
    await p.getByText("Приложение заблокировано",{exact:true}).waitFor();
    await p.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.equal(await p.evaluate(() => window.touchPrompts), 0);
    assert.equal(await exact("Войти с Touch ID").count(), 0);
    await boot("autoTouch");
    await exact("Настройки").waitFor();
    assert.equal(await p.evaluate(() => window.touchPrompts), 1);
    // When a sleep notification supersedes an in-flight sheet, wait for the stale
    // request to finish and let the next lock request its own authentication.
    await p.evaluate(() => {window.holdTouch = true; window.lockTest();});
    await p.waitForFunction(() => window.touchPrompts === 2);
    await p.evaluate(() => {window.lockTest(); window.dispatchEvent(new Event("focus"));});
    await p.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.equal(await p.evaluate(() => window.touchPrompts),2);
    await p.evaluate(() => {window.holdTouch = false; window.finishTouch();});
    await exact("Настройки").waitFor();
    assert.equal(await p.evaluate(() => window.touchPrompts),3);
    const lockHeading = p.getByText("Приложение заблокировано",{exact:true});
    await exact("Заблокировать").click();
    await lockHeading.waitFor();
    await p.evaluate(() => {
      window.dispatchEvent(new Event("focus"));
      document.dispatchEvent(new Event("visibilitychange"));
      window.dispatchEvent(new MouseEvent("pointerdown"));
    });
    await p.waitForTimeout(1100);
    assert.equal(await p.evaluate(() => window.touchPrompts),3);
    await p.evaluate(() => {
      window.dispatchEvent(new Event("blur"));
      window.dispatchEvent(new Event("focus"));
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await exact("Настройки").waitFor();
    assert.equal(await p.evaluate(() => window.touchPrompts),4);
    await exact("Заблокировать").click();
    await lockHeading.click();
    await exact("Настройки").waitFor();
    assert.equal(await p.evaluate(() => window.touchPrompts),5);
    await exact("Заблокировать").click();
    await lockHeading.waitFor();
    await p.getByLabel("Пароль приложения",{exact:true}).click();
    await p.keyboard.type("local sample phrase");
    await p.keyboard.press("Enter");
    await exact("Настройки").waitFor();
    assert.equal(await p.evaluate(() => window.touchPrompts),5);
    console.log("PASS manual lock waits for return or interaction and allows direct password entry");
    await boot("locked");
    const storageBeforeLock = await p.evaluate(() => JSON.stringify([localStorage,sessionStorage]));
    await lockHeading.waitFor();
    assert.deepEqual(await p.evaluate(() => calls), []);
    await p.getByText("Touch ID отменён").waitFor();
    await p.evaluate(() => {
      window.dispatchEvent(new Event("focus"));
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await p.waitForTimeout(1100);
    assert.equal(await p.evaluate(() => window.touchPrompts),1);
    if (process.env.UX_SCREEN) await p.screenshot({path:process.env.UX_SCREEN+"/app-lock.png",animations:"disabled"});
    await exact("Войти с Touch ID").click();
    await p.waitForFunction(() => window.touchPrompts === 2);
    await fill("Пароль приложения","incorrect");
    await exact("Разблокировать").click();
    await p.getByText("Неверный пароль приложения.").waitFor();
    assert.deepEqual(await p.evaluate(() => calls), []);
    assert.equal(await p.evaluate(() => JSON.stringify([localStorage,sessionStorage])),storageBeforeLock);
    await fill("Пароль приложения","local sample phrase");
    await p.keyboard.press("Enter");
    await exact("Настройки").waitFor();
    await click("Открыть в приложении");
    const lockTerminal = p.locator(".session-screen:visible");
    await lockTerminal.getByText(/welcome session-1/).first().waitFor();
    const storageWithWorkspace = await p.evaluate(() => JSON.stringify([localStorage,sessionStorage]));
    await exact("Записать сеанс").click();
    await exact("Начать запись").click();
    await p.waitForFunction(() => window.savedText?.includes("welcome"));
    await p.evaluate(() => outputSession("session-1","first line\r\n"));
    await lockTerminal.getByText(/first line/).first().waitFor();
    await p.evaluate(() => {document.hasFocus = () => false;});
    await exact("Заблокировать").click();
    await lockHeading.waitFor();
    assert.equal(await lockTerminal.count(),0);
    await p.evaluate(() => {outputSession("session-1","resume-output"); window.allowTouch=true;});
    // Let the five-second recording checkpoint fire under lock.
    await p.waitForTimeout(5100);
    assert.equal(await p.evaluate(() => calls.filter(([cmd]) => cmd === "save_transcript").length),1);
    assert.equal(await p.evaluate(() => window.touchPrompts),2);
    await p.evaluate(() => {
      delete document.hasFocus;
      window.dispatchEvent(new Event("focus"));
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await lockTerminal.getByText(/resume-output/).first().waitFor();
    assert.equal(await p.evaluate(() => window.touchPrompts),3);
    await p.keyboard.type("resumed");
    await p.waitForFunction(() => calls.some(([cmd]) => cmd === "session_write"));
    await exact("● Остановить запись").click();
    await exact("Текст сохранён").waitFor();
    assert((await last("save_transcript")).text.includes("resume-output"));
    assert.equal(await p.evaluate(() => calls.filter(([cmd]) => cmd === "session_open").length),1);
    assert.equal(await last("session_close"),undefined);
    await exact("Настройки").click();
    await exact("Безопасность").click();
    await p.getByLabel("Изменить пароль").check();
    await fill("Новый пароль","unsaved secret");
    await p.evaluate(() => {window.holdTouch = true; window.lockTest();});
    await lockHeading.waitFor();
    await p.waitForFunction(() => window.touchPrompts === 4);
    assert.equal(await p.getByRole("dialog").count(),0);
    await p.evaluate(() => window.finishTouch());
    await exact("Настройки").waitFor();
    assert.equal(await p.getByRole("dialog").count(),0);
    assert.equal(await p.evaluate(() => JSON.stringify([localStorage,sessionStorage])),storageWithWorkspace);
    await boot();
    await p.waitForFunction(key => !!localStorage.getItem(key), workspaceTabsKey);
    const storageBeforeSettings = await p.evaluate(() => JSON.stringify([localStorage,sessionStorage]));
    await exact("Настройки").click();
    await exact("Безопасность").click();
    await p.getByLabel("Запрашивать пароль при запуске").check();
    await p.getByLabel("Разблокировка через Touch ID").check();
    await p.getByLabel("Без действий в приложении").selectOption("10");
    await p.getByLabel("Блокировать при потере фокуса окна").check();
    if (process.env.UX_SCREEN) await p.screenshot({path:process.env.UX_SCREEN+"/app-security.png",animations:"disabled"});
    await fill("Пароль приложения","local sample phrase");
    await fill("Повторите пароль","other password");
    await exact("Сохранить защиту").click();
    await p.getByText("Пароли не совпадают.").waitFor();
    await fill("Повторите пароль","local sample phrase");
    await exact("Сохранить защиту").click();
    await exact("Заблокировать").waitFor();
    assert.equal(await p.evaluate(() => JSON.stringify([localStorage,sessionStorage])),storageBeforeSettings);
    assert.deepEqual(await p.evaluate(() => window.savedLockOptions),{enabled:true,minutes:10,blur:true,touch:true});
    await p.keyboard.press("Control+Shift+L");
    await lockHeading.waitFor();
    await p.waitForTimeout(1100);
    assert.equal(await p.evaluate(() => window.touchPrompts),0);
    await p.keyboard.press("Enter");
    await p.getByText("Touch ID отменён").waitFor();
    await lockHeading.click();
    await p.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.equal(await p.evaluate(() => window.touchPrompts),1);
    await fill("Пароль приложения","local sample phrase");
    await exact("Разблокировать").click();
    await exact("Настройки").click();
    await exact("Безопасность").click();
    await p.getByLabel("Запрашивать пароль при запуске").uncheck();
    await fill("Текущий пароль приложения","wrong");
    await exact("Отключить защиту").click();
    await p.getByText("Неверный пароль приложения.").waitFor();
    await fill("Текущий пароль приложения","local sample phrase");
    await exact("Отключить защиту").click();
    await p.getByRole("dialog").waitFor({state:"hidden"});
    assert.equal(await exact("Заблокировать").count(),0);
    await p.setViewportSize({width:720,height:480});
    for (const mode of ["winLock","noTouch"]) {
      await boot(mode);
      await exact("Настройки").click();
      await exact("Безопасность").click();
      await p.getByLabel("Запрашивать пароль при запуске").check();
      const finger = p.getByLabel("Разблокировка через Touch ID");
      if (mode === "winLock") assert.equal(await finger.count(),0);
      else assert(await finger.isDisabled());
      await noOverflow();
    }
    console.log("PASS automatic Touch ID on startup and foreground unlock, no prompt loop or overlap, manual retry, fallback, sessions and settings");
    // Login storage exposes only a presence flag and deletion to the renderer.
    await p.setViewportSize({width:1200,height:800});
    await boot("savedLogin");
    await exact("Забыть парольную фразу ключа").click();
    await p.getByText("Сохранённые данные входа удалены с этого устройства.").waitFor();
    assert.equal(await exact("Забыть парольную фразу ключа").count(),0);
    assert.deepEqual(await last("forget_session_secret"),{shown:await p.evaluate(()=>mocks.list_profiles[0])});
    assert.equal(await last("session_open"),undefined);
    console.log("PASS forget per-profile SSH login without reading the secret or opening SSH");

    // Server picker: recent launches, search, keyboard and light dismiss.
    {
      await p.setViewportSize({width:1320,height:650});
      await boot();
      await exact("Терминалы").click();
      const plus = exact("Новая вкладка");
      const picker = p.getByRole("dialog",{name:"Сервер для новой вкладки"});
      const search = picker.getByRole("combobox");
      const options = picker.getByRole("option");
      await plus.click();
      await picker.getByRole("group",{name:"Недавние"}).getByText("Домашний сервер").waitFor();
      assert.equal(await options.count(),2);
      assert.equal(await search.evaluate(el=>document.activeElement===el),true);
      assert.equal(await last("session_open"),undefined);
      await search.fill("рабочий WEB 2222");
      assert.equal(await options.count(),1);
      await search.press("Enter");
      const pane = p.locator(".session-screen:visible");
      await pane.getByText(/welcome session-1/).first().waitFor();
      assert.equal((await last("session_open")).shown.id,"p2");
      await plus.click();
      await search.fill("192.0.2.10");
      await picker.getByText("Ничего не найдено").waitFor();
      await search.press("Enter");
      await search.fill("alex@[2001:db8::1]");
      assert.equal(await options.count(),1);
      await search.press("Escape");
      await picker.waitFor({state:"hidden"});
      await p.waitForFunction(()=>document.activeElement.closest(".session-screen"));
      assert.equal(await last("session_write"),undefined);
      await plus.click();
      await options.first().waitFor();
      await pane.click();
      await picker.waitFor({state:"hidden"});
      assert.equal(await p.evaluate(()=>calls.filter(([cmd])=>cmd==="session_open").length),1);
      await p.setViewportSize({width:720,height:480});
      await plus.click();
      await options.first().waitFor();
      await noOverflow();
      const box = await picker.boundingBox();
      assert(box.x>=0 && box.x+box.width<=720 && box.y+box.height<=480);
      if (process.env.UX_SCREEN) await p.screenshot({path:process.env.UX_SCREEN+"/picker-small.png"});
      await search.press("ArrowDown");
      assert.equal(await search.getAttribute("aria-activedescendant"),"session-option-1");
      await search.press("ArrowUp");
      await search.press("Enter");
      await pane.getByText(/welcome session-2/).first().waitFor();
      assert.equal((await last("session_open")).shown.id,"p1");
      await p.evaluate(()=>window.logError=true);
      await plus.click();
      await options.first().waitFor();
      assert.equal(await options.count(),2);
      assert.equal(await picker.getByText("Недавние").count(),0);
      await plus.click();
      await picker.waitFor({state:"hidden"});
      assert.equal(await last("session_close"),undefined);
      console.log("PASS terminal picker recent profiles, search, keyboard, fallback, narrow layout and no accidental input");
    }

    // Compact navigation must resize the PTY without replacing any session.
    {
      await p.setViewportSize({width:1440,height:800});
      await boot();
      await exact("Открыть в приложении").click();
      const pane = p.locator(".session-screen:visible");
      await pane.getByText(/welcome session-1/).first().waitFor();
      await openSessionTab();
      await pane.getByText(/welcome session-2/).first().waitFor();
      const rail = p.locator(".rail");
      const collapse = exact("Свернуть боковую панель");
      const expand = exact("Развернуть боковую панель");
      const compactLayout = async (label) => {
        await noOverflow();
        const bounds = await pane.boundingBox();
        assert(bounds.y <= 42 && bounds.height > p.viewportSize().height - 44);
        const tools = await p.locator(".session-tools").boundingBox();
        assert(tools.x + tools.width <= p.viewportSize().width + 1);
        assert.equal(await rail.evaluate(el => el.scrollWidth <= el.clientWidth),true);
        if (process.env.UX_SCREEN) await p.screenshot({path:process.env.UX_SCREEN + "/terminal-"+label+".png"});
      };
      await compactLayout("expanded");
      const cols = (await last("session_open")).cols;
      await collapse.click();
      await p.waitForFunction(cols => calls.some(([cmd,a]) => cmd === "session_resize" && a.id === "session-2" && a.cols > cols),cols);
      await p.keyboard.type("x");
      await p.waitForFunction(() => calls.some(([cmd,a]) => cmd === "session_write" && a.id === "session-2" && a.data[0] === 120));
      assert((await rail.boundingBox()).width <= 70);
      assert.equal(await expand.getAttribute("aria-expanded"),"false");
      await rail.getByRole("button",{name:"Терминалы"}).waitFor();
      await compactLayout("collapsed");
      await p.setViewportSize({width:720,height:480});
      await compactLayout("small");
      await p.evaluate(()=>finishSession("session-2",0));
      await exact("Подключиться снова").waitFor();
      await compactLayout("ended");
      await p.setViewportSize({width:1200,height:800});
      await expand.waitFor();
      assert.equal(await p.evaluate(()=>calls.filter(([cmd])=>cmd==="session_open").length),2);
      assert.equal(await last("session_close"),undefined);
      await boot("normal",true);
      await expand.waitFor();
      await exact("Подключиться").waitFor();
      assert.equal(await last("session_open"),undefined);
      await expand.click();
      assert((await rail.boundingBox()).width > 160);
      await boot("normal",true);
      await collapse.waitFor();
      assert.equal(await collapse.getAttribute("aria-expanded"),"true");
      await p.setViewportSize({width:720,height:480});
      for (let n = 3; n <= 6; n++) await openSessionTab();
      const tabPicker = p.getByRole("combobox",{name:"SSH-сеансы"});
      await tabPicker.selectOption("3");
      await pane.getByText(/welcome session-1/).first().waitFor();
      assert.equal(await pane.getAttribute("id"),"panel-3");
      await compactLayout("overflow");
      await p.setViewportSize({width:1600,height:800});
      await tabPicker.waitFor({state:"hidden"});
      console.log("PASS sidebar toggle, persisted width, live SSH resize, single-row controls and narrow layout");
    }

    // OSC 52 from tmux is write-only. Never pass a request through to the shell.
    await p.setViewportSize({width:1200,height:800});
    await boot("passwordOnly");
    const unlockForCopy = async () => {
      await fill("Пароль приложения","local sample phrase");
      await exact("Разблокировать").click();
    };
    await unlockForCopy();
    await exact("Открыть в приложении").click();
    const screen = p.locator(".session-screen:visible");
    await screen.getByText(/welcome session-1/).first().waitFor();
    await exact("Новая вкладка").click();
    await p.getByRole("dialog",{name:"Сервер для новой вкладки"}).waitFor();
    await p.evaluate(()=>window.lockTest());
    await unlockForCopy();
    await screen.getByText(/welcome session-1/).first().waitFor();
    assert.equal(await p.locator(".session-picker").count(),0);
    await p.setViewportSize({width:720,height:480});
    const request = p.getByRole("group",{name:"Скопировать текст с сервера?"});
    const revoke = exact("Запретить серверу запись в буфер обмена");
    const osc52 = text => "\x1b]52;c;" + Buffer.from(text).toString("base64") + "\x1b\\";
    const emit = async (value, id="session-1") => {
      const reads = await p.evaluate(id => calls.filter(([cmd,args]) => cmd === "session_read" && args.id === id).length, id);
      await p.evaluate(([id,value]) => outputSession(id,value), [id,value]);
      await p.waitForFunction(([id,reads]) => calls.filter(([cmd,args]) => cmd === "session_read" && args.id === id).length > reads, [id,reads]);
    };
    const copyCount = () => p.evaluate(()=>calls.filter(([cmd])=>cmd==="session_copy_text").length);
    await emit("\x1b]52;c;?\x07\x1b]52;c;!\x07\x1b]52;;\x07");
    assert.equal(await request.count(),0);
    assert.equal(await last("session_write"),undefined);
    assert.equal(await p.evaluate(()=>window.clipboardReads),0);
    // tmux 3.6 set-buffer -w, split at a PTY frame boundary.
    await emit("\x1b]52;;SGVsbG");
    await emit("8gdG11eCA0Mg==\x07" + osc52("must not replace pending text"));
    await request.waitFor();
    await noOverflow();
    if (process.env.UX_SCREEN) await p.screenshot({path:process.env.UX_SCREEN+"/tmux-copy.png"});
    assert.equal(await copyCount(),0);
    await exact("Один раз").click();
    await p.waitForFunction(()=>window.copied==="Hello tmux 42");
    assert.equal(await revoke.count(),0);
    const selection = "текст tmux\n🔑\t42";
    await emit(osc52(selection));
    await request.waitFor();
    await request.getByRole("button",{name:"Отмена"}).click();
    assert.equal(await copyCount(),1);
    await emit(osc52(selection));
    await exact("До отключения").click();
    await revoke.waitFor();
    assert.deepEqual(await last("session_copy_text"), {id:"session-1",text:selection});
    assert.equal(await p.evaluate(() => JSON.stringify([localStorage,sessionStorage]).includes("текст tmux")),false);
    await emit(osc52("earlier") + osc52("auto"));
    await p.waitForFunction(()=>window.copied==="auto");
    await emit("\x1b]52;;?\x07");
    assert.equal(await last("session_write"),undefined);
    await exact("Настройки").click();
    await emit(osc52("settings"));
    await p.getByRole("dialog").getByRole("button",{name:"Закрыть",exact:true}).click();
    await openSessionTab();
    await screen.getByText(/welcome session-2/).first().waitFor();
    await emit(osc52("background"));
    await emit(osc52("other"),"session-2");
    await request.waitFor();
    assert.equal(await copyCount(),4);
    await p.getByRole("tab").first().click();
    assert.equal(await request.count(),0);
    await revoke.click();
    await emit(osc52("ask again"));
    await request.waitFor();
    await p.evaluate(()=>window.copyFails=true);
    await exact("До отключения").click();
    await p.getByText(/Не удалось скопировать. Повторите копирование/).waitFor();
    assert.equal(await revoke.count(),0);
    await p.evaluate(()=>window.copyFails=false);
    await emit(osc52("before lock"));
    await exact("До отключения").click();
    await revoke.waitFor();
    await exact("Заблокировать").click();
    await unlockForCopy();
    await screen.getByText(/welcome session-1/).first().waitFor();
    await emit(osc52("after lock"));
    await request.waitFor();
    assert.equal(await p.evaluate(()=>window.copied),"before lock");
    assert.equal(await p.evaluate(()=>window.clipboardReads),0);
    await p.evaluate(()=>finishSession("session-1",0));
    await request.waitFor({state:"hidden"});
    console.log("PASS tmux OSC 52, single-use and session grants, UTF-8, no reads, background, revoke, failure and lock");

    // Language changes must not remount the protected workspace, dialogs or SSH sessions.
    await p.setViewportSize({width:1200,height:800});
    await boot();
    await exact("Открыть в приложении").click();
    const activeTerminal = p.locator(".session-screen:visible").getByText(/welcome session-1/).first();
    await activeTerminal.waitFor();
    assert.equal((await last("session_open")).language, "ru");
    await exact("Настройки").click();
    await p.locator("#terminal-size").selectOption("21");
    const languagePicker = p.locator(".language-picker:visible select");
    await languagePicker.selectOption("en");
    assert.equal(await p.locator("html").getAttribute("lang"), "en");
    await p.getByRole("dialog", {name:"Settings"}).waitFor();
    assert.equal(await p.getByLabel("Text size", {exact:true}).inputValue(), "21");
    assert.equal(await p.getByLabel("Language", {exact:true}).inputValue(), "en");
    await p.setViewportSize({width:720,height:480});
    await noOverflow();
    for (const section of ["App theme", "External terminal", "Security", "Built-in terminal"]) {
      await exact(section).click();
      await noOverflow();
    }
    await exact("Cancel").click();
    await activeTerminal.waitFor();
    assert.equal(await p.evaluate(() => calls.filter(([cmd]) => cmd === "session_open").length), 1);
    assert.equal(await last("session_close"), undefined);
    await exact("Servers").click();
    await p.setViewportSize({width:1200,height:800});
    await boot("normal", true);
    await exact("Open in app").click();
    await activeTerminal.waitFor();
    assert.equal((await last("session_open")).language, "en");
    for (const name of ["My keys", "SSH agent", "Access", "Connection log", "Servers"]) {
      await p.locator(".rail").getByRole("button",{name,exact:true}).click();
      await noOverflow();
    }
    await exact("Run security audit").click();
    await exact("Connect and audit").click();
    await exact("Export").click();
    await p.getByText("markdown · host-1").waitFor();
    assert.equal((await last("preview_access_report")).language, "en");
    await exact("Save file").click();
    await p.getByText("/fixture/exports/audit-1.json").waitFor();
    assert.equal((await last("export_access_report")).language, "en");
    await boot("passwordOnly", true);
    await p.getByRole("heading", { name: "App locked" }).waitFor();
    assert.deepEqual(await p.evaluate(() => calls), []);
    await fill("App password", "wrong sample");
    await exact("Unlock").click();
    await p.getByText("Incorrect app password.").waitFor();
    await languagePicker.selectOption("ru");
    await p.getByText("Неверный пароль приложения.").waitFor();
    assert.equal(await p.locator("html").getAttribute("lang"), "ru");
    await boot("normal", true);
    await exact("Настройки").waitFor();
    console.log("PASS RU/EN live switch, draft, session, navigation, lock errors and restart");
    assert.deepEqual(pageErrors, []);
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e.stack);
  process.exitCode = 1;
});
