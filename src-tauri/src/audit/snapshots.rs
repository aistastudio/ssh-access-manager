//! Версионный кэш валидированных отчётов. Диск содержит только снимки этой
//! схемы, а сравнение всегда относится к полному снимку той же цели.
use super::{
    accounts, address_probe, comparison, extra_keys, fingerprint, group_changes, host_identity,
    key_options, logins, policy_gap, safe_name, ssh_journal, supported, trusted, valid_checked_ms,
    valid_report_shape, validate_report, vault, AuditResult, Key, KeysState, Policy, Report,
    RootPolicy, Snapshot, Target,
};
use serde::{Deserialize, Serialize};
use ssh_access_core::{profiles::ServerProfile, sshconfig::validate, CoreError, Result};
use std::{
    collections::{BTreeSet, HashMap},
    path::Path,
};
use vault::VaultError;

const WATCHED_VERSION: u32 = 3;
const EXTRA_KEYS_VERSION: u32 = 4;
const ACCOUNTS_VERSION: u32 = 5;
const ADDRESS_PROBE_VERSION: u32 = 6;
const SSH_JOURNAL_VERSION: u32 = 7;
const SESSION_GROUPS_VERSION: u32 = 8;
const GROUP_CHANGES_VERSION: u32 = 9;
const HISTORY_VERSION: u32 = 10;
const MAX_WATCHED: usize = 100;
const MAX_BYTES: usize = 16 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct File {
    version: u32,
    entries: Vec<Entry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    watched: Vec<WatchedFingerprint>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WatchedFingerprint {
    fingerprint: String,
    added_ms: u64,
}

fn valid_watched(watched: &[WatchedFingerprint]) -> bool {
    let mut seen = BTreeSet::new();
    watched.len() <= MAX_WATCHED
        && watched.iter().all(|entry| {
            fingerprint(&entry.fingerprint)
                && valid_checked_ms(entry.added_ms)
                && seen.insert(&entry.fingerprint)
        })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    target: Target,
    snapshot: Snapshot,
}

fn has_accounts(entries: &[Entry]) -> bool {
    entries.iter().any(|entry| {
        entry
            .snapshot
            .latest
            .as_ref()
            .is_some_and(|latest| latest.report.accounts.is_some())
    })
}
fn has_address_probe(entries: &[Entry]) -> bool {
    entries.iter().any(|entry| {
        entry
            .snapshot
            .latest
            .as_ref()
            .is_some_and(|latest| latest.report.address_probe.is_some())
    })
}
fn has_ssh_journal(entries: &[Entry]) -> bool {
    entries.iter().any(|entry| {
        entry
            .snapshot
            .latest
            .as_ref()
            .is_some_and(|latest| latest.report.ssh_journal.is_some())
    })
}
fn has_session_groups(entries: &[Entry]) -> bool {
    entries.iter().any(|entry| {
        entry
            .snapshot
            .latest
            .as_ref()
            .is_some_and(|latest| latest.report.session_groups.is_some())
    })
}
fn has_group_changes(entries: &[Entry]) -> bool {
    entries.iter().any(|entry| {
        entry
            .snapshot
            .latest
            .as_ref()
            .is_some_and(|latest| latest.group_changes.is_some())
    })
}

fn valid_target(t: &Target) -> bool {
    !t.id.is_empty()
        && t.id.len() <= 255
        && t.id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && validate::validate_host_name(&t.host).is_ok()
        && t.host == host_identity(&t.host)
        && t.port != 0
        && validate::validate_user(&t.user).is_ok()
        && safe_name(&t.user)
        && fingerprint(&t.pin)
}
fn valid_delta(items: &[String]) -> bool {
    items.len() <= 128
        && items.iter().all(|fp| fingerprint(fp))
        && items.windows(2).all(|pair| pair[0] < pair[1])
}
fn valid_snapshot(t: &Target, snapshot: &Snapshot, include_rules: bool) -> bool {
    let Some(latest) = &snapshot.latest else {
        return false;
    };
    if !snapshot.valid_history(t)
        || validate_report(&latest.report, &t.user).is_err()
        || !valid_checked_ms(latest.checked_ms)
        || latest.previous_ms.is_some_and(|ms| !valid_checked_ms(ms))
        || !latest.stored
        || latest
            .group_changes
            .as_ref()
            .is_some_and(|changes| !changes.valid(&latest.report))
        || !key_options::valid_snapshot(snapshot)
        || !valid_delta(&latest.added)
        || !valid_delta(&latest.removed)
        || snapshot.complete.as_ref().is_some_and(|(ms, keys)| {
            !valid_checked_ms(*ms) || keys.len() > 128 || !keys.iter().all(|fp| fingerprint(fp))
        })
    {
        return false;
    }
    if latest
        .group_changes
        .as_ref()
        .is_some_and(|changes| changes.uid_changed(&latest.report))
    {
        // Snapshot::record resets every older baseline when the UID changes.
        // The current policy and permissions must have been observed afresh.
        let mut baselines = comparison::Baselines::new(latest.report.uid);
        let comparison = baselines.record(&latest.report, latest.checked_ms);
        if latest.previous_ms.is_some()
            || latest.comparable
            || latest.coverage_lost
            || latest.option_changes.is_some()
            || snapshot.option_base != key_options::collect(&latest.report)
            || snapshot.baselines.as_ref() != Some(&baselines)
            || latest.comparison.as_ref() != Some(&comparison)
        {
            return false;
        }
    }
    match (&snapshot.baselines, &latest.comparison) {
        (None, None) => {}
        (Some(baselines), Some(comparison))
            if baselines.valid(comparison, &latest.report, latest.checked_ms, include_rules) => {}
        _ => return false,
    }
    if !latest.report.keys_state.complete() {
        return !latest.comparable
            && latest.coverage_lost == snapshot.complete.is_some()
            && latest.previous_ms == snapshot.complete.as_ref().map(|(ms, _)| *ms)
            && latest.added.is_empty()
            && latest.removed.is_empty();
    }
    let keys: BTreeSet<_> = latest
        .report
        .keys
        .iter()
        .map(|k| k.fingerprint.clone())
        .collect();
    !latest.coverage_lost
        && latest.comparable == latest.previous_ms.is_some()
        && snapshot.complete.as_ref() == Some(&(latest.checked_ms, keys.clone()))
        && (latest.comparable || (latest.added.is_empty() && latest.removed.is_empty()))
        && latest.added.iter().all(|fp| keys.contains(fp))
        && latest.removed.iter().all(|fp| !keys.contains(fp))
}
struct Contents {
    snapshots: HashMap<Target, Snapshot>,
    watched: Vec<WatchedFingerprint>,
}

fn decode_contents(bytes: &[u8]) -> Option<Contents> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let file: File = serde_json::from_slice(bytes).ok()?;
    if !matches!(
        file.version,
        1 | 2
            | WATCHED_VERSION
            | EXTRA_KEYS_VERSION
            | ACCOUNTS_VERSION
            | ADDRESS_PROBE_VERSION
            | SSH_JOURNAL_VERSION
            | SESSION_GROUPS_VERSION
            | GROUP_CHANGES_VERSION
            | HISTORY_VERSION
    ) || (file.version == HISTORY_VERSION
        && !file.entries.iter().any(|e| e.snapshot.has_archive()))
        || (file.version == ACCOUNTS_VERSION && !has_accounts(&file.entries))
        || (file.version == ADDRESS_PROBE_VERSION && !has_address_probe(&file.entries))
        || (file.version == SSH_JOURNAL_VERSION && !has_ssh_journal(&file.entries))
        || (file.version == SESSION_GROUPS_VERSION && !has_session_groups(&file.entries))
        || (file.version == GROUP_CHANGES_VERSION && !has_group_changes(&file.entries))
    {
        return None;
    }
    let shape: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    if !valid_watched(&file.watched)
        || (file.version < WATCHED_VERSION && shape.get("watched").is_some())
        || shape.get("watched").is_some_and(|value| {
            value.as_array().map_or(true, |entries| {
                !entries.iter().all(|entry| entry.is_object())
            })
        })
    {
        return None;
    }
    if !shape["entries"].as_array()?.iter().all(|entry| {
        let latest = &entry["snapshot"]["latest"];
        let report = &latest["report"];
        super::archive::valid_shape(&entry["snapshot"], file.version >= HISTORY_VERSION)
            && valid_report_shape(report)
            && (file.version >= EXTRA_KEYS_VERSION || report.get("extra_keys").is_none())
            && (file.version >= ACCOUNTS_VERSION || report.get("accounts").is_none())
            && (file.version >= ADDRESS_PROBE_VERSION || report.get("address_probe").is_none())
            && (file.version >= SSH_JOURNAL_VERSION || report.get("ssh_journal").is_none())
            && (file.version >= SESSION_GROUPS_VERSION || report.get("session_groups").is_none())
            && latest.get("group_changes").map_or(true, |changes| {
                file.version >= GROUP_CHANGES_VERSION && changes.is_object()
            })
            && comparison::valid_snapshot_shape(&entry["snapshot"])
            && key_options::valid_snapshot_shape(&entry["snapshot"])
    }) {
        return None;
    }
    let mut snapshots = HashMap::new();
    for Entry {
        target,
        mut snapshot,
    } in file.entries
    {
        if !valid_target(&target) {
            return None;
        }
        if file.version == 1 {
            if !valid_snapshot(&target, &snapshot, false) {
                return None;
            }
            if let (Some(baselines), Some(latest)) = (&mut snapshot.baselines, &snapshot.latest) {
                if let Some(comparison) = &latest.comparison {
                    baselines.migrate_login_rules(comparison, &latest.report, latest.checked_ms);
                }
            }
        }
        if !valid_snapshot(&target, &snapshot, true) || snapshots.insert(target, snapshot).is_some()
        {
            return None;
        }
    }
    Some(Contents {
        snapshots,
        watched: file.watched,
    })
}

fn encode_contents(
    snapshots: &HashMap<Target, Snapshot>,
    watched: &[WatchedFingerprint],
) -> Option<Vec<u8>> {
    encode_unbounded(snapshots, watched).filter(|bytes| bytes.len() <= MAX_BYTES)
}

fn encode_unbounded(
    snapshots: &HashMap<Target, Snapshot>,
    watched: &[WatchedFingerprint],
) -> Option<Vec<u8>> {
    valid_watched(watched).then_some(())?;
    let entries = snapshots
        .iter()
        .map(|(target, snapshot)| {
            let mut snapshot = snapshot.clone();
            snapshot.latest.as_mut()?.stored = true;
            valid_target(target).then_some(())?;
            valid_snapshot(target, &snapshot, true).then_some(())?;
            Some(Entry {
                target: target.clone(),
                snapshot,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let has_extra_keys = entries.iter().any(|entry| {
        entry
            .snapshot
            .latest
            .as_ref()
            .is_some_and(|latest| latest.report.extra_keys.is_some())
    });
    let bytes = serde_json::to_vec(&File {
        version: if entries.iter().any(|e| e.snapshot.has_archive()) {
            HISTORY_VERSION
        } else if has_group_changes(&entries) {
            GROUP_CHANGES_VERSION
        } else if has_session_groups(&entries) {
            SESSION_GROUPS_VERSION
        } else if has_ssh_journal(&entries) {
            SSH_JOURNAL_VERSION
        } else if has_address_probe(&entries) {
            ADDRESS_PROBE_VERSION
        } else if has_accounts(&entries) {
            ACCOUNTS_VERSION
        } else if has_extra_keys {
            EXTRA_KEYS_VERSION
        } else if watched.is_empty() {
            2
        } else {
            WATCHED_VERSION
        },
        entries,
        watched: watched.to_vec(),
    })
    .ok()?;
    Some(bytes)
}

// Drop oldest unprotected reports first across profiles. Never discard the
// current report, comparison baselines or last successful sudo result.
fn encode_bounded(
    snapshots: &mut HashMap<Target, Snapshot>,
    watched: &[WatchedFingerprint],
    limit: usize,
) -> Option<Vec<u8>> {
    let bytes = encode_unbounded(snapshots, watched)?;
    if bytes.len() <= limit {
        return Some(bytes);
    }
    let mut excess = bytes.len() - limit;
    while excess > 0 {
        let (_, target, index) = snapshots
            .iter()
            .filter_map(|(target, snapshot)| {
                let index = snapshot.evictable()?;
                Some((snapshot.history[index].checked_ms, target.clone(), index))
            })
            .min_by_key(|item| item.0)?;
        let entry = snapshots.get_mut(&target)?.history.remove(index);
        excess = excess.saturating_sub(serde_json::to_vec(&entry).ok()?.len());
    }
    encode_contents(snapshots, watched).filter(|bytes| bytes.len() <= limit)
}

#[cfg(test)]
fn decode(bytes: &[u8]) -> Option<HashMap<Target, Snapshot>> {
    Some(decode_contents(bytes)?.snapshots)
}

#[cfg(test)]
fn encode(snapshots: &HashMap<Target, Snapshot>) -> Option<Vec<u8>> {
    encode_contents(snapshots, &[])
}

#[derive(Default)]
enum Disk {
    #[default]
    Unloaded,
    Empty,
    Protected(String),
    Unavailable,
    Conflict,
}
impl Disk {
    fn expected(&self) -> Option<Option<&str>> {
        match self {
            Self::Empty => Some(None),
            Self::Protected(revision) => Some(Some(revision)),
            _ => None,
        }
    }
    fn status(&self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Protected(_) => "protected",
            Self::Unloaded | Self::Unavailable => "unavailable",
            Self::Conflict => "conflict",
        }
    }
}

pub(super) struct Cache {
    snapshots: HashMap<Target, Snapshot>,
    watched: Vec<WatchedFingerprint>,
    vault: vault::Session,
    disk: Disk,
    revision: String,
    clear_epoch: u64,
}
impl Default for Cache {
    fn default() -> Self {
        Self {
            snapshots: HashMap::new(),
            watched: Vec::new(),
            vault: vault::Session::default(),
            disk: Disk::Unloaded,
            revision: crate::plans::id(),
            clear_epoch: 0,
        }
    }
}
impl Cache {
    fn changed(&mut self) {
        self.revision = crate::plans::id();
    }
    fn fail(&mut self, error: VaultError) {
        self.vault.reset();
        self.watched.clear();
        self.disk = match error {
            VaultError::Conflict => Disk::Conflict,
            VaultError::Unavailable => Disk::Unavailable,
        };
        // Защищённые снимки больше не подтверждены текущим контейнером.
        // Новый результат, полученный в RAM, доступен до конца сеанса.
        self.snapshots.retain(|_, snapshot| {
            snapshot.history.retain(|e| !e.stored);
            snapshot
                .latest
                .as_ref()
                .is_some_and(|latest| !latest.stored)
        });
        self.changed();
    }
    pub(super) fn refresh(&mut self, dir: &Path) {
        // При потере доступа или конфликте не загружаем новую базу поверх
        // сеансовых результатов и не пытаемся автоматически записывать её.
        if matches!(self.disk, Disk::Unavailable | Disk::Conflict) {
            return;
        }
        let file = match self.vault.load(dir) {
            Ok(file) => file,
            Err(error) => return self.fail(error),
        };
        let actual = file.as_ref().map(|(_, revision)| revision.as_str());
        if let Some(expected) = self.disk.expected() {
            if expected != actual {
                self.fail(VaultError::Conflict);
            }
            return;
        }
        match file {
            None => self.disk = Disk::Empty,
            Some((bytes, revision)) => {
                let Some(contents) = decode_contents(&bytes) else {
                    return self.fail(VaultError::Unavailable);
                };
                self.snapshots = contents.snapshots;
                self.watched = contents.watched;
                self.disk = Disk::Protected(revision);
            }
        }
        self.changed();
    }
    pub(super) fn latest(&self, target: &Target) -> Option<&AuditResult> {
        self.snapshots.get(target)?.latest.as_ref()
    }
    pub(super) fn snapshot(&self, target: &Target) -> Option<&Snapshot> {
        self.snapshots.get(target)
    }
    #[cfg(test)]
    pub(super) fn record(&mut self, target: Target, report: Report, now: u64) {
        self.record_scan(target, report, now, None);
    }
    pub(super) fn record_scan(
        &mut self,
        target: Target,
        report: Report,
        now: u64,
        key: Option<String>,
    ) {
        self.snapshots
            .entry(target)
            .or_default()
            .append(report, now, key);
        self.changed();
    }
    pub(super) fn persist(&mut self, dir: &Path) {
        let Some(expected) = self.disk.expected() else {
            return;
        };
        let Some(bytes) = encode_bounded(&mut self.snapshots, &self.watched, MAX_BYTES) else {
            return self.fail(VaultError::Unavailable);
        };
        match self.vault.save(dir, expected, &bytes) {
            Ok(revision) => {
                self.disk = Disk::Protected(revision);
                for snapshot in self.snapshots.values_mut() {
                    for entry in &mut snapshot.history {
                        entry.stored = true;
                    }
                    if let Some(result) = &mut snapshot.latest {
                        result.stored = true;
                    }
                }
                self.changed();
            }
            Err(error) => self.fail(error),
        }
    }
    pub(super) fn end_session(&mut self) {
        let epoch = self.clear_epoch + 1;
        *self = Self::default();
        self.clear_epoch = epoch;
    }
    pub(super) fn clear_epoch(&self) -> u64 {
        self.clear_epoch
    }
    pub(super) fn clear(&mut self, dir: &Path, revision: &str) -> Result<()> {
        if revision != self.revision {
            return Err(crate::plans::stale());
        }
        let Some(expected) = self.disk.expected() else {
            return Err(CoreError::io(
                "Защищённое хранилище отчётов недоступно для очистки.",
            ));
        };
        let saved = if self.watched.is_empty() {
            self.vault.clear(dir, expected).map(|()| Disk::Empty)
        } else {
            let bytes = encode_contents(&HashMap::new(), &self.watched)
                .ok_or_else(|| CoreError::io("Не удалось очистить сохранённые отчёты."))?;
            self.vault.save(dir, expected, &bytes).map(Disk::Protected)
        };
        match saved {
            Ok(disk) => self.disk = disk,
            Err(error) => {
                self.fail(error);
                return Err(CoreError::io("Не удалось очистить сохранённые отчёты."));
            }
        }
        self.snapshots.clear();
        self.clear_epoch += 1;
        self.changed();
        Ok(())
    }

    pub(super) fn update_watched(
        &mut self,
        dir: &Path,
        revision: &str,
        value: &str,
        add: bool,
        now: u64,
    ) -> Result<WatchedUpdate> {
        if revision != self.revision {
            return Err(crate::plans::stale());
        }
        if !fingerprint(value) {
            return Err(CoreError::invalid("Некорректный отпечаток SHA256."));
        }
        let Some(expected) = self.disk.expected() else {
            return Err(CoreError::io("Защищённое хранилище недоступно."));
        };
        let mut watched = self.watched.clone();
        let index = watched.iter().position(|entry| entry.fingerprint == value);
        if add {
            if index.is_some() {
                return Err(CoreError::invalid("Отпечаток уже наблюдается."));
            }
            if watched.len() >= MAX_WATCHED || !valid_checked_ms(now) {
                return Err(CoreError::invalid(
                    "Не удалось добавить наблюдаемый отпечаток.",
                ));
            }
            watched.push(WatchedFingerprint {
                fingerprint: value.to_owned(),
                added_ms: now,
            });
        } else {
            let index = index.ok_or_else(crate::plans::stale)?;
            watched.remove(index);
        }
        let saved = if watched.is_empty() && self.snapshots.is_empty() {
            self.vault.clear(dir, expected).map(|()| Disk::Empty)
        } else {
            let bytes = encode_contents(&self.snapshots, &watched)
                .ok_or_else(|| CoreError::io("Не удалось сохранить наблюдаемые отпечатки."))?;
            self.vault.save(dir, expected, &bytes).map(Disk::Protected)
        };
        match saved {
            Ok(disk) => self.disk = disk,
            Err(error) => {
                self.fail(error);
                return Err(CoreError::io("Не удалось сохранить наблюдаемые отпечатки."));
            }
        }
        self.watched = watched;
        self.changed();
        Ok(WatchedUpdate {
            storage: self.disk.status(),
            revision: self.revision.clone(),
            watched: self.watched.clone(),
            has_snapshots: !self.snapshots.is_empty(),
        })
    }
    pub(super) fn matrix(&self, rows: Vec<MatrixRow>) -> Matrix {
        Matrix {
            storage: self.disk.status(),
            revision: self.revision.clone(),
            rows,
            watched: self.watched.clone(),
            has_snapshots: !self.snapshots.is_empty(),
        }
    }
}

#[derive(Serialize)]
pub struct Matrix {
    storage: &'static str,
    revision: String,
    rows: Vec<MatrixRow>,
    watched: Vec<WatchedFingerprint>,
    has_snapshots: bool,
}
#[derive(Serialize)]
pub struct WatchedUpdate {
    storage: &'static str,
    revision: String,
    watched: Vec<WatchedFingerprint>,
    has_snapshots: bool,
}
#[derive(Serialize)]
pub(super) struct MatrixRow {
    id: String,
    alias: String,
    host: String,
    user: String,
    port: u16,
    name: String,
    state: &'static str,
    snapshot: Option<MatrixSnapshot>,
}
impl MatrixRow {
    pub(super) fn for_profile(p: ServerProfile, cache: &Cache) -> Self {
        let (state, snapshot) = if !trusted(&p) {
            ("untrusted", None)
        } else if !supported(&p) {
            ("unsupported", None)
        } else if let Some(latest) = Target::for_profile(&p).ok().and_then(|t| cache.latest(&t)) {
            ("available", Some(MatrixSnapshot::from(latest)))
        } else {
            ("unchecked", None)
        };
        Self {
            id: p.id,
            alias: p.alias,
            host: p.host,
            user: p.user,
            port: p.port,
            name: p.name,
            state,
            snapshot,
        }
    }
}
#[derive(Serialize)]
struct MatrixSnapshot {
    stored: bool,
    checked_ms: u64,
    report: MatrixReport,
    privilege_summary: PrivilegeSummary,
    login_summary: logins::LoginSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    journal_summary: Option<ssh_journal::JournalSummary>,
    coverage_lost: bool,
    comparable: bool,
    added: Vec<String>,
    removed: Vec<String>,
    comparison: Option<comparison::Comparison>,
    option_changes: Option<Vec<key_options::Change>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_changes: Option<group_changes::GroupChangesSummary>,
}
impl From<&AuditResult> for MatrixSnapshot {
    fn from(result: &AuditResult) -> Self {
        let r = &result.report;
        Self {
            stored: result.stored,
            checked_ms: result.checked_ms,
            coverage_lost: result.coverage_lost,
            comparable: result.comparable,
            added: result.added.clone(),
            removed: result.removed.clone(),
            comparison: result.comparison.clone(),
            option_changes: result.option_changes.clone(),
            group_changes: result
                .group_changes
                .as_ref()
                .and_then(|changes| changes.summary(r)),
            privilege_summary: PrivilegeSummary::from(r),
            login_summary: logins::LoginSummary::from(r),
            journal_summary: r
                .ssh_journal
                .as_ref()
                .map(ssh_journal::JournalSummary::from),
            report: MatrixReport {
                user: r.user.clone(),
                uid: r.uid,
                keys_state: r.keys_state.clone(),
                keys: r.keys.clone(),
                extra_keys: r.extra_keys.clone(),
                file_mode: r.file_mode.clone(),
                dir_mode: r.dir_mode.clone(),
                file_owner_ok: r.file_owner_ok,
                dir_owner_ok: r.dir_owner_ok,
                home_mode: r.home_mode.clone(),
                home_owner_ok: r.home_owner_ok,
                policy: r.policy.clone(),
                root_policy: r.root_policy.clone(),
                policy_gap: r.policy_gap.clone(),
                sudo_policy: r.sudo_policy,
                accounts: r.accounts.clone(),
                address_probe: r.address_probe.clone(),
            },
        }
    }
}
#[derive(Serialize)]
struct PrivilegeSummary {
    complete: Option<bool>,
    gid_zero: Option<bool>,
    admin_group: bool,
    docker_group: bool,
    root_group: bool,
}
impl From<&Report> for PrivilegeSummary {
    fn from(report: &Report) -> Self {
        let has_group = |name: &str| report.groups.iter().any(|group| group == name);
        Self {
            complete: report.session_groups.as_ref().map(|g| g.complete),
            gid_zero: report.session_groups.as_ref().map(|g| g.gid_zero),
            admin_group: has_group("sudo") || has_group("wheel"),
            docker_group: has_group("docker"),
            root_group: has_group("root"),
        }
    }
}
#[derive(Serialize)]
struct MatrixReport {
    user: String,
    uid: u32,
    keys_state: KeysState,
    keys: Vec<Key>,
    #[serde(skip_serializing_if = "Option::is_none")]
    extra_keys: Option<extra_keys::ExtraKeys>,
    file_mode: Option<String>,
    dir_mode: Option<String>,
    file_owner_ok: Option<bool>,
    dir_owner_ok: Option<bool>,
    home_mode: Option<String>,
    home_owner_ok: Option<bool>,
    policy: Option<Policy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_policy: Option<RootPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_gap: Option<policy_gap::PolicyGap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sudo_policy: Option<super::sudo_policy::SudoPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accounts: Option<accounts::Accounts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address_probe: Option<address_probe::AddressProbe>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::tests::{
        accounts_wire, address_wire, extra_keys_wire, journal_wire, login_rules_wire, profile,
        restricted_wire, wire,
    };
    use serde_json::{json, Value};
    use ssh_access_core::keys::fingerprint::fingerprint_of_blob;

    fn encoded_fixture() -> (Target, Value) {
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let mut snapshot = Snapshot::default();
        snapshot.record(serde_json::from_value(wire()).unwrap(), 10);
        snapshot.baselines = None;
        snapshot.option_base = None;
        snapshot.latest.as_mut().unwrap().comparison = None;
        let snapshots = HashMap::from([(target.clone(), snapshot)]);
        let mut file: Value = serde_json::from_slice(&encode(&snapshots).unwrap()).unwrap();
        file["version"] = json!(1);
        let snapshot = &mut file["entries"][0]["snapshot"];
        snapshot.as_object_mut().unwrap().remove("baselines");
        let latest = snapshot["latest"].as_object_mut().unwrap();
        latest.remove("comparison");
        latest.remove("option_changes");
        for key in latest.get_mut("report").unwrap()["keys"]
            .as_array_mut()
            .unwrap()
        {
            key.as_object_mut().unwrap().remove("options");
        }
        (target, file)
    }

    #[test]
    fn archive_survives_restart_validates_contents_and_clears_all_versions() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let (target, legacy) = encoded_fixture();
        let mut cache = Cache::default();
        cache.refresh(dir);
        cache.snapshots = decode(&serde_json::to_vec(&legacy).unwrap()).unwrap();
        let mut v = restricted_wire(Some(&"a".repeat(64)));
        v["policy"]["keyboard"] = json!("no");
        v["sudo_policy"] = json!("manual");
        let key = fingerprint_of_blob(b"scan");
        cache.record_scan(
            target.clone(),
            serde_json::from_value(v).unwrap(),
            20,
            Some(key.clone()),
        );
        cache.record(target.clone(), serde_json::from_value(wire()).unwrap(), 30);
        cache.persist(dir);
        let mut cache = Cache::default();
        cache.refresh(dir);
        let snap = cache.snapshot(&target).unwrap();
        assert_eq!(snap.history.len(), 2);
        let bytes = encode(&cache.snapshots).unwrap();
        let mut file: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(file["version"], 10);
        let old = &file["entries"][0]["snapshot"]["history"];
        assert_eq!(old[0]["scan_key"], Value::Null);
        assert_eq!(old[1]["scan_key"], key);
        for (field, bad) in [
            ("scan_key", json!("bad")),
            ("checked_ms", json!(30)),
            ("stored", json!(false)),
        ] {
            let mut invalid = file.clone();
            invalid["entries"][0]["snapshot"]["history"][0][field] = bad;
            assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }
        let mut invalid = file.clone();
        invalid["entries"][0]["snapshot"]["history"][1]["report"]["user"] = json!("other");
        assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        file["version"] = json!(2);
        assert!(decode(&serde_json::to_vec(&file).unwrap()).is_none());
        let trimmed = encode_bounded(&mut cache.snapshots, &[], bytes.len() - 1).unwrap();
        let saved = decode(&trimmed).unwrap();
        assert_eq!(saved[&target].history.len(), 1);
        assert_eq!(saved[&target].history[0].checked_ms, 20);
        assert!(encode_bounded(&mut cache.snapshots, &[], 1).is_none());
        let revision = cache.revision.clone();
        cache.clear(dir, &revision).unwrap();
        cache.refresh(dir);
        assert!(cache.snapshot(&target).is_none());
    }

    #[test]
    fn protected_session_reads_key_once_and_revalidates_each_access() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let (target, _) = encoded_fixture();
        let mut seed = Cache::default();
        seed.refresh(dir);
        seed.record(target.clone(), serde_json::from_value(wire()).unwrap(), 10);
        seed.persist(dir);
        assert_eq!(vault::test_read_count(dir), 1);

        let mut cache = Cache::default();
        cache.refresh(dir); // open card
        assert!(cache.latest(&target).unwrap().stored);
        cache.refresh(dir); // before scan
        cache.refresh(dir); // after scan
        cache.record(target.clone(), serde_json::from_value(wire()).unwrap(), 20);
        cache.persist(dir);
        cache.refresh(dir); // next scan
        cache.record(target.clone(), serde_json::from_value(wire()).unwrap(), 30);
        cache.persist(dir);
        assert_eq!(vault::test_read_count(dir), 2);

        vault::test_lock(dir, true);
        cache.refresh(dir);
        assert!(cache.latest(&target).is_none());
        assert_eq!(cache.disk.status(), "unavailable");
        vault::test_lock(dir, false);
        cache.refresh(dir);
        assert_eq!(vault::test_read_count(dir), 2);
        let mut restarted = Cache::default();
        restarted.refresh(dir);
        assert_eq!(vault::test_read_count(dir), 3);
        assert_eq!(restarted.latest(&target).unwrap().checked_ms, 30);

        vault::test_replace_key(dir);
        restarted.refresh(dir);
        assert!(restarted.latest(&target).is_none());
        assert_eq!(restarted.disk.status(), "unavailable");
        assert_eq!(vault::test_read_count(dir), 3);
    }

    #[test]
    fn protected_session_clear_and_failed_initial_access_reset_key() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let (target, _) = encoded_fixture();
        let mut cache = Cache::default();
        cache.refresh(dir);
        cache.record(target.clone(), serde_json::from_value(wire()).unwrap(), 10);
        cache.persist(dir);
        assert_eq!(vault::test_read_count(dir), 1);
        let revision = cache.revision.clone();
        cache.clear(dir, &revision).unwrap();
        assert_eq!(vault::test_read_count(dir), 1);
        cache.refresh(dir);
        cache.record(target.clone(), serde_json::from_value(wire()).unwrap(), 20);
        cache.persist(dir);
        assert_eq!(vault::test_read_count(dir), 2);
        let sealed = std::fs::read(dir.join("access-audits.vault")).unwrap();

        cache.end_session();
        vault::test_lock(dir, true);
        cache.refresh(dir);
        cache.refresh(dir);
        cache.record(target.clone(), serde_json::from_value(wire()).unwrap(), 30);
        cache.persist(dir);
        assert_eq!(vault::test_read_count(dir), 3);
        assert_eq!(
            std::fs::read(dir.join("access-audits.vault")).unwrap(),
            sealed
        );
        assert!(!cache.latest(&target).unwrap().stored);

        vault::test_lock(dir, false);
        cache.end_session();
        cache.refresh(dir);
        assert_eq!(vault::test_read_count(dir), 4);
        assert_eq!(cache.latest(&target).unwrap().checked_ms, 20);
        let other = tempfile::tempdir().unwrap();
        cache.refresh(other.path());
        assert_eq!(cache.disk.status(), "conflict");
        assert!(cache.latest(&target).is_none());
        assert_eq!(vault::test_read_count(other.path()), 0);
    }

    #[test]
    fn watched_roundtrip_preserves_hidden_snapshots_and_clear_preserves_watched() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let (target, _) = encoded_fixture();
        let a = fingerprint_of_blob(b"watch-a");
        let b = fingerprint_of_blob(b"watch-b");
        let mut cache = Cache::default();
        cache.refresh(dir);
        let empty_revision = cache.revision.clone();
        let updated = cache
            .update_watched(dir, &empty_revision, &a, true, 10)
            .unwrap();
        assert_eq!(updated.storage, "protected");
        assert!(!updated.has_snapshots);
        assert!(cache
            .update_watched(dir, &empty_revision, &b, true, 20)
            .is_err());
        assert!(cache
            .update_watched(dir, &updated.revision, &a, true, 20)
            .is_err());
        assert_eq!(cache.revision, updated.revision);
        cache.record(target.clone(), serde_json::from_value(wire()).unwrap(), 30);
        cache.persist(dir);

        let mut cache = Cache::default();
        cache.refresh(dir);
        let matrix = cache.matrix(vec![]);
        assert!(matrix.has_snapshots);
        assert_eq!(matrix.watched[0].fingerprint, a);
        assert_eq!(matrix.watched[0].added_ms, 10);
        let updated = cache
            .update_watched(dir, &matrix.revision, &b, true, 20)
            .unwrap();
        assert!(updated.has_snapshots);
        assert!(cache.latest(&target).unwrap().stored);
        cache.clear(dir, &updated.revision).unwrap();
        assert!(!cache.matrix(vec![]).has_snapshots);
        assert_eq!(cache.disk.status(), "protected");

        cache.end_session();
        cache.refresh(dir);
        assert_eq!(cache.watched.len(), 2);
        let revision = cache.revision.clone();
        let updated = cache.update_watched(dir, &revision, &a, false, 40).unwrap();
        assert_eq!(updated.watched.len(), 1);
        assert_eq!(updated.watched[0].fingerprint, b);
        assert_eq!(updated.storage, "protected");
        let updated = cache
            .update_watched(dir, &updated.revision, &b, false, 50)
            .unwrap();
        assert_eq!(updated.storage, "empty");
        assert!(updated.watched.is_empty());
        assert!(!dir.join("access-audits.vault").exists());
    }

    #[test]
    fn removing_last_watched_preserves_saved_snapshot_and_v2_format() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let (target, _) = encoded_fixture();
        let fp = fingerprint_of_blob(b"watch");
        let mut cache = Cache::default();
        cache.refresh(dir);
        cache.record(target.clone(), serde_json::from_value(wire()).unwrap(), 10);
        cache.persist(dir);
        let revision = cache.revision.clone();
        let update = cache.update_watched(dir, &revision, &fp, true, 20).unwrap();
        let v3 = vault::load(dir).unwrap().unwrap().0;
        assert_eq!(
            serde_json::from_slice::<Value>(&v3).unwrap()["version"],
            WATCHED_VERSION
        );
        assert!(update.has_snapshots);
        let update = cache
            .update_watched(dir, &update.revision, &fp, false, 30)
            .unwrap();
        assert_eq!(update.storage, "protected");
        assert!(update.has_snapshots);
        assert!(update.watched.is_empty());
        let v2 = vault::load(dir).unwrap().unwrap().0;
        let file = serde_json::from_slice::<Value>(&v2).unwrap();
        assert_eq!(file["version"], 2);
        assert!(file.get("watched").is_none());
        cache.end_session();
        cache.refresh(dir);
        assert_eq!(cache.latest(&target).unwrap().checked_ms, 10);
        assert!(cache.watched.is_empty());
    }

    #[test]
    fn watched_validation_and_legacy_versions() {
        let (_, legacy) = encoded_fixture();
        assert!(decode_contents(&serde_json::to_vec(&legacy).unwrap())
            .unwrap()
            .watched
            .is_empty());
        let mut old = legacy;
        old["version"] = json!(2);
        assert!(decode_contents(&serde_json::to_vec(&old).unwrap())
            .unwrap()
            .watched
            .is_empty());

        let fp = fingerprint_of_blob(b"watch");
        let entry = json!({"fingerprint":fp,"added_ms":10});
        let file =
            |watched: Value| json!({"version":WATCHED_VERSION,"entries":[],"watched":watched});
        let parse = |value: Value| decode_contents(&serde_json::to_vec(&value).unwrap());
        assert!(parse(file(json!([entry.clone()]))).is_some());
        assert!(parse(file(json!([entry.clone(), entry.clone()]))).is_none());
        assert!(parse(file(
            json!([{"fingerprint":fp,"added_ms":8_640_000_000_000_001u64}])
        ))
        .is_none());
        assert!(parse(file(
            json!([{"fingerprint":fp,"added_ms":10,"comment":"raw data"}])
        ))
        .is_none());
        assert!(parse(file(json!([[fp, 10]]))).is_none());
        assert!(parse(file(Value::Null)).is_none());
        for value in [
            format!("{fp}="),
            format!(" {fp}"),
            format!("{fp} comment"),
            format!("SHA256:{}B", "A".repeat(42)),
            "/some/path".to_owned(),
        ] {
            assert!(parse(file(json!([{"fingerprint":value,"added_ms":10}]))).is_none());
        }
        let watched: Vec<_> = (0..=MAX_WATCHED)
            .map(|n| json!({"fingerprint":fingerprint_of_blob(&n.to_le_bytes()),"added_ms":10}))
            .collect();
        assert!(parse(file(json!(&watched[..MAX_WATCHED]))).is_some());
        assert!(parse(file(json!(watched))).is_none());
    }

    #[test]
    fn extra_keys_roundtrip_matrix_versions_and_standard_comparison() {
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let mut snapshot = Snapshot::default();
        let mut report_value = extra_keys_wire();
        record(&mut snapshot, &report_value, 10);
        report_value["extra_keys"]["files"][0]["keys"][0]["fingerprint"] =
            json!(fingerprint_of_blob(b"replacement"));
        let latest = record(&mut snapshot, &report_value, 20);
        assert_eq!(latest["comparable"], true);
        assert_eq!(latest["coverage_lost"], false);
        assert_eq!(latest["added"], json!([]));
        assert_eq!(latest["removed"], json!([]));
        assert_eq!(latest["option_changes"], json!([]));
        assert_eq!(latest["comparison"]["changes"], json!([]));

        let mut snapshots = HashMap::from([(target.clone(), snapshot)]);
        let watched = [WatchedFingerprint {
            fingerprint: fingerprint_of_blob(b"watch"),
            added_ms: 20,
        }];
        for watched in [&watched[..], &[]] {
            let bytes = encode_contents(&snapshots, watched).unwrap();
            let file: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(file["version"], 4);
            let contents = decode_contents(&bytes).unwrap();
            assert_eq!(contents.watched.len(), watched.len());
            let latest = contents.snapshots[&target].latest.as_ref().unwrap();
            let summary = serde_json::to_value(MatrixSnapshot::from(latest)).unwrap();
            assert_eq!(summary["report"]["extra_keys"], report_value["extra_keys"]);
            assert_eq!(summary["report"]["keys"], report_value["keys"]);
            for version in [1, 2, 3] {
                let mut invalid = file.clone();
                invalid["version"] = json!(version);
                invalid.as_object_mut().unwrap().remove("watched");
                assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
            }
            let mut invalid = file.clone();
            report(&mut invalid)["extra_keys"]["files"][0]["path"] = json!("/root/secret");
            assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
            let mut invalid = file.clone();
            report(&mut invalid)["extra_keys"] = Value::Null;
            assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }
        report_value.as_object_mut().unwrap().remove("extra_keys");
        record(snapshots.get_mut(&target).unwrap(), &report_value, 30);
        for (watched, version) in [(&watched[..], 3), (&[][..], 2)] {
            let bytes = encode_contents(&snapshots, watched).unwrap();
            let file: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(file["version"], version);
            let latest = decode(&bytes)
                .unwrap()
                .remove(&target)
                .unwrap()
                .latest
                .unwrap();
            assert!(latest.report.extra_keys.is_none());
            let summary = serde_json::to_value(MatrixSnapshot::from(&latest)).unwrap();
            assert!(summary["report"].get("extra_keys").is_none());
        }
    }

    #[test]
    fn accounts_cache_versions_and_matrix() {
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let other_target = Target::for_profile(&profile("192.0.2.2")).unwrap();
        let mut snapshot = Snapshot::default();
        let mut other_snapshot = Snapshot::default();
        let evidence = accounts_wire();
        let extra = extra_keys_wire();
        record(&mut snapshot, &evidence, 10);
        record(&mut other_snapshot, &extra, 10);
        let mut snapshots = HashMap::from([
            (target.clone(), snapshot),
            (other_target.clone(), other_snapshot),
        ]);
        let watched = [WatchedFingerprint {
            fingerprint: fingerprint_of_blob(b"watch"),
            added_ms: 20,
        }];
        let bytes = encode_contents(&snapshots, &watched).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["version"],
            5
        );
        let contents = decode_contents(&bytes).unwrap();
        assert_eq!(contents.watched.len(), 1);
        let latest = contents.snapshots[&target].latest.as_ref().unwrap();
        let summary = serde_json::to_value(MatrixSnapshot::from(latest)).unwrap();
        assert_eq!(summary["report"]["accounts"], evidence["accounts"]);
        let latest = contents.snapshots[&other_target].latest.as_ref().unwrap();
        let summary = serde_json::to_value(MatrixSnapshot::from(latest)).unwrap();
        assert_eq!(summary["report"]["extra_keys"], extra["extra_keys"]);
        assert!(summary["report"].get("accounts").is_none());

        let mut combined = extra.clone();
        combined["accounts"] = evidence["accounts"].clone();
        record(snapshots.get_mut(&target).unwrap(), &combined, 20);
        snapshots.remove(&other_target);
        let bytes = encode(&snapshots).unwrap();
        let file: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(file["version"], 5);
        assert!(decode(&bytes).is_some());
        let mut missing = file.clone();
        report(&mut missing)
            .as_object_mut()
            .unwrap()
            .remove("accounts");
        assert!(decode(&serde_json::to_vec(&missing).unwrap()).is_none());
        for version in [1, 2, 3, 4, 5] {
            let empty = json!({"version":version,"entries":[]});
            assert_eq!(
                decode(&serde_json::to_vec(&empty).unwrap()).is_some(),
                version < 5
            );
        }
        for version in [1, 2, 3, 4] {
            let mut invalid = file.clone();
            invalid["version"] = json!(version);
            report(&mut invalid)
                .as_object_mut()
                .unwrap()
                .remove("extra_keys");
            assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }
        for invalid_accounts in [
            Value::Null,
            json!({"status":"read","groups_status":"read","users":[]}),
            json!({"status":"partial","groups_status":"read","users":[["root",0,0,"root",[],"/root","/bin/sh"]]}),
            json!({"status":"unavailable","groups_status":"partial","users":[]}),
        ] {
            let mut invalid = file.clone();
            report(&mut invalid)["accounts"] = invalid_accounts;
            assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }
        let mut invalid = file.clone();
        report(&mut invalid)["accounts"]["users"][0]["home"] = json!("/root/../etc");
        assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        let mut invalid = file.clone();
        report(&mut invalid)["accounts"]["users"][0]["password"] = json!("secret");
        assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        for (field, value) in [
            ("name", json!("-user")),
            ("primary_group", json!("-group")),
            ("groups", json!(["-group"])),
        ] {
            let mut invalid = file.clone();
            report(&mut invalid)["accounts"]["users"][0][field] = value;
            assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }

        record(snapshots.get_mut(&target).unwrap(), &extra, 30);
        let bytes = encode(&snapshots).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["version"],
            4
        );
        let mut report_value = wire();
        report_value["accounts"] =
            json!({"status":"unavailable","groups_status":"unavailable","users":[]});
        record(snapshots.get_mut(&target).unwrap(), &report_value, 40);
        let bytes = encode(&snapshots).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["version"],
            5
        );
        assert!(decode(&bytes).is_some());
    }

    #[test]
    fn address_probe_cache_versions_and_matrix() {
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let other_target = Target::for_profile(&profile("192.0.2.2")).unwrap();
        let mut snapshot = Snapshot::default();
        let mut other_snapshot = Snapshot::default();
        let mut evidence = address_wire();
        evidence["sudo_policy"] = json!("ok");
        record(&mut snapshot, &evidence, 10);
        evidence["address_probe"]["policy"]["password"] = json!("yes");
        let latest = record(&mut snapshot, &evidence, 20);
        assert_eq!(latest["comparison"]["changes"], json!([]));
        record(&mut other_snapshot, &accounts_wire(), 10);
        let mut snapshots = HashMap::from([
            (target.clone(), snapshot),
            (other_target.clone(), other_snapshot),
        ]);
        let watched = [WatchedFingerprint {
            fingerprint: fingerprint_of_blob(b"watch"),
            added_ms: 20,
        }];
        let bytes = encode_contents(&snapshots, &watched).unwrap();
        let file: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(file["version"], 6);
        let contents = decode_contents(&bytes).unwrap();
        assert_eq!(contents.watched.len(), 1);
        let latest = contents.snapshots[&target].latest.as_ref().unwrap();
        let summary = serde_json::to_value(MatrixSnapshot::from(latest)).unwrap();
        assert_eq!(
            summary["report"]["address_probe"],
            evidence["address_probe"]
        );
        assert_eq!(summary["report"]["sudo_policy"], "ok");
        let latest = contents.snapshots[&other_target].latest.as_ref().unwrap();
        let summary = serde_json::to_value(MatrixSnapshot::from(latest)).unwrap();
        assert!(summary["report"].get("address_probe").is_none());
        assert!(summary["report"].get("accounts").is_some());

        snapshots.remove(&other_target);
        let bytes = encode(&snapshots).unwrap();
        let file: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(file["version"], 6);
        let mut missing = file.clone();
        report(&mut missing)
            .as_object_mut()
            .unwrap()
            .remove("address_probe");
        assert!(decode(&serde_json::to_vec(&missing).unwrap()).is_none());
        assert!(decode(br#"{"version":6,"entries":[]}"#).is_none());
        for version in [1, 2, 3, 4, 5] {
            let mut invalid = file.clone();
            invalid["version"] = json!(version);
            assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }
        for bad in [
            Value::Null,
            json!({"status":"ok"}),
            json!({"status":"no_context","address":"192.0.2.1"}),
            json!({"status":"invalid_output","policy":null}),
        ] {
            let mut invalid = file.clone();
            report(&mut invalid)["address_probe"] = bad;
            assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }
        for (path, bad) in [
            ("/address_probe/address", json!("127.0.0.1")),
            ("/address_probe/policy/details/source", json!("sshd_g")),
            (
                "/address_probe/policy/details/restrictions/context_id",
                json!("a".repeat(64)),
            ),
            (
                "/address_probe/policy/details/restrictions/keys_command_user",
                json!({"root":null}),
            ),
        ] {
            let mut invalid = file.clone();
            *report(&mut invalid).pointer_mut(path).unwrap() = bad;
            assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }
        let mut report_value = accounts_wire();
        report_value["address_probe"] = json!({"status":"no_context"});
        record(snapshots.get_mut(&target).unwrap(), &report_value, 30);
        let bytes = encode(&snapshots).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["version"],
            6
        );
        assert!(decode(&bytes).is_some());
        record(snapshots.get_mut(&target).unwrap(), &accounts_wire(), 40);
        let bytes = encode(&snapshots).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["version"],
            5
        );
        assert!(decode(&bytes).is_some());
    }

    #[test]
    fn journal_cache_versions_and_matrix() {
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let other_target = Target::for_profile(&profile("192.0.2.2")).unwrap();
        let mut snapshot = Snapshot::default();
        let mut other_snapshot = Snapshot::default();
        let evidence = journal_wire();
        record(&mut snapshot, &evidence, 10);
        record(&mut other_snapshot, &address_wire(), 10);
        let mut snapshots = HashMap::from([
            (target.clone(), snapshot),
            (other_target.clone(), other_snapshot),
        ]);
        let bytes = encode(&snapshots).unwrap();
        let file: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(file["version"], 7);
        let contents = decode(&bytes).unwrap();
        let latest = contents[&target].latest.as_ref().unwrap();
        assert_eq!(
            serde_json::to_value(&latest.report.ssh_journal).unwrap(),
            evidence["ssh_journal"]
        );
        let matrix = serde_json::to_value(MatrixSnapshot::from(latest)).unwrap();
        assert_eq!(
            matrix["journal_summary"],
            json!({
                "hours":24,"status":"read","accepted":1,"failed":1,"partial":1
            })
        );
        assert!(matrix["report"].get("ssh_journal").is_none());
        let encoded_matrix = matrix.to_string();
        assert!(!encoded_matrix.contains("192.0.2.33"));
        assert!(!encoded_matrix.contains("2001:db8::33"));
        assert!(!encoded_matrix.contains("1699999999123456"));
        assert!(!encoded_matrix.contains(
            evidence["ssh_journal"]["events"][0]["fingerprint"]
                .as_str()
                .unwrap()
        ));
        let latest = contents[&other_target].latest.as_ref().unwrap();
        let matrix = serde_json::to_value(MatrixSnapshot::from(latest)).unwrap();
        assert!(matrix["report"].get("address_probe").is_some());
        assert!(matrix.get("journal_summary").is_none());

        snapshots.remove(&other_target);
        let file: Value = serde_json::from_slice(&encode(&snapshots).unwrap()).unwrap();
        for version in 1..=6 {
            let mut invalid = file.clone();
            invalid["version"] = json!(version);
            assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }
        let mut missing = file.clone();
        report(&mut missing)
            .as_object_mut()
            .unwrap()
            .remove("ssh_journal");
        assert!(decode(&serde_json::to_vec(&missing).unwrap()).is_none());
        assert!(decode(br#"{"version":7,"entries":[]}"#).is_none());
        for (path, bad) in [
            ("/ssh_journal", Value::Null),
            ("/ssh_journal/hours", json!(48)),
            ("/ssh_journal/events/0/source", json!("host.example")),
            ("/ssh_journal/events/0/time_us", json!(0)),
            ("/ssh_journal/status", json!("unavailable")),
            ("/ssh_journal/events/0/port", json!(0)),
        ] {
            let mut invalid = file.clone();
            *report(&mut invalid).pointer_mut(path).unwrap() = bad;
            assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }

        let mut unavailable = wire();
        unavailable["ssh_journal"] =
            json!({"hours":168,"status":"unavailable","end_s":1_700_000_000u64,"events":[]});
        let latest = record(snapshots.get_mut(&target).unwrap(), &unavailable, 20);
        assert_eq!(latest["comparison"]["changes"], json!([]));
        let bytes = encode(&snapshots).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["version"],
            7
        );
        let restored = decode(&bytes).unwrap();
        let matrix = serde_json::to_value(MatrixSnapshot::from(
            restored[&target].latest.as_ref().unwrap(),
        ))
        .unwrap();
        assert_eq!(
            matrix["journal_summary"],
            json!({
                "hours":168,"status":"unavailable","accepted":0,"failed":0,"partial":0
            })
        );

        record(snapshots.get_mut(&target).unwrap(), &address_wire(), 30);
        let bytes = encode(&snapshots).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["version"],
            6
        );
        assert!(decode(&bytes).is_some());
    }

    #[test]
    fn session_groups_v8_mixed_roundtrip_and_minimal_matrix() {
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let other_target = Target::for_profile(&profile("192.0.2.2")).unwrap();
        let mut snapshot = Snapshot::default();
        let mut other_snapshot = Snapshot::default();
        let mut evidence = wire();
        evidence["groups"] = json!(["docker", "private-group", "root", "sudo"]);
        evidence["session_groups"] = json!({"complete":true,"gid_zero":false,"count":4});
        record(&mut snapshot, &evidence, 10);
        let mut legacy = journal_wire();
        // Versions 1..7 did not validate the order of the names.
        legacy["groups"] = json!(["Wheel", "ROOT", "dockerish", "wheel"]);
        record(&mut other_snapshot, &legacy, 10);
        let mut snapshots = HashMap::from([
            (target.clone(), snapshot),
            (other_target.clone(), other_snapshot),
        ]);
        let watched = [WatchedFingerprint {
            fingerprint: fingerprint_of_blob(b"watch"),
            added_ms: 20,
        }];
        let bytes = encode_contents(&snapshots, &watched).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["version"],
            SESSION_GROUPS_VERSION
        );
        let contents = decode_contents(&bytes).unwrap();
        assert_eq!(contents.watched.len(), 1);
        let latest = contents.snapshots[&target].latest.as_ref().unwrap();
        assert_eq!(serde_json::to_value(&latest.report).unwrap(), evidence);
        let matrix = serde_json::to_value(MatrixSnapshot::from(latest)).unwrap();
        assert_eq!(
            matrix["privilege_summary"],
            json!({"complete":true,"gid_zero":false,"admin_group":true,"docker_group":true,"root_group":true})
        );
        assert!(matrix["report"].get("groups").is_none());
        assert!(matrix["report"].get("session_groups").is_none());
        assert!(!matrix.to_string().contains("private-group"));

        let latest = contents.snapshots[&other_target].latest.as_ref().unwrap();
        assert_eq!(serde_json::to_value(&latest.report).unwrap(), legacy);
        let matrix = serde_json::to_value(MatrixSnapshot::from(latest)).unwrap();
        assert_eq!(
            matrix["privilege_summary"],
            json!({"complete":null,"gid_zero":null,"admin_group":true,"docker_group":false,"root_group":false})
        );
        assert!(matrix["report"].get("groups").is_none());
        assert!(matrix["report"].get("session_groups").is_none());
        assert!(matrix.get("journal_summary").is_some());

        let mut incomplete = accounts_wire();
        incomplete["groups"] = json!(["Docker", "ROOT", "SUDO", "Wheel", "private-group"]);
        incomplete["session_groups"] = json!({"complete":false,"gid_zero":true,"count":6});
        record(snapshots.get_mut(&target).unwrap(), &incomplete, 30);
        let bytes = encode_contents(&snapshots, &watched).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["version"],
            GROUP_CHANGES_VERSION
        );
        let contents = decode_contents(&bytes).unwrap();
        assert_eq!(contents.watched.len(), 1);
        let hidden = contents.snapshots[&other_target].latest.as_ref().unwrap();
        assert_eq!(serde_json::to_value(&hidden.report).unwrap(), legacy);
        assert!(hidden.group_changes.is_none());
        let latest = contents.snapshots[&target].latest.as_ref().unwrap();
        let matrix = serde_json::to_value(MatrixSnapshot::from(latest)).unwrap();
        assert_eq!(
            matrix["privilege_summary"],
            json!({"complete":false,"gid_zero":true,"admin_group":false,"docker_group":false,"root_group":false})
        );
        assert_eq!(matrix["report"]["accounts"], incomplete["accounts"]);
        assert_eq!(
            matrix["group_changes"],
            json!({
                "previous_ms":10,"uid_changed":false,"previous_complete":true,
                "gid_zero_changed":true,"added_count":0,"removed_count":0
            })
        );
        assert!(!matrix.to_string().contains("private-group"));

        // A v9 container can fall back to the highest remaining feature's
        // version when its last fresh snapshot is removed.
        snapshots.remove(&target);
        let legacy_bytes = encode(&snapshots).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&legacy_bytes).unwrap()["version"],
            SSH_JOURNAL_VERSION
        );
        assert!(decode(&legacy_bytes).is_some());
    }

    #[test]
    fn session_groups_cache_rejects_bad_shapes_and_versions() {
        let (_, mut file) = encoded_fixture();
        report(&mut file)["session_groups"] = json!({"complete":true,"gid_zero":true,"count":2});
        for version in 1..=7 {
            file["version"] = json!(version);
            assert!(decode(&serde_json::to_vec(&file).unwrap()).is_none());
        }
        file["version"] = json!(SESSION_GROUPS_VERSION);
        assert!(decode(&serde_json::to_vec(&file).unwrap()).is_some());
        for bad in [
            Value::Null,
            json!([true, true, 2]),
            json!({"complete":true,"gid_zero":true,"count":2,"gid":0}),
            json!({"complete":true,"gid_zero":true,"count":3}),
            json!({"complete":false,"gid_zero":true,"count":1}),
            json!({"complete":false,"gid_zero":true,"count":65_538}),
        ] {
            let mut invalid = file.clone();
            report(&mut invalid)["session_groups"] = bad;
            assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }
        for bad_groups in [json!(["wheel", "tester"]), json!(["tester", "tester"])] {
            let mut invalid = file.clone();
            report(&mut invalid)["groups"] = bad_groups;
            assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }
        report(&mut file)
            .as_object_mut()
            .unwrap()
            .remove("session_groups");
        assert!(decode(&serde_json::to_vec(&file).unwrap()).is_none());
        assert!(decode(br#"{"version":8,"entries":[]}"#).is_none());
    }

    fn groups_wire(names: &[&str], complete: bool, gid_zero: bool) -> Value {
        let mut r = wire();
        r["groups"] = json!(names);
        r["session_groups"] = json!({
            "complete": complete, "gid_zero": gid_zero,
            "count": names.len() + usize::from(!complete)
        });
        r
    }

    #[test]
    fn group_changes_use_adjacent_reports_across_key_loss_uid_replacement_and_legacy() {
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let mut snapshot = Snapshot::default();
        let first = groups_wire(&["old-group", "shared", "z-old"], true, false);
        let added = groups_wire(&["a-new", "new-group", "shared"], true, true);
        assert!(record(&mut snapshot, &first, 10)
            .get("group_changes")
            .is_none());
        let before = encode(&HashMap::from([(target.clone(), snapshot.clone())])).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&before).unwrap()["version"],
            SESSION_GROUPS_VERSION
        );
        let mut snapshot = restart(snapshot);

        let mut lost_keys = added.clone();
        lost_keys["keys_state"] = json!("unavailable");
        lost_keys["keys"] = json!([]);
        let second = record(&mut snapshot, &lost_keys, 20);
        assert!(second["coverage_lost"].as_bool().unwrap());
        assert_eq!(
            second["group_changes"],
            json!({
                "previous_ms":10,"previous_uid":1000,"previous_complete":true,
                "previous_gid_zero":false,"added":["a-new","new-group"],"removed":["old-group","z-old"]
            })
        );
        let mut snapshot = restart(snapshot);
        let matrix =
            serde_json::to_value(MatrixSnapshot::from(snapshot.latest.as_ref().unwrap())).unwrap();
        assert_eq!(
            matrix["group_changes"],
            json!({
                "previous_ms":10,"uid_changed":false,"previous_complete":true,
                "gid_zero_changed":true,"added_count":2,"removed_count":2
            })
        );
        for name in [
            "previous_uid",
            "previous_gid_zero",
            "old-group",
            "z-old",
            "new-group",
            "a-new",
            "shared",
        ] {
            assert!(!matrix.to_string().contains(name), "{name}");
        }

        let partial = groups_wire(&["shared"], false, false);
        // The key baseline still points to the first report; group changes
        // are relative to the second. Clock correction is legal.
        let third = record(&mut snapshot, &partial, 15);
        assert_eq!(third["previous_ms"], 10);
        assert_eq!(
            third["group_changes"],
            json!({
                "previous_ms":20,"previous_uid":1000,"previous_complete":true,
                "previous_gid_zero":true,"added":[],"removed":[]
            })
        );
        let mut snapshot = restart(snapshot);
        let matrix =
            serde_json::to_value(MatrixSnapshot::from(snapshot.latest.as_ref().unwrap())).unwrap();
        assert_eq!(matrix["group_changes"]["gid_zero_changed"], true);

        let restored = record(&mut snapshot, &added, 30);
        assert_eq!(
            restored["group_changes"],
            json!({
                "previous_ms":15,"previous_uid":1000,"previous_complete":false,
                "previous_gid_zero":false,"added":[],"removed":[]
            })
        );
        let mut new_uid = first.clone();
        new_uid["uid"] = json!(2000);
        let replaced = record(&mut snapshot, &new_uid, 40);
        assert_eq!(
            replaced["group_changes"],
            json!({
                "previous_ms":30,"previous_uid":1000,"previous_complete":true,
                "previous_gid_zero":true,"added":[],"removed":[]
            })
        );
        let mut snapshot = restart(snapshot);
        let matrix =
            serde_json::to_value(MatrixSnapshot::from(snapshot.latest.as_ref().unwrap())).unwrap();
        assert_eq!(
            matrix["group_changes"],
            json!({
                "previous_ms":30,"uid_changed":true,"previous_complete":true,
                "gid_zero_changed":false,"added_count":0,"removed_count":0
            })
        );
        assert_eq!(
            record(&mut snapshot, &new_uid, 50)["group_changes"],
            json!({
                "previous_ms":40,"previous_uid":2000,"previous_complete":true,
                "previous_gid_zero":false,"added":[],"removed":[]
            })
        );

        assert!(record(&mut snapshot, &wire(), 60)
            .get("group_changes")
            .is_none());
        let mut snapshot = restart(snapshot);
        assert!(record(&mut snapshot, &new_uid, 70)
            .get("group_changes")
            .is_none());
        let final_bytes = encode(&HashMap::from([(target, snapshot)])).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&final_bytes).unwrap()["version"],
            SESSION_GROUPS_VERSION
        );
    }

    #[test]
    fn group_changes_v9_rejects_malformed_and_inconsistent_cache() {
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let mut snapshot = Snapshot::default();
        record(
            &mut snapshot,
            &groups_wire(&["old", "shared"], true, false),
            20,
        );
        record(
            &mut snapshot,
            &groups_wire(&["added", "shared"], true, true),
            10,
        );
        let file: Value =
            serde_json::from_slice(&encode(&HashMap::from([(target, snapshot)])).unwrap()).unwrap();
        assert_eq!(file["version"], GROUP_CHANGES_VERSION);
        let accepted = |value: &Value| decode(&serde_json::to_vec(value).unwrap()).is_some();
        assert!(accepted(&file));
        for version in 1..=8 {
            let mut invalid = file.clone();
            invalid["version"] = json!(version);
            assert!(!accepted(&invalid));
        }
        let mut invalid = file.clone();
        invalid["entries"][0]["snapshot"]["latest"]
            .as_object_mut()
            .unwrap()
            .remove("group_changes");
        assert!(!accepted(&invalid));
        let mut invalid = file.clone();
        report(&mut invalid)
            .as_object_mut()
            .unwrap()
            .remove("session_groups");
        assert!(!accepted(&invalid));
        assert!(decode(br#"{"version":9,"entries":[]}"#).is_none());

        for (path, bad) in [
            ("", Value::Null),
            ("", json!([20, 1000, true, false, ["added"], ["old"]])),
            (
                "",
                json!({"previous_ms":20,"previous_uid":1000,"previous_complete":true,
                "previous_gid_zero":false,"added":["added"],"removed":["old"],"raw":"x"}),
            ),
            (
                "",
                json!({"previous_ms":20,"previous_uid":1000,"previous_complete":true,
                "previous_gid_zero":false,"added":["added"]}),
            ),
            ("/previous_ms", json!(8_640_000_000_000_001u64)),
            ("/previous_uid", json!(4_294_967_296u64)),
            ("/previous_uid", json!(2000)),
            ("/previous_complete", json!(false)),
            ("/previous_gid_zero", json!("yes")),
            ("/added", json!(["added", "added"])),
            ("/added", json!(["shared", "added"])),
            ("/added", json!(["missing"])),
            ("/removed", json!(["added"])),
            ("/removed", json!(["old", "old"])),
            ("/removed", json!(["z-old", "old"])),
            ("/removed", json!(["unsafe/name"])),
            ("/removed", json!(["x".repeat(65)])),
            ("/removed", json!(vec!["x"; 65])),
            (
                "/removed",
                json!((0..64).map(|i| format!("old-{i:02}")).collect::<Vec<_>>()),
            ),
        ] {
            let mut invalid = file.clone();
            let changes = &mut invalid["entries"][0]["snapshot"]["latest"]["group_changes"];
            *changes.pointer_mut(path).unwrap() = bad;
            assert!(!accepted(&invalid), "{path}");
        }
        let mut invalid = file.clone();
        let current = report(&mut invalid);
        current["session_groups"]["complete"] = json!(false);
        assert!(!accepted(&invalid));

        // Reconstructing a complete previous list of size zero is impossible.
        let mut invalid = file.clone();
        let changes = &mut invalid["entries"][0]["snapshot"]["latest"]["group_changes"];
        changes["added"] = json!(["added", "shared"]);
        changes["removed"] = json!([]);
        assert!(!accepted(&invalid));
        // Previous size 64 with one group retained is valid.
        let mut maximal = file;
        maximal["entries"][0]["snapshot"]["latest"]["group_changes"]["removed"] =
            json!((0..63).map(|i| format!("old-{i:02}")).collect::<Vec<_>>());
        assert!(accepted(&maximal));
    }

    #[test]
    fn group_changes_uid_replacement_requires_reset_key_policy_and_permission_baselines() {
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let mut previous = groups_wire(&["shared"], true, false);
        previous["policy"] = restricted_wire(None)["policy"].clone();
        let mut snapshot = Snapshot::default();
        record(&mut snapshot, &previous, 10);
        let encode_file = |snapshot: Snapshot| -> Value {
            serde_json::from_slice(&encode(&HashMap::from([(target.clone(), snapshot)])).unwrap())
                .unwrap()
        };
        let accepted = |value: &Value| decode(&serde_json::to_vec(value).unwrap()).is_some();
        let old = encode_file(snapshot.clone());

        for key_state in ["ok", "partial"] {
            let mut current = previous.clone();
            current["keys_state"] = json!(key_state);
            if key_state == "partial" {
                current["keys"] = json!([]);
            }
            let mut same_uid = snapshot.clone();
            record(&mut same_uid, &current, 20);
            let mut forged = encode_file(same_uid);
            let latest = &mut forged["entries"][0]["snapshot"]["latest"];
            assert_eq!(latest["group_changes"]["added"], json!([]));
            assert_eq!(latest["group_changes"]["removed"], json!([]));
            assert_eq!(latest["previous_ms"], 10);
            assert_eq!(latest["comparable"], key_state == "ok");
            assert_eq!(latest["coverage_lost"], key_state == "partial");
            latest["group_changes"]["previous_uid"] = json!(2000);
            assert!(!accepted(&forged), "{key_state}");

            current["uid"] = json!(2000);
            let mut changed = snapshot.clone();
            record(&mut changed, &current, 20);
            let valid = encode_file(changed);
            assert!(accepted(&valid), "{key_state}");
            let latest = &valid["entries"][0]["snapshot"]["latest"];
            assert_eq!(latest["group_changes"]["previous_uid"], 1000);
            assert!(latest["previous_ms"].is_null());
            assert_eq!(latest["comparable"], false);
            assert_eq!(latest["coverage_lost"], false);
            assert!(latest["option_changes"].is_null());
            assert_eq!(latest["comparison"]["policy_status"], "initial");
            assert_eq!(latest["comparison"]["changes"], json!([]));

            let mut invalid = valid.clone();
            let current = &mut invalid["entries"][0]["snapshot"];
            current["latest"]["previous_ms"] = json!(10);
            if key_state == "ok" {
                current["latest"]["comparable"] = json!(true);
            } else {
                current["latest"]["coverage_lost"] = json!(true);
                current["complete"] = old["entries"][0]["snapshot"]["complete"].clone();
            }
            assert!(!accepted(&invalid), "{key_state}: retained key baseline");

            for (path, bad) in [
                ("/latest/comparison/policy_status", json!("compared")),
                (
                    "/latest/comparison/changes",
                    json!([change("home_mode", "0700", Some("0755"), 10)]),
                ),
                ("/latest/option_changes", json!([])),
            ] {
                let mut invalid = valid.clone();
                *invalid["entries"][0]["snapshot"].pointer_mut(path).unwrap() = bad;
                assert!(!accepted(&invalid), "{key_state}: {path}");
            }

            if key_state == "ok" {
                let mut invalid = valid;
                invalid["entries"][0]["snapshot"]
                    .as_object_mut()
                    .unwrap()
                    .remove("option_base");
                assert!(!accepted(&invalid));
            }
        }

        // A newly unavailable policy cannot have a retained baseline from
        // the replaced UID, even if the historical fields are well-formed.
        previous["uid"] = json!(2000);
        previous["policy"] = Value::Null;
        record(&mut snapshot, &previous, 20);
        let mut forged = encode_file(snapshot);
        let current = &mut forged["entries"][0]["snapshot"];
        current["baselines"]["global"] =
            old["entries"][0]["snapshot"]["baselines"]["global"].clone();
        current["latest"]["comparison"]["policy_lost"] = json!(true);
        assert!(!accepted(&forged));
    }

    #[test]
    fn watched_conflict_lock_and_retries_do_not_replace_container() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let a = fingerprint_of_blob(b"watch-a");
        let b = fingerprint_of_blob(b"watch-b");
        let mut cache = Cache::default();
        cache.refresh(dir);
        let revision = cache.revision.clone();
        cache.update_watched(dir, &revision, &a, true, 10).unwrap();

        let mut stale = Cache::default();
        stale.refresh(dir);
        let old_revision = stale.revision.clone();
        let revision = cache.revision.clone();
        let update = cache.update_watched(dir, &revision, &b, true, 20).unwrap();
        let sealed = std::fs::read(dir.join("access-audits.vault")).unwrap();
        assert!(stale
            .update_watched(dir, &old_revision, &a, false, 30)
            .is_err());
        assert_eq!(stale.disk.status(), "conflict");
        assert!(stale.watched.is_empty());

        vault::test_lock(dir, true);
        assert!(cache
            .update_watched(dir, &update.revision, &b, false, 30)
            .is_err());
        assert_eq!(cache.disk.status(), "unavailable");
        assert!(cache.watched.is_empty());
        assert_eq!(
            std::fs::read(dir.join("access-audits.vault")).unwrap(),
            sealed
        );
        vault::test_lock(dir, false);
        cache.end_session();
        cache.refresh(dir);
        assert_eq!(cache.watched.len(), 2);
    }

    fn report(value: &mut Value) -> &mut Value {
        &mut value["entries"][0]["snapshot"]["latest"]["report"]
    }

    #[test]
    fn policy_gap_cache_roundtrip_and_matrix_projection() {
        let (target, mut file) = encoded_fixture();
        let legacy = decode(&serde_json::to_vec(&file).unwrap()).unwrap();
        let matrix = serde_json::to_value(MatrixSnapshot::from(
            legacy[&target].latest.as_ref().unwrap(),
        ))
        .unwrap();
        assert!(matrix["report"].get("policy_gap").is_none());

        let wire = crate::audit::tests::gap_wire();
        let result = report(&mut file);
        result["policy"] = Value::Null;
        result["policy_gap"] = wire["policy_gap"].clone();
        let snapshots = decode(&serde_json::to_vec(&file).unwrap()).unwrap();
        let bytes = encode(&snapshots).unwrap();
        let snapshots = decode(&bytes).unwrap();
        let matrix = serde_json::to_value(MatrixSnapshot::from(
            snapshots[&target].latest.as_ref().unwrap(),
        ))
        .unwrap();
        assert_eq!(matrix["report"]["policy_gap"], wire["policy_gap"]);
        assert!(matrix["report"]["policy"].is_null());

        for (path, value) in [
            ("/policy_gap", Value::Null),
            ("/policy_gap/test", json!("ok")),
            ("/policy_gap/global", json!("ok")),
            ("/policy_gap/file/root", json!({"yes":null})),
            (
                "/policy_gap/file",
                json!({"status":"invalid","raw":"SECRET"}),
            ),
        ] {
            let mut copy = file.clone();
            *report(&mut copy).pointer_mut(path).unwrap() = value;
            assert!(
                decode(&serde_json::to_vec(&copy).unwrap()).is_none(),
                "{path}"
            );
        }
    }

    #[test]
    fn login_rules_cache_roundtrip_and_matrix_projection() {
        let (target, mut file) = encoded_fixture();
        let legacy = decode(&serde_json::to_vec(&file).unwrap()).unwrap();
        let matrix = serde_json::to_value(MatrixSnapshot::from(
            legacy[&target].latest.as_ref().unwrap(),
        ))
        .unwrap();
        assert!(matrix["report"]["policy"]["details"]
            .get("login_rules")
            .is_none());
        let scoped = login_rules_wire(Some(&"a".repeat(64)));
        let mut global = login_rules_wire(None);
        global["groups"] = json!([]);
        let mut empty_global = global.clone();
        for rule in empty_global["policy"]["details"]["login_rules"]
            .as_object_mut()
            .unwrap()
            .values_mut()
        {
            *rule = json!("absent");
        }
        for evidence in [&scoped, &global, &empty_global] {
            *report(&mut file) = evidence.clone();
            let restored = decode(&serde_json::to_vec(&file).unwrap()).unwrap();
            let restored = decode(&encode(&restored).unwrap()).unwrap();
            let latest = restored[&target].latest.as_ref().unwrap();
            assert_eq!(serde_json::to_value(&latest.report).unwrap(), *evidence);
            let matrix = serde_json::to_value(MatrixSnapshot::from(latest)).unwrap();
            assert_eq!(
                matrix["report"]["policy"]["details"]["login_rules"],
                evidence["policy"]["details"]["login_rules"]
            );
            assert!(matrix["report"].get("groups").is_none());
            assert!(!matrix.to_string().contains("wheel"));
        }
        *report(&mut file) = scoped;
        for bad in [
            Value::Null,
            json!(["match", "absent", "no_match", "unknown"]),
            json!({"allow_users":{"match":null},"deny_users":"absent","allow_groups":"no_match","deny_groups":"unknown"}),
            json!({"allow_users":"match","deny_users":"absent","allow_groups":"no_match"}),
            json!({"allow_users":"match","deny_users":"absent","allow_groups":"no_match","deny_groups":"unknown","extra":"secret"}),
        ] {
            let mut invalid = file.clone();
            report(&mut invalid)["policy"]["details"]["login_rules"] = bad;
            assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }
        let mut invalid = file.clone();
        report(&mut invalid)["policy"]["details"]["restrictions"] = Value::Null;
        assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        let mut invalid = file.clone();
        report(&mut invalid)["groups"] = json!([]);
        assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        let mut invalid = file;
        *report(&mut invalid) = global;
        report(&mut invalid)["policy"]["details"]["login_rules"]["allow_users"] = json!("match");
        assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    }

    #[test]
    fn login_rules_comparison_preserves_known_values_across_partial_restart() {
        let mut snapshot = Snapshot::default();
        let mut evidence = login_rules_wire(Some(&"a".repeat(64)));
        assert_eq!(
            record(&mut snapshot, &evidence, 10)["comparison"]["changes"],
            json!([])
        );
        evidence["policy"]["details"]["login_rules"]["allow_users"] = json!("no_match");
        evidence["policy"]["details"]["login_rules"]["deny_users"] = json!("match");
        evidence["policy"]["details"]["login_rules"]["allow_groups"] = json!("absent");
        evidence["policy"]["details"]["login_rules"]["deny_groups"] = json!("no_match");
        let next = record(&mut snapshot, &evidence, 20);
        assert_eq!(
            next["comparison"]["changes"],
            json!([
                change("allow_users", "match", Some("no_match"), 10),
                change("deny_users", "absent", Some("match"), 10),
                change("allow_groups", "no_match", Some("absent"), 10)
            ])
        );
        let matrix =
            serde_json::to_value(MatrixSnapshot::from(snapshot.latest.as_ref().unwrap())).unwrap();
        assert_eq!(matrix["comparison"], next["comparison"]);
        assert!(matrix["report"].get("groups").is_none());
        assert!(!matrix.to_string().contains("wheel"));
        assert!(!matrix["comparison"].to_string().contains("tester"));

        let mut partial = evidence.clone();
        partial["policy"]["details"]["login_rules"]["allow_users"] = json!("unknown");
        let next = record(&mut snapshot, &partial, 30);
        assert_eq!(
            next["comparison"]["changes"],
            json!([change("allow_users", "no_match", None, 20)])
        );
        let mut snapshot = restart(snapshot);
        partial["policy"]["details"]
            .as_object_mut()
            .unwrap()
            .remove("login_rules");
        let next = record(&mut snapshot, &partial, 40);
        assert_eq!(
            next["comparison"]["changes"],
            json!([
                change("allow_users", "no_match", None, 20),
                change("deny_users", "match", None, 30),
                change("allow_groups", "absent", None, 30),
                change("deny_groups", "no_match", None, 30)
            ])
        );
        let mut snapshot = restart(snapshot);
        partial["policy"] = Value::Null;
        let next = record(&mut snapshot, &partial, 50);
        assert_eq!(
            next["comparison"],
            json!({
                "policy_scope":"unavailable","policy_status":"unavailable","policy_lost":true,"changes":[]
            })
        );
        let mut snapshot = restart(snapshot);
        evidence["policy"]["details"]["login_rules"]["allow_users"] = json!("match");
        evidence["policy"]["details"]["login_rules"]["allow_groups"] = json!("match");
        let next = record(&mut snapshot, &evidence, 60);
        assert_eq!(
            next["comparison"]["changes"],
            json!([
                change("allow_users", "no_match", Some("match"), 20),
                change("allow_groups", "absent", Some("match"), 30)
            ])
        );
        restart(snapshot);
    }

    #[test]
    fn login_rules_comparison_is_bound_to_scope_context_and_uid() {
        let mut snapshot = Snapshot::default();
        let mut contextual = login_rules_wire(Some(&"a".repeat(64)));
        record(&mut snapshot, &contextual, 10);
        let mut global = login_rules_wire(None);
        global["policy"]["details"]["login_rules"]["allow_users"] = json!("absent");
        let next = record(&mut snapshot, &global, 20);
        assert_eq!(next["comparison"]["policy_status"], "different_context");
        assert_eq!(next["comparison"]["changes"], json!([]));
        let mut snapshot = restart(snapshot);
        global["policy"]["details"]["login_rules"]["allow_users"] = json!("configured");
        let next = record(&mut snapshot, &global, 30);
        assert_eq!(next["comparison"]["policy_scope"], "global");
        assert_eq!(
            next["comparison"]["changes"],
            json!([change("allow_users", "absent", Some("configured"), 20)])
        );
        contextual["policy"]["details"]["login_rules"]["allow_users"] = json!("no_match");
        let next = record(&mut snapshot, &contextual, 40);
        assert_eq!(next["comparison"]["policy_scope"], "context");
        assert_eq!(
            next["comparison"]["changes"],
            json!([change("allow_users", "match", Some("no_match"), 10)])
        );
        contextual["policy"]["details"]["restrictions"]["context_id"] = json!("b".repeat(64));
        contextual["policy"]["details"]["login_rules"]["allow_users"] = json!("match");
        let next = record(&mut snapshot, &contextual, 50);
        assert_eq!(next["comparison"]["policy_status"], "different_context");
        assert_eq!(next["comparison"]["changes"], json!([]));
        let mut snapshot = restart(snapshot);
        contextual["uid"] = json!(2000);
        contextual["policy"]["details"]["login_rules"]["allow_users"] = json!("absent");
        let next = record(&mut snapshot, &contextual, 60);
        assert_eq!(next["comparison"]["policy_status"], "initial");
        assert_eq!(next["comparison"]["changes"], json!([]));
        global["uid"] = json!(2000);
        let next = record(&mut snapshot, &global, 70);
        assert_eq!(next["comparison"]["policy_status"], "different_context");
        assert_eq!(next["comparison"]["changes"], json!([]));
        restart(snapshot);
    }

    #[test]
    fn wave12_snapshots_seed_latest_known_rules_without_losing_existing_changes() {
        for context in [
            None,
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ] {
            let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
            let mut snapshot = Snapshot::default();
            let mut previous = restricted_wire(context);
            record(&mut snapshot, &previous, 10);
            previous["policy"]["password"] = json!("yes");
            previous["home_mode"] = json!("0700");
            let second = record(&mut snapshot, &previous, 20);
            let mut file: Value = serde_json::from_slice(
                &encode(&HashMap::from([(target.clone(), snapshot)])).unwrap(),
            )
            .unwrap();

            // Wave 12 recorded the rule values only in latest.report. Its policy
            // observations and changes contained exclusively the existing fields.
            file["version"] = json!(1);
            let evidence = login_rules_wire(context);
            let rules = evidence["policy"]["details"]["login_rules"].clone();
            report(&mut file)["policy"]["details"]["login_rules"] = rules;
            let mut forged = file.clone();
            let baseline = if context.is_some() {
                &mut forged["entries"][0]["snapshot"]["baselines"]["context"]["fields"]
            } else {
                &mut forged["entries"][0]["snapshot"]["baselines"]["global"]
            };
            baseline.as_array_mut().unwrap().push(json!({
                "field":"allow_users",
                "value":if context.is_some() { "match" } else { "configured" },
                "checked_ms":20
            }));
            assert!(decode(&serde_json::to_vec(&forged).unwrap()).is_none());
            let restored = decode(&serde_json::to_vec(&file).unwrap())
                .unwrap()
                .remove(&target)
                .unwrap();
            assert_eq!(
                serde_json::to_value(restored.latest.as_ref().unwrap()).unwrap()["comparison"],
                second["comparison"]
            );
            let mut restored = restart(restored);
            let mut current = report(&mut file).clone();
            current["policy"]["details"]["login_rules"]["allow_users"] = json!("absent");
            current["policy"]["password"] = json!("no");
            let next = record(&mut restored, &current, 30);
            assert_eq!(
                next["comparison"]["changes"],
                json!([
                    change("password", "yes", Some("no"), 20),
                    change(
                        "allow_users",
                        if context.is_some() {
                            "match"
                        } else {
                            "configured"
                        },
                        Some("absent"),
                        20
                    )
                ])
            );
            restart(restored);
        }
    }

    #[test]
    fn wave12_rules_only_report_preserves_historical_policy_loss_and_context() {
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let context_a = "a".repeat(64);
        let context_b = "b".repeat(64);
        for (original_context, latest_context) in [
            (Some(context_a.as_str()), Some(context_a.as_str())),
            (Some(context_a.as_str()), Some(context_b.as_str())),
            (None, None),
        ] {
            let mut snapshot = Snapshot::default();
            let known = restricted_wire(original_context);
            record(&mut snapshot, &known, 10);

            // The old comparison treated a report whose only policy evidence
            // was login_rules as unavailable, even with a valid context id.
            let evidence = login_rules_wire(latest_context);
            let mut old_report = evidence.clone();
            for (field, value) in old_report["policy"].as_object_mut().unwrap() {
                if field != "details" {
                    *value = Value::Null;
                }
            }
            let details = old_report["policy"]["details"].as_object_mut().unwrap();
            details.remove("login_rules");
            for (field, value) in details {
                if field == "restrictions" {
                    for (field, value) in value.as_object_mut().unwrap() {
                        if field != "context_id" {
                            *value = Value::Null;
                        }
                    }
                } else if field != "source" {
                    *value = Value::Null;
                }
            }
            old_report["home_mode"] = json!("0700");
            let lost = record(&mut snapshot, &old_report, 20);
            assert_eq!(lost["comparison"]["policy_lost"], true);
            assert_eq!(lost["comparison"]["policy_scope"], "unavailable");
            let mut file: Value = serde_json::from_slice(
                &encode(&HashMap::from([(target.clone(), snapshot)])).unwrap(),
            )
            .unwrap();
            let previous_baselines = file["entries"][0]["snapshot"]["baselines"].clone();
            file["version"] = json!(1);
            report(&mut file)["policy"]["details"]["login_rules"] =
                evidence["policy"]["details"]["login_rules"].clone();

            let restored = decode(&serde_json::to_vec(&file).unwrap()).unwrap();
            let rewritten = encode(&restored).unwrap();
            let mut rewritten_json: Value = serde_json::from_slice(&rewritten).unwrap();
            let mut baseline = rewritten_json["entries"][0]["snapshot"]["baselines"].clone();
            assert_eq!(
                baseline
                    .as_object_mut()
                    .unwrap()
                    .remove("legacy_rules_only"),
                Some(json!(true))
            );
            assert_eq!(baseline, previous_baselines);
            assert_eq!(
                rewritten_json["entries"][0]["snapshot"]["latest"]["comparison"],
                lost["comparison"]
            );
            let mut restored = decode(&rewritten).unwrap().remove(&target).unwrap();
            let mut returned = login_rules_wire(original_context);
            returned["policy"]["password"] = json!("yes");
            let (before, after) = if original_context.is_some() {
                ("match", "no_match")
            } else {
                ("configured", "absent")
            };
            returned["policy"]["details"]["login_rules"]["allow_users"] = json!(after);
            let next = record(&mut restored, &returned, 30);
            assert_eq!(next["comparison"]["policy_status"], "compared");
            assert!(next["comparison"]["changes"]
                .as_array()
                .unwrap()
                .contains(&change("password", "no", Some("yes"), 10)));
            assert_eq!(
                next["comparison"]["changes"]
                    .as_array()
                    .unwrap()
                    .contains(&change("allow_users", before, Some(after), 20)),
                original_context == latest_context
            );
            restart(restored);

            if original_context != latest_context {
                let mut same_as_latest = decode(&rewritten).unwrap().remove(&target).unwrap();
                let mut in_latest_context = login_rules_wire(latest_context);
                in_latest_context["policy"]["details"]["login_rules"]["allow_users"] = json!(after);
                let next = record(&mut same_as_latest, &in_latest_context, 30);
                assert_eq!(
                    next["comparison"]["changes"],
                    json!([
                        change("home_mode", "0700", Some("0755"), 20),
                        change("allow_users", before, Some(after), 20)
                    ])
                );
                restart(same_as_latest);
            }

            if original_context == latest_context {
                let mut unavailable = known.clone();
                unavailable["policy"] = Value::Null;
                let other_scope = if original_context.is_some() {
                    login_rules_wire(None)
                } else {
                    login_rules_wire(Some(&context_a))
                };
                for intermediate in [unavailable, other_scope] {
                    let mut delayed = decode(&rewritten).unwrap().remove(&target).unwrap();
                    let intermediate_result = record(&mut delayed, &intermediate, 30);
                    assert!(!intermediate_result["comparison"]["changes"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|change| change["field"] == "allow_users"));
                    let mut delayed = restart(delayed);
                    let next = record(&mut delayed, &returned, 40);
                    assert!(next["comparison"]["changes"]
                        .as_array()
                        .unwrap()
                        .contains(&change("allow_users", before, Some(after), 20)));
                    restart(delayed);
                }
            }

            let mut changed_uid = decode(&rewritten).unwrap().remove(&target).unwrap();
            returned["uid"] = json!(2000);
            let fresh = record(&mut changed_uid, &returned, 30);
            assert_eq!(fresh["comparison"]["changes"], json!([]));
            restart(changed_uid);

            // The persisted exception cannot exempt a snapshot with ordinary
            // policy evidence or with already-recorded rule observations.
            let mut forged = rewritten_json.clone();
            let fields = if original_context.is_some() {
                &mut forged["entries"][0]["snapshot"]["baselines"]["context"]["fields"]
            } else {
                &mut forged["entries"][0]["snapshot"]["baselines"]["global"]
            };
            fields
                .as_array_mut()
                .unwrap()
                .push(json!({"field":"allow_users","value":before,"checked_ms":20}));
            assert!(decode(&serde_json::to_vec(&forged).unwrap()).is_none());
            report(&mut rewritten_json)["policy"]["password"] = json!("yes");
            assert!(decode(&serde_json::to_vec(&rewritten_json).unwrap()).is_none());
        }
    }

    #[test]
    fn old_snapshots_without_rule_evidence_establish_baselines_on_first_observation() {
        let mut snapshot = Snapshot::default();
        let context = "a".repeat(64);
        record(&mut snapshot, &restricted_wire(Some(&context)), 10);
        let mut snapshot = restart(snapshot);
        let mut evidence = login_rules_wire(Some(&context));
        assert_eq!(
            record(&mut snapshot, &evidence, 20)["comparison"]["changes"],
            json!([])
        );
        evidence["policy"]["details"]["login_rules"]["deny_users"] = json!("match");
        assert_eq!(
            record(&mut snapshot, &evidence, 30)["comparison"]["changes"],
            json!([change("deny_users", "absent", Some("match"), 20)])
        );
        restart(snapshot);
    }

    #[test]
    fn persisted_login_rule_comparisons_reject_wrong_scope_and_forged_evidence() {
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let mut snapshot = Snapshot::default();
        record(&mut snapshot, &login_rules_wire(None), 10);
        let mut evidence = login_rules_wire(Some(&"a".repeat(64)));
        record(&mut snapshot, &evidence, 20);
        evidence["policy"]["details"]["login_rules"]["allow_users"] = json!("no_match");
        record(&mut snapshot, &evidence, 30);
        let valid: Value =
            serde_json::from_slice(&encode(&HashMap::from([(target.clone(), snapshot)])).unwrap())
                .unwrap();
        assert!(decode(&serde_json::to_vec(&valid).unwrap()).is_some());

        for (field, bad) in [
            ("before", json!("configured")),
            ("before", json!("unknown")),
            ("before", json!("secret-user")),
            ("after", json!("match")),
            ("after", json!("unknown")),
            ("after", json!({"no_match":null})),
            ("field", json!({"allow_users":null})),
            ("previous_ms", json!(8_640_000_000_000_001u64)),
        ] {
            let mut invalid = valid.clone();
            invalid["entries"][0]["snapshot"]["latest"]["comparison"]["changes"][0][field] = bad;
            assert!(
                decode(&serde_json::to_vec(&invalid).unwrap()).is_none(),
                "{field}"
            );
        }
        // The global baseline is inactive at this point, but must still be validated.
        for (path, bad) in [
            ("/baselines/global", json!("match")),
            ("/baselines/context/fields", json!("configured")),
        ] {
            for bad in [
                bad,
                json!("unknown"),
                json!("secret-group"),
                json!({"absent":null}),
            ] {
                let mut invalid = valid.clone();
                let fields = invalid["entries"][0]["snapshot"]
                    .pointer_mut(path)
                    .unwrap()
                    .as_array_mut()
                    .unwrap();
                let rule = fields
                    .iter_mut()
                    .find(|f| f["field"] == "allow_users")
                    .unwrap();
                rule["value"] = bad;
                assert!(
                    decode(&serde_json::to_vec(&invalid).unwrap()).is_none(),
                    "{path}"
                );
            }
        }
        let mut invalid = valid;
        let changes = invalid["entries"][0]["snapshot"]["latest"]["comparison"]["changes"]
            .as_array_mut()
            .unwrap();
        changes.push(changes[0].clone());
        assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    }

    #[test]
    fn all_38_policy_and_permission_changes_roundtrip() {
        let mut snapshot = Snapshot::default();
        let mut evidence = login_rules_wire(Some(&"a".repeat(64)));
        evidence["policy"]["keyboard"] = json!("yes");
        evidence["policy"]["ca"] = json!(false);
        evidence["policy"]["details"]["strict_modes"] = json!("yes");
        evidence["policy"]["details"]["hostbased"] = json!("no");
        evidence["policy"]["details"]["gssapi"] = json!("yes");
        evidence["policy"]["details"]["restrictions"]["user_rc"] = json!("yes");
        evidence["policy"]["details"]["login_rules"]["deny_groups"] = json!("match");
        record(&mut snapshot, &evidence, 10);
        let mut snapshot = restart(snapshot);
        for field in [
            "home_mode",
            "dir_mode",
            "file_mode",
            "home_owner_ok",
            "dir_owner_ok",
            "file_owner_ok",
        ] {
            evidence[field] = Value::Null;
        }
        evidence["keys_state"] = json!("unavailable");
        evidence["keys"] = json!([]);
        for field in [
            "keyboard",
            "root",
            "pubkey",
            "methods",
            "authorized_file",
            "keys_command",
            "ca",
        ] {
            evidence["policy"][field] = Value::Null;
        }
        // Keep one known policy observation so the scope remains comparable.
        evidence["policy"]["password"] = json!("yes");
        for field in [
            "use_pam",
            "empty_passwords",
            "strict_modes",
            "hostbased",
            "gssapi",
            "principals_file",
            "principals_command",
            "revoked_keys",
            "standard_keys",
            "chains",
        ] {
            evidence["policy"]["details"][field] = Value::Null;
        }
        evidence["policy"]["details"]
            .as_object_mut()
            .unwrap()
            .remove("login_rules");
        for (field, value) in evidence["policy"]["details"]["restrictions"]
            .as_object_mut()
            .unwrap()
        {
            if field != "context_id" {
                *value = Value::Null;
            }
        }
        let next = record(&mut snapshot, &evidence, 20);
        assert_eq!(next["comparison"]["policy_status"], "compared");
        let changes = next["comparison"]["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 38);
        assert_eq!(changes[37], change("deny_groups", "match", None, 10));
        restart(snapshot);
    }

    #[test]
    fn sudo_policy_cache_rejects_malformed_and_impossible_results() {
        let (target, mut file) = encoded_fixture();
        *report(&mut file) = crate::audit::tests::gap_wire();
        report(&mut file)["sudo_policy"] = json!("password_required");
        let restored = decode(&serde_json::to_vec(&file).unwrap()).unwrap();
        let restored = decode(&encode(&restored).unwrap()).unwrap();
        let matrix = MatrixSnapshot::from(restored[&target].latest.as_ref().unwrap());
        assert_eq!(
            serde_json::to_value(matrix).unwrap()["report"]["sudo_policy"],
            "password_required"
        );
        for bad in [
            Value::Null,
            json!({"password_required":null}),
            json!("ok"),
            json!("uid_zero"),
            json!("skipped"),
            json!("invalid_context"),
            json!("unexpected"),
        ] {
            report(&mut file)["sudo_policy"] = bad;
            assert!(decode(&serde_json::to_vec(&file).unwrap()).is_none());
        }
    }

    #[test]
    fn root_policy_cache_rejects_malformed_and_projects_current_snapshot() {
        let (target, mut file) = encoded_fixture();
        let known = json!({"source":"sshd_t", "permit_root_login":"prohibit-password"});
        report(&mut file)["root_policy"] = known.clone();
        let restored = decode(&serde_json::to_vec(&file).unwrap()).unwrap();
        let matrix = MatrixSnapshot::from(restored[&target].latest.as_ref().unwrap());
        assert_eq!(
            serde_json::to_value(matrix).unwrap()["report"]["root_policy"],
            known
        );
        for bad in [
            Value::Null,
            json!(["sshd_t", "yes"]),
            json!({"source":"sshd_t", "permit_root_login":{"yes":null}}),
            json!({"source":"unavailable", "permit_root_login":"yes"}),
            json!({"source":"sshd_t", "permit_root_login":"yes", "extra":"secret"}),
        ] {
            report(&mut file)["root_policy"] = bad;
            assert!(decode(&serde_json::to_vec(&file).unwrap()).is_none());
        }
        report(&mut file)["root_policy"] = known;
        report(&mut file)["uid"] = json!(0);
        report(&mut file)["policy"] = Value::Null;
        assert!(decode(&serde_json::to_vec(&file).unwrap()).is_none());
    }

    #[test]
    fn login_evidence_v1_roundtrip_and_matrix_summary() {
        let (target, mut file) = encoded_fixture();
        let snapshots = decode(&serde_json::to_vec(&file).unwrap()).unwrap();
        let legacy = snapshots[&target].latest.as_ref().unwrap();
        let matrix = serde_json::to_value(MatrixSnapshot::from(legacy)).unwrap();
        assert_eq!(
            matrix["login_summary"],
            json!({
                "who":{"count":1,"quality":"legacy"},
                "last":{"count":null,"quality":"unavailable"}
            })
        );

        let evidence = logins::tests::extended_wire();
        *report(&mut file) = evidence.clone();
        let snapshots = decode(&serde_json::to_vec(&file).unwrap()).unwrap();
        let snapshots = decode(&encode(&snapshots).unwrap()).unwrap();
        let latest = snapshots[&target].latest.as_ref().unwrap();
        assert_eq!(serde_json::to_value(&latest.report).unwrap(), evidence);
        let matrix = serde_json::to_value(MatrixSnapshot::from(latest)).unwrap();
        assert_eq!(
            matrix["login_summary"],
            json!({
                "who":{"count":1,"quality":"read"},
                "last":{"count":1,"quality":"read"}
            })
        );
        for field in ["sessions", "recent", "groups", "login_quality"] {
            assert!(matrix["report"].get(field).is_none());
        }
        let matrix_text = matrix.to_string();
        for secret in ["pts/42", "192.0.2.7", "2024-02-29", "utc_offset"] {
            assert!(!matrix_text.contains(secret));
        }
        let mut invalid = file.clone();
        report(&mut invalid)["recent"][0]["history"]["end_utc_offset"] = json!("+02:00");
        assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        let mut invalid = file.clone();
        report(&mut invalid)["login_quality"] = json!(["read", "read"]);
        assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        let mut invalid = file;
        report(&mut invalid)["login_quality"]["last"] = json!("unavailable");
        assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    }

    #[test]
    fn legacy_v1_snapshot_preserves_baseline_and_roundtrips_extended_evidence() {
        let (target, mut legacy_file) = encoded_fixture();
        let legacy = &mut legacy_file["entries"][0]["snapshot"]["latest"]["report"];
        for field in ["home_mode", "home_owner_ok"] {
            legacy.as_object_mut().unwrap().remove(field);
        }
        legacy["policy"].as_object_mut().unwrap().remove("details");

        let mut snapshots = decode(&serde_json::to_vec(&legacy_file).unwrap()).unwrap();
        let snapshot = snapshots.get_mut(&target).unwrap();
        let legacy = snapshot.latest.as_ref().unwrap();
        let summary = serde_json::to_value(MatrixSnapshot::from(legacy)).unwrap();
        for field in ["home_mode", "home_owner_ok"] {
            assert!(summary["report"].get(field).unwrap().is_null());
        }
        assert!(summary["report"]["policy"]
            .get("details")
            .unwrap()
            .is_null());
        assert!(legacy.stored);

        let mut evidence = wire();
        evidence["policy"]["details"]["source"] = json!("sshd_global");
        evidence["keys"][0]["fingerprint"] = json!(fingerprint_of_blob(b"key-b"));
        let result = snapshot.record(serde_json::from_value(evidence.clone()).unwrap(), 20);
        assert_eq!(result.previous_ms, Some(10));
        assert!(result.comparable && !result.coverage_lost);
        assert_eq!(result.removed, [fingerprint_of_blob(b"key-a")]);
        assert_eq!(result.added, [fingerprint_of_blob(b"key-b")]);

        let bytes = encode(&snapshots).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["version"],
            2
        );
        let restored = decode(&bytes).unwrap();
        let latest = restored[&target].latest.as_ref().unwrap();
        assert!(latest.stored && latest.comparable);
        assert_eq!(serde_json::to_value(&latest.report).unwrap(), evidence);
        let summary = serde_json::to_value(MatrixSnapshot::from(latest)).unwrap();
        assert_eq!(summary["report"]["policy"], evidence["policy"]);
        assert_eq!(summary["report"]["home_mode"], evidence["home_mode"]);
        assert_eq!(
            summary["report"]["home_owner_ok"],
            evidence["home_owner_ok"]
        );
    }

    #[test]
    fn stored_v1_snapshot_rejects_malformed_new_evidence() {
        let (_, valid) = encoded_fixture();
        let mut v = valid.clone();
        report(&mut v)["policy"]["details"]["source"] = json!({"sshd_t":null});
        assert!(decode(&serde_json::to_vec(&v).unwrap()).is_none());
        let mut v = valid.clone();
        report(&mut v)["policy"]["details"]["chains"] = json!([[{"publickey":null}]]);
        assert!(decode(&serde_json::to_vec(&v).unwrap()).is_none());
        let mut v = valid.clone();
        report(&mut v)["policy"]["details"]["standard_keys"] = json!(false);
        assert!(decode(&serde_json::to_vec(&v).unwrap()).is_none());
        let mut v = valid;
        report(&mut v)["home_owner_ok"] = json!(false);
        assert!(decode(&serde_json::to_vec(&v).unwrap()).is_none());
    }

    #[test]
    fn stored_v1_uid_zero_rejects_extended_policy_but_accepts_legacy_or_unknown_policy() {
        let (_, mut v) = encoded_fixture();
        report(&mut v)["uid"] = json!(0);
        for source in ["sshd_t", "sshd_g", "sshd_global"] {
            report(&mut v)["policy"]["details"]["source"] = json!(source);
            assert!(decode(&serde_json::to_vec(&v).unwrap()).is_none());
        }
        report(&mut v)["policy"]["details"] = Value::Null;
        assert!(decode(&serde_json::to_vec(&v).unwrap()).is_some());
        report(&mut v)["policy"]
            .as_object_mut()
            .unwrap()
            .remove("details");
        assert!(decode(&serde_json::to_vec(&v).unwrap()).is_some());
        report(&mut v)["policy"] = Value::Null;
        assert!(decode(&serde_json::to_vec(&v).unwrap()).is_some());
    }

    fn record(snapshot: &mut Snapshot, report: &Value, now: u64) -> Value {
        let result = snapshot.record(serde_json::from_value(report.clone()).unwrap(), now);
        serde_json::to_value(result).unwrap()
    }

    fn restart(snapshot: Snapshot) -> Snapshot {
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let mut restored =
            decode(&encode(&HashMap::from([(target.clone(), snapshot)])).unwrap()).unwrap();
        restored.remove(&target).unwrap()
    }

    fn change(field: &str, before: &str, after: Option<&str>, previous_ms: u64) -> Value {
        json!({"field":field,"before":before,"after":after,"previous_ms":previous_ms})
    }

    #[test]
    fn options_compare_multisets_and_preserve_complete_base_across_partial_restart() {
        let mut snapshot = Snapshot::default();
        let mut report = wire();
        let fp = report["keys"][0]["fingerprint"].clone();
        report["keys"][0]["restricted"] = json!(true);
        report["keys"][0]["options"] = json!(["restrict", "pty", "pty"]);
        let mut direct = wire()["keys"][0].clone();
        direct["line"] = json!(2);
        report["keys"].as_array_mut().unwrap().push(direct.clone());
        assert_eq!(
            record(&mut snapshot, &report, 10)["option_changes"],
            Value::Null
        );
        report["keys"].as_array_mut().unwrap().reverse();
        report["keys"][0]["line"] = json!(3);
        assert_eq!(
            record(&mut snapshot, &report, 20)["option_changes"],
            json!([])
        );
        let mut partial = report.clone();
        partial["keys_state"] = json!("partial");
        partial["keys"] = json!([]);
        assert_eq!(
            record(&mut snapshot, &partial, 30)["option_changes"],
            Value::Null
        );
        snapshot = restart(snapshot);
        report["keys"][1]["options"] = json!(["pty", "restrict", "pty"]);
        let next = record(&mut snapshot, &report, 40);
        assert_eq!(
            next["option_changes"],
            json!([{
                "fingerprint":fp,
                "before":[[], ["restrict", "pty", "pty"]],
                "after":[[], ["pty", "restrict", "pty"]]
            }])
        );
        assert_eq!(next["added"], json!([]));
        assert_eq!(next["removed"], json!([]));
        snapshot = restart(snapshot);
        let latest = snapshot.latest.as_ref().unwrap();
        assert_eq!(
            serde_json::to_value(MatrixSnapshot::from(latest)).unwrap()["option_changes"],
            next["option_changes"]
        );
        report["keys"].as_array_mut().unwrap().remove(0);
        let next = record(&mut snapshot, &report, 50);
        assert_eq!(
            next["option_changes"][0]["after"],
            json!([["pty", "restrict", "pty"]])
        );
        report["keys"][0]["options"] = Value::Null;
        assert_eq!(
            record(&mut snapshot, &report, 60)["option_changes"],
            Value::Null
        );
        snapshot = restart(snapshot);
        report["keys"][0]["options"] = json!(["restrict"]);
        assert_eq!(
            record(&mut snapshot, &report, 70)["option_changes"],
            Value::Null
        );
        report["uid"] = json!(2000);
        assert_eq!(
            record(&mut snapshot, &report, 80)["option_changes"],
            Value::Null
        );
        assert_eq!(
            record(&mut snapshot, &report, 90)["option_changes"],
            json!([])
        );
    }

    #[test]
    fn malformed_persisted_options_rejected() {
        let mut snapshot = Snapshot::default();
        let mut report = wire();
        record(&mut snapshot, &report, 10);
        report["keys"][0]["restricted"] = json!(true);
        report["keys"][0]["options"] = json!(["command"]);
        record(&mut snapshot, &report, 20);
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let valid: Value =
            serde_json::from_slice(&encode(&HashMap::from([(target, snapshot)])).unwrap()).unwrap();
        for (path, value) in [
            ("/latest/report/keys/0/options", json!(["COMMAND"])),
            ("/latest/report/keys/0/options", json!([])),
            ("/latest/report/keys/0/options", json!(vec!["command"; 33])),
            ("/latest/report/keys/0/options", json!(["command=secret"])),
            ("/option_base/0/lists", json!([["from"]])),
            ("/option_base/0", json!(["value", [["command"]]])),
            ("/latest/option_changes/0/before", json!([["command"]])),
            ("/latest/option_changes/0/before", json!([["from=secret"]])),
            ("/latest/option_changes/0/after", json!([["from"]])),
            (
                "/latest/option_changes/0",
                json!(["value", [[]], [["command"]]]),
            ),
        ] {
            let mut invalid = valid.clone();
            *invalid["entries"][0]["snapshot"].pointer_mut(path).unwrap() = value;
            assert!(
                decode(&serde_json::to_vec(&invalid).unwrap()).is_none(),
                "{path}"
            );
        }
    }

    #[test]
    fn legacy_restricted_rows_without_options_keep_fingerprint_comparison_only() {
        let (target, mut legacy) = encoded_fixture();
        report(&mut legacy)["keys"][0]["restricted"] = json!(true);
        let mut snapshot = decode(&serde_json::to_vec(&legacy).unwrap())
            .unwrap()
            .remove(&target)
            .unwrap();
        let latest = snapshot.latest.as_ref().unwrap();
        let matrix = serde_json::to_value(MatrixSnapshot::from(latest)).unwrap();
        assert_eq!(matrix["report"]["keys"][0]["options"], Value::Null);
        let mut known = wire();
        known["keys"][0]["restricted"] = json!(true);
        known["keys"][0]["options"] = json!(["restrict"]);
        let next = record(&mut snapshot, &known, 20);
        assert!(next["comparable"].as_bool().unwrap());
        assert_eq!(next["option_changes"], Value::Null);
        assert_eq!(next["added"], json!([]));
        assert_eq!(next["removed"], json!([]));
        snapshot = restart(snapshot);
        known["keys"][0]["options"] = json!(["from"]);
        let changed = record(&mut snapshot, &known, 30);
        assert_eq!(
            changed["option_changes"][0]["before"],
            json!([["restrict"]])
        );
    }

    #[test]
    fn previous_row_lower_bound_includes_unchanged_and_removed_but_excludes_added() {
        let mut snapshot = Snapshot::default();
        let mut before = wire();
        let mut common = before["keys"][0].clone();
        common["line"] = json!(2);
        common["fingerprint"] = json!(fingerprint_of_blob(b"common"));
        let mut removed = common.clone();
        removed["line"] = json!(3);
        removed["fingerprint"] = json!(fingerprint_of_blob(b"removed"));
        before["keys"]
            .as_array_mut()
            .unwrap()
            .extend([common.clone(), removed]);
        let mut after = wire();
        after["keys"][0]["restricted"] = json!(true);
        after["keys"][0]["options"] = json!(["command"]);
        let mut added = common.clone();
        added["line"] = json!(3);
        added["fingerprint"] = json!(fingerprint_of_blob(b"added"));
        after["keys"]
            .as_array_mut()
            .unwrap()
            .extend([common, added]);
        record(&mut snapshot, &before, 10);
        record(&mut snapshot, &after, 20);
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let mut valid: Value =
            serde_json::from_slice(&encode(&HashMap::from([(target, snapshot)])).unwrap()).unwrap();
        let previous = "/entries/0/snapshot/latest/option_changes/0/before";
        for count in [126, 127, 128] {
            *valid.pointer_mut(previous).unwrap() = json!(vec![Vec::<String>::new(); count]);
            assert_eq!(
                decode(&serde_json::to_vec(&valid).unwrap()).is_some(),
                count == 126
            );
        }
    }

    #[test]
    fn large_option_snapshots_roundtrip_within_storage_limit() {
        let mut snapshot = Snapshot::default();
        let mut before = wire();
        let row = before["keys"][0].clone();
        before["keys"] = json!((1..=128)
            .map(|line| {
                let mut item = row.clone();
                item["line"] = json!(line);
                item["restricted"] = json!(true);
                item["options"] = json!(vec!["from"; 32]);
                item
            })
            .collect::<Vec<_>>());
        let mut after = before.clone();
        for row in after["keys"].as_array_mut().unwrap() {
            row["options"] = json!(vec!["pty"; 32]);
        }
        assert!(serde_json::to_vec(&before).unwrap().len() <= 64 * 1024);
        record(&mut snapshot, &before, 10);
        let next = record(&mut snapshot, &after, 20);
        assert_eq!(
            next["option_changes"][0]["before"]
                .as_array()
                .unwrap()
                .len(),
            128
        );
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let bytes = encode(&HashMap::from([(target, snapshot)])).unwrap();
        assert!(decode(&bytes).is_some());
        // Oversized plaintext is rejected before deserializing.
        let mut oversized = bytes;
        oversized.resize(MAX_BYTES + 1, b' ');
        assert!(decode(&oversized).is_none());
    }

    #[test]
    fn comparison_keeps_last_known_fields_across_scope_switches_and_restarts() {
        let mut snapshot = Snapshot::default();
        let context = "a".repeat(64);
        let mut contextual = restricted_wire(Some(&context));
        let first = record(&mut snapshot, &contextual, 10);
        assert_eq!(
            first["comparison"],
            json!({
                "policy_scope":"context","policy_status":"initial","policy_lost":false,"changes":[]
            })
        );
        contextual["policy"]["details"]["chains"] = json!([
            ["publickey", "keyboard-interactive:pam"],
            ["publickey", "publickey"],
            ["publickey", "publickey"]
        ]);
        let same = record(&mut snapshot, &contextual, 20);
        assert_eq!(same["comparison"]["policy_status"], "compared");
        assert_eq!(same["comparison"]["changes"], json!([]));

        let mut unknown = contextual.clone();
        unknown["home_owner_ok"] = Value::Null;
        unknown["home_mode"] = Value::Null;
        unknown["policy"]["password"] = Value::Null;
        unknown["policy"]["details"]["restrictions"]["tcp_forwarding"] = Value::Null;
        let loss = record(&mut snapshot, &unknown, 30);
        assert_eq!(
            loss["comparison"]["changes"],
            json!([
                change("home_mode", "0755", None, 20),
                change("home_owner_ok", "true", None, 20),
                change("password", "no", None, 20),
                change("tcp_forwarding", "local", None, 20)
            ])
        );
        let mut global = restricted_wire(None);
        global["policy"]["password"] = json!("yes");
        let different = record(&mut snapshot, &global, 40);
        assert_eq!(different["comparison"]["policy_scope"], "global");
        assert_eq!(
            different["comparison"]["policy_status"],
            "different_context"
        );
        assert_eq!(different["comparison"]["changes"], json!([]));

        let mut unavailable = global.clone();
        unavailable["policy"] = Value::Null;
        let missed = record(&mut snapshot, &unavailable, 50);
        assert_eq!(
            missed["comparison"],
            json!({
                "policy_scope":"unavailable","policy_status":"unavailable","policy_lost":true,"changes":[]
            })
        );
        let mut snapshot = restart(snapshot);
        assert_eq!(
            serde_json::to_value(snapshot.latest.as_ref().unwrap()).unwrap()["comparison"],
            missed["comparison"]
        );
        contextual["policy"]["password"] = json!("yes");
        contextual["policy"]["details"]["restrictions"]["tcp_forwarding"] = json!("remote");
        contextual["policy"]["details"]["chains"] = json!([["publickey", "password"]]);
        contextual["home_mode"] = json!("0700");
        let returned = record(&mut snapshot, &contextual, 60);
        assert_eq!(returned["comparison"]["policy_status"], "compared");
        assert_eq!(
            returned["comparison"]["changes"],
            json!([
                change("home_mode", "0755", Some("0700"), 50),
                change("password", "no", Some("yes"), 20),
                change(
                    "methods",
                    "publickey,keyboard-interactive:pam publickey,publickey",
                    Some("publickey,password"),
                    30
                ),
                change("tcp_forwarding", "local", Some("remote"), 20)
            ])
        );
        global["policy"]["password"] = json!("no");
        global["home_mode"] = json!("0700");
        let returned = record(&mut snapshot, &global, 70);
        assert_eq!(returned["comparison"]["policy_status"], "compared");
        assert_eq!(
            returned["comparison"]["changes"],
            json!([change("password", "yes", Some("no"), 40)])
        );
        contextual["policy"]["details"]["restrictions"]["context_id"] = json!("b".repeat(64));
        let different = record(&mut snapshot, &contextual, 80);
        assert_eq!(
            different["comparison"]["policy_status"],
            "different_context"
        );
        assert_eq!(different["comparison"]["changes"], json!([]));
        contextual["policy"]["details"]["restrictions"]["context_id"] = json!(context);
        let evicted = record(&mut snapshot, &contextual, 90);
        assert_eq!(evicted["comparison"]["policy_status"], "different_context");
        assert_eq!(evicted["comparison"]["changes"], json!([]));
        restart(snapshot);
    }

    #[test]
    fn legacy_snapshots_seed_global_and_permissions_but_not_ambiguous_context() {
        let (target, mut legacy) = encoded_fixture();
        report(&mut legacy)["policy"]["details"]["source"] = json!("sshd_global");
        let mut snapshot = decode(&serde_json::to_vec(&legacy).unwrap())
            .unwrap()
            .remove(&target)
            .unwrap();
        let mut global = restricted_wire(None);
        global["policy"]["password"] = json!("yes");
        global["dir_mode"] = json!("0750");
        let next = record(&mut snapshot, &global, 20);
        assert_eq!(next["comparison"]["policy_status"], "compared");
        assert_eq!(
            next["comparison"]["changes"],
            json!([
                change("dir_mode", "0700", Some("0750"), 10),
                change("password", "no", Some("yes"), 10),
                change("keys_command", "false", Some("true"), 10)
            ])
        );
        restart(snapshot);
        let (target, legacy) = encoded_fixture();
        let mut snapshot = decode(&serde_json::to_vec(&legacy).unwrap())
            .unwrap()
            .remove(&target)
            .unwrap();
        let mut contextual = restricted_wire(Some(&"a".repeat(64)));
        contextual["policy"]["password"] = json!("yes");
        let next = record(&mut snapshot, &contextual, 20);
        assert_eq!(next["comparison"]["policy_status"], "initial");
        assert_eq!(next["comparison"]["changes"], json!([]));
        let mut legacy_report = wire();
        legacy_report["home_mode"] = json!("0700");
        let next = record(&mut snapshot, &legacy_report, 30);
        assert_eq!(next["comparison"]["policy_scope"], "legacy");
        assert_eq!(next["comparison"]["policy_status"], "legacy");
        assert_eq!(
            next["comparison"]["changes"],
            json!([change("home_mode", "0755", Some("0700"), 20)])
        );
        restart(snapshot);
    }

    #[test]
    fn legacy_partial_latest_cannot_establish_uid_of_complete_keys() {
        let (target, mut legacy) = encoded_fixture();
        let latest = &mut legacy["entries"][0]["snapshot"]["latest"];
        latest["report"]["uid"] = json!(2000);
        latest["report"]["keys_state"] = json!("partial");
        latest["report"]["keys"] = json!([]);
        latest["checked_ms"] = json!(20);
        latest["previous_ms"] = json!(10);
        latest["comparable"] = json!(false);
        latest["coverage_lost"] = json!(true);
        let mut snapshot = decode(&serde_json::to_vec(&legacy).unwrap())
            .unwrap()
            .remove(&target)
            .unwrap();
        assert!(snapshot.complete.is_some());
        let mut current = wire();
        current["uid"] = json!(2000);
        current["keys"][0]["fingerprint"] = json!(fingerprint_of_blob(b"key-b"));
        let first = record(&mut snapshot, &current, 30);
        assert_eq!(first["comparable"], false);
        assert!(first["previous_ms"].is_null());
        assert_eq!(first["added"], json!([]));
        assert_eq!(first["removed"], json!([]));
        let mut snapshot = restart(snapshot);
        current["keys"][0]["fingerprint"] = json!(fingerprint_of_blob(b"key-c"));
        let next = record(&mut snapshot, &current, 40);
        assert_eq!(next["comparable"], true);
        assert_eq!(next["previous_ms"], 30);
        assert_eq!(next["added"], json!([fingerprint_of_blob(b"key-c")]));
        assert_eq!(next["removed"], json!([fingerprint_of_blob(b"key-b")]));
    }

    #[test]
    fn command_user_inapplicability_and_uid_reset() {
        let mut snapshot = Snapshot::default();
        let active = restricted_wire(None);
        record(&mut snapshot, &active, 10);
        let mut disabled = active.clone();
        disabled["policy"]["keys_command"] = json!(false);
        disabled["policy"]["details"]["principals_command"] = json!(false);
        disabled["policy"]["details"]["restrictions"]["keys_command_user"] = Value::Null;
        disabled["policy"]["details"]["restrictions"]["principals_command_user"] = Value::Null;
        let next = record(&mut snapshot, &disabled, 20);
        assert_eq!(
            next["comparison"]["changes"],
            json!([
                change("keys_command", "true", Some("false"), 10),
                change("principals_command", "true", Some("false"), 10)
            ])
        );
        let mut snapshot = restart(snapshot);
        assert_eq!(
            record(&mut snapshot, &disabled, 30)["comparison"]["changes"],
            json!([])
        );
        let mut unknown = disabled.clone();
        unknown["policy"]["keys_command"] = Value::Null;
        unknown["policy"]["details"]["principals_command"] = json!(true);
        let next = record(&mut snapshot, &unknown, 40);
        assert_eq!(
            next["comparison"]["changes"],
            json!([
                change("keys_command", "false", None, 30),
                change("principals_command", "false", Some("true"), 30),
                change("keys_command_user", "root", None, 10),
                change("principals_command_user", "specified", None, 10)
            ])
        );
        let mut snapshot = restart(snapshot);
        let mut active = active;
        active["policy"]["details"]["restrictions"]["keys_command_user"] = json!("specified");
        active["policy"]["details"]["restrictions"]["principals_command_user"] = json!("root");
        let next = record(&mut snapshot, &active, 50);
        assert_eq!(
            next["comparison"]["changes"],
            json!([
                change("keys_command", "false", Some("true"), 30),
                change("keys_command_user", "root", Some("specified"), 10),
                change("principals_command_user", "specified", Some("root"), 10)
            ])
        );
        active["uid"] = json!(2000);
        active["keys"][0]["fingerprint"] = json!(fingerprint_of_blob(b"key-b"));
        active["home_mode"] = json!("0700");
        active["policy"]["password"] = json!("yes");
        let next = record(&mut snapshot, &active, 60);
        assert_eq!(next["comparison"]["policy_status"], "initial");
        assert_eq!(next["comparison"]["changes"], json!([]));
        assert_eq!(next["comparable"], false);
        assert!(next["previous_ms"].is_null());
        assert_eq!(next["added"], json!([]));
        assert_eq!(next["removed"], json!([]));
        restart(snapshot);
    }

    #[test]
    fn empty_policy_does_not_create_or_erase_a_baseline() {
        let mut snapshot = Snapshot::default();
        let global = restricted_wire(None);
        let mut empty = global.clone();
        let policy = empty["policy"].as_object_mut().unwrap();
        for (field, value) in policy {
            if field == "details" {
                for (field, value) in value.as_object_mut().unwrap() {
                    if field == "restrictions" {
                        for value in value.as_object_mut().unwrap().values_mut() {
                            *value = Value::Null;
                        }
                    } else if field != "source" {
                        *value = Value::Null;
                    }
                }
            } else {
                *value = Value::Null;
            }
        }
        for now in [10, 20] {
            assert_eq!(
                record(&mut snapshot, &empty, now)["comparison"],
                json!({
                    "policy_scope":"unavailable","policy_status":"unavailable","policy_lost":false,"changes":[]
                })
            );
        }
        let mut snapshot = restart(snapshot);
        let first = record(&mut snapshot, &global, 30);
        assert_eq!(first["comparison"]["policy_status"], "initial");
        assert_eq!(
            record(&mut snapshot, &empty, 40)["comparison"],
            json!({
                "policy_scope":"unavailable","policy_status":"unavailable","policy_lost":true,"changes":[]
            })
        );
        let mut snapshot = restart(snapshot);
        let mut global = global;
        global["policy"]["details"]["restrictions"]["disable_forwarding"] = json!("yes");
        assert_eq!(
            record(&mut snapshot, &global, 50)["comparison"]["changes"],
            json!([change("disable_forwarding", "no", Some("yes"), 30)])
        );
        restart(snapshot);
    }

    #[test]
    fn malformed_persisted_comparison_rejected_and_nonmonotonic_dates_allowed() {
        let mut snapshot = Snapshot::default();
        let context = "a".repeat(64);
        let mut r = restricted_wire(Some(&context));
        record(&mut snapshot, &r, 20);
        r["policy"]["password"] = json!("yes");
        r["policy"]["details"]["restrictions"]["tcp_forwarding"] = Value::Null;
        // A system clock correction may move the next observation backwards.
        record(&mut snapshot, &r, 10);
        let target = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let valid: Value =
            serde_json::from_slice(&encode(&HashMap::from([(target, snapshot)])).unwrap()).unwrap();
        let bytes = |v: &Value| serde_json::to_vec(v).unwrap();
        assert!(decode(&bytes(&valid)).is_some());
        let out_of_range = json!(8_640_000_000_000_001u64);
        for (path, value) in [
            ("/latest/checked_ms", out_of_range.clone()),
            ("/latest/previous_ms", out_of_range.clone()),
            ("/complete/0", out_of_range.clone()),
            (
                "/latest/comparison/changes/0/previous_ms",
                out_of_range.clone(),
            ),
            ("/baselines/context/fields/0/checked_ms", out_of_range),
            ("/baselines/context/id", json!("192.0.2.1")),
            ("/baselines/context/fields/0/value", json!("/SECRET")),
            ("/baselines/permissions/0/field", json!("source")),
            (
                "/baselines/context/fields/0/field",
                json!({"password":null}),
            ),
            ("/latest/comparison/changes/0/before", json!("raw password")),
            ("/latest/comparison/changes/0/after", json!("no")),
            ("/latest/comparison/changes/1/after", json!("no")),
            ("/latest/comparison/changes/0/field", json!("context_id")),
            (
                "/latest/comparison/policy_status",
                json!("different_context"),
            ),
            ("/latest/comparison/policy_scope", json!("global")),
            ("/latest/comparison/policy_lost", json!(true)),
            ("/baselines/uid", json!(42)),
            (
                "/baselines/context/fields/0",
                json!(["password", "yes", 10]),
            ),
            (
                "/latest/comparison/changes/0",
                json!(["password", "no", "yes", 20]),
            ),
            ("/latest/comparison", Value::Null),
            ("/baselines", Value::Null),
        ] {
            let mut v = valid.clone();
            *v["entries"][0]["snapshot"].pointer_mut(path).unwrap() = value;
            assert!(decode(&bytes(&v)).is_none(), "{path}");
        }
        let mut v = valid.clone();
        let fields = v["entries"][0]["snapshot"]["baselines"]["context"]["fields"]
            .as_array_mut()
            .unwrap();
        fields.push(fields[0].clone());
        assert!(decode(&bytes(&v)).is_none());
        let mut v = valid;
        let changes = v["entries"][0]["snapshot"]["latest"]["comparison"]["changes"]
            .as_array_mut()
            .unwrap();
        changes.extend(vec![changes[0].clone(); 32]);
        assert!(decode(&bytes(&v)).is_none());
    }
}
