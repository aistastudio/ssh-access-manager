//! До запуска каждого SSH/ssh-keyscan сохраняем запись. Обновление результата
//! атомарно, поэтому даже после аварийного выхода остаётся сама попытка.
use crate::{
    audit::vault::{self, Transcript},
    commands::app_paths,
};
use serde::{Deserialize, Serialize};
use ssh_access_core::{
    guard,
    keygen::now_ms,
    profile::atomic_write,
    profiles::ServerProfile,
    sshconfig::validate::{validate_alias, validate_host_name, validate_user},
    CoreError, ErrorCode, Result,
};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

static NEXT: AtomicU64 = AtomicU64::new(1);
static ACTIVE: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Scan,
    Pin,
    Draft,
    Login,
    InspectKeys,
    AccessPreview,
    PreviewBackup,
    PreviewBackupAgent,
    ReceiptCheck,
    ReceiptMarker,
    ReceiptLogin,
    ReceiptAgentLogin,
    Audit,
    AuditExtended,
    AuditManual,
    InstallKey,
    Embedded,
    External,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Running,
    Done,
    Failed,
    Unknown,
    Stopped,
    HandedOff,
    Exited,
}

// Никаких полей для произвольных сообщений, путей, аргументов или вывода.
#[derive(Serialize, Deserialize)]
pub struct Entry {
    id: String,
    started: u64,
    ended: Option<u64>,
    kind: Kind,
    host: String,
    port: u16,
    user: Option<String>,
    alias: Option<String>,
    status: Status,
    error: Option<ErrorCode>,
    exit: Option<u32>,
    #[serde(skip_deserializing, skip_serializing_if = "std::ops::Not::not")]
    recorded: bool,
}

fn directory() -> Result<PathBuf> {
    let dir = app_paths().data_dir;
    if !dir.is_dir() || dir.is_symlink() {
        guard::ensure_private_dir(&dir)?;
    }
    guard::ensure_private_dir(&dir.join("connection-log"))
}

fn unavailable() -> CoreError {
    CoreError::io("Не удалось записать попытку в журнал подключений. Запуск заблокирован. Проверьте права и свободное место.")
}

pub struct Attempt {
    path: PathBuf,
    entry: Entry,
}

impl Attempt {
    pub fn id(&self) -> &str {
        &self.entry.id
    }

    pub fn profile(kind: Kind, p: &ServerProfile) -> Result<Self> {
        Self::begin(kind, &p.host, p.port, Some(p))
    }

    pub fn host(kind: Kind, host: &str, port: u16) -> Result<Self> {
        Self::begin(kind, host, port, None)
    }

    fn begin(kind: Kind, host: &str, port: u16, profile: Option<&ServerProfile>) -> Result<Self> {
        validate_host_name(host)?;
        let dir = directory().map_err(|_| unavailable())?;
        let started = now_ms();
        let id = format!(
            "{started:020}-{:010}-{:020}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = dir.join(format!("{id}.json"));
        let entry = Entry {
            id,
            started,
            ended: None,
            kind,
            host: host.into(),
            port,
            user: profile
                .filter(|p| validate_user(&p.user).is_ok() && !p.user.contains('/'))
                .map(|p| p.user.clone()),
            alias: profile
                .filter(|p| {
                    validate_alias(&p.alias).is_ok() && !p.alias.contains(['/', '\\', '@', ':'])
                })
                .map(|p| p.alias.clone()),
            status: Status::Running,
            error: None,
            exit: None,
            recorded: false,
        };
        if path.try_exists().map_err(|_| unavailable())? {
            return Err(unavailable());
        }
        let attempt = Self { path, entry };
        ACTIVE
            .lock()
            .map_err(|_| unavailable())?
            .insert(attempt.entry.id.clone());
        attempt.save().map_err(|_| unavailable())?;
        Ok(attempt)
    }

    fn save(&self) -> Result<()> {
        let data = serde_json::to_string(&self.entry).map_err(|_| unavailable())?;
        atomic_write(&self.path, &data)
    }

    // Не маскируем исход уже выполненной удалённой операции ошибкой журнала.
    // При сбое записи начальная запись станет «Результат неизвестен».
    fn finish(&mut self, status: Status, error: Option<ErrorCode>, exit: Option<u32>) {
        self.entry.status = status;
        self.entry.ended = Some(now_ms());
        self.entry.error = error;
        self.entry.exit = exit;
        if self.save().is_err() {
            eprintln!("Не удалось сохранить результат в журнале подключений");
        }
    }

    pub fn check<T>(&mut self, result: Result<T>) -> Result<T> {
        if let Err(e) = &result {
            let status = if e.code == ErrorCode::ResultUnknown {
                Status::Unknown
            } else {
                Status::Failed
            };
            self.finish(status, Some(e.code), None);
        }
        result
    }

    pub fn failed(mut self, code: ErrorCode) {
        self.finish(Status::Failed, Some(code), None);
    }

    pub fn complete<T>(mut self, result: Result<T>, status: Status) -> Result<T> {
        let value = self.check(result)?;
        self.finish(status, None, None);
        Ok(value)
    }

    pub fn run<T>(self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        self.complete(work(), Status::Done)
    }

    pub fn exit(mut self, code: Option<u32>, stopped: bool) {
        let status = if stopped {
            Status::Stopped
        } else {
            exit_status(code)
        };
        self.finish(status, None, code);
    }

    #[cfg(not(windows))]
    pub fn receipt(&self) -> PathBuf {
        self.path.with_extension("exit")
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if let Ok(mut active) = ACTIVE.lock() {
            active.remove(&self.entry.id);
        }
    }
}

fn exit_status(code: Option<u32>) -> Status {
    match code {
        None => Status::Unknown,
        Some(255..) => Status::Failed,
        Some(_) => Status::Exited,
    }
}

fn read_file(path: &Path, max: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn read_entry(path: &Path) -> Option<Entry> {
    let mut entry: Entry = serde_json::from_str(&read_file(path, 8192)?).ok()?;
    if path.file_stem()?.to_str()? != entry.id || entry.started > 8_640_000_000_000_000 {
        return None;
    }
    if entry.status == Status::Running && !ACTIVE.lock().ok()?.contains(&entry.id) {
        entry.status = Status::Unknown;
    }
    // Внешний терминал может пережить приложение. Отдельная квитанция
    // содержит только код завершения SSH и не зависит от времени запуска GUI.
    #[cfg(not(windows))]
    if entry.kind == Kind::External && entry.status != Status::Running {
        let receipt = path.with_extension("exit");
        if let Some(code) = read_file(&receipt, 8).and_then(|v| v.trim().parse::<u8>().ok()) {
            entry.exit = Some(code.into());
            entry.status = exit_status(entry.exit);
            entry.error = None;
            entry.ended = fs::metadata(receipt)
                .ok()?
                .modified()
                .ok()?
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|t| t.as_millis() as u64);
        }
    }
    Some(entry)
}

fn valid_id(id: &str) -> bool {
    id.len() == 52
        && id.bytes().enumerate().all(|(i, b)| {
            if i == 20 || i == 31 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
}

#[derive(Default, Clone)]
pub struct Recordings(std::sync::Arc<Mutex<vault::Session>>);

impl Recordings {
    pub fn reset(&self) {
        if let Ok(mut session) = self.0.lock() {
            *session = vault::Session::default();
        }
    }

    fn access(&self, id: &str, action: Transcript<'_>) -> Result<Option<String>> {
        let failure = || {
            CoreError::io("Запись сеанса недоступна. Проверьте системное хранилище и права на папку приложения.")
        };
        if !valid_id(id) {
            return Err(failure());
        }
        let dir = directory()?;
        let entry = read_entry(&dir.join(format!("{id}.json"))).ok_or_else(failure)?;
        if entry.kind != Kind::Embedded {
            return Err(failure());
        }
        let mut session = self.0.lock().map_err(|_| failure())?;
        let result = session.transcript(&dir.join("transcripts"), id, action);
        if result.is_err() {
            *session = vault::Session::default();
        }
        result.map_err(|_| failure())
    }
}

#[tauri::command]
pub async fn save_transcript(
    id: String,
    text: String,
    create: bool,
    recordings: tauri::State<'_, Recordings>,
) -> Result<()> {
    let recordings = recordings.inner().clone();
    crate::blocking(move || {
        let text = zeroize::Zeroizing::new(text);
        recordings
            .access(&id, Transcript::Save(&text, create))
            .map(|_| ())
    })
    .await
}

#[tauri::command]
pub async fn read_transcript(
    id: String,
    recordings: tauri::State<'_, Recordings>,
) -> Result<Option<String>> {
    let recordings = recordings.inner().clone();
    crate::blocking(move || recordings.access(&id, Transcript::Read)).await
}

#[tauri::command]
pub async fn delete_transcript(id: String, recordings: tauri::State<'_, Recordings>) -> Result<()> {
    let recordings = recordings.inner().clone();
    crate::blocking(move || recordings.access(&id, Transcript::Delete).map(|_| ())).await
}

#[derive(Serialize)]
pub struct Page {
    entries: Vec<Entry>,
    more: bool,
    skipped: usize,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalFilter {
    All,
    Embedded,
    External,
}

impl TerminalFilter {
    fn includes(self, kind: Kind) -> bool {
        match self {
            Self::All => matches!(kind, Kind::Embedded | Kind::External),
            Self::Embedded => kind == Kind::Embedded,
            Self::External => kind == Kind::External,
        }
    }
}

fn list(
    before: Option<String>,
    query: String,
    problems: bool,
    terminals: Option<TerminalFilter>,
) -> Result<Page> {
    let io = |_| CoreError::io("Не удалось прочитать журнал подключений.");
    let mut paths = Vec::new();
    let dir = directory()?;
    for file in fs::read_dir(&dir).map_err(io)? {
        let path = file.map_err(io)?.path();
        if path.extension().is_some_and(|ext| ext == "json") {
            paths.push(path);
        }
    }
    paths.sort_unstable();
    let mut page = Page {
        entries: vec![],
        more: false,
        skipped: 0,
    };
    let query = query.trim().to_lowercase();
    for path in paths.into_iter().rev() {
        if let Some(id) = &before {
            if path.file_stem().and_then(|v| v.to_str()) >= Some(id.as_str()) {
                continue;
            }
        }
        let Some(mut entry) = read_entry(&path) else {
            page.skipped += 1;
            continue;
        };
        if terminals.is_some_and(|filter| !filter.includes(entry.kind)) {
            continue;
        }
        if problems && !matches!(entry.status, Status::Failed | Status::Unknown) {
            continue;
        }
        let target = format!(
            "{} {}@{}:{}",
            entry.alias.as_deref().unwrap_or_default(),
            entry.user.as_deref().unwrap_or_default(),
            if entry.host.contains(':') {
                format!("[{}]", entry.host)
            } else {
                entry.host.clone()
            },
            entry.port
        );
        if !query.is_empty() && !target.to_lowercase().contains(&query) {
            continue;
        }
        if page.entries.len() == 50 {
            page.more = true;
            break;
        }
        if terminals.is_some() && entry.kind == Kind::Embedded && valid_id(&entry.id) {
            entry.recorded = dir
                .join("transcripts")
                .join(format!("{}.vault", entry.id))
                .is_file();
        }
        page.entries.push(entry);
    }
    Ok(page)
}

#[tauri::command]
pub async fn connection_history(
    before: Option<String>,
    query: String,
    problems: bool,
    terminals: Option<TerminalFilter>,
) -> Result<Page> {
    crate::blocking(move || list(before, query, problems, terminals)).await
}

#[cfg(test)]
pub(crate) fn assert_preview_history(profile: &ServerProfile, count: usize) {
    let events = list(None, String::new(), false, None).unwrap();
    assert!(!events.more && events.skipped == 0);
    let previews: Vec<_> = events
        .entries
        .iter()
        .filter(|e| e.kind == Kind::AccessPreview)
        .collect();
    assert_eq!(previews.len(), count);
    for event in previews {
        assert_eq!(event.host, profile.host);
        assert_eq!(event.port, profile.port);
        assert_eq!(event.user.as_ref(), Some(&profile.user));
        assert_eq!(event.alias.as_ref(), Some(&profile.alias));
        assert_eq!(event.status, Status::Done);
        assert!(event.ended.is_some() && event.error.is_none());
    }
}

#[cfg(test)]
pub fn assert_logged(kind: Kind, status: Status, count: usize) {
    // The full SSH fixture can span more than one 50-entry history page.
    let mut before = None;
    let mut found = 0;
    loop {
        let events = list(before, String::new(), false, None).unwrap();
        assert_eq!(events.skipped, 0);
        found += events
            .entries
            .iter()
            .filter(|e| e.kind == kind && e.status == status)
            .count();
        if !events.more {
            break;
        }
        before = Some(events.entries.last().unwrap().id.clone());
    }
    assert_eq!(found, count, "{kind:?} {status:?}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_access_core::connect::{ConnectDraft, LoginMethod, Target};

    fn isolate() -> (tempfile::TempDir, crate::test_support::IsolatedEnv) {
        let lock = crate::test_support::ENV_LOCK.blocking_lock();
        let root = tempfile::tempdir().unwrap();
        let env = crate::test_support::IsolatedEnv::new(
            lock,
            root.path(),
            root.path().join("log's directory"),
        );
        (root, env)
    }

    #[test]
    fn mandatory_before_execution_and_no_secrets() {
        let (_root, _env) = isolate();
        let p = ServerProfile::from_draft(
            &ConnectDraft {
                target: Target {
                    host: "2001:db8::1".into(),
                    port: 2222,
                    user: Some("tester".into()),
                },
                name: "SECRET display name".into(),
                method: LoginMethod::ExistingKey {
                    identity_path: "/path/SECRET".into(),
                },
            },
            "SECRET id".into(),
            "Example".into(),
        );
        let attempt = Attempt::profile(Kind::Login, &p).unwrap();
        let path = attempt.path.clone();
        let result: Result<()> = attempt.run(|| {
            assert_eq!(read_entry(&path).unwrap().status, Status::Running);
            Err(CoreError::new(
                ErrorCode::AuthRejected,
                "SECRET remote output",
            ))
        });
        assert!(result.is_err());
        let event = read_entry(&path).unwrap();
        assert_eq!(event.error, Some(ErrorCode::AuthRejected));
        assert_eq!(event.status, Status::Failed);
        assert!(event.ended.is_some());
        assert!(!fs::read_to_string(&path).unwrap().contains("SECRET"));
        for q in ["example", "TESTER@[2001:db8::1]:2222", "2222"] {
            assert_eq!(list(None, q.into(), true, None).unwrap().entries.len(), 1);
        }
        #[cfg(unix)]
        {
            assert_eq!(guard::file_mode(&path).unwrap().0 & 0o777, 0o600);
            assert_eq!(
                guard::file_mode(path.parent().unwrap()).unwrap().0 & 0o777,
                0o700
            );
        }
    }

    #[test]
    fn unavailable_log_blocks_before_scan() {
        let (_root, _env) = isolate();
        let dir = app_paths().data_dir;
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("connection-log"), "blocked").unwrap();
        assert!(crate::connect::observe("127.0.0.1", 1)
            .unwrap_err()
            .message
            .contains("заблокирован"));
        assert!(crate::connect::confirm_pin("127.0.0.1", 1, "test")
            .unwrap_err()
            .message
            .contains("заблокирован"));
        assert!(list(None, String::new(), false, None).is_err());
    }

    #[test]
    fn incomplete_corrupt_and_concurrent_attempts() {
        let (_root, _env) = isolate();
        let a = Attempt::host(Kind::Scan, "example.test", 22).unwrap();
        let path = a.path.clone();
        drop(a);
        assert_eq!(read_entry(&path).unwrap().status, Status::Unknown);
        fs::write(directory().unwrap().join("x.json"), "{").unwrap();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..13 {
                        Attempt::host(Kind::Embedded, "fixture.test", 22)
                            .unwrap()
                            .exit(Some(0), false);
                    }
                });
            }
        });
        let page = list(None, String::new(), false, None).unwrap();
        assert_eq!(page.skipped, 1);
        assert!(page.more);
        assert_eq!(page.entries.len(), 50);
        let cursor = page.entries.last().unwrap().id.clone();
        let older = list(Some(cursor), String::new(), false, None).unwrap();
        assert_eq!(older.entries.len(), 3);
        assert!(!older.more);
        assert_eq!(
            list(None, String::new(), true, None).unwrap().entries.len(),
            1
        );
    }

    #[test]
    fn protected_transcripts_are_explicit_bound_to_embedded_attempt_and_removable() {
        let (_root, _env) = isolate();
        let data = Recordings::default();
        let log = |kind| {
            let a = Attempt::host(kind, "one.test", 22).unwrap();
            let id = a.id().to_owned();
            a.exit(Some(0), false);
            id
        };
        let a = log(Kind::Embedded);
        let b = log(Kind::Embedded);
        let other = log(Kind::External);
        let save = Transcript::Save("SECRET", true);
        assert!(data.access("../invalid", Transcript::Read).is_err());
        assert!(data.access(&other, save).is_err());
        data.access(&a, Transcript::Save("SECRET", true)).unwrap();
        assert!(data.access(&a, Transcript::Save("replace", true)).is_err());
        let dir = directory().unwrap();
        let path = dir.join("transcripts").join(format!("{a}.vault"));
        assert!(!fs::read(&path).unwrap().windows(6).any(|s| s == b"SECRET"));
        assert!(!fs::read_to_string(dir.join(format!("{a}.json")))
            .unwrap()
            .contains("SECRET"));
        fs::copy(&path, dir.join("transcripts").join(format!("{b}.vault"))).unwrap();
        assert!(data.access(&b, Transcript::Read).is_err());
        data.access(&a, Transcript::Save("line two", false))
            .unwrap();
        let restarted = Recordings::default();
        assert_eq!(
            restarted.access(&a, Transcript::Read).unwrap().as_deref(),
            Some("line two")
        );
        let page = list(None, String::new(), false, Some(TerminalFilter::All)).unwrap();
        assert!(page.entries.iter().any(|e| e.id == a && e.recorded));
        restarted.access(&a, Transcript::Delete).unwrap();
        assert!(data.access(&a, Transcript::Save("late", false)).is_err());
        assert!(!path.exists());
        assert!(dir.join(format!("{a}.json")).is_file());
    }

    #[test]
    fn terminal_history_filters_before_pagination_and_keeps_old_entries() {
        let (_root, _env) = isolate();
        for _ in 0..50 {
            Attempt::host(Kind::Embedded, "one.test", 22)
                .unwrap()
                .exit(Some(0), false);
        }
        Attempt::host(Kind::External, "two.test", 2200)
            .unwrap()
            .exit(Some(255), false);
        Attempt::host(Kind::Audit, "two.test", 2200)
            .unwrap()
            .run(|| Ok(()))
            .unwrap();
        let all = Some(TerminalFilter::All);
        let first = list(None, String::new(), false, all).unwrap();
        assert_eq!(first.entries.len(), 50);
        assert!(first.more);
        assert!(first.entries.iter().all(|e| e.kind != Kind::Audit));
        let cursor = first.entries.last().unwrap().id.clone();
        let older = list(Some(cursor), String::new(), false, all).unwrap();
        assert_eq!(older.entries.len(), 1);
        assert!(!older.more);
        let tabs = list(None, String::new(), false, Some(TerminalFilter::Embedded)).unwrap();
        assert_eq!(tabs.entries.len(), 50);
        assert!(!tabs.more);
        let external = list(
            None,
            "TWO.TEST:2200".into(),
            true,
            Some(TerminalFilter::External),
        )
        .unwrap();
        assert_eq!(external.entries.len(), 1);
        assert_eq!(external.entries[0].kind, Kind::External);
        assert!(list(None, "one.test".into(), true, all)
            .unwrap()
            .entries
            .is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn external_launch_is_not_login_and_receipt_survives_exit() {
        let (_root, _env) = isolate();
        for code in [0, 255] {
            let a = Attempt::host(Kind::External, "example.test", 22).unwrap();
            let path = a.path.clone();
            let temp = tempfile::tempdir().unwrap();
            let script = temp.path().join("test.command");
            fs::write(
                &script,
                crate::connect::external_script(
                    &format!("/bin/bash -c 'exit {code}'"),
                    &a.receipt(),
                ),
            )
            .unwrap();
            a.complete(Ok(()), Status::HandedOff).unwrap();
            assert_eq!(read_entry(&path).unwrap().status, Status::HandedOff);
            let result = std::process::Command::new("/bin/bash")
                .arg(script)
                .status()
                .unwrap();
            assert_eq!(result.code(), Some(code));
            let entry = read_entry(&path).unwrap();
            assert_eq!(entry.exit, Some(code as u32));
            assert_eq!(
                entry.status,
                if code == 0 {
                    Status::Exited
                } else {
                    Status::Failed
                }
            );
        }
    }
}
