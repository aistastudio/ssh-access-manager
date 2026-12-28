//! Single-use approvals for creating an absent authorized_keys file.
use super::{verify_user, InstallResult};
use crate::{
    app_lock::AppLock,
    changes::{self, LocalPlan},
    commands::app_paths,
    connect,
    history::{Attempt, Kind, Status},
    keygen::{check_pair, inspect_identity},
    plans::{stale, Registry},
    preview_dialog::{self, InstallPrompt},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use ssh_access_core::{
    access_plan::PlanTime,
    guard,
    hostkey::{parse_known_hosts, TrustStatus},
    keys,
    profile::{content_hash, read_optional},
    profiles::ServerProfile,
    sshconfig::validate::validate_identity_path,
    sshkeygen::sh_quote,
    CoreError, ErrorCode, Result,
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

const SCRIPT: &str = include_str!("../authorized_keys.py");
const TTL: Duration = Duration::from_secs(600);
const CAPACITY: usize = 64;

#[derive(Debug, Serialize)]
pub(crate) struct InstallPlan {
    plan_id: String,
    diff: String,
    already_present: bool,
    fingerprint: String,
    host_fingerprint: String,
    command_preview: String,
    digest: String,
    expires_at_ms: u64,
    blocked: bool,
    create_directory: bool,
    public_key: String,
    script: &'static str,
}

#[derive(Clone, Serialize)]
struct Binding {
    profile: ServerProfile,
    pin: String,
    private: PathBuf,
    line: String,
    fingerprint: String,
    login_fingerprint: Option<String>,
}

impl Binding {
    fn new(profile: ServerProfile, private: PathBuf, selected_fingerprint: &str) -> Result<Self> {
        let pin = verified_pin(&profile)?;
        let line = check_pair(&private)?;
        let key = keys::parse_public_key_line(&line)?;
        let fingerprint = key.fingerprint_sha256();
        if fingerprint != selected_fingerprint || key.is_certificate || !key.options.is_empty() {
            return Err(stale());
        }
        let login_fingerprint = login_fingerprint(&profile)?;
        Ok(Self {
            profile,
            pin,
            private,
            line,
            fingerprint,
            login_fingerprint,
        })
    }

    fn key_line(&self) -> Result<String> {
        let mut key = keys::parse_public_key_line(&self.line)?;
        // The helper and manual copy need just the key, without local comments.
        key.comment = None;
        Ok(key.to_authorized_line())
    }

    fn verify(&self) -> Result<()> {
        let current = changes::read_profile_snapshot(&app_paths().data_dir, &self.profile)
            .map_err(|_| stale())?;
        if current != self.profile
            || check_pair(&self.private).map_err(|_| stale())? != self.line
            || login_fingerprint(&current).map_err(|_| stale())? != self.login_fingerprint
        {
            return Err(stale());
        }
        if verified_pin(&current)? != self.pin {
            return Err(host_changed());
        }
        Ok(())
    }

    fn check_login_support(&self, pin: &OperationPin) -> Result<()> {
        #[cfg(windows)]
        if !noninteractive(&self.private)
            || !self
                .profile
                .identity_path
                .as_deref()
                .is_some_and(|p| noninteractive(Path::new(p)))
        {
            return Err(interactive_unsupported());
        }
        // OpenSSH's separate login must have a usable private path and no sidecar certificate.
        self.args(true, pin)?;
        self.args(false, pin)?;
        Ok(())
    }

    fn args(&self, candidate: bool, path: &OperationPin) -> Result<Vec<String>> {
        let private = if candidate {
            Some(self.private.as_path())
        } else {
            self.profile.identity_path.as_deref().map(Path::new)
        };
        let private = private.map(guard::expand_home);
        let mut args = connect::key_args(&self.profile, private.as_deref(), &path.path)?;
        if private.is_some() {
            let index = args.len() - 1;
            args.splice(index..index, ["-o".into(), "CertificateFile=none".into()]);
        }
        Ok(args)
    }
}

fn login_fingerprint(profile: &ServerProfile) -> Result<Option<String>> {
    profile
        .identity_path
        .as_deref()
        .map(|path| inspect_identity(Path::new(path)).map(|key| key.fingerprint))
        .transpose()
}

fn host_changed() -> CoreError {
    CoreError::new(
        ErrorCode::HostKeyChanged,
        "Ключ хоста не подтверждён, изменился или отозван. Сверьте его независимо.",
    )
}

fn host_changed_after_write() -> CoreError {
    CoreError::new(
        ErrorCode::HostKeyChanged,
        "Ключ хоста не подтверждён. Исход установки неизвестен. Сверьте ключ хоста и состояние файла независимо перед новой установкой.",
    )
}

fn verified_pin(profile: &ServerProfile) -> Result<String> {
    let pin = read_optional(&connect::pin_path(profile))?.ok_or_else(host_changed)?;
    let records = parse_known_hosts(&pin);
    let host = profile.host.to_lowercase();
    let host_token = if profile.port == 22 {
        host
    } else {
        format!("[{host}]:{}", profile.port)
    };
    let [record] = records.as_slice() else {
        return Err(host_changed());
    };
    if pin
        != format!(
            "{host_token} {} {}\n",
            record.key_type,
            STANDARD.encode(&record.blob)
        )
        || profile.host_key_fingerprint.as_deref() != Some(&record.fingerprint_sha256())
        || connect::host_trust(profile.clone()).status != TrustStatus::Verified
    {
        return Err(host_changed());
    }
    Ok(pin)
}

struct OperationPin {
    path: String,
    _dir: tempfile::TempDir,
}

impl OperationPin {
    fn new(pin: &str) -> Result<Self> {
        let dir = tempfile::tempdir().map_err(|err| CoreError::io(err.to_string()))?;
        guard::set_mode(dir.path(), 0o700)?;
        let path = dir.path().join("known_hosts");
        guard::write_private_file(&path, pin)?;
        let path = path.to_str().ok_or_else(stale)?.to_owned();
        #[cfg(windows)]
        let path = path.replace('\\', "/");
        validate_identity_path(&path)?;
        Ok(Self { path, _dir: dir })
    }
}

#[derive(Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: String,
    present: bool,
    create: bool,
    mkdir: bool,
    separator: bool,
    written: bool,
}

impl Snapshot {
    fn valid(&self, before: Option<&Self>) -> bool {
        self.version.len() == 64
            && self
                .version
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            && (!self.mkdir || self.create)
            && (!self.create || !self.separator)
            && match before {
                Some(old) => {
                    old.create
                        && !old.present
                        && self.version == old.version
                        && self.create
                        && self.mkdir == old.mkdir
                        && self.present
                        && self.written
                }
                None => !self.written && !(self.create && self.present),
            }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Reply {
    Snapshot(Snapshot),
    Error(Failure),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Failure {
    error: RemoteError,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RemoteError {
    Stale,
    Unmanaged,
    Failed,
    Unknown,
}

#[derive(Deserialize)]
struct Envelope {
    request_hash: String,
    #[serde(flatten)]
    reply: Reply,
}

fn request_id() -> Result<String> {
    let mut random = [0; 16];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| CoreError::io("Генератор случайных чисел недоступен."))?;
    Ok(format!("{:032x}", u128::from_be_bytes(random)))
}

fn unknown() -> CoreError {
    CoreError::new(
        ErrorCode::ResultUnknown,
        "Исход операции неизвестен. Перечитайте состояние сервера перед повтором.",
    )
}

fn inspection_failed() -> CoreError {
    CoreError::invalid(
        "Не удалось безопасно проверить authorized_keys. Проверьте владельца, права, тип файла и наличие Python 3 на сервере.",
    )
}

fn remote_snapshot(
    binding: &Binding,
    pin: &OperationPin,
    before: Option<&Snapshot>,
    run: impl Fn(&Binding, &[String]) -> Result<Vec<u8>> + Copy,
    dispatch: impl FnOnce() -> Result<bool>,
) -> Result<Option<Snapshot>> {
    let kind = if before.is_some() {
        Kind::InstallKey
    } else {
        Kind::InspectKeys
    };
    let mut args = binding.args(false, pin)?;
    let nonce = request_id()?;
    let request = serde_json::json!({
        "account": binding.profile.user,
        "line": binding.key_line()?,
        "expected": before.map(|snapshot| &snapshot.version),
        "nonce": nonce,
    })
    .to_string();
    let request_hash = content_hash(&request);
    args.push(format!(
        "exec /usr/bin/python3 -I -B -c {} {}",
        sh_quote(SCRIPT),
        sh_quote(&request),
    ));

    let mut attempt = Attempt::profile(kind, &binding.profile)?;
    if !attempt.check(dispatch())? {
        return attempt.complete(Ok(None), Status::Stopped);
    }
    attempt.run(|| {
        // Keep standard input empty even if the server forces a different command.
        let output = run(binding, &args).map_err(|error| match (before.is_some(), error.code) {
            (true, ErrorCode::HostKeyChanged) => host_changed_after_write(),
            (true, _) => unknown(),
            (false, _) => error,
        })?;
        parse_reply(&output, &request_hash, before).map(Some)
    })
}

fn parse_reply(output: &[u8], request_hash: &str, before: Option<&Snapshot>) -> Result<Snapshot> {
    let invalid = || {
        if before.is_some() {
            unknown()
        } else {
            inspection_failed()
        }
    };
    if output.len() > 4096 {
        return Err(invalid());
    }
    let envelope: Envelope = serde_json::from_slice(output).map_err(|_| invalid())?;
    if envelope.request_hash != request_hash {
        return Err(invalid());
    }
    match envelope.reply {
        Reply::Error(Failure {
            error: RemoteError::Stale | RemoteError::Unmanaged,
        }) => Err(stale()),
        Reply::Snapshot(snapshot) if snapshot.valid(before) => Ok(snapshot),
        _ => Err(invalid()),
    }
}

struct Pending {
    id: String,
    digest: String,
    epoch: u64,
    revision: u64,
    created: PlanTime,
    expires_at_ms: u64,
    binding: Binding,
    snapshot: Snapshot,
}

fn fresh(created: PlanTime, expires_at_ms: u64, now: PlanTime) -> bool {
    (created.unix_ms..expires_at_ms).contains(&now.unix_ms)
        && now
            .monotonic
            .checked_duration_since(created.monotonic)
            .is_some_and(|elapsed| elapsed < TTL)
}

impl Pending {
    fn fresh(&self, now: PlanTime) -> bool {
        fresh(self.created, self.expires_at_ms, now)
    }

    fn host_slot(&self) -> String {
        let host = &self.binding.profile.host;
        match host.parse::<std::net::IpAddr>() {
            Ok(ip) => ip.to_string(),
            Err(_) => host.trim_end_matches('.').to_ascii_lowercase(),
        }
    }

    fn prompt(&self, english: bool) -> InstallPrompt {
        let profile = &self.binding.profile;
        InstallPrompt {
            host: profile.host.clone(),
            port: profile.port,
            user: profile.user.clone(),
            host_fingerprint: profile.host_key_fingerprint.clone().expect("verified pin"),
            key_fingerprint: self.binding.fingerprint.clone(),
            digest: self.digest.clone(),
            expires_at_ms: self.expires_at_ms,
            english,
            create_directory: self.snapshot.mkdir,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Dispatch {
    Waiting,
    Cancelled,
    Started,
}

struct InFlight {
    digest: String,
    host: String,
    host_fingerprint: String,
    dispatch: Dispatch,
}

#[derive(Default)]
struct State {
    epoch: u64,
    pending: HashMap<String, Pending>,
    active: HashMap<String, InFlight>,
}

#[derive(Clone, Default)]
pub(crate) struct Installs(Arc<Mutex<State>>);

impl Installs {
    fn state(&self) -> Result<MutexGuard<'_, State>> {
        self.0.lock().map_err(|_| stale())
    }

    pub(crate) fn reset(&self) {
        if let Ok(mut state) = self.state() {
            state.epoch = state.epoch.wrapping_add(1);
            state.pending.clear();
            for entry in state.active.values_mut() {
                if entry.dispatch == Dispatch::Waiting {
                    entry.dispatch = Dispatch::Cancelled;
                }
            }
        }
    }

    fn register(&self, pending: Pending) -> Result<()> {
        let mut state = self.state()?;
        if state.epoch != pending.epoch {
            return Err(stale());
        }
        let now = now();
        state.pending.retain(|_, entry| entry.fresh(now));
        if !pending.fresh(now) || state.pending.len() >= CAPACITY {
            return Err(stale());
        }
        state.pending.insert(pending.id.clone(), pending);
        Ok(())
    }

    fn claim(&self, request: &Apply<'_>, session: &Session<'_>) -> Result<(Pending, Lease)> {
        let mut state = self.state()?;
        let entry = state.pending.get(request.id).ok_or_else(stale)?;
        if entry.digest != request.digest
            || entry.binding.profile.host != request.host
            || entry.epoch != session.epoch
            || state.epoch != session.epoch
            || entry.revision != session.revision
            || !entry.fresh(now())
        {
            return Err(stale());
        }
        let host = entry.host_slot();
        let host_fingerprint = entry
            .binding
            .profile
            .host_key_fingerprint
            .clone()
            .ok_or_else(stale)?;
        if state.active.len() >= CAPACITY
            || state
                .active
                .values()
                .any(|entry| entry.host == host || entry.host_fingerprint == host_fingerprint)
        {
            return Err(CoreError::invalid(
                "Для этого сервера уже выполняется установка или проверка.",
            ));
        }
        let pending = state.pending.remove(request.id).ok_or_else(stale)?;
        state.active.insert(
            request.id.to_owned(),
            InFlight {
                digest: pending.digest.clone(),
                host,
                host_fingerprint,
                dispatch: Dispatch::Waiting,
            },
        );
        let lease = Lease {
            store: self.clone(),
            id: request.id.into(),
        };
        Ok((pending, lease))
    }

    fn waiting(&self, id: &str, epoch: u64) -> bool {
        self.state().is_ok_and(|state| {
            state.epoch == epoch
                && state
                    .active
                    .get(id)
                    .is_some_and(|entry| entry.dispatch == Dispatch::Waiting)
        })
    }

    fn can_dispatch(&self, pending: &Pending, first: bool) -> Result<bool> {
        let mut state = self.state()?;
        let epoch = state.epoch;
        let entry = state.active.get_mut(&pending.id).ok_or_else(stale)?;
        if entry.dispatch == Dispatch::Cancelled || pending.epoch != epoch {
            return Ok(false);
        }
        if first {
            if entry.dispatch != Dispatch::Waiting || !pending.fresh(now()) {
                return Err(stale());
            }
            entry.dispatch = Dispatch::Started;
        } else if entry.dispatch != Dispatch::Started {
            return Err(stale());
        }
        Ok(true)
    }

    fn cancel(&self, id: &str, digest: &str) -> Result<()> {
        let mut state = self.state()?;
        if let Some(entry) = state.pending.get(id) {
            if entry.digest != digest {
                return Err(stale());
            }
            state.pending.remove(id);
        } else if let Some(entry) = state.active.get_mut(id) {
            if entry.digest != digest {
                return Err(stale());
            }
            if entry.dispatch == Dispatch::Waiting {
                entry.dispatch = Dispatch::Cancelled;
            }
        }
        Ok(())
    }
}

struct Lease {
    store: Installs,
    id: String,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Ok(mut state) = self.store.state() {
            state.active.remove(&self.id);
        }
    }
}

fn now() -> PlanTime {
    PlanTime {
        unix_ms: ssh_access_core::keygen::now_ms(),
        monotonic: Instant::now(),
    }
}

struct Session<'a> {
    store: &'a Installs,
    gate: &'a AppLock,
    revision: u64,
    epoch: u64,
}

impl<'a> Session<'a> {
    fn new(store: &'a Installs, gate: &'a AppLock, revision: u64) -> Result<Self> {
        let epoch = store.state()?.epoch;
        gate.check_preview_revision(revision)?;
        Ok(Self {
            store,
            gate,
            revision,
            epoch,
        })
    }

    fn verify(&self) -> Result<()> {
        self.gate.at_preview_revision(self.revision, || {
            if self.store.state()?.epoch != self.epoch {
                return Err(stale());
            }
            Ok(())
        })
    }
}

struct Apply<'a> {
    id: &'a str,
    digest: &'a str,
    host: &'a str,
    english: bool,
}

fn prepare(
    session: &Session<'_>,
    shown: &ServerProfile,
    private: &Path,
    fingerprint: &str,
    run: impl Fn(&Binding, &[String]) -> Result<Vec<u8>> + Copy,
) -> Result<InstallPlan> {
    session.verify()?;
    let profile =
        changes::read_profile_snapshot(&app_paths().data_dir, shown).map_err(|_| stale())?;
    if !preview_dialog::displayable_backup(&profile.alias, &profile.user) {
        return Err(CoreError::invalid(
            "Недопустимое имя профиля или пользователя.",
        ));
    }
    let binding = Binding::new(profile, guard::expand_home(private), fingerprint)?;
    let pin = OperationPin::new(&binding.pin)?;
    binding.check_login_support(&pin)?;
    let snapshot = remote_snapshot(&binding, &pin, None, run, || {
        binding.verify()?;
        session.verify()?;
        Ok(true)
    })?
    .ok_or_else(stale)?;
    binding.verify()?;
    session.verify()?;
    let created = now();
    let expires_at_ms = created.unix_ms.saturating_add(TTL.as_millis() as u64);
    let id = request_id()?;
    let manifest = serde_json::json!({
        "version": "install-own-key/v1",
        "id": id,
        "session": session.epoch,
        "revision": session.revision,
        "created_at_ms": created.unix_ms,
        "expires_at_ms": expires_at_ms,
        "binding": binding,
        "state": snapshot,
        "script": content_hash(SCRIPT),
    });
    let digest = content_hash(&manifest.to_string());
    let blocked = !snapshot.create && !snapshot.present;
    let profile = &binding.profile;
    let public_key = binding.key_line()?;
    let command_preview = format!(
        "{}@{}:{} · ~/.ssh/authorized_keys",
        profile.user, profile.host, profile.port
    );
    let diff = if snapshot.create {
        let directory = if snapshot.mkdir {
            "+ ~/.ssh/ (0700)\n"
        } else {
            ""
        };
        format!("{directory}+ ~/.ssh/authorized_keys (0600)\n+ {public_key}\n")
    } else {
        String::new()
    };
    let plan = InstallPlan {
        plan_id: id.clone(),
        diff,
        already_present: snapshot.present,
        fingerprint: binding.fingerprint.clone(),
        host_fingerprint: profile.host_key_fingerprint.clone().expect("verified pin"),
        command_preview,
        digest: digest.clone(),
        expires_at_ms,
        blocked,
        create_directory: snapshot.mkdir,
        public_key,
        script: SCRIPT,
    };
    if !blocked {
        session.gate.at_preview_revision(session.revision, || {
            session.store.register(Pending {
                id,
                digest,
                epoch: session.epoch,
                revision: session.revision,
                created,
                expires_at_ms,
                binding,
                snapshot,
            })
        })?;
    }
    Ok(plan)
}

fn apply(
    session: &Session<'_>,
    request: Apply<'_>,
    run: impl Fn(&Binding, &[String]) -> Result<Vec<u8>> + Copy,
    local: &Registry<LocalPlan>,
    ask: impl FnOnce(&InstallPrompt, &Pending) -> Result<bool>,
) -> Result<Option<InstallResult>> {
    let (pending, _lease) = session
        .gate
        .at_preview_revision(session.revision, || session.store.claim(&request, session))?;
    let binding = &pending.binding;
    binding.verify()?;
    session.verify()?;
    if !pending.fresh(now()) || !session.store.waiting(&pending.id, pending.epoch) {
        return Ok(None);
    }
    if !pending.snapshot.present && !ask(&pending.prompt(request.english), &pending)? {
        return Ok(None);
    }

    let pin = OperationPin::new(&binding.pin)?;
    binding.check_login_support(&pin)?;
    let expected = (!pending.snapshot.present).then_some(&pending.snapshot);
    let Some(after) = remote_snapshot(binding, &pin, expected, run, || {
        binding.verify()?;
        session.gate.at_preview_revision(session.revision, || {
            session.store.can_dispatch(&pending, true)
        })
    })?
    else {
        return Ok(None);
    };
    if pending.snapshot.present && after != pending.snapshot {
        return Err(stale());
    }

    // Test the new key in a separate connection, with neither a password,
    // a shared SSH connection, nor an agent. The profile update stays a local plan.
    let login_result = login(binding, &pin, run, || {
        binding.verify()?;
        session.gate.at_preview_revision(session.revision, || {
            session.store.can_dispatch(&pending, false)
        })
    });
    let local_state = binding.verify();
    if [&login_result, &local_state].iter().any(|result| {
        result
            .as_ref()
            .is_err_and(|error| error.code == ErrorCode::HostKeyChanged)
    }) {
        return Err(if after.written {
            host_changed_after_write()
        } else {
            host_changed()
        });
    }
    let verified = login_result.is_ok() && local_state.is_ok();
    let profile_plan = if verified && session.verify().is_ok() {
        changes::switch_key(&binding.profile, &binding.private, &binding.line, local).ok()
    } else {
        None
    };
    let message = match (verified, after.written) {
        (true, true) => "Ключ добавлен. Независимый вход подтверждён.",
        (true, false) => "Ключ уже присутствует. Независимый вход подтверждён.",
        (false, _) => "Ключ есть в файле, но вход не подтверждён. Сохраните прежний доступ и проверьте настройки сервера.",
    };
    let mut message = message.to_owned();
    if verified && profile_plan.is_none() {
        message.push_str(" Локальный профиль изменился или недоступен. Перечитайте профиль.");
    }
    Ok(Some(InstallResult {
        installed: after.written,
        verified,
        fingerprint: binding.fingerprint.clone(),
        message,
        profile_plan,
    }))
}

fn login(
    binding: &Binding,
    pin: &OperationPin,
    run: impl Fn(&Binding, &[String]) -> Result<Vec<u8>> + Copy,
    dispatch: impl FnOnce() -> Result<bool>,
) -> Result<()> {
    let mut args = binding.args(true, pin)?;
    args.push("exec /usr/bin/id -un".into());
    let mut attempt = Attempt::profile(Kind::Login, &binding.profile)?;
    if !attempt.check(dispatch())? {
        attempt.complete(Ok(()), Status::Stopped)?;
        return Err(stale());
    }
    attempt.run(|| verify_user(&run(binding, &args)?, &binding.profile.user))
}

#[cfg(not(target_os = "macos"))]
fn noninteractive(path: &Path) -> bool {
    keys::read_private_header(&guard::expand_home(path))
        .is_some_and(|header| !keys::is_encrypted_private_key(&header))
}

fn exchange<'a>(
    window: &'a tauri::WebviewWindow,
    session: &'a Session<'_>,
    english: bool,
) -> impl Fn(&Binding, &[String]) -> Result<Vec<u8>> + Copy + 'a {
    move |binding, args| {
        #[cfg(target_os = "macos")]
        {
            // A native credential prompt can outlive a page or profile change.
            // Revalidate on the broker worker before releasing the answer.
            let expected = binding.clone();
            let store = session.store.clone();
            let gate = session.gate.clone();
            let epoch = session.epoch;
            let revision = session.revision;
            let revalidate = Arc::new(move || {
                let current = Session {
                    store: &store,
                    gate: &gate,
                    epoch,
                    revision,
                };
                current.verify()?;
                expected.verify()?;
                current.verify()
            });
            super::prompt::exchange(
                window,
                &binding.profile,
                revision,
                english,
                args,
                revalidate,
                || {
                    session
                        .store
                        .state()
                        .is_ok_and(|state| state.epoch == session.epoch)
                },
            )
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (window, english);
            let identity = args.windows(2).find(|arg| arg[0] == "-i");
            if !identity.is_some_and(|pair| noninteractive(Path::new(&pair[1]))) {
                return Err(interactive_unsupported());
            }
            binding.verify()?;
            session.verify()?;
            super::batch_output(args, 4097)
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn interactive_unsupported() -> CoreError {
    CoreError::new(
        ErrorCode::Unsupported,
        "Для установки в Windows нужны ключи без парольной фразы. Для входа с паролем или парольной фразой откройте внешний терминал.",
    )
}

#[tauri::command]
pub(crate) async fn plan_install_own_key(
    shown: ServerProfile,
    private_path: String,
    key_fingerprint: String,
    revision: u64,
    window: tauri::WebviewWindow,
    language: String,
    store: tauri::State<'_, Installs>,
    gate: tauri::State<'_, AppLock>,
) -> Result<InstallPlan> {
    if window.label() != "main" || !matches!(language.as_str(), "en" | "ru") {
        return Err(CoreError::invalid(
            "Параметры подтверждения не поддерживаются.",
        ));
    }
    let store = store.inner().clone();
    let gate = gate.inner().clone();
    let epoch = Session::new(&store, &gate, revision)?.epoch;
    crate::blocking(move || {
        let session = Session {
            store: &store,
            gate: &gate,
            revision,
            epoch,
        };
        prepare(
            &session,
            &shown,
            Path::new(&private_path),
            &key_fingerprint,
            exchange(&window, &session, language == "en"),
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn apply_install_own_key(
    plan_id: String,
    digest: String,
    host: String,
    revision: u64,
    language: String,
    window: tauri::WebviewWindow,
    local: tauri::State<'_, Registry<LocalPlan>>,
    store: tauri::State<'_, Installs>,
    gate: tauri::State<'_, AppLock>,
) -> Result<Option<InstallResult>> {
    if window.label() != "main" || !matches!(language.as_str(), "en" | "ru") {
        return Err(CoreError::invalid(
            "Параметры подтверждения не поддерживаются.",
        ));
    }
    let store = store.inner().clone();
    let gate = gate.inner().clone();
    let local = local.inner().clone();
    let epoch = Session::new(&store, &gate, revision)?.epoch;
    crate::blocking(move || {
        let session = Session {
            store: &store,
            gate: &gate,
            revision,
            epoch,
        };
        let request = Apply {
            id: &plan_id,
            digest: &digest,
            host: &host,
            english: language == "en",
        };
        apply(
            &session,
            request,
            exchange(&window, &session, language == "en"),
            &local,
            |prompt, pending| {
                let store = store.clone();
                let gate = gate.clone();
                let id = pending.id.clone();
                let epoch = pending.epoch;
                let created = pending.created;
                let expires_at_ms = pending.expires_at_ms;
                preview_dialog::confirm_install(&window, prompt, move || {
                    gate.check_preview_revision(revision).is_ok()
                        && fresh(created, expires_at_ms, now())
                        && store.waiting(&id, epoch)
                })
            },
        )
    })
    .await
}

#[tauri::command]
pub(crate) fn cancel_install_own_key(
    plan_id: String,
    digest: String,
    store: tauri::State<'_, Installs>,
) -> Result<()> {
    store.cancel(&plan_id, &digest)
}

#[cfg(test)]
pub(super) mod tests;
