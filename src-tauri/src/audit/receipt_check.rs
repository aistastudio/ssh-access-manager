//! Protected, one-shot observations for a receipt's standard SSH account.

use super::{
    receipt_auth,
    receipt_marker::{self, MarkerResult},
    receipts::ReceiptStore,
    ScanControl,
};
use crate::{
    app_lock::{managed_plan::ensure_revision, AppLock},
    changes, commands, connect, keygen, preview_probe,
};
use serde::Serialize;
use ssh_access_core::{
    access_plan::{recovery::RecoveryReceipt, AccessSnapshot, FileVersion},
    connect::Target,
    hostkey::{HostTrust, TrustStatus},
    keygen::now_ms,
    profiles::ServerProfile,
    ErrorCode,
};
use std::{
    collections::{HashMap, VecDeque},
    path::Path,
    sync::{Arc, Mutex},
};

pub(crate) mod selection;

const KEY_FILE: &str = ".ssh/authorized_keys";
const CANCELLED_REQUESTS: usize = 32;
const MAX_ONE_SHOT_IDS: usize = 16_384;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "code")]
pub(crate) enum CheckError {
    AppLocked,
    PlanStale,
    Unavailable,
    HostKeyChanged,
    UnsupportedSource,
    KeyMismatch,
    Incomplete,
    MarkerUnavailable,
    Cancelled,
    Busy,
    KeyLocked,
    AgentUnavailable,
    AgentKeyMissing,
    AgentSignFailed,
    AuthRejected,
    LoginUnconfirmed,
    KeyUnsupported,
    SelectedKeyMismatch,
}

type Result<T> = std::result::Result<T, CheckError>;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum FileState {
    Desired,
    Original,
    Different,
    Absent,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Login {
    Profile,
    Candidate,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct CheckResult {
    checked_at_ms: u64,
    file: FileState,
    listed: bool,
    login: Login,
    context_changed: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct LoginResult {
    checked_at_ms: u64,
    login: Login,
}

#[derive(Clone, Default)]
pub(crate) struct ReceiptChecks {
    slots: Arc<Mutex<CheckSlots>>,
}

#[derive(Default)]
struct CheckSlots {
    active: Option<ActiveCheck>,
    cancelled: VecDeque<String>,
    one_shot_ids: HashMap<String, RequestIdState>,
}

enum RequestKind {
    File,
    Marker,
    Login,
}

enum RequestIdState {
    Submitted,
    CancelledBeforeSubmission,
}

struct ActiveCheck {
    id: String,
    control: Arc<ScanControl>,
}

struct Reservation {
    checks: ReceiptChecks,
    control: Arc<ScanControl>,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut slots = self
            .checks
            .slots
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        slots.active = None;
    }
}

impl ReceiptChecks {
    fn reserve(&self, id: String, control: ScanControl, kind: RequestKind) -> Result<Reservation> {
        if !lower_hex(&id, 32) {
            return Err(CheckError::PlanStale);
        }
        let mut slots = self.slots.lock().map_err(|_| CheckError::Unavailable)?;
        if matches!(kind, RequestKind::Login | RequestKind::Marker) {
            match slots.one_shot_ids.get(&id) {
                Some(RequestIdState::Submitted) => return Err(CheckError::PlanStale),
                Some(RequestIdState::CancelledBeforeSubmission) => {
                    return Err(CheckError::Cancelled)
                }
                None => {}
            }
            // A replay must remain denied even after completion or relocking.
            // At capacity, existing IDs remain reserved and new one-shot requests fail closed.
            if slots.one_shot_ids.len() == MAX_ONE_SHOT_IDS {
                return Err(CheckError::Unavailable);
            }
            slots
                .one_shot_ids
                .insert(id.clone(), RequestIdState::Submitted);
        }
        if slots.cancelled.contains(&id) {
            return Err(CheckError::Cancelled);
        }
        if slots.active.is_some() {
            return Err(CheckError::Busy);
        }
        let control = Arc::new(control);
        slots.active = Some(ActiveCheck {
            id,
            control: control.clone(),
        });
        Ok(Reservation {
            checks: self.clone(),
            control,
        })
    }

    fn cancel(&self, id: &str) -> Result<()> {
        if !lower_hex(id, 32) {
            return Err(CheckError::PlanStale);
        }
        let mut slots = self.slots.lock().map_err(|_| CheckError::Unavailable)?;
        if let Some(check) = slots.active.as_ref().filter(|check| check.id == id) {
            check.control.cancel();
        }
        // Cancellation can arrive before IPC dispatches the operation. Preserve
        // that denial for the lifetime of the registry, even under churn.
        if slots.one_shot_ids.len() < MAX_ONE_SHOT_IDS {
            slots
                .one_shot_ids
                .entry(id.to_owned())
                .or_insert(RequestIdState::CancelledBeforeSubmission);
        }
        // The synchronous cancel command can arrive before IPC schedules the
        // check. Keep recent cancelled IDs so a queued check cannot start.
        if !slots.cancelled.iter().any(|cancelled| cancelled == id) {
            if slots.cancelled.len() == CANCELLED_REQUESTS {
                slots.cancelled.pop_front();
            }
            slots.cancelled.push_back(id.to_owned());
        }
        Ok(())
    }

    pub(crate) fn reset(&self) {
        let slots = self.slots.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(check) = slots.active.as_ref() {
            check.control.cancel();
        }
    }
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn session(gate: &AppLock, revision: u64) -> Result<()> {
    ensure_revision(gate, revision).map_err(|_| CheckError::AppLocked)
}

fn fresh(gate: &AppLock, revision: u64, control: &ScanControl) -> Result<()> {
    session(gate, revision)?;
    if control.stopped() {
        return Err(CheckError::Cancelled);
    }
    Ok(())
}

struct Request<'a> {
    root: &'a Path,
    gate: &'a AppLock,
    revision: u64,
    shown: &'a ServerProfile,
    receipt_id: &'a str,
    control: &'a ScanControl,
}

type Probe<'a> = dyn Fn(&ServerProfile, &str, &str, &ScanControl) -> ssh_access_core::Result<(AccessSnapshot, bool)>
    + 'a;

type MarkerProbe<'a> = dyn Fn(
        &ServerProfile,
        &str,
        &RecoveryReceipt,
        &ScanControl,
    ) -> ssh_access_core::Result<MarkerResult>
    + 'a;

type Authenticate<'a> =
    dyn Fn(&ServerProfile, &Path, &str, &ScanControl) -> ssh_access_core::Result<()> + 'a;

struct Sources<'a, T: ?Sized> {
    trust: &'a dyn Fn(ServerProfile) -> HostTrust,
    fingerprint: &'a dyn Fn(&Path) -> ssh_access_core::Result<String>,
    observe: &'a T,
}

const LIVE: Sources<'static, Probe<'static>> = Sources {
    trust: &connect::host_trust,
    fingerprint: &identity_fingerprint,
    observe: &preview_probe::read_receipt,
};

const LIVE_MARKER: Sources<'static, MarkerProbe<'static>> = Sources {
    trust: &connect::host_trust,
    fingerprint: &identity_fingerprint,
    observe: &receipt_marker::read,
};

const LIVE_LOGIN: Sources<'static, Authenticate<'static>> = Sources {
    trust: &connect::host_trust,
    fingerprint: &selection::fingerprint,
    observe: &receipt_auth::authenticate,
};

fn identity_fingerprint(path: &Path) -> ssh_access_core::Result<String> {
    keygen::inspect_identity(path).map(|key| key.fingerprint)
}

struct BoundReceipt {
    profile: ServerProfile,
    receipt: RecoveryReceipt,
    vault_revision: String,
    profile_fingerprint: String,
    profile_login: Login,
}

impl Request<'_> {
    fn check(&self) -> Result<()> {
        fresh(self.gate, self.revision, self.control)
    }

    fn profile(&self) -> Result<ServerProfile> {
        changes::read_profile_snapshot(self.root, self.shown).map_err(|_| CheckError::PlanStale)
    }

    fn lookup(&self, store: &mut ReceiptStore) -> Result<(RecoveryReceipt, String)> {
        let opened = store.find_history(self.root, self.receipt_id, now_ms());
        self.check()?;
        opened
            .map_err(|_| CheckError::Unavailable)?
            .ok_or(CheckError::PlanStale)
    }

    fn bind<T: ?Sized>(
        &self,
        store: &mut ReceiptStore,
        sources: &Sources<'_, T>,
    ) -> Result<BoundReceipt> {
        self.check()?;
        if !lower_hex(self.receipt_id, 64) {
            return Err(CheckError::PlanStale);
        }
        let profile = self.profile()?;
        self.check()?;
        let (receipt, vault_revision) = self.lookup(store)?;
        let login = login_context(&profile, &receipt, sources);
        self.check()?;
        let (profile_fingerprint, profile_login) = login?;
        Ok(BoundReceipt {
            profile,
            receipt,
            vault_revision,
            profile_fingerprint,
            profile_login,
        })
    }

    fn revalidate<T: ?Sized>(
        &self,
        store: &mut ReceiptStore,
        bound: &BoundReceipt,
        sources: &Sources<'_, T>,
    ) -> Result<()> {
        self.check()?;
        let (receipt, revision) = self.lookup(store)?;
        if receipt != bound.receipt || revision != bound.vault_revision {
            return Err(CheckError::PlanStale);
        }
        let current = self.profile()?;
        let login = login_context(&current, &receipt, sources);
        self.check()?;
        let (fingerprint, login) = login?;
        if fingerprint != bound.profile_fingerprint || login != bound.profile_login {
            return Err(CheckError::KeyMismatch);
        }
        Ok(())
    }

    fn run(&self, sources: Sources<'_, Probe<'_>>) -> Result<CheckResult> {
        let mut store = ReceiptStore::default();
        let bound = self.bind(&mut store, &sources)?;
        // The probe checks the saved profile and exact identity again at spawn.
        let observation = (sources.observe)(
            &bound.profile,
            &bound.profile_fingerprint,
            bound.receipt.candidate(),
            self.control,
        );
        let checked_at_ms = now_ms();
        self.revalidate(&mut store, &bound, &sources)?;
        let (snapshot, listed) = observation.map_err(|error| match error.code {
            ErrorCode::HostKeyChanged => CheckError::HostKeyChanged,
            ErrorCode::PlanStale => CheckError::PlanStale,
            ErrorCode::Unsupported => CheckError::UnsupportedSource,
            _ => CheckError::Incomplete,
        })?;
        // The captured time is when this read returned, even if revalidation
        // required more local work after the SSH process exited.
        summarize(
            &bound.receipt,
            &snapshot,
            listed,
            bound.profile_login,
            checked_at_ms,
        )
    }

    fn run_marker(&self, sources: Sources<'_, MarkerProbe<'_>>) -> Result<MarkerResult> {
        let mut store = ReceiptStore::default();
        let bound = self.bind(&mut store, &sources)?;
        let started = now_ms();
        let observation = (sources.observe)(
            &bound.profile,
            &bound.profile_fingerprint,
            &bound.receipt,
            self.control,
        );
        self.check()?;
        if matches!(&observation, Err(err) if err.code == ErrorCode::HostKeyChanged) {
            return Err(CheckError::HostKeyChanged);
        }
        self.revalidate(&mut store, &bound, &sources)?;
        let result = observation.map_err(|error| match error.code {
            ErrorCode::PlanStale => CheckError::PlanStale,
            _ => CheckError::MarkerUnavailable,
        })?;
        if started < bound.receipt.started_at_ms()
            || !(started..=now_ms()).contains(&result.checked_at_ms)
        {
            return Err(CheckError::PlanStale);
        }
        Ok(result)
    }

    // Only the explicit IPC action can select the agent. Neither transport
    // retries via the other, even if an identity changes under the picker.
    fn live_login(
        &self,
        private_path: &Path,
        fingerprint: &str,
        use_agent: bool,
    ) -> Result<LoginResult> {
        let mut sources = LIVE_LOGIN;
        if use_agent {
            sources.observe = &receipt_auth::authenticate_agent;
        }
        self.run_login(private_path, fingerprint, sources)
    }

    fn run_login(
        &self,
        private_path: &Path,
        fingerprint: &str,
        sources: Sources<'_, Authenticate<'_>>,
    ) -> Result<LoginResult> {
        let mut store = ReceiptStore::default();
        let bound = self.bind(&mut store, &sources)?;
        let login =
            receipt_login(&bound.receipt, fingerprint).ok_or(CheckError::SelectedKeyMismatch)?;
        let selected = check_selected_key(private_path, fingerprint, sources.fingerprint);
        self.check()?;
        selected?;
        // Local key inspection can block. Recheck the binding before handing
        // off to the transport, which opens and verifies the raw key itself.
        self.revalidate(&mut store, &bound, &sources)?;
        let observation =
            (sources.observe)(&bound.profile, private_path, fingerprint, self.control);
        let checked_at_ms = now_ms();
        self.check()?;
        // A missing local identity must not mask a host-key alert, even
        // when the selected identity is also the profile key.
        if matches!(&observation, Err(error) if error.code == ErrorCode::HostKeyChanged) {
            return Err(CheckError::HostKeyChanged);
        }
        let observed_key = check_selected_key(private_path, fingerprint, sources.fingerprint);
        self.revalidate(&mut store, &bound, &sources)?;
        observed_key?;
        if checked_at_ms < bound.receipt.started_at_ms() || checked_at_ms > now_ms() {
            return Err(CheckError::PlanStale);
        }
        observation.map_err(|error| match error.code {
            ErrorCode::HostKeyChanged => CheckError::HostKeyChanged,
            ErrorCode::PlanStale => CheckError::PlanStale,
            ErrorCode::KeyLocked => CheckError::KeyLocked,
            ErrorCode::AgentUnavailable => CheckError::AgentUnavailable,
            ErrorCode::AgentKeyMissing => CheckError::AgentKeyMissing,
            ErrorCode::AgentSignFailed => CheckError::AgentSignFailed,
            ErrorCode::AuthRejected => CheckError::AuthRejected,
            ErrorCode::Unsupported => CheckError::KeyUnsupported,
            ErrorCode::InvalidInput => CheckError::SelectedKeyMismatch,
            _ => CheckError::LoginUnconfirmed,
        })?;
        Ok(LoginResult {
            checked_at_ms,
            login,
        })
    }
}

fn check_selected_key(
    private_path: &Path,
    fingerprint: &str,
    inspect: &dyn Fn(&Path) -> ssh_access_core::Result<String>,
) -> Result<()> {
    let actual = inspect(private_path).map_err(|error| match error.code {
        ErrorCode::Unsupported => CheckError::KeyUnsupported,
        _ => CheckError::SelectedKeyMismatch,
    })?;
    if actual != fingerprint {
        return Err(CheckError::SelectedKeyMismatch);
    }
    Ok(())
}

fn login_context<T: ?Sized>(
    profile: &ServerProfile,
    receipt: &RecoveryReceipt,
    sources: &Sources<'_, T>,
) -> Result<(String, Login)> {
    let before = &receipt.draft().before;
    if receipt.managed_target().is_some()
        || !receipt.draft().desired_files.contains_key(KEY_FILE)
        || before
            .files
            .keys()
            .any(|path| !matches!(path.as_str(), "home" | ".ssh" | KEY_FILE))
    {
        return Err(CheckError::UnsupportedSource);
    }
    let endpoint = Target {
        host: profile.host.clone(),
        port: profile.port,
        user: Some(profile.user.clone()),
    };
    if endpoint != before.endpoint
        || profile.user != before.account
        || profile.user != receipt.draft().initiator
        || receipt.started_at_ms() > now_ms()
    {
        return Err(CheckError::PlanStale);
    }
    if profile.method != "key" || !super::safe_name(&profile.user) {
        return Err(CheckError::UnsupportedSource);
    }
    let trust = (sources.trust)(profile.clone());
    if trust.status != TrustStatus::Verified
        || trust.fingerprint.as_deref() != Some(&before.observed_host_fingerprint)
    {
        return Err(CheckError::HostKeyChanged);
    }
    let path = profile
        .identity_path
        .as_deref()
        .map(Path::new)
        .ok_or(CheckError::KeyMismatch)?;
    let fingerprint = (sources.fingerprint)(path).map_err(|_| CheckError::KeyMismatch)?;
    let login = receipt_login(receipt, &fingerprint).ok_or(CheckError::KeyMismatch)?;
    Ok((fingerprint, login))
}

fn receipt_login(receipt: &RecoveryReceipt, fingerprint: &str) -> Option<Login> {
    if fingerprint == receipt.login() {
        Some(Login::Profile)
    } else if fingerprint == receipt.candidate() {
        Some(Login::Candidate)
    } else {
        None
    }
}

fn summarize(
    receipt: &RecoveryReceipt,
    observed: &AccessSnapshot,
    listed: bool,
    login: Login,
    checked_at_ms: u64,
) -> Result<CheckResult> {
    let draft = receipt.draft();
    let before = &draft.before;
    if checked_at_ms < receipt.started_at_ms() {
        return Err(CheckError::PlanStale);
    }
    if observed.endpoint != before.endpoint || observed.account != before.account {
        return Err(CheckError::Incomplete);
    }
    if observed.host_trust.status != TrustStatus::Verified
        || observed.host_trust.fingerprint.as_deref() != Some(&before.observed_host_fingerprint)
        || observed.observed_host_fingerprint != before.observed_host_fingerprint
    {
        return Err(CheckError::HostKeyChanged);
    }
    let current = observed.files.get(KEY_FILE).ok_or(CheckError::Incomplete)?;
    // The preview hashes intended metadata separately from observed inode
    // metadata. They are in different domains, so report content matches only.
    let content = |version| match version {
        FileVersion::Absent => None,
        FileVersion::Present { content, .. } => Some(content),
    };
    let file = match *current {
        FileVersion::Absent if listed => return Err(CheckError::Incomplete),
        FileVersion::Absent => FileState::Absent,
        FileVersion::Present { content: hash, .. } => {
            if draft.desired_files.get(KEY_FILE).copied().and_then(content) == Some(hash) {
                FileState::Desired
            } else if before.files.get(KEY_FILE).copied().and_then(content) == Some(hash) {
                FileState::Original
            } else {
                FileState::Different
            }
        }
    };
    let context_changed = observed.source != before.source
        || observed.policy_version != before.policy_version
        || observed.authorization_version != before.authorization_version;
    Ok(CheckResult {
        checked_at_ms,
        file,
        listed,
        login,
        context_changed,
    })
}

// Keep the reservation alive across the worker boundary. A relock or
// cancellation after the probe finishes still invalidates its result.
#[allow(clippy::too_many_arguments)]
async fn dispatch<T: Send + 'static>(
    shown: ServerProfile,
    revision: u64,
    receipt_id: String,
    request_id: String,
    gate: &AppLock,
    checks: &ReceiptChecks,
    kind: RequestKind,
    work: impl FnOnce(&Request<'_>) -> Result<T> + Send + 'static,
) -> Result<T> {
    let reservation = checks.reserve(request_id, ScanControl::for_receipt(gate, revision), kind)?;
    session(gate, revision)?;
    let worker_gate = gate.clone();
    let (result, reservation) = tauri::async_runtime::spawn_blocking(move || {
        let root = commands::app_paths().data_dir;
        let result = work(&Request {
            root: &root,
            gate: &worker_gate,
            revision,
            shown: &shown,
            receipt_id: &receipt_id,
            control: &reservation.control,
        });
        (result, reservation)
    })
    .await
    .map_err(|_| CheckError::Unavailable)?;
    fresh(gate, revision, &reservation.control)?;
    result
}

#[tauri::command]
pub(crate) async fn check_access_receipt(
    shown: ServerProfile,
    revision: u64,
    receipt_id: String,
    request_id: String,
    gate: tauri::State<'_, AppLock>,
    checks: tauri::State<'_, ReceiptChecks>,
) -> Result<CheckResult> {
    dispatch(
        shown,
        revision,
        receipt_id,
        request_id,
        &gate,
        &checks,
        RequestKind::File,
        |request| request.run(LIVE),
    )
    .await
}

#[tauri::command]
pub(crate) async fn check_receipt_marker(
    shown: ServerProfile,
    revision: u64,
    receipt_id: String,
    request_id: String,
    gate: tauri::State<'_, AppLock>,
    checks: tauri::State<'_, ReceiptChecks>,
) -> Result<MarkerResult> {
    dispatch(
        shown,
        revision,
        receipt_id,
        request_id,
        &gate,
        &checks,
        RequestKind::Marker,
        |request| request.run_marker(LIVE_MARKER),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub(crate) async fn verify_receipt_login(
    shown: ServerProfile,
    revision: u64,
    receipt_id: String,
    request_id: String,
    private_path: String,
    fingerprint: String,
    use_agent: bool,
    gate: tauri::State<'_, AppLock>,
    checks: tauri::State<'_, ReceiptChecks>,
) -> Result<LoginResult> {
    dispatch(
        shown,
        revision,
        receipt_id,
        request_id,
        &gate,
        &checks,
        RequestKind::Login,
        move |request| request.live_login(Path::new(&private_path), &fingerprint, use_agent),
    )
    .await
}

#[tauri::command]
pub(crate) fn cancel_access_receipt_check(
    request_id: String,
    checks: tauri::State<'_, ReceiptChecks>,
) -> Result<()> {
    checks.cancel(&request_id)
}

#[cfg(test)]
pub(crate) fn integration_check(
    root: &Path,
    gate: &AppLock,
    shown: &ServerProfile,
    receipt_id: &str,
) -> Result<serde_json::Value> {
    use crate::app_lock::managed_plan::session_revision;

    let revision = session_revision(gate).map_err(|_| CheckError::AppLocked)?;
    let result = Request {
        root,
        gate,
        revision,
        shown,
        receipt_id,
        control: &ScanControl::for_receipt(gate, revision),
    }
    .run(LIVE)?;
    serde_json::to_value(result).map_err(|_| CheckError::Unavailable)
}

#[cfg(test)]
pub(crate) fn integration_marker(
    root: &Path,
    gate: &AppLock,
    shown: &ServerProfile,
    receipt_id: &str,
) -> Result<serde_json::Value> {
    use crate::app_lock::managed_plan::session_revision;

    let revision = session_revision(gate).map_err(|_| CheckError::AppLocked)?;
    let result = Request {
        root,
        gate,
        revision,
        shown,
        receipt_id,
        control: &ScanControl::for_receipt(gate, revision),
    }
    .run_marker(LIVE_MARKER)?;
    serde_json::to_value(result).map_err(|_| CheckError::Unavailable)
}

#[cfg(test)]
pub(crate) fn integration_login(
    root: &Path,
    gate: &AppLock,
    shown: &ServerProfile,
    receipt_id: &str,
    private_path: &Path,
    fingerprint: &str,
    use_agent: bool,
) -> Result<serde_json::Value> {
    use crate::app_lock::managed_plan::session_revision;

    let revision = session_revision(gate).map_err(|_| CheckError::AppLocked)?;
    let result = Request {
        root,
        gate,
        revision,
        shown,
        receipt_id,
        control: &ScanControl::for_receipt(gate, revision),
    }
    .live_login(private_path, fingerprint, use_agent)?;
    serde_json::to_value(result).map_err(|_| CheckError::Unavailable)
}

#[cfg(test)]
pub(crate) fn integration_cancel(checks: &ReceiptChecks, request_id: &str) -> Result<()> {
    checks.cancel(request_id)
}

#[cfg(test)]
pub(crate) fn integration_login_once(
    gate: &AppLock,
    shown: &ServerProfile,
    receipt_id: &str,
    checks: &ReceiptChecks,
    request_id: &str,
    key: (&Path, &str),
) -> Result<serde_json::Value> {
    use crate::app_lock::managed_plan::session_revision;

    let revision = session_revision(gate).map_err(|_| CheckError::AppLocked)?;
    let (path, fingerprint) = (key.0.to_owned(), key.1.to_owned());
    let result = tauri::async_runtime::block_on(dispatch(
        shown.clone(),
        revision,
        receipt_id.into(),
        request_id.into(),
        gate,
        checks,
        RequestKind::Login,
        move |request| request.live_login(&path, &fingerprint, false),
    ))?;
    serde_json::to_value(result).map_err(|_| CheckError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app_lock::managed_plan::{fixture_gate, fixture_relock, fixture_unlock, session_revision},
        audit::receipt_sample,
    };
    use serde_json::json;
    use ssh_access_core::{
        access_plan::{AccessPlan, AccessPlanDraft, PlanTime},
        keys::fingerprint::fingerprint_of_blob,
        profiles, CoreError,
    };
    use std::{cell::Cell, fs, time::Instant};

    fn file(content: u8, metadata: u8) -> FileVersion {
        FileVersion::Present {
            content: [content; 32],
            metadata: [metadata; 32],
        }
    }

    fn start(draft: AccessPlanDraft, time: u64) -> RecoveryReceipt {
        let before = draft.before.clone();
        let now = PlanTime {
            unix_ms: time,
            monotonic: Instant::now(),
        };
        let mut plan = AccessPlan::prepare(draft, now).unwrap();
        let reference = plan.reference().clone();
        let nonce = [2; 16];
        plan.confirm(&reference, &before.endpoint.host, nonce, now)
            .unwrap();
        plan.begin(&reference, nonce, &before, now).unwrap();
        plan.recovery_receipt(
            &fingerprint_of_blob(b"test profile"),
            &fingerprint_of_blob(b"test candidate"),
        )
        .unwrap()
    }

    fn draft() -> AccessPlanDraft {
        let mut draft = receipt_sample::receipt("receipt-check", 7).draft().clone();
        draft.initiator = draft.before.account.clone();
        draft.before.files.insert(KEY_FILE.into(), file(6, 3));
        draft
    }

    struct Fixture {
        root: tempfile::TempDir,
        gate: AppLock,
        checks: ReceiptChecks,
        profile: ServerProfile,
        receipt: RecoveryReceipt,
        receipt_id: String,
    }

    impl Fixture {
        fn new(receipt: RecoveryReceipt) -> Self {
            let root = tempfile::tempdir().unwrap();
            let checks = ReceiptChecks::default();
            fixture_gate(root.path()).unwrap();
            let gate = AppLock::with_checks(root.path().into(), Default::default(), checks.clone());
            fixture_unlock(&gate).unwrap();
            let before = &receipt.draft().before;
            let profile = ServerProfile {
                id: "receipt-profile".into(),
                alias: "test".into(),
                name: "Synthetic profile".into(),
                config_source: None,
                host: before.endpoint.host.clone(),
                port: before.endpoint.port,
                user: before.account.clone(),
                method: "key".into(),
                identity_path: Some("fixture-key".into()),
                host_key_verified: true,
                host_key_fingerprint: Some(before.observed_host_fingerprint.clone()),
                created_at_ms: 10,
                last_checked_ms: None,
            };
            profiles::save(root.path(), std::slice::from_ref(&profile)).unwrap();
            #[cfg(windows)]
            fs::File::create(root.path().join("profiles.lock")).unwrap();
            let mut store = ReceiptStore::default();
            store.insert(root.path(), &receipt).unwrap();
            let rows = store
                .summaries(
                    root.path(),
                    &before.endpoint,
                    profile.host_key_fingerprint.as_deref(),
                    u64::MAX,
                )
                .unwrap();
            assert_eq!(rows.len(), 1);
            Self {
                root,
                gate,
                checks,
                profile,
                receipt,
                receipt_id: rows[0].receipt_id.clone(),
            }
        }

        fn request<'a>(&'a self, control: &'a ScanControl) -> Request<'a> {
            Request {
                root: self.root.path(),
                gate: &self.gate,
                revision: session_revision(&self.gate).unwrap(),
                shown: &self.profile,
                receipt_id: &self.receipt_id,
                control,
            }
        }

        fn trust(&self) -> HostTrust {
            self.receipt.draft().before.host_trust.clone()
        }

        fn observe(&self) -> ssh_access_core::Result<(AccessSnapshot, bool)> {
            let draft = self.receipt.draft();
            let mut snapshot = draft.before.clone();
            snapshot.files.insert(KEY_FILE.into(), file(7, 9));
            Ok((snapshot, true))
        }

        fn sealed(&self) -> Vec<u8> {
            fs::read(self.root.path().join("access-receipts/access-audits.vault")).unwrap()
        }
    }

    fn denied_probe(
        _: &ServerProfile,
        _: &str,
        _: &str,
        _: &ScanControl,
    ) -> ssh_access_core::Result<(AccessSnapshot, bool)> {
        panic!("receipt must be denied before SSH")
    }

    fn denied_login(
        _: &ServerProfile,
        _: &Path,
        _: &str,
        _: &ScanControl,
    ) -> ssh_access_core::Result<()> {
        panic!("receipt login must be denied before SSH")
    }

    #[test]
    fn uses_exact_opaque_id_and_returns_only_current_content_and_listing() {
        let fixture = Fixture::new(start(draft(), 10_000));
        let control = ScanControl::default();
        let request = fixture.request(&control);
        let result = |id: &str, fingerprint: &str| {
            Request {
                receipt_id: id,
                ..request
            }
            .run(Sources {
                trust: &|_| fixture.trust(),
                fingerprint: &|_| Ok(fingerprint.to_owned()),
                observe: &|shown, login, candidate, _| {
                    assert_eq!(*shown, fixture.profile);
                    assert!(
                        login == fixture.receipt.login() || login == fixture.receipt.candidate()
                    );
                    assert_eq!(candidate, fixture.receipt.candidate());
                    fixture.observe()
                },
            })
        };
        let bytes = fixture.sealed();
        let login = fixture.receipt.login();
        for id in [
            &fixture.receipt_id[..12],
            fixture.receipt.reference().id.as_str(),
            &"0".repeat(64),
            &fixture.receipt_id.to_uppercase(),
        ] {
            assert_eq!(result(id, login), Err(CheckError::PlanStale));
        }
        for (fingerprint, role) in [
            (login, "profile"),
            (fixture.receipt.candidate(), "candidate"),
        ] {
            let before = now_ms();
            let result = result(&fixture.receipt_id, fingerprint).unwrap();
            assert!(result.checked_at_ms >= before);
            let time = result.checked_at_ms;
            assert_eq!(
                serde_json::to_value(result).unwrap(),
                json!({
                    "checked_at_ms": time,
                    "file": "desired",
                    "listed": true,
                    "login": role,
                    "context_changed": false
                })
            );
        }
        assert_eq!(fixture.sealed(), bytes);
    }

    #[test]
    fn rejects_wrong_actor_future_start_managed_or_other_file_sources() {
        let mut wrong_actor = draft();
        wrong_actor.initiator = "another actor".into();
        let mut other_source = draft();
        other_source
            .before
            .files
            .insert(".ssh/authorized_keys2".into(), file(8, 3));
        for (receipt, expected) in [
            (start(wrong_actor, 10_000), CheckError::PlanStale),
            (start(draft(), now_ms() + 60_000), CheckError::Unavailable),
            (start(other_source, 10_000), CheckError::UnsupportedSource),
            (
                receipt_sample::managed_receipt("managed-check", 7),
                CheckError::UnsupportedSource,
            ),
        ] {
            let fixture = Fixture::new(receipt);
            let result = fixture.request(&ScanControl::default()).run(Sources {
                trust: &|_| panic!("must reject unsupported receipt before trust lookup"),
                fingerprint: &|_| panic!("must reject unsupported receipt before key lookup"),
                observe: &denied_probe,
            });
            assert_eq!(result, Err(expected));
        }
    }

    #[test]
    fn rejects_password_changed_pin_wrong_key_and_changed_profile_before_ssh() {
        let mut fixture = Fixture::new(start(draft(), 10_000));
        let missing = |_: &Path| panic!("the key must not be inspected");
        let trust = fixture.trust();
        let control = ScanControl::default();
        let result = fixture.request(&control).run(Sources {
            trust: &|_| HostTrust {
                status: TrustStatus::Compromised,
                ..trust.clone()
            },
            fingerprint: &missing,
            observe: &denied_probe,
        });
        assert_eq!(result, Err(CheckError::HostKeyChanged));
        let result = fixture.request(&control).run(Sources {
            trust: &|_| trust.clone(),
            fingerprint: &|_| Ok(fingerprint_of_blob(b"unrelated key")),
            observe: &denied_probe,
        });
        assert_eq!(result, Err(CheckError::KeyMismatch));
        fixture.profile.method = "password".into();
        let run = || {
            fixture.request(&control).run(Sources {
                trust: &|_| panic!("trust lookup requires a valid key profile"),
                fingerprint: &missing,
                observe: &denied_probe,
            })
        };
        assert_eq!(run(), Err(CheckError::PlanStale));
        profiles::save(fixture.root.path(), std::slice::from_ref(&fixture.profile)).unwrap();
        assert_eq!(run(), Err(CheckError::UnsupportedSource));
    }

    #[test]
    fn revalidates_vault_profile_pin_and_key_even_after_the_ssh_result() {
        for expected in [
            CheckError::PlanStale,
            CheckError::HostKeyChanged,
            CheckError::KeyMismatch,
            CheckError::Unavailable,
        ] {
            let fixture = Fixture::new(start(draft(), 10_000));
            let processed = Cell::new(false);
            let control = ScanControl::default();
            let result = fixture.request(&control).run(Sources {
                trust: &|_| {
                    let mut trust = fixture.trust();
                    if processed.get() && expected == CheckError::HostKeyChanged {
                        trust.status = TrustStatus::Compromised;
                    }
                    trust
                },
                fingerprint: &|_| {
                    if processed.get() && expected == CheckError::KeyMismatch {
                        // Even a switch to an otherwise eligible candidate key
                        // cannot publish the result of the previous identity.
                        return Ok(fixture.receipt.candidate().to_owned());
                    }
                    Ok(fixture.receipt.login().to_owned())
                },
                observe: &|_, _, _, _| {
                    assert!(!processed.replace(true));
                    if expected == CheckError::PlanStale {
                        let mut profile = fixture.profile.clone();
                        profile.identity_path = Some("different-key".into());
                        profiles::save(fixture.root.path(), &[profile]).unwrap();
                    }
                    if expected == CheckError::Unavailable {
                        fs::write(
                            fixture
                                .root
                                .path()
                                .join("access-receipts/access-audits.vault"),
                            b"tampered",
                        )
                        .unwrap();
                    }
                    fixture.observe()
                },
            });
            assert!(processed.get());
            assert_eq!(result, Err(expected));
        }
    }

    #[test]
    fn marker_rechecks_session_and_discards_cancelled_stale_and_foreign_results() {
        let fixture = Fixture::new(start(draft(), 10_000));
        let sealed = fixture.sealed();
        let launch = |id: &str, action: &dyn Fn() -> ssh_access_core::Result<MarkerResult>| {
            let reservation =
                fixture
                    .checks
                    .reserve(id.into(), ScanControl::default(), RequestKind::Marker)?;
            let called = Cell::new(false);
            let result = fixture.request(&reservation.control).run_marker(Sources {
                trust: &|_| fixture.trust(),
                fingerprint: &|_| Ok(fixture.receipt.login().into()),
                observe: &|profile, login, receipt, _| {
                    assert!(!called.replace(true));
                    assert_eq!(profile, &fixture.profile);
                    assert_eq!(login, fixture.receipt.login());
                    assert_eq!(receipt, &fixture.receipt);
                    action()
                },
            });
            assert!(called.get());
            result
        };
        let observed = || Ok(receipt_marker::marker_result(now_ms()));
        let first = "a".repeat(32);
        assert!(launch(&first, &observed).is_ok());
        assert_eq!(launch(&first, &observed), Err(CheckError::PlanStale));
        let cancelled = "b".repeat(32);
        assert_eq!(
            launch(&cancelled, &|| {
                fixture.checks.cancel(&cancelled).unwrap();
                observed()
            }),
            Err(CheckError::Cancelled)
        );
        let early = "c".repeat(32);
        fixture.checks.cancel(&early).unwrap();
        assert_eq!(launch(&early, &observed), Err(CheckError::Cancelled));
        assert_eq!(
            launch(&"d".repeat(32), &|| Ok(receipt_marker::marker_result(
                10_000
            ))),
            Err(CheckError::PlanStale)
        );
        for (i, (code, expected)) in [
            (ErrorCode::HostKeyChanged, CheckError::HostKeyChanged),
            (ErrorCode::PlanStale, CheckError::PlanStale),
            (ErrorCode::PartialCoverage, CheckError::MarkerUnavailable),
            (ErrorCode::Io, CheckError::MarkerUnavailable),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                launch(&format!("{i:032x}"), &|| Err(CoreError::new(
                    code,
                    "remote details"
                ))),
                Err(expected)
            );
        }
        assert_eq!(
            launch(&"e".repeat(32), &|| {
                fixture_relock(&fixture.gate).unwrap();
                fixture_unlock(&fixture.gate).unwrap();
                observed()
            }),
            Err(CheckError::AppLocked)
        );
        assert_eq!(
            launch(&"f".repeat(32), &|| {
                let mut profile = fixture.profile.clone();
                profile.port += 1;
                profiles::save(fixture.root.path(), &[profile]).unwrap();
                observed()
            }),
            Err(CheckError::PlanStale)
        );
        assert_eq!(sealed, fixture.sealed());
    }

    #[test]
    fn checks_are_single_flight_and_cancellation_targets_only_the_requested_worker() {
        let checks = ReceiptChecks::default();
        let id = "a".repeat(32);
        let other = "b".repeat(32);
        let reserve = |id| checks.reserve(id, ScanControl::default(), RequestKind::File);
        let reservation = reserve(id.clone()).unwrap();
        assert!(matches!(reserve(other.clone()), Err(CheckError::Busy)));
        checks.cancel(&other).unwrap();
        assert!(!reservation.control.stopped());
        checks.cancel(&id).unwrap();
        assert!(reservation.control.stopped());
        assert!(matches!(reserve(id.clone()), Err(CheckError::Cancelled)));
        drop(reservation);
        assert!(matches!(reserve(other), Err(CheckError::Cancelled)));
        assert!(matches!(
            reserve("A".repeat(32)),
            Err(CheckError::PlanStale)
        ));
        let next = reserve("c".repeat(32)).unwrap();
        assert!(!next.control.stopped());
    }

    #[test]
    fn selected_key_role_is_independent_of_the_current_profile_key() {
        let fixture = Fixture::new(start(draft(), 10_000));
        let bytes = fixture.sealed();
        let control = ScanControl::default();
        let saved = Path::new(fixture.profile.identity_path.as_deref().unwrap());
        let selected = Path::new("selected-key");
        let roles = [
            (fixture.receipt.login(), "profile"),
            (fixture.receipt.candidate(), "candidate"),
        ];
        for (profile_fingerprint, _) in roles {
            for (fingerprint, role) in roles {
                let calls = Cell::new(0);
                let checks = Cell::new(0);
                let start = now_ms();
                let result = fixture
                    .request(&control)
                    .run_login(
                        selected,
                        fingerprint,
                        Sources {
                            trust: &|_| fixture.trust(),
                            fingerprint: &|path| {
                                if path == selected {
                                    checks.set(checks.get() + 1);
                                    return Ok(fingerprint.into());
                                }
                                assert_eq!(path, saved);
                                Ok(profile_fingerprint.into())
                            },
                            observe: &|profile, path, expected, _| {
                                assert_eq!(*profile, fixture.profile);
                                assert_eq!(path, selected);
                                assert_eq!(expected, fingerprint);
                                assert_eq!(checks.get(), 1);
                                calls.set(calls.get() + 1);
                                Ok(())
                            },
                        },
                    )
                    .unwrap();
                assert_eq!(calls.get(), 1);
                assert_eq!(checks.get(), 2);
                assert!(result.checked_at_ms >= start);
                let time = result.checked_at_ms;
                assert_eq!(
                    serde_json::to_value(result).unwrap(),
                    json!({
                        "checked_at_ms": time,
                        "login": role,
                    })
                );
            }
        }
        assert_eq!(fixture.sealed(), bytes);
    }

    #[test]
    fn selected_key_must_match_both_the_receipt_and_the_private_file() {
        let fixture = Fixture::new(start(draft(), 10_000));
        let control = ScanControl::default();
        let selected = Path::new("selected-key");
        let unrelated = fingerprint_of_blob(b"unrelated");
        for (expected, actual, inspections) in [
            (unrelated.as_str(), unrelated.as_str(), 0),
            (fixture.receipt.candidate(), fixture.receipt.login(), 1),
            (fixture.receipt.login(), unrelated.as_str(), 1),
        ] {
            let checked = Cell::new(0);
            let result = fixture.request(&control).run_login(
                selected,
                expected,
                Sources {
                    trust: &|_| fixture.trust(),
                    fingerprint: &|path| {
                        if path == selected {
                            checked.set(checked.get() + 1);
                            return Ok(actual.into());
                        }
                        Ok(fixture.receipt.login().into())
                    },
                    observe: &denied_login,
                },
            );
            assert_eq!(result, Err(CheckError::SelectedKeyMismatch));
            assert_eq!(checked.get(), inspections);
        }
    }

    #[test]
    fn completed_login_is_discarded_when_any_binding_changes() {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Change {
            SelectedKey,
            SavedKey,
            Profile,
            Vault,
            Pin,
            Session,
            Cancel,
        }

        for (change, expected) in [
            (Change::SelectedKey, CheckError::SelectedKeyMismatch),
            (Change::SavedKey, CheckError::KeyMismatch),
            (Change::Profile, CheckError::PlanStale),
            (Change::Vault, CheckError::PlanStale),
            (Change::Pin, CheckError::HostKeyChanged),
            (Change::Session, CheckError::AppLocked),
            (Change::Cancel, CheckError::Cancelled),
        ] {
            let fixture = Fixture::new(start(draft(), 10_000));
            let reached_ssh = Cell::new(false);
            let id = "a".repeat(32);
            let reservation = fixture
                .checks
                .reserve(id.clone(), ScanControl::default(), RequestKind::Login)
                .unwrap();
            let candidate = fixture.receipt.candidate();
            let original = fixture.receipt.login();
            let selected = Path::new("selected-key");
            let result = fixture.request(&reservation.control).run_login(
                selected,
                candidate,
                Sources {
                    trust: &|_| {
                        let mut trust = fixture.trust();
                        if reached_ssh.get() && change == Change::Pin {
                            trust.status = TrustStatus::Compromised;
                        }
                        trust
                    },
                    fingerprint: &|path| {
                        // An eligible key switch after the observation still invalidates it.
                        if path == selected {
                            if reached_ssh.get() && change == Change::SelectedKey {
                                return Ok(original.into());
                            }
                            return Ok(candidate.into());
                        }
                        if reached_ssh.get() && change == Change::SavedKey {
                            return Ok(candidate.into());
                        }
                        Ok(original.into())
                    },
                    observe: &|_, _, _, _| {
                        assert!(!reached_ssh.replace(true));
                        match change {
                            Change::Profile => {
                                let mut profile = fixture.profile.clone();
                                profile.identity_path = Some("different-key".into());
                                profiles::save(fixture.root.path(), &[profile]).unwrap();
                            }
                            Change::Vault => {
                                ReceiptStore::default()
                                    .insert(
                                        fixture.root.path(),
                                        &receipt_sample::receipt("new-receipt", 8),
                                    )
                                    .unwrap();
                            }
                            Change::Session => {
                                fixture_relock(&fixture.gate).unwrap();
                            }
                            Change::Cancel => fixture.checks.cancel(&id).unwrap(),
                            _ => {}
                        }
                        Ok(())
                    },
                },
            );
            assert!(reached_ssh.get());
            assert_eq!(result, Err(expected));
        }
    }

    #[test]
    fn login_transport_has_one_attempt_and_returns_only_typed_errors() {
        let fixture = Fixture::new(start(draft(), 10_000));
        let control = ScanControl::default();
        let candidate = fixture.receipt.candidate();
        let cases = [
            (ErrorCode::KeyLocked, "KeyLocked"),
            (ErrorCode::AgentUnavailable, "AgentUnavailable"),
            (ErrorCode::AgentKeyMissing, "AgentKeyMissing"),
            (ErrorCode::AgentSignFailed, "AgentSignFailed"),
            (ErrorCode::AuthRejected, "AuthRejected"),
            (ErrorCode::PartialCoverage, "LoginUnconfirmed"),
            (ErrorCode::Io, "LoginUnconfirmed"),
            (ErrorCode::Unsupported, "KeyUnsupported"),
            (ErrorCode::InvalidInput, "SelectedKeyMismatch"),
            (ErrorCode::HostKeyChanged, "HostKeyChanged"),
            (ErrorCode::PlanStale, "PlanStale"),
        ];
        for (code, expected) in cases {
            let called = Cell::new(false);
            let result = fixture.request(&control).run_login(
                Path::new("selected-key"),
                candidate,
                Sources {
                    trust: &|_| fixture.trust(),
                    fingerprint: &|_| {
                        if called.get() && code == ErrorCode::HostKeyChanged {
                            return Err(CoreError::invalid(
                                "selected file removed during handshake",
                            ));
                        }
                        Ok(candidate.into())
                    },
                    observe: &|_, _, _, _| {
                        assert!(!called.replace(true));
                        Err(CoreError::retryable(code, "transport details"))
                    },
                },
            );
            assert!(called.get());
            assert_eq!(
                serde_json::to_value(result.unwrap_err()).unwrap(),
                json!({"code": expected})
            );
        }
    }

    #[test]
    fn one_shot_ids_cannot_be_replayed_after_completion_busy_or_early_cancellation() {
        let checks = ReceiptChecks::default();
        let login = |id| checks.reserve(id, ScanControl::default(), RequestKind::Login);
        let first = "a".repeat(32);
        let second = "b".repeat(32);
        let cancelled = "c".repeat(32);
        let reservation = login(first.clone()).unwrap();
        assert!(matches!(login(first.clone()), Err(CheckError::PlanStale)));
        assert!(matches!(login(second.clone()), Err(CheckError::Busy)));
        drop(reservation);
        checks.reset();
        assert!(matches!(login(first.clone()), Err(CheckError::PlanStale)));
        assert!(matches!(login(second), Err(CheckError::PlanStale)));

        checks.cancel(&cancelled).unwrap();
        for id in 0..CANCELLED_REQUESTS {
            checks.cancel(&format!("{id:032x}")).unwrap();
        }
        assert!(matches!(login(cancelled), Err(CheckError::Cancelled)));

        for id in CANCELLED_REQUESTS..MAX_ONE_SHOT_IDS {
            checks.cancel(&format!("{id:032x}")).unwrap();
        }
        assert!(matches!(login(first), Err(CheckError::PlanStale)));
        assert!(matches!(
            login("d".repeat(32)),
            Err(CheckError::Unavailable)
        ));
    }

    #[test]
    fn lock_or_cancellation_discards_observations_and_unprotected_sessions_cannot_start() {
        let fixture = Fixture::new(start(draft(), 10_000));
        let id = "a".repeat(32);
        let reserve = || {
            fixture
                .checks
                .reserve(id.clone(), ScanControl::default(), RequestKind::File)
                .unwrap()
        };
        let reservation = reserve();
        let request = fixture.request(&reservation.control);
        let unprotected = tempfile::tempdir().unwrap();
        let unprotected = AppLock::new(unprotected.path().into());
        assert_eq!(
            Request {
                gate: &unprotected,
                revision: 0,
                ..request
            }
            .run(Sources {
                trust: &|_| panic!("trust checked with protection disabled"),
                fingerprint: &|_| panic!("key inspected with protection disabled"),
                observe: &denied_probe,
            }),
            Err(CheckError::AppLocked)
        );
        let read = |action: &dyn Fn()| {
            request.run(Sources {
                trust: &|_| fixture.trust(),
                fingerprint: &|_| Ok(fixture.receipt.login().to_owned()),
                observe: &|_, _, _, _| {
                    action();
                    fixture.observe()
                },
            })
        };
        assert_eq!(
            read(&|| {
                fixture_relock(&fixture.gate).unwrap();
                assert!(reservation.control.stopped());
            }),
            Err(CheckError::AppLocked)
        );
        drop(reservation);
        let reservation = reserve();
        let result = fixture.request(&reservation.control).run(Sources {
            trust: &|_| fixture.trust(),
            fingerprint: &|_| Ok(fixture.receipt.login().to_owned()),
            observe: &|_, _, _, _| {
                fixture.checks.cancel(&id).unwrap();
                // Even a transport that completed without detecting the
                // cancellation must have its result discarded.
                fixture.observe()
            },
        });
        assert_eq!(result, Err(CheckError::Cancelled));
    }

    #[test]
    fn distinguishes_content_context_and_incomplete_transport() {
        let receipt = start(draft(), 10_000);
        let before = &receipt.draft().before;
        for (version, file_state) in [
            (FileVersion::Absent, FileState::Absent),
            (file(6, 9), FileState::Original),
            (file(7, 9), FileState::Desired),
            (file(8, 9), FileState::Different),
        ] {
            let mut observed = before.clone();
            observed.files.insert(KEY_FILE.into(), version);
            observed.source = "192.0.2.2".parse().unwrap();
            let result = summarize(&receipt, &observed, false, Login::Profile, 20_000).unwrap();
            assert_eq!(result.file, file_state);
            assert!(result.context_changed);
        }
        for (policy, authorization) in [
            ([3; 32], before.authorization_version),
            (before.policy_version, [3; 32]),
        ] {
            let mut observed = before.clone();
            observed.policy_version = policy;
            observed.authorization_version = authorization;
            let result = summarize(&receipt, &observed, false, Login::Profile, 20_000).unwrap();
            assert!(result.context_changed);
        }
        let mut incomplete = before.clone();
        incomplete.files.remove(KEY_FILE);
        assert_eq!(
            summarize(&receipt, &incomplete, false, Login::Profile, 20_000),
            Err(CheckError::Incomplete)
        );
        let fixture = Fixture::new(receipt);
        let calls = Cell::new(0);
        let result = fixture.request(&ScanControl::default()).run(Sources {
            trust: &|_| fixture.trust(),
            fingerprint: &|_| Ok(fixture.receipt.login().to_owned()),
            observe: &|_, _, _, _| {
                calls.set(calls.get() + 1);
                Err(CoreError::io("arbitrary remote output"))
            },
        });
        assert_eq!(calls.get(), 1);
        assert_eq!(result, Err(CheckError::Incomplete));
        assert_eq!(
            serde_json::to_value(result.unwrap_err()).unwrap(),
            json!({"code": "Incomplete"})
        );
    }
}
