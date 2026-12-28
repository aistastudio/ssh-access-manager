//! Одноразовый просмотр добавления своего ключа в authorized_keys.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::{Duration, Instant},
};

use base64::{engine::general_purpose, Engine};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use ssh_access_core::{
    access_plan::{
        AccessPlan, AccessPlanDraft, AccessSnapshot, ChangeKind, ConfirmationNonce, FileVersion,
        PlanReference, PlanState, PlanTime, Sha256Digest, SuccessCheck,
    },
    connect::Target,
    hostkey::{HostTrust, TrustStatus},
    keys,
    profiles::ServerProfile,
    CoreError, ErrorCode, Result,
};

use crate::{
    app_lock::AppLock,
    audit::ScanControl,
    changes,
    commands::app_paths,
    connect, keygen,
    preview_dialog::{self, Prompt},
    preview_probe,
};

#[cfg(test)]
use crate::preview_dialog::BackupSignIn;

pub(crate) mod backup;

const CAPACITY: usize = 64;
const HOME: &str = "home";
const DIRECTORY: &str = ".ssh";
const FILE: &str = ".ssh/authorized_keys";

#[derive(Debug, Serialize)]
pub(crate) struct Preview {
    pub(crate) plan_id: Option<String>,
    pub(crate) digest: Option<String>,
    created_at_ms: u64,
    expires_at_ms: Option<u64>,
    host: String,
    port: u16,
    user: String,
    host_fingerprint: String,
    key_fingerprint: String,
    source: String,
    already_present: bool,
    create_directory: bool,
    create_file: bool,
    separator: bool,
    before: Option<String>,
    proposed: String,
    script: &'static str,
}

#[derive(Debug, Serialize)]
pub(crate) struct Review {
    pub(crate) conflict: bool,
    backup_checked_at_ms: Option<u64>,
    current: Option<String>,
    changed: Vec<&'static str>,
}

struct Binding {
    profile: ServerProfile,
    trust: HostTrust,
    private: PathBuf,
    line: String,
    key_fingerprint: String,
    login_fingerprint: String,
}

struct Pending {
    plan: AccessPlan,
    binding: Arc<Binding>,
    created: Instant,
    separator: bool,
    revision: u64,
    prompt_nonce: Option<ConfirmationNonce>,
    backup: Option<Arc<backup::Evidence>>,
}

impl Pending {
    fn fresh(&self, now: PlanTime) -> bool {
        let duration = Duration::from_millis(self.plan.expires_at_ms() - self.plan.created_at_ms());
        (self.plan.created_at_ms()..self.plan.expires_at_ms()).contains(&now.unix_ms)
            && now
                .monotonic
                .checked_duration_since(self.created)
                .is_some_and(|elapsed| elapsed < duration)
    }
}

#[derive(Clone, Copy)]
struct Session {
    epoch: u64,
    revision: u64,
}

struct RecheckRequest<'a> {
    session: Session,
    id: &'a str,
    digest: &'a str,
    host: &'a str,
    english: bool,
    backup_request_id: Option<&'a str>,
}

#[derive(Clone)]
struct Approval {
    session: Session,
    reference: PlanReference,
    nonce: ConfirmationNonce,
    requested_at: PlanTime,
    backup: Option<Arc<backup::Evidence>>,
}

impl Approval {
    fn owns(&self, pending: &Pending) -> bool {
        pending.revision == self.session.revision
            && pending.prompt_nonce == Some(self.nonce)
            && pending.plan.reference() == &self.reference
    }

    fn fresh(&self, pending: &Pending, now: PlanTime) -> bool {
        pending.fresh(now)
            && now.unix_ms >= self.requested_at.unix_ms
            && now.monotonic >= self.requested_at.monotonic
    }

    fn backup_is_current(&self, pending: &Pending) -> bool {
        self.backup.as_ref().is_none_or(|selected| {
            pending
                .backup
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(selected, current))
        })
    }
}

struct Read {
    control: Weak<ScanControl>,
    backup_request_id: Option<String>,
}

#[derive(Default)]
struct Registry {
    epoch: u64,
    plans: HashMap<String, Pending>,
    reads: Vec<Read>,
    approvals: usize,
    backups: backup::Requests,
}

impl Registry {
    fn add_read(
        &mut self,
        control: ScanControl,
        backup_request_id: Option<String>,
    ) -> Arc<ScanControl> {
        self.reads.retain(|read| read.control.strong_count() > 0);
        let control = Arc::new(control);
        self.reads.push(Read {
            control: Arc::downgrade(&control),
            backup_request_id,
        });
        control
    }
}

#[derive(Clone, Default)]
pub(crate) struct Previews(Arc<Mutex<Registry>>);

impl Previews {
    pub(crate) fn reset(&self) {
        if let Ok(mut registry) = self.0.lock() {
            registry.plans.clear();
            registry.epoch = registry.epoch.wrapping_add(1);
            registry.approvals = 0;
            registry.backups.cancel_active();
            for read in registry
                .reads
                .drain(..)
                .filter_map(|read| read.control.upgrade())
            {
                read.cancel();
            }
        }
    }

    fn registry(&self) -> Result<MutexGuard<'_, Registry>> {
        self.0.lock().map_err(|_| stale())
    }

    fn epoch(&self) -> Result<u64> {
        Ok(self.registry()?.epoch)
    }

    fn session(&self, revision: u64) -> Result<Session> {
        Ok(Session {
            epoch: self.epoch()?,
            revision,
        })
    }

    fn current(&self, epoch: u64) -> Result<MutexGuard<'_, Registry>> {
        let registry = self.registry()?;
        if registry.epoch != epoch {
            return Err(stale());
        }
        Ok(registry)
    }

    fn start_read(&self, epoch: u64) -> Result<Arc<ScanControl>> {
        let mut registry = self.current(epoch)?;
        registry.backups.ensure_idle()?;
        Ok(registry.add_read(ScanControl::default(), None))
    }

    fn check_approval(&self, approval: &Approval, now: PlanTime) -> Result<()> {
        let mut registry = self.current(approval.session.epoch)?;
        let pending = registry
            .plans
            .get(&approval.reference.id)
            .filter(|pending| approval.owns(pending))
            .ok_or_else(stale)?;
        if !approval.fresh(pending, now) {
            registry.plans.remove(&approval.reference.id);
            return Err(stale());
        }
        if !approval.backup_is_current(pending) {
            return Err(stale());
        }
        Ok(())
    }

    fn take_approval(&self, approval: &Approval) -> Result<Pending> {
        let mut registry = self.current(approval.session.epoch)?;
        let id = &approval.reference.id;
        if !registry
            .plans
            .get(id)
            .is_some_and(|pending| approval.owns(pending))
        {
            return Err(stale());
        }
        registry.plans.remove(id).ok_or_else(stale)
    }

    fn accept_approval(
        &self,
        approval: &Approval,
        prompt: &Prompt,
        clock: &dyn Fn() -> PlanTime,
    ) -> Result<(Pending, Arc<ScanControl>)> {
        let mut registry = self.current(approval.session.epoch)?;
        let id = &approval.reference.id;
        if !registry
            .plans
            .get(id)
            .is_some_and(|pending| approval.owns(pending))
        {
            return Err(stale());
        }
        let mut pending = registry.plans.remove(id).ok_or_else(stale)?;
        let confirmed_at = clock();
        if !approval.fresh(&pending, confirmed_at) || !approval.backup_is_current(&pending) {
            return Err(stale());
        }
        registry.backups.ensure_idle()?;
        pending.plan.confirm(
            &approval.reference,
            &prompt.host,
            approval.nonce,
            confirmed_at,
        )?;
        let expires = pending.plan.expires_at_ms();
        let lifetime = Duration::from_millis(expires - pending.plan.created_at_ms());
        let deadline = pending.created.checked_add(lifetime).ok_or_else(stale)?;
        let control = registry.add_read(
            ScanControl::for_preview(
                confirmed_at.unix_ms..expires,
                confirmed_at.monotonic..deadline,
            ),
            approval
                .backup
                .as_ref()
                .map(|backup| backup.request_id.clone()),
        );
        Ok((pending, control))
    }
}

fn stale() -> CoreError {
    CoreError::new(
        ErrorCode::PlanStale,
        "Просмотр устарел или уже закрыт. Подготовьте новый просмотр.",
    )
}

fn host_changed() -> CoreError {
    CoreError::new(
        ErrorCode::HostKeyChanged,
        "Ключ целевого сервера изменился или не подтверждён.",
    )
}

fn incomplete() -> CoreError {
    CoreError::new(
        ErrorCode::PartialCoverage,
        "Не удалось получить полный снимок authorized_keys для просмотра.",
    )
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| CoreError::io("Генератор случайных чисел недоступен."))?;
    Ok(bytes)
}

fn now() -> PlanTime {
    PlanTime {
        unix_ms: ssh_access_core::keygen::now_ms(),
        monotonic: Instant::now(),
    }
}

fn hex(digest: &Sha256Digest) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(digest.len() * 2);
    for &byte in digest {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn content(version: FileVersion) -> Option<String> {
    match version {
        FileVersion::Absent => None,
        FileVersion::Present { content, .. } => Some(hex(&content)),
    }
}

fn target(profile: &ServerProfile) -> Target {
    Target {
        host: profile.host.clone(),
        port: profile.port,
        user: Some(profile.user.clone()),
    }
}

type ReadProbe<'a> =
    dyn Fn(&Binding, &str, &ScanControl) -> Result<preview_probe::Observation> + 'a;

struct Inputs<'a> {
    profile: &'a dyn Fn(&ServerProfile) -> Result<ServerProfile>,
    trust: &'a dyn Fn(ServerProfile) -> HostTrust,
    pair: &'a dyn Fn(&Path) -> Result<String>,
    fingerprint: &'a dyn Fn(&Path) -> Result<String>,
    inspect_backup: &'a backup::Inspect<'a>,
    read: &'a ReadProbe<'a>,
    clock: &'a dyn Fn() -> PlanTime,
    check_revision: &'a dyn Fn(u64) -> Result<()>,
}

fn live(check_revision: &dyn Fn(u64) -> Result<()>) -> Inputs<'_> {
    Inputs {
        profile: &|shown| changes::read_profile_snapshot(&app_paths().data_dir, shown),
        trust: &connect::host_trust,
        pair: &keygen::check_pair,
        fingerprint: &|path| keygen::inspect_identity(path).map(|key| key.fingerprint),
        inspect_backup: &crate::audit::inspect_backup_key,
        read: &|binding, line, control| {
            preview_probe::read(&binding.profile, &binding.login_fingerprint, line, control)
        },
        clock: &now,
        check_revision,
    }
}

fn login_path(profile: &ServerProfile) -> Result<&Path> {
    profile
        .identity_path
        .as_deref()
        .filter(|_| profile.method == "key")
        .map(Path::new)
        .ok_or_else(|| CoreError::invalid("Для просмотра нужен профиль со входом по ключу."))
}

fn pin(trust: &HostTrust) -> Result<&str> {
    trust
        .fingerprint
        .as_deref()
        .filter(|_| trust.status == TrustStatus::Verified)
        .ok_or_else(host_changed)
}

fn binding(
    shown: &ServerProfile,
    private: &str,
    key_fingerprint: &str,
    sources: &Inputs<'_>,
) -> Result<(Binding, keys::PublicKey)> {
    let profile = (sources.profile)(shown).map_err(|_| stale())?;
    if &profile != shown {
        return Err(stale());
    }
    let login = login_path(&profile)?;
    let trust = (sources.trust)(profile.clone());
    pin(&trust)?;
    let private = PathBuf::from(private);
    let line = (sources.pair)(&private)?;
    let key = keys::parse_public_key_line(&line)?;
    if key.is_certificate || !key.options.is_empty() {
        return Err(CoreError::invalid(
            "нужен один открытый ключ без опций доступа",
        ));
    }
    if key.fingerprint_sha256() != key_fingerprint {
        return Err(stale());
    }
    let login_fingerprint = if login == private {
        key_fingerprint.to_owned()
    } else {
        (sources.fingerprint)(login)?
    };
    Ok((
        Binding {
            profile,
            trust,
            private,
            line,
            key_fingerprint: key_fingerprint.to_owned(),
            login_fingerprint,
        },
        key,
    ))
}

impl Binding {
    fn verify(&self, sources: &Inputs<'_>) -> Result<()> {
        let current = (sources.profile)(&self.profile).map_err(|_| stale())?;
        if target(&current) != target(&self.profile) {
            return Err(stale());
        }
        if (sources.trust)(current.clone()) != self.trust {
            return Err(host_changed());
        }
        if current != self.profile
            || (sources.pair)(&self.private).map_err(|_| stale())? != self.line
        {
            return Err(stale());
        }
        let login = login_path(&current)?;
        if login != self.private
            && (sources.fingerprint)(login).map_err(|_| stale())? != self.login_fingerprint
        {
            return Err(stale());
        }
        Ok(())
    }
}

/// В SSH передаются алгоритм и открытый ключ. Комментарий остаётся локально.
fn probe_line(key: &keys::PublicKey) -> String {
    format!(
        "{} {}",
        key.key_type,
        general_purpose::STANDARD.encode(&key.blob)
    )
}

fn observe(
    binding: &Binding,
    key: &keys::PublicKey,
    control: Arc<ScanControl>,
    read: &ReadProbe<'_>,
) -> Result<preview_probe::Observation> {
    if control.stopped() {
        return Err(stale());
    }
    let line = probe_line(key);
    let observation = read(binding, &line, &control);
    if control.stopped() {
        return Err(stale());
    }
    observation
}

fn prepare_at(
    store: &Previews,
    session: Session,
    shown: &ServerProfile,
    private_path: &str,
    key_fingerprint: &str,
    sources: &Inputs<'_>,
) -> Result<Preview> {
    (sources.check_revision)(session.revision)?;
    drop(store.current(session.epoch)?);
    let (binding, key) = binding(shown, private_path, key_fingerprint, sources)?;
    let id = format!(
        "access-preview-{}",
        general_purpose::URL_SAFE_NO_PAD.encode(random::<24>()?)
    );
    let started = (sources.clock)();
    (sources.check_revision)(session.revision)?;
    let control = store.start_read(session.epoch)?;
    let observation = observe(&binding, &key, control, sources.read)?;
    binding.verify(sources)?;
    let snap = &observation.snapshot;
    if snap.host_trust != binding.trust || snap.observed_host_fingerprint != pin(&binding.trust)? {
        return Err(host_changed());
    }
    if snap.endpoint != target(&binding.profile) || snap.account != binding.profile.user {
        return Err(incomplete());
    }
    if !matches!(snap.files.get(HOME), Some(FileVersion::Present { .. })) {
        return Err(incomplete());
    }
    let directory = *snap.files.get(DIRECTORY).ok_or_else(incomplete)?;
    let file = *snap.files.get(FILE).ok_or_else(incomplete)?;
    let proposed = content(observation.proposed).ok_or_else(incomplete)?;
    if (observation.present && file != observation.proposed)
        || (directory == FileVersion::Absent && file != FileVersion::Absent)
    {
        return Err(incomplete());
    }
    let mut preview = Preview {
        plan_id: None,
        digest: None,
        created_at_ms: started.unix_ms,
        expires_at_ms: None,
        host: snap.endpoint.host.clone(),
        port: snap.endpoint.port,
        user: snap.account.clone(),
        host_fingerprint: snap.observed_host_fingerprint.clone(),
        key_fingerprint: key_fingerprint.to_owned(),
        source: snap.source.to_string(),
        already_present: observation.present,
        create_directory: !observation.present && directory == FileVersion::Absent,
        create_file: !observation.present && file == FileVersion::Absent,
        separator: !observation.present && observation.separator,
        before: content(file),
        proposed,
        script: preview_probe::SCRIPT,
    };
    (sources.check_revision)(session.revision)?;
    let mut registry = store.current(session.epoch)?;
    if !observation.present {
        let plan = AccessPlan::prepare(
            AccessPlanDraft {
                id,
                initiator: binding.profile.user.clone(),
                kind: ChangeKind::Addition,
                before: observation.snapshot,
                desired_files: BTreeMap::from([(FILE.into(), observation.proposed)]),
                success_checks: BTreeSet::from([SuccessCheck::IndependentSshLogin]),
            },
            started,
        )?;
        preview.plan_id = Some(plan.reference().id.clone());
        preview.digest = Some(hex(&plan.reference().digest));
        preview.expires_at_ms = Some(plan.expires_at_ms());
        let id = plan.reference().id.clone();
        let pending = Pending {
            plan,
            binding: Arc::new(binding),
            created: started.monotonic,
            separator: observation.separator,
            revision: session.revision,
            prompt_nonce: None,
            backup: None,
        };
        let now = (sources.clock)();
        registry.plans.retain(|_, entry| entry.fresh(now));
        if !pending.fresh(now) || registry.plans.contains_key(&id) {
            return Err(stale());
        }
        if registry.plans.len() >= CAPACITY {
            return Err(CoreError::invalid(
                "Открыто слишком много просмотров. Закройте один и повторите.",
            ));
        }
        registry.plans.insert(id, pending);
    }
    Ok(preview)
}

fn reviewed(
    registry: &mut Registry,
    id: &str,
    digest: &str,
    now: PlanTime,
) -> Result<PlanReference> {
    registry.plans.retain(|_, entry| entry.fresh(now));
    registry
        .plans
        .get(id)
        .filter(|entry| hex(&entry.plan.reference().digest) == digest)
        .map(|entry| entry.plan.reference().clone())
        .ok_or_else(stale)
}

fn differences(before: &AccessSnapshot, current: &AccessSnapshot) -> Result<Vec<&'static str>> {
    let mut changed = Vec::new();
    for (delta, name) in [
        (before.source != current.source, "source"),
        (before.policy_version != current.policy_version, "policy"),
        (
            before.authorization_version != current.authorization_version,
            "authorization",
        ),
        (before.files.get(HOME) != current.files.get(HOME), HOME),
        (
            before.files.get(DIRECTORY) != current.files.get(DIRECTORY),
            DIRECTORY,
        ),
        (
            before.endpoint != current.endpoint
                || before.account != current.account
                || before.host_trust != current.host_trust
                || before.observed_host_fingerprint != current.observed_host_fingerprint,
            "identity",
        ),
    ] {
        if delta {
            changed.push(name);
        }
    }
    let old = *before.files.get(FILE).ok_or_else(incomplete)?;
    let new = *current.files.get(FILE).ok_or_else(incomplete)?;
    if content(old) != content(new) {
        changed.push("content");
    }
    match (old, new) {
        (
            FileVersion::Present { metadata: old, .. },
            FileVersion::Present { metadata: new, .. },
        ) if old != new => changed.push("metadata"),
        _ => {}
    }
    Ok(changed)
}

fn claim_approval(
    store: &Previews,
    request: RecheckRequest<'_>,
    sources: &Inputs<'_>,
) -> Result<(Approval, Arc<Binding>, Prompt, ApprovalLease)> {
    (sources.check_revision)(request.session.revision)?;
    let nonce = random()?;
    let mut registry = store.current(request.session.epoch)?;
    registry.backups.ensure_idle()?;
    let requested_at = (sources.clock)();
    let reference = reviewed(&mut registry, request.id, request.digest, requested_at)?;
    let pending = registry.plans.get_mut(request.id).ok_or_else(stale)?;
    if pending.revision != request.session.revision || pending.prompt_nonce.is_some() {
        return Err(stale());
    }
    let snapshot = &pending.plan.draft().before;
    if request.host != snapshot.endpoint.host {
        return Err(CoreError::invalid(
            "имя сервера не совпадает с показанным планом",
        ));
    }
    let backup = pending
        .backup
        .as_ref()
        .filter(|backup| request.backup_request_id == Some(backup.request_id.as_str()))
        .cloned();
    if backup
        .as_ref()
        .is_some_and(|backup| !backup.fresh(requested_at))
    {
        pending.backup = None;
        return Err(stale());
    }
    let prompt = Prompt {
        host: snapshot.endpoint.host.clone(),
        port: snapshot.endpoint.port,
        user: snapshot.account.clone(),
        host_fingerprint: snapshot.observed_host_fingerprint.clone(),
        key_fingerprint: pending.binding.key_fingerprint.clone(),
        digest: hex(&reference.digest),
        expires_at_ms: pending.plan.expires_at_ms(),
        english: request.english,
        backup: None,
    };
    let approval = Approval {
        session: request.session,
        reference,
        nonce,
        requested_at,
        backup,
    };
    pending.prompt_nonce = Some(nonce);
    let binding = pending.binding.clone();
    registry.approvals += 1;
    Ok((
        approval,
        binding,
        prompt,
        ApprovalLease {
            store: store.clone(),
            epoch: request.session.epoch,
        },
    ))
}

struct ApprovalLease {
    store: Previews,
    epoch: u64,
}

impl Drop for ApprovalLease {
    fn drop(&mut self) {
        if let Ok(mut registry) = self.store.current(self.epoch) {
            registry.approvals -= 1;
        }
    }
}

fn recheck_with(
    store: &Previews,
    request: RecheckRequest<'_>,
    sources: &Inputs<'_>,
    ask: impl FnOnce(&Prompt, &Approval) -> Result<bool>,
) -> Result<Option<Review>> {
    let (approval, binding, mut prompt, _lease) = claim_approval(store, request, sources)?;
    let verify_local = || {
        binding.verify(sources)?;
        if let Some(backup) = &approval.backup {
            backup.verify(&binding, sources)?;
            binding.verify(sources)?;
        }
        (sources.check_revision)(approval.session.revision)
    };
    let approved = (|| {
        verify_local()?;
        prompt.backup = approval.backup.as_ref().map(|backup| backup.sign_in());
        store.check_approval(&approval, (sources.clock)())?;
        if !ask(&prompt, &approval)? {
            return Ok(false);
        }
        verify_local()?;
        Ok(true)
    })();

    // Take the claim for every outcome. A concurrent cancel or reset can take it first.
    match approved {
        Ok(true) => {}
        Ok(false) => {
            if let Ok(mut pending) = store.take_approval(&approval) {
                pending.plan.cancel(&approval.reference)?;
            }
            return Ok(None);
        }
        Err(error) => {
            let _ = store.take_approval(&approval);
            return Err(error);
        }
    }
    let (mut pending, control) = store.accept_approval(&approval, &prompt, sources.clock)?;
    let key = keys::parse_public_key_line(&pending.binding.line)?;
    (sources.check_revision)(approval.session.revision)?;
    let observation = observe(&pending.binding, &key, control.clone(), sources.read)?;
    pending.binding.verify(sources)?;
    (sources.check_revision)(approval.session.revision)?;
    let _registry = store.current(approval.session.epoch)?;
    if control.stopped() {
        return Err(stale());
    }
    let current = observation.snapshot;
    let conflict = match pending.plan.begin(
        &approval.reference,
        approval.nonce,
        &current,
        (sources.clock)(),
    ) {
        Ok(()) => false,
        Err(err)
            if err.code == ErrorCode::PlanStale && pending.plan.state() == PlanState::Conflict =>
        {
            true
        }
        Err(err) => return Err(err),
    };
    if !conflict
        && (observation.present
            || pending.plan.draft().desired_files.get(FILE) != Some(&observation.proposed)
            || pending.separator != observation.separator)
    {
        return Err(incomplete());
    }
    Ok(Some(Review {
        conflict,
        // Only the historical check shown in this exact native prompt.
        // It is neither refreshed nor evidence of access after the read.
        backup_checked_at_ms: prompt.backup.map(|check| check.checked_at_ms),
        current: content(*current.files.get(FILE).ok_or_else(incomplete)?),
        changed: differences(&pending.plan.draft().before, &current)?,
    }))
}

#[cfg(test)]
pub(crate) fn prepare(store: &Previews, alias: &str, private_path: &str) -> Result<Preview> {
    use ssh_access_core::profiles;

    let session = store.session(0)?;
    let stored = profiles::load(&app_paths().data_dir)?;
    let shown = profiles::find_by_alias(&stored, alias).ok_or_else(stale)?;
    let key_fingerprint = keygen::inspect_identity(Path::new(private_path))?.fingerprint;
    prepare_at(
        store,
        session,
        shown,
        private_path,
        &key_fingerprint,
        &live(&|_| Ok(())),
    )
}

#[cfg(test)]
fn recheck_at(
    store: &Previews,
    session: Session,
    id: &str,
    digest: &str,
    host: &str,
    sources: &Inputs<'_>,
) -> Result<Review> {
    let request = RecheckRequest {
        session,
        id,
        digest,
        host,
        english: true,
        backup_request_id: None,
    };
    recheck_with(store, request, sources, |_, _| Ok(true))?.ok_or_else(stale)
}

#[cfg(test)]
pub(crate) fn recheck(store: &Previews, id: &str, digest: &str, host: &str) -> Result<Review> {
    recheck_at(
        store,
        store.session(0)?,
        id,
        digest,
        host,
        &live(&|_| Ok(())),
    )
}

#[cfg(test)]
pub(crate) fn decline(store: &Previews, id: &str, digest: &str, host: &str) -> Result<()> {
    decline_at(store, id, digest, host, None).map(|_| ())
}

#[cfg(test)]
pub(crate) fn decline_with_backup(
    store: &Previews,
    id: &str,
    digest: &str,
    host: &str,
    request_id: &str,
) -> Result<Option<BackupSignIn>> {
    decline_at(store, id, digest, host, Some(request_id))
}

#[cfg(test)]
fn decline_at(
    store: &Previews,
    id: &str,
    digest: &str,
    host: &str,
    backup_request_id: Option<&str>,
) -> Result<Option<BackupSignIn>> {
    let request = RecheckRequest {
        session: store.session(0)?,
        id,
        digest,
        host,
        english: true,
        backup_request_id,
    };
    let mut backup = None;
    let review = recheck_with(store, request, &live(&|_| Ok(())), |prompt, _| {
        backup = prompt.backup.clone();
        Ok(false)
    })?;
    assert!(review.is_none());
    Ok(backup)
}

pub(crate) fn cancel(store: &Previews, id: &str, digest: &str) -> Result<()> {
    let mut registry = store.registry()?;
    registry.backups.cancel_plan(id, digest);
    let reference = reviewed(&mut registry, id, digest, now())?;
    let mut pending = registry.plans.remove(id).ok_or_else(stale)?;
    pending.plan.cancel(&reference)
}

fn unlocked_session(store: &Previews, gate: &AppLock, revision: u64) -> Result<Session> {
    // Проверяем блокировку после чтения поколения, поскольку IPC уже поставлен в очередь.
    let session = store.session(revision)?;
    gate.check_preview_revision(revision)?;
    Ok(session)
}

#[tauri::command]
pub(crate) async fn prepare_access_preview(
    shown: ServerProfile,
    private_path: String,
    key_fingerprint: String,
    revision: u64,
    store: tauri::State<'_, Previews>,
    gate: tauri::State<'_, AppLock>,
) -> Result<Preview> {
    let store = store.inner().clone();
    let gate = gate.inner().clone();
    let session = unlocked_session(&store, &gate, revision)?;
    crate::blocking(move || {
        prepare_at(
            &store,
            session,
            &shown,
            &private_path,
            &key_fingerprint,
            &live(&|revision| gate.check_preview_revision(revision)),
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn recheck_access_preview(
    plan_id: String,
    digest: String,
    host: String,
    revision: u64,
    language: String,
    backup_request_id: Option<String>,
    window: tauri::WebviewWindow,
    store: tauri::State<'_, Previews>,
    gate: tauri::State<'_, AppLock>,
) -> Result<Option<Review>> {
    if window.label() != "main" || !matches!(language.as_str(), "en" | "ru") {
        return Err(CoreError::invalid(
            "Параметры подтверждения не поддерживаются.",
        ));
    }
    let store = store.inner().clone();
    let gate = gate.inner().clone();
    let session = unlocked_session(&store, &gate, revision)?;
    crate::blocking(move || {
        let request = RecheckRequest {
            session,
            id: &plan_id,
            digest: &digest,
            host: &host,
            english: language == "en",
            backup_request_id: backup_request_id.as_deref(),
        };
        let check_revision = |revision| gate.check_preview_revision(revision);
        let sources = live(&check_revision);
        recheck_with(&store, request, &sources, |prompt, approval| {
            let gate = gate.clone();
            let store = store.clone();
            let approval = approval.clone();
            preview_dialog::confirm(&window, prompt, move || {
                gate.check_preview_revision(approval.session.revision)
                    .is_ok()
                    && store.check_approval(&approval, now()).is_ok()
            })
        })
    })
    .await
}

#[tauri::command]
pub(crate) fn cancel_access_preview(
    plan_id: String,
    digest: String,
    store: tauri::State<'_, Previews>,
) -> Result<()> {
    cancel(&store, &plan_id, &digest)
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell},
        sync::Barrier,
        thread,
    };

    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2";
    const ALIAS: &str = "example";
    const HOST: &str = "example.test";
    const PRIVATE: &str = "fixture_candidate";

    fn version(content: u8, metadata: u8) -> FileVersion {
        FileVersion::Present {
            content: [content; 32],
            metadata: [metadata; 32],
        }
    }

    pub(super) fn key_fingerprint() -> String {
        keys::parse_public_key_line(KEY)
            .unwrap()
            .fingerprint_sha256()
    }

    pub(super) struct Fixture {
        pub(super) profile: ServerProfile,
        trust: HostTrust,
        pair: String,
        pub(super) login_fingerprint: String,
        pub(super) clock: PlanTime,
        snapshot: AccessSnapshot,
        present: bool,
        proposed: FileVersion,
    }

    impl Fixture {
        pub(super) fn new() -> Self {
            let fingerprint = keys::fingerprint_of_blob(b"fixture host");
            let profile = ServerProfile {
                id: "profile-id".into(),
                alias: ALIAS.into(),
                name: "Fixture".into(),
                config_source: None,
                host: HOST.into(),
                port: 2222,
                user: "fixture".into(),
                method: "key".into(),
                identity_path: Some("fixture_login".into()),
                host_key_fingerprint: Some(fingerprint.clone()),
                host_key_verified: true,
                created_at_ms: 100,
                last_checked_ms: None,
            };
            let trust = HostTrust {
                status: TrustStatus::Verified,
                fingerprint: Some(fingerprint.clone()),
                source: Some("fixture".into()),
            };
            Self {
                snapshot: AccessSnapshot {
                    endpoint: target(&profile),
                    account: profile.user.clone(),
                    host_trust: trust.clone(),
                    observed_host_fingerprint: fingerprint,
                    source: "192.0.2.1".parse().unwrap(),
                    policy_version: [1; 32],
                    authorization_version: [2; 32],
                    files: BTreeMap::from([
                        (HOME.into(), version(3, 4)),
                        (DIRECTORY.into(), version(5, 6)),
                        (FILE.into(), version(7, 8)),
                    ]),
                },
                profile,
                trust,
                pair: format!("{KEY} private fixture comment"),
                login_fingerprint: keys::fingerprint_of_blob(b"fixture login"),
                clock: now(),
                present: false,
                proposed: version(9, 8),
            }
        }

        fn observation(&self) -> preview_probe::Observation {
            preview_probe::Observation {
                snapshot: self.snapshot.clone(),
                proposed: self.proposed,
                present: self.present,
                separator: false,
            }
        }

        pub(super) fn with<T>(&self, work: impl FnOnce(&Inputs<'_>) -> T) -> T {
            work(&Inputs {
                profile: &|shown| {
                    assert_eq!(shown.alias, ALIAS);
                    Ok(self.profile.clone())
                },
                trust: &|_| self.trust.clone(),
                pair: &|path| {
                    assert_eq!(path, Path::new(PRIVATE));
                    Ok(self.pair.clone())
                },
                fingerprint: &|path| {
                    assert_eq!(path, Path::new("fixture_login"));
                    Ok(self.login_fingerprint.clone())
                },
                inspect_backup: &|_| panic!("unselected backup key was inspected"),
                read: &|_, line, control| {
                    assert!(!control.stopped());
                    assert_eq!(line, KEY);
                    Ok(self.observation())
                },
                clock: &|| self.clock,
                check_revision: &|_| Ok(()),
            })
        }

        pub(super) fn prepare(&self, store: &Previews) -> Preview {
            self.with(|inputs| {
                prepare_at(
                    store,
                    store.session(0).unwrap(),
                    &self.profile,
                    PRIVATE,
                    &key_fingerprint(),
                    inputs,
                )
                .unwrap()
            })
        }

        fn recheck(&self, store: &Previews, preview: &Preview) -> Result<Review> {
            self.with(|inputs| recheck_fixture(store, preview, inputs))
        }
    }

    pub(super) fn reference(preview: &Preview) -> (&str, &str) {
        (
            preview.plan_id.as_deref().unwrap(),
            preview.digest.as_deref().unwrap(),
        )
    }

    fn request<'a>(store: &Previews, preview: &'a Preview) -> RecheckRequest<'a> {
        let (id, digest) = reference(preview);
        RecheckRequest {
            session: store.session(0).unwrap(),
            id,
            digest,
            host: HOST,
            english: true,
            backup_request_id: None,
        }
    }

    fn recheck_fixture(store: &Previews, preview: &Preview, inputs: &Inputs<'_>) -> Result<Review> {
        let (id, digest) = reference(preview);
        recheck_at(store, store.session(0)?, id, digest, HOST, inputs)
    }

    #[test]
    fn references_bind_digest_and_entered_host_and_are_separate_from_install() {
        let store = Previews::default();
        let fixture = Fixture::new();
        let preview = fixture.prepare(&store);
        let (id, digest) = reference(&preview);
        let legacy = crate::plans::Registry::default();
        let install_id = legacy.register(()).unwrap();
        assert!(legacy.take(id).is_err());
        assert_eq!(
            cancel(&store, &install_id, digest).unwrap_err().code,
            ErrorCode::PlanStale
        );
        let json = serde_json::to_string(&preview).unwrap();
        assert!(!json.contains("private fixture comment"));
        assert!(!json.contains(PRIVATE));
        assert!(!json.contains(KEY));
        assert!(id.starts_with("access-preview-"));
        assert_eq!(digest.len(), 64);
        fixture.with(|inputs| {
            let no_read = Inputs {
                read: &|_, _, _| panic!("unconfirmed reference reached SSH"),
                ..*inputs
            };
            let session = store.session(0).unwrap();
            for (reviewed, host, code) in [
                ("0".repeat(64), HOST, ErrorCode::PlanStale),
                (digest.to_owned(), "wrong.test", ErrorCode::InvalidInput),
            ] {
                assert_eq!(
                    recheck_at(&store, session, id, &reviewed, host, &no_read)
                        .unwrap_err()
                        .code,
                    code
                );
            }
        });
        let review = fixture.recheck(&store, &preview).unwrap();
        assert!(!review.conflict);
        assert_eq!(review.backup_checked_at_ms, None);
        assert!(review.changed.is_empty());
        assert_eq!(
            fixture.recheck(&store, &preview).unwrap_err().code,
            ErrorCode::PlanStale
        );
    }

    #[test]
    fn conflict_reports_updated_versions_and_consumes_reference() {
        let store = Previews::default();
        let mut fixture = Fixture::new();
        let preview = fixture.prepare(&store);
        let original = fixture.snapshot.clone();
        fixture.snapshot.source = "192.0.2.2".parse().unwrap();
        fixture.snapshot.policy_version = [12; 32];
        fixture.snapshot.authorization_version = [13; 32];
        fixture.snapshot.files.insert(HOME.into(), version(9, 10));
        fixture
            .snapshot
            .files
            .insert(DIRECTORY.into(), version(10, 11));
        fixture.snapshot.files.insert(FILE.into(), version(11, 12));
        let review = fixture.recheck(&store, &preview).unwrap();
        assert!(review.conflict);
        assert_eq!(review.current, Some("0b".repeat(32)));
        assert_eq!(
            review.changed,
            [
                "source",
                "policy",
                "authorization",
                HOME,
                DIRECTORY,
                "content",
                "metadata"
            ]
        );
        fixture.snapshot = original;
        assert_eq!(
            fixture.recheck(&store, &preview).unwrap_err().code,
            ErrorCode::PlanStale
        );
    }

    #[test]
    fn unchanged_snapshot_requires_same_proposal() {
        let store = Previews::default();
        let mut fixture = Fixture::new();
        let preview = fixture.prepare(&store);
        fixture.proposed = version(11, 12);
        assert_eq!(
            fixture.recheck(&store, &preview).unwrap_err().code,
            ErrorCode::PartialCoverage
        );
        fixture.proposed = version(9, 8);
        let preview = fixture.prepare(&store);
        fixture.present = true;
        assert_eq!(
            fixture.recheck(&store, &preview).unwrap_err().code,
            ErrorCode::PartialCoverage
        );
    }

    #[test]
    fn preparation_requires_supported_login_and_public_key() {
        let store = Previews::default();
        let mut fixture = Fixture::new();
        let algorithm = "ssh-ed25519-cert-v01@openssh.com";
        let mut bytes = (algorithm.len() as u32).to_be_bytes().to_vec();
        bytes.extend(algorithm.as_bytes());
        let certificate = format!("{algorithm} {}", general_purpose::STANDARD.encode(bytes));
        for line in [certificate, format!("restrict {KEY}"), KEY.to_owned()] {
            fixture.pair = line;
            if fixture.pair == KEY {
                fixture.profile.method = "password".into();
            }
            fixture.with(|inputs| {
                let no_read = Inputs {
                    read: &|_, _, _| panic!("unsupported key or profile reached SSH"),
                    ..*inputs
                };
                assert_eq!(
                    prepare_at(
                        &store,
                        store.session(0).unwrap(),
                        &fixture.profile,
                        PRIVATE,
                        &key_fingerprint(),
                        &no_read,
                    )
                    .unwrap_err()
                    .code,
                    ErrorCode::InvalidInput
                );
            });
        }
    }

    #[test]
    fn prepare_rejects_replaced_profile_and_key_before_ssh() {
        let store = Previews::default();
        let mut fixture = Fixture::new();
        let shown = fixture.profile.clone();
        let expected_key = key_fingerprint();
        fixture.profile.id.push_str("-replacement");
        let reads = Cell::new(0);
        fixture.with(|inputs| {
            let count_reads = Inputs {
                read: &|_, _, _| {
                    reads.set(reads.get() + 1);
                    Ok(fixture.observation())
                },
                ..*inputs
            };
            let session = store.session(0).unwrap();
            assert_eq!(
                prepare_at(
                    &store,
                    session,
                    &shown,
                    PRIVATE,
                    &expected_key,
                    &count_reads
                )
                .unwrap_err()
                .code,
                ErrorCode::PlanStale
            );
            let mut swapped_blob = keys::parse_public_key_line(KEY).unwrap().blob;
            *swapped_blob.last_mut().unwrap() ^= 1;
            let swapped = format!(
                "ssh-ed25519 {}",
                general_purpose::STANDARD.encode(swapped_blob)
            );
            let swapped_pair = Inputs {
                pair: &|path| {
                    assert_eq!(path, Path::new(PRIVATE));
                    Ok(swapped.clone())
                },
                ..count_reads
            };
            assert_eq!(
                prepare_at(
                    &store,
                    session,
                    &fixture.profile,
                    PRIVATE,
                    &expected_key,
                    &swapped_pair,
                )
                .unwrap_err()
                .code,
                ErrorCode::PlanStale
            );
        });
        assert_eq!(reads.get(), 0);
        assert!(store.registry().unwrap().plans.is_empty());
    }

    #[test]
    fn cancel_closes_review_and_existing_key_has_no_plan() {
        let store = Previews::default();
        let mut fixture = Fixture::new();
        let preview = fixture.prepare(&store);
        let (id, digest) = reference(&preview);
        assert_eq!(
            cancel(&store, id, "bad").unwrap_err().code,
            ErrorCode::PlanStale
        );
        cancel(&store, id, digest).unwrap();
        assert_eq!(
            cancel(&store, id, digest).unwrap_err().code,
            ErrorCode::PlanStale
        );
        assert_eq!(
            fixture.recheck(&store, &preview).unwrap_err().code,
            ErrorCode::PlanStale
        );
        fixture.present = true;
        fixture.proposed = fixture.snapshot.files[FILE];
        let preview = fixture.prepare(&store);
        assert!(preview.already_present);
        assert_eq!(preview.before.as_deref(), Some(preview.proposed.as_str()));
        assert!(preview.plan_id.is_none());
        assert!(preview.digest.is_none());
        assert!(preview.expires_at_ms.is_none());
        assert!(store.registry().unwrap().plans.is_empty());
    }

    #[test]
    fn local_profile_trust_and_both_keys_are_checked_before_ssh() {
        for change in 0..4 {
            let store = Previews::default();
            let mut fixture = Fixture::new();
            let preview = fixture.prepare(&store);
            let error = match change {
                0 => {
                    fixture.profile.id.push('2');
                    ErrorCode::PlanStale
                }
                1 => {
                    fixture.trust.status = TrustStatus::Withdrawn;
                    ErrorCode::HostKeyChanged
                }
                2 => {
                    fixture.pair.push('2');
                    ErrorCode::PlanStale
                }
                _ => {
                    fixture.login_fingerprint.push('2');
                    ErrorCode::PlanStale
                }
            };
            fixture.with(|inputs| {
                let no_read = Inputs {
                    read: &|_, _, _| panic!("changed local state reached SSH"),
                    ..*inputs
                };
                assert_eq!(
                    recheck_with(&store, request(&store, &preview), &no_read, |_, _| {
                        panic!("changed local state opened a prompt")
                    })
                    .unwrap_err()
                    .code,
                    error
                );
            });
        }
    }

    #[test]
    fn native_cancel_consumes_the_verified_preview_without_ssh() {
        let store = Previews::default();
        let fixture = Fixture::new();
        let preview = fixture.prepare(&store);
        fixture.with(|inputs| {
            let no_read = Inputs {
                read: &|_, _, _| panic!("declined dialog reached SSH"),
                ..*inputs
            };
            let review = recheck_with(
                &store,
                request(&store, &preview),
                &no_read,
                |prompt, approval| {
                    store.check_approval(approval, fixture.clock)?;
                    assert_eq!(prompt.host, HOST);
                    assert_eq!(prompt.port, fixture.profile.port);
                    assert_eq!(prompt.user, fixture.profile.user);
                    assert_eq!(
                        prompt.host_fingerprint,
                        fixture.snapshot.observed_host_fingerprint
                    );
                    assert_eq!(prompt.key_fingerprint, key_fingerprint());
                    assert_eq!(prompt.digest, reference(&preview).1);
                    assert_eq!(prompt.expires_at_ms, preview.expires_at_ms.unwrap());

                    let entry = &store.registry()?.plans[reference(&preview).0];
                    assert_eq!(entry.plan.state(), PlanState::Prepared);
                    assert_eq!(entry.prompt_nonce, Some(approval.nonce));
                    Ok(false)
                },
            )
            .unwrap();
            assert!(review.is_none());
            assert_eq!(
                recheck_fixture(&store, &preview, &no_read)
                    .unwrap_err()
                    .code,
                ErrorCode::PlanStale
            );
        });
    }

    #[test]
    fn late_native_acceptance_cannot_revive_cancelled_reset_or_expired_plans() {
        for invalidation in 0..5 {
            let store = Previews::default();
            let fixture = Fixture::new();
            let preview = fixture.prepare(&store);
            let clock = Cell::new(PlanTime {
                unix_ms: fixture.clock.unix_ms + 1,
                ..fixture.clock
            });
            fixture.with(|inputs| {
                let no_read = Inputs {
                    clock: &|| clock.get(),
                    read: &|_, _, _| panic!("invalidated dialog reached SSH"),
                    ..*inputs
                };
                let (id, digest) = reference(&preview);
                let failure = recheck_with(
                    &store,
                    request(&store, &preview),
                    &no_read,
                    |_, approval| {
                        store.check_approval(approval, clock.get())?;
                        let concurrent =
                            recheck_with(&store, request(&store, &preview), &no_read, |_, _| {
                                panic!("opened a second prompt for the same plan")
                            });
                        assert_eq!(concurrent.unwrap_err().code, ErrorCode::PlanStale);
                        let mut updated = clock.get();
                        match invalidation {
                            0 => cancel(&store, id, digest)?,
                            1 => store.reset(),
                            2 => updated.unix_ms = preview.expires_at_ms.unwrap(),
                            3 => updated.monotonic += Duration::from_secs(600),
                            _ => updated.unix_ms -= 1,
                        }
                        clock.set(updated);
                        Ok(true)
                    },
                )
                .unwrap_err();
                assert_eq!(failure.code, ErrorCode::PlanStale);
                assert!(store.registry().unwrap().plans.is_empty());
            });
        }
    }

    #[test]
    fn accepted_prompt_revalidates_current_profile_trust_and_both_keys() {
        for change in 0..4 {
            let store = Previews::default();
            let fixture = Fixture::new();
            let preview = fixture.prepare(&store);
            let changed = Cell::new(false);
            fixture.with(|inputs| {
                let revised = Inputs {
                    profile: &|_| {
                        let mut profile = fixture.profile.clone();
                        if changed.get() && change == 0 {
                            profile.name.push('2');
                        }
                        Ok(profile)
                    },
                    trust: &|_| {
                        let mut trust = fixture.trust.clone();
                        if changed.get() && change == 1 {
                            trust.status = TrustStatus::Withdrawn;
                        }
                        trust
                    },
                    pair: &|_| {
                        let mut pair = fixture.pair.clone();
                        if changed.get() && change == 2 {
                            pair.push('2');
                        }
                        Ok(pair)
                    },
                    fingerprint: &|_| {
                        let mut fingerprint = fixture.login_fingerprint.clone();
                        if changed.get() && change == 3 {
                            fingerprint.push('2');
                        }
                        Ok(fingerprint)
                    },
                    read: &|_, _, _| panic!("confirmed dialog reached SSH with stale local data"),
                    ..*inputs
                };
                let failure = recheck_with(&store, request(&store, &preview), &revised, |_, _| {
                    changed.set(true);
                    Ok(true)
                })
                .unwrap_err();
                let expected = if change == 1 {
                    ErrorCode::HostKeyChanged
                } else {
                    ErrorCode::PlanStale
                };
                assert_eq!(failure.code, expected);
                assert!(store.registry().unwrap().plans.is_empty());
            });
        }
    }

    #[test]
    fn approval_cannot_cross_app_lock_revisions() {
        let store = Previews::default();
        let fixture = Fixture::new();
        let preview = fixture.prepare(&store);
        let dir = tempfile::tempdir().unwrap();
        let gate = AppLock::with_previews(dir.path().into(), store.clone());
        fixture.with(|inputs| {
            let gated = Inputs {
                read: &|_, _, _| panic!("stale AppLock revision reached SSH"),
                check_revision: &|revision| gate.check_preview_revision(revision),
                ..*inputs
            };
            let mut stale_request = request(&store, &preview);
            stale_request.session.revision = 1;
            assert_eq!(
                recheck_with(&store, stale_request, &gated, |_, _| {
                    panic!("stale IPC revision reached a prompt")
                })
                .unwrap_err()
                .code,
                ErrorCode::PlanStale
            );
            assert_eq!(
                recheck_with(&store, request(&store, &preview), &gated, |_, _| {
                    install_lock_policy(dir.path());
                    Ok(true)
                })
                .unwrap_err()
                .code,
                ErrorCode::PlanStale
            );
            assert!(store.registry().unwrap().plans.is_empty());
        });
    }

    #[test]
    fn clock_expiry_and_rollback_close_the_reference() {
        for change in 0..3 {
            let store = Previews::default();
            let mut fixture = Fixture::new();
            let preview = fixture.prepare(&store);
            match change {
                0 => fixture.clock.unix_ms += 600_000,
                1 => fixture.clock.monotonic += Duration::from_secs(600),
                _ => fixture.clock.unix_ms -= 1,
            }
            fixture.with(|inputs| {
                let no_read = Inputs {
                    read: &|_, _, _| panic!("expired reference reached SSH"),
                    ..*inputs
                };
                assert_eq!(
                    recheck_fixture(&store, &preview, &no_read)
                        .unwrap_err()
                        .code,
                    ErrorCode::PlanStale
                );
            });
        }
    }

    #[test]
    fn reset_invalidates_existing_and_in_flight_plans() {
        let store = Previews::default();
        let fixture = Fixture::new();
        let preview = fixture.prepare(&store);
        let session = store.session(0).unwrap();
        fixture.with(|inputs| {
            let reset_on_read = Inputs {
                read: &|_, _, control| {
                    assert!(!control.stopped());
                    store.reset();
                    assert!(control.stopped());
                    Err(CoreError::io("cancelled fixture read"))
                },
                ..*inputs
            };
            assert_eq!(
                prepare_at(
                    &store,
                    session,
                    &fixture.profile,
                    PRIVATE,
                    &key_fingerprint(),
                    &reset_on_read,
                )
                .unwrap_err()
                .code,
                ErrorCode::PlanStale
            );
            assert_eq!(
                recheck_fixture(&store, &preview, &reset_on_read)
                    .unwrap_err()
                    .code,
                ErrorCode::PlanStale
            );
            let preview = fixture.prepare(&store);
            assert_eq!(
                recheck_fixture(&store, &preview, &reset_on_read)
                    .unwrap_err()
                    .code,
                ErrorCode::PlanStale
            );
        });
        let registry = store.registry().unwrap();
        assert!(registry.plans.is_empty());
        assert!(registry.reads.is_empty());
    }

    #[test]
    fn reset_rejects_late_read_and_cancels_already_registered_reads() {
        let store = Previews::default();
        let epoch = store.epoch().unwrap();
        // A finished read drops its control. A later registration removes that reference.
        drop(store.start_read(epoch).unwrap());
        let pending = store.start_read(epoch).unwrap();
        assert_eq!(store.registry().unwrap().reads.len(), 1);
        assert!(!pending.stopped());
        store.reset();
        assert!(pending.stopped());
        assert!(matches!(store.start_read(epoch), Err(err) if err.code == ErrorCode::PlanStale));
        let current = store.start_read(store.epoch().unwrap()).unwrap();
        assert!(!current.stopped());
    }

    #[test]
    fn reset_during_local_validation_prevents_late_ssh_read() {
        let store = Previews::default();
        let fixture = Fixture::new();
        fixture.with(|inputs| {
            let reset_on_key_check = Inputs {
                pair: &|_| {
                    store.reset();
                    Ok(fixture.pair.clone())
                },
                read: &|_, _, _| panic!("reset preview reached SSH"),
                ..*inputs
            };
            assert_eq!(
                prepare_at(
                    &store,
                    store.session(0).unwrap(),
                    &fixture.profile,
                    PRIVATE,
                    &key_fingerprint(),
                    &reset_on_key_check,
                )
                .unwrap_err()
                .code,
                ErrorCode::PlanStale
            );
            let preview = fixture.prepare(&store);
            assert_eq!(
                recheck_fixture(&store, &preview, &reset_on_key_check)
                    .unwrap_err()
                    .code,
                ErrorCode::PlanStale
            );
        });
    }

    #[test]
    fn queued_preview_rechecks_gate_and_invalidates_earlier_epoch_on_lock() {
        let dir = tempfile::tempdir().unwrap();
        let store = Previews::default();
        let gate = AppLock::with_previews(dir.path().into(), store.clone());
        let session = unlocked_session(&store, &gate, 0).unwrap();
        Fixture::new().prepare(&store);
        install_lock_policy(dir.path());
        assert!(unlocked_session(&store, &gate, 0).is_err());
        assert!(store.current(session.epoch).is_err());
        assert!(store.registry().unwrap().plans.is_empty());
    }

    fn install_lock_policy(dir: &Path) {
        let policy = serde_json::json!({
            "version": 1,
            "salt": vec![0u8; 16],
            "verifier": vec![0u8; 32],
            "minutes": 5,
            "blur": false,
            "touch": false,
        });
        crate::audit::vault::save_app_lock(dir, None, Some(&serde_json::to_vec(&policy).unwrap()))
            .unwrap();
    }

    #[test]
    fn one_recheck_owns_the_reference_during_ssh() {
        let store = Previews::default();
        let fixture = Fixture::new();
        let preview = fixture.prepare(&store);
        let barrier = Barrier::new(2);
        thread::scope(|scope| {
            let running = scope.spawn(|| {
                fixture.with(|inputs| {
                    let pause = Inputs {
                        read: &|_, _, _| {
                            barrier.wait();
                            barrier.wait();
                            Ok(fixture.observation())
                        },
                        ..*inputs
                    };
                    recheck_fixture(&store, &preview, &pause)
                })
            });
            barrier.wait();
            let concurrent = fixture.recheck(&store, &preview);
            let (id, digest) = reference(&preview);
            let cancelled = cancel(&store, id, digest);
            barrier.wait();
            assert_eq!(concurrent.unwrap_err().code, ErrorCode::PlanStale);
            assert_eq!(cancelled.unwrap_err().code, ErrorCode::PlanStale);
            assert!(!running.join().unwrap().unwrap().conflict);
        });
    }

    #[test]
    fn reread_checks_local_context_again_after_ssh() {
        let store = Previews::default();
        let fixture = Fixture::new();
        let preview = fixture.prepare(&store);
        let current = RefCell::new(fixture.profile.clone());
        fixture.with(|inputs| {
            let swap = Inputs {
                profile: &|_| Ok(current.borrow().clone()),
                read: &|_, _, _| {
                    current.borrow_mut().name.push('2');
                    Ok(fixture.observation())
                },
                ..*inputs
            };
            assert_eq!(
                recheck_fixture(&store, &preview, &swap).unwrap_err().code,
                ErrorCode::PlanStale
            );
        });
    }
}
