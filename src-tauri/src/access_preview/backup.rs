//! An independent, read-only SSH login for an open add-key preview.

use super::{live, login_path, pin, stale, unlocked_session, Binding, Inputs};
use super::{AppLock, Pending, PlanTime, Previews, Registry, ScanControl, Session};
use serde::Serialize;
use ssh_access_core::{
    access_plan::{ChangeKind, PlanReference, PlanState},
    profiles::{self, ServerProfile},
    CoreError, ErrorCode, Result,
};
use std::{
    collections::HashSet,
    ops::Range,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{audit, commands::app_paths, preview_dialog::BackupSignIn};

// Keep request IDs consumed for the life of the process, including across locks
// and reloads. Fail closed if callers exhaust the bounded registry.
const MAX_REQUEST_IDS: usize = 16_384;

#[derive(Default)]
pub(super) struct Requests {
    seen: HashSet<String>,
    active: Option<Active>,
}

struct Active {
    request_id: String,
    plan: PlanReference,
    control: Arc<ScanControl>,
}

impl Requests {
    fn consume(&mut self, id: &str) -> Result<()> {
        validate_request_id(id)?;
        if self.seen.len() >= MAX_REQUEST_IDS || !self.seen.insert(id.to_owned()) {
            return Err(cancelled());
        }
        Ok(())
    }

    fn cancel(&mut self, id: &str) -> Result<()> {
        validate_request_id(id)?;
        if let Some(active) = self
            .active
            .as_ref()
            .filter(|active| active.request_id == id)
        {
            active.control.cancel();
        }
        // Cancellation may arrive before the queued verify command.
        if self.seen.len() < MAX_REQUEST_IDS {
            self.seen.insert(id.to_owned());
        }
        Ok(())
    }

    pub(super) fn cancel_active(&self) {
        if let Some(active) = &self.active {
            active.control.cancel();
        }
    }

    pub(super) fn cancel_plan(&self, id: &str, digest: &str) {
        if let Some(active) = &self.active {
            if active.plan.id == id && super::hex(&active.plan.digest) == digest {
                active.control.cancel();
            }
        }
    }

    pub(super) fn ensure_idle(&self) -> Result<()> {
        if self.active.is_some() {
            return Err(busy());
        }
        Ok(())
    }
}

fn validate_request_id(id: &str) -> Result<()> {
    if id.len() == 32
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Ok(());
    }
    Err(CoreError::invalid(
        "Некорректный номер проверки резервного входа.",
    ))
}

fn busy() -> CoreError {
    CoreError::invalid("Дождитесь завершения текущей проверки доступа.")
}

fn cancelled() -> CoreError {
    CoreError::invalid("Проверка резервного входа отменена или уже использована.")
}

fn ineligible() -> CoreError {
    CoreError::invalid("Резервный профиль или ключ больше не подходит для проверки.")
}

#[derive(Debug, Serialize)]
pub(crate) struct BackupChoice {
    pub(crate) profile: ServerProfile,
    pub(crate) fingerprint: String,
    pub(crate) encrypted: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct BackupCheck {
    pub(crate) checked_at_ms: u64,
    pub(crate) fingerprint: String,
    pub(crate) use_agent: bool,
}

pub(super) struct Evidence {
    pub(super) request_id: String,
    profile: ServerProfile,
    fingerprint: String,
    use_agent: bool,
    checked_at: PlanTime,
}

impl Evidence {
    pub(super) fn fresh(&self, now: PlanTime) -> bool {
        now.unix_ms >= self.checked_at.unix_ms && now.monotonic >= self.checked_at.monotonic
    }

    pub(super) fn verify(&self, binding: &Binding, inputs: &Inputs<'_>) -> Result<()> {
        candidate(binding, &self.profile, inputs, inputs.inspect_backup)?
            .check_method(&self.fingerprint, self.use_agent)
    }

    pub(super) fn sign_in(&self) -> BackupSignIn {
        BackupSignIn {
            alias: self.profile.alias.clone(),
            user: self.profile.user.clone(),
            fingerprint: self.fingerprint.clone(),
            use_agent: self.use_agent,
            checked_at_ms: self.checked_at.unix_ms,
        }
    }
}

struct BackupLease {
    store: Previews,
    control: Arc<ScanControl>,
    started_at: PlanTime,
}

impl Drop for BackupLease {
    fn drop(&mut self) {
        if let Ok(mut registry) = self.store.registry() {
            registry.backups.active = None;
        }
    }
}

#[derive(Clone, Copy)]
struct PlanRequest<'a> {
    session: Session,
    id: &'a str,
    digest: &'a str,
}

struct Verification<'a> {
    plan: PlanRequest<'a>,
    shown: &'a ServerProfile,
    fingerprint: &'a str,
    request_id: &'a str,
    use_agent: bool,
}

pub(super) type Inspect<'a> = dyn Fn(&Path) -> Result<(String, bool)> + 'a;
type Authenticate<'a> =
    dyn Fn(&ServerProfile, &Path, &str, &Arc<ScanControl>, bool) -> Result<()> + 'a;

fn invalidate(registry: &mut Registry, request: PlanRequest<'_>) {
    // Supersede evidence as soon as the exact plan is selected for checking or reloaded,
    // even if this request has already been cancelled or the worker cannot be started.
    let Some(pending) = registry.plans.get_mut(request.id).filter(|pending| {
        pending.revision == request.session.revision
            && super::hex(&pending.plan.reference().digest) == request.digest
    }) else {
        return;
    };
    pending.backup = None;
    if let Some(active) = &registry.backups.active {
        if &active.plan == pending.plan.reference() {
            active.control.cancel();
        }
    }
}

fn pending<'a>(
    registry: &'a mut Registry,
    request: PlanRequest<'_>,
    at: PlanTime,
    earliest: Option<PlanTime>,
) -> Result<&'a Pending> {
    let pending = registry
        .plans
        .get(request.id)
        .filter(|pending| {
            pending.revision == request.session.revision
                && pending.plan.state() == PlanState::Prepared
                && pending.plan.draft().kind == ChangeKind::Addition
                && pending.prompt_nonce.is_none()
                && super::hex(&pending.plan.reference().digest) == request.digest
        })
        .ok_or_else(stale)?;
    if !pending.fresh(at)
        || earliest.is_some_and(|earliest| {
            at.unix_ms < earliest.unix_ms || at.monotonic < earliest.monotonic
        })
    {
        registry.plans.remove(request.id);
        registry.backups.cancel_plan(request.id, request.digest);
        return Err(stale());
    }
    registry.plans.get(request.id).ok_or_else(stale)
}

fn candidate(
    binding: &Binding,
    shown: &ServerProfile,
    inputs: &Inputs<'_>,
    inspect: &Inspect<'_>,
) -> Result<BackupChoice> {
    if shown.id == binding.profile.id
        || shown.alias == binding.profile.alias
        || shown.host != binding.profile.host
        || shown.port != binding.profile.port
        || !shown.host_key_verified
        || !crate::preview_dialog::displayable_backup(&shown.alias, &shown.user)
        || shown.host_key_fingerprint.as_deref() != Some(pin(&binding.trust)?)
    {
        return Err(ineligible());
    }
    let profile = (inputs.profile)(shown).map_err(|_| ineligible())?;
    if &profile != shown {
        return Err(ineligible());
    }
    let path = login_path(&profile).map_err(|_| ineligible())?;
    if pin(&(inputs.trust)(profile.clone()))? != pin(&binding.trust)? {
        return Err(super::host_changed());
    }
    let (fingerprint, encrypted) = inspect(path).map_err(|_| ineligible())?;
    if fingerprint == binding.login_fingerprint || fingerprint == binding.key_fingerprint {
        return Err(ineligible());
    }
    Ok(BackupChoice {
        profile,
        fingerprint,
        encrypted,
    })
}

impl BackupChoice {
    fn check_method(&self, fingerprint: &str, use_agent: bool) -> Result<()> {
        if self.fingerprint != fingerprint || (use_agent && !self.encrypted) {
            return Err(ineligible());
        }
        if !use_agent && self.encrypted {
            return Err(CoreError::new(
                ErrorCode::KeyLocked,
                "Ключ защищён парольной фразой. Обновите список вариантов, чтобы проверить вход через SSH-агент.",
            ));
        }
        Ok(())
    }
}

fn begin_list(
    store: &Previews,
    request: PlanRequest<'_>,
    inputs: &Inputs<'_>,
) -> Result<(Arc<Binding>, PlanTime)> {
    (inputs.check_revision)(request.session.revision)?;
    let started_at = (inputs.clock)();
    let mut registry = store.current(request.session.epoch)?;
    invalidate(&mut registry, request);
    let binding = pending(&mut registry, request, started_at, None)?
        .binding
        .clone();
    Ok((binding, started_at))
}

fn list_selected(
    store: &Previews,
    request: PlanRequest<'_>,
    inputs: &Inputs<'_>,
    (binding, started_at): (Arc<Binding>, PlanTime),
    profiles: impl FnOnce() -> Result<Vec<ServerProfile>>,
    inspect: &Inspect<'_>,
) -> Result<Vec<BackupChoice>> {
    let listed = (|| {
        binding.verify(inputs)?;
        let choices = profiles()?
            .into_iter()
            .filter_map(|profile| candidate(&binding, &profile, inputs, inspect).ok())
            .collect();
        binding.verify(inputs)?;
        Ok(choices)
    })();
    (inputs.check_revision)(request.session.revision)?;
    pending(
        &mut *store.current(request.session.epoch)?,
        request,
        (inputs.clock)(),
        Some(started_at),
    )?;
    listed
}

#[cfg(test)]
fn list_with(
    store: &Previews,
    request: PlanRequest<'_>,
    inputs: &Inputs<'_>,
    profiles: impl FnOnce() -> Result<Vec<ServerProfile>>,
    inspect: &Inspect<'_>,
) -> Result<Vec<BackupChoice>> {
    let listed = begin_list(store, request, inputs)?;
    list_selected(store, request, inputs, listed, profiles, inspect)
}

fn claim(
    store: &Previews,
    request: PlanRequest<'_>,
    request_id: &str,
    inputs: &Inputs<'_>,
    control: impl FnOnce(Range<u64>, Range<Instant>) -> ScanControl,
) -> Result<(BackupLease, Arc<Binding>)> {
    (inputs.check_revision)(request.session.revision)?;
    let mut registry = store.current(request.session.epoch)?;
    invalidate(&mut registry, request);
    registry.backups.consume(request_id)?;
    registry.backups.ensure_idle()?;
    registry
        .reads
        .retain(|read| read.control.strong_count() > 0);
    if registry.approvals != 0 || !registry.reads.is_empty() {
        return Err(busy());
    }
    let at = (inputs.clock)();
    let pending = pending(&mut registry, request, at, None)?;
    let expires_at = pending.plan.expires_at_ms();
    let lifetime = Duration::from_millis(expires_at - pending.plan.created_at_ms());
    let deadline = pending.created.checked_add(lifetime).ok_or_else(stale)?;
    let plan = pending.plan.reference().clone();
    let binding = pending.binding.clone();
    let control = Arc::new(control(at.unix_ms..expires_at, at.monotonic..deadline));
    registry.backups.active = Some(Active {
        request_id: request_id.to_owned(),
        plan,
        control: control.clone(),
    });
    Ok((
        BackupLease {
            store: store.clone(),
            control,
            started_at: at,
        },
        binding,
    ))
}

fn check_current(
    store: &Previews,
    request: PlanRequest<'_>,
    lease: &BackupLease,
    inputs: &Inputs<'_>,
    earliest: PlanTime,
) -> Result<PlanTime> {
    (inputs.check_revision)(request.session.revision)?;
    let mut registry = store.current(request.session.epoch)?;
    let at = (inputs.clock)();
    pending(&mut registry, request, at, Some(earliest))?;
    if lease.control.stopped() {
        return Err(cancelled());
    }
    Ok(at)
}

fn verify_claimed(
    claimed: (BackupLease, Arc<Binding>),
    request: &Verification<'_>,
    inputs: &Inputs<'_>,
    inspect: &Inspect<'_>,
    authenticate: &Authenticate<'_>,
) -> Result<BackupCheck> {
    let (lease, binding) = claimed;
    let store = &lease.store;
    let checking_at = check_current(store, request.plan, &lease, inputs, lease.started_at)?;
    let validate = || {
        binding.verify(inputs)?;
        let choice = candidate(&binding, request.shown, inputs, inspect)?;
        choice.check_method(request.fingerprint, request.use_agent)?;
        Ok(choice)
    };
    let choice = validate();
    let eligible_at = check_current(store, request.plan, &lease, inputs, checking_at)?;
    let choice = choice?;
    let source = binding.verify(inputs);
    let handed_off_at = check_current(store, request.plan, &lease, inputs, eligible_at)?;
    source?;
    let login = authenticate(
        &choice.profile,
        login_path(&choice.profile)?,
        &choice.fingerprint,
        &lease.control,
        request.use_agent,
    );
    let checked = check_current(store, request.plan, &lease, inputs, handed_off_at)?;
    if let Err(error) = &login {
        // A missing or replaced local file cannot mask a transport host-key alert.
        if error.code == ErrorCode::HostKeyChanged {
            return Err(error.clone());
        }
        // The transport can observe an invalid time before the postflight reads it.
        if error.code == ErrorCode::PlanStale {
            store
                .current(request.plan.session.epoch)?
                .plans
                .remove(request.plan.id);
            return Err(error.clone());
        }
    }
    let current = validate();
    let validated_at = check_current(store, request.plan, &lease, inputs, checked)?;
    current?;
    login?;
    let evidence = Evidence {
        request_id: request.request_id.to_owned(),
        profile: choice.profile,
        fingerprint: choice.fingerprint,
        use_agent: request.use_agent,
        checked_at: checked,
    };
    (inputs.check_revision)(request.plan.session.revision)?;
    let mut registry = store.current(request.plan.session.epoch)?;
    pending(
        &mut registry,
        request.plan,
        (inputs.clock)(),
        Some(validated_at),
    )?;
    if lease.control.stopped()
        || !registry
            .backups
            .active
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(&active.control, &lease.control))
    {
        return Err(cancelled());
    }
    let check = BackupCheck {
        checked_at_ms: evidence.checked_at.unix_ms,
        fingerprint: evidence.fingerprint.clone(),
        use_agent: evidence.use_agent,
    };
    registry
        .plans
        .get_mut(request.plan.id)
        .ok_or_else(stale)?
        .backup = Some(Arc::new(evidence));
    Ok(check)
}

#[cfg(test)]
fn verify_with(
    store: &Previews,
    request: &Verification<'_>,
    inputs: &Inputs<'_>,
    control: impl FnOnce(Range<u64>, Range<Instant>) -> ScanControl,
    inspect: &Inspect<'_>,
    authenticate: &Authenticate<'_>,
) -> Result<BackupCheck> {
    let claimed = claim(store, request.plan, request.request_id, inputs, control)?;
    verify_claimed(claimed, request, inputs, inspect, authenticate)
}

fn list_live(
    store: &Previews,
    request: PlanRequest<'_>,
    gate: &AppLock,
    listing: (Arc<Binding>, PlanTime),
) -> Result<Vec<BackupChoice>> {
    list_selected(
        store,
        request,
        &live(&|revision| gate.check_preview_revision(revision)),
        listing,
        || profiles::load(&app_paths().data_dir),
        &audit::inspect_backup_key,
    )
}

fn verify_live(
    claimed: (BackupLease, Arc<Binding>),
    request: &Verification<'_>,
    gate: &AppLock,
    audits: &audit::Audits,
) -> Result<BackupCheck> {
    verify_claimed(
        claimed,
        request,
        &live(&|revision| gate.check_preview_revision(revision)),
        &audit::inspect_backup_key,
        &|profile, path, fingerprint, control, use_agent| {
            let _reservation = audits.reserve_preview_backup(profile, control.clone())?;
            audit::authenticate_preview_backup(profile, path, fingerprint, control, use_agent)
        },
    )
}

fn claim_live(
    store: &Previews,
    plan: PlanRequest<'_>,
    request_id: &str,
    gate: &AppLock,
) -> Result<(BackupLease, Arc<Binding>)> {
    claim(
        store,
        plan,
        request_id,
        &live(&|revision| gate.check_preview_revision(revision)),
        |wall, monotonic| {
            ScanControl::for_preview_backup(wall, monotonic, gate, plan.session.revision)
        },
    )
}

#[tauri::command]
pub(crate) async fn list_preview_backups(
    plan_id: String,
    digest: String,
    revision: u64,
    store: tauri::State<'_, Previews>,
    gate: tauri::State<'_, AppLock>,
) -> Result<Vec<BackupChoice>> {
    let store = store.inner().clone();
    let gate = gate.inner().clone();
    let session = unlocked_session(&store, &gate, revision)?;
    let listing = begin_list(
        &store,
        PlanRequest {
            session,
            id: &plan_id,
            digest: &digest,
        },
        &live(&|revision| gate.check_preview_revision(revision)),
    )?;
    crate::blocking(move || {
        list_live(
            &store,
            PlanRequest {
                session,
                id: &plan_id,
                digest: &digest,
            },
            &gate,
            listing,
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn verify_preview_backup(
    plan_id: String,
    digest: String,
    revision: u64,
    shown: ServerProfile,
    fingerprint: String,
    request_id: String,
    use_agent: bool,
    store: tauri::State<'_, Previews>,
    gate: tauri::State<'_, AppLock>,
    audits: tauri::State<'_, audit::Audits>,
) -> Result<BackupCheck> {
    let store = store.inner().clone();
    let gate = gate.inner().clone();
    let audits = audits.inner().clone();
    let session = unlocked_session(&store, &gate, revision)?;
    let claimed = claim_live(
        &store,
        PlanRequest {
            session,
            id: &plan_id,
            digest: &digest,
        },
        &request_id,
        &gate,
    )?;
    crate::blocking(move || {
        verify_live(
            claimed,
            &Verification {
                plan: PlanRequest {
                    session,
                    id: &plan_id,
                    digest: &digest,
                },
                shown: &shown,
                fingerprint: &fingerprint,
                request_id: &request_id,
                use_agent,
            },
            &gate,
            &audits,
        )
    })
    .await
}

fn cancel_check(store: &Previews, request_id: &str) -> Result<()> {
    let mut registry = store.registry()?;
    registry.backups.cancel(request_id)?;
    for pending in registry.plans.values_mut() {
        if pending
            .backup
            .as_ref()
            .is_some_and(|backup| backup.request_id == request_id)
        {
            pending.backup = None;
        }
    }
    for read in &registry.reads {
        if read.backup_request_id.as_deref() == Some(request_id) {
            if let Some(control) = read.control.upgrade() {
                control.cancel();
            }
        }
    }
    Ok(())
}

#[tauri::command]
pub(crate) fn cancel_preview_backup(
    request_id: String,
    store: tauri::State<'_, Previews>,
) -> Result<()> {
    cancel_check(&store, &request_id)
}

#[cfg(test)]
pub(crate) fn list_for_test(store: &Previews, id: &str, digest: &str) -> Result<Vec<BackupChoice>> {
    let gate_dir = tempfile::tempdir().map_err(|error| CoreError::io(error.to_string()))?;
    let gate = AppLock::with_previews(gate_dir.path().to_owned(), store.clone());
    let plan = PlanRequest {
        session: store.session(0)?,
        id,
        digest,
    };
    let listing = begin_list(
        store,
        plan,
        &live(&|revision| gate.check_preview_revision(revision)),
    )?;
    list_live(store, plan, &gate, listing)
}

#[cfg(test)]
pub(crate) fn verify_for_test(
    store: &Previews,
    id: &str,
    digest: &str,
    shown: &ServerProfile,
    fingerprint: &str,
    request_id: &str,
) -> Result<BackupCheck> {
    verify_with_method_for_test(store, id, digest, shown, fingerprint, request_id, false)
}

#[cfg(test)]
pub(crate) fn verify_with_method_for_test(
    store: &Previews,
    id: &str,
    digest: &str,
    shown: &ServerProfile,
    fingerprint: &str,
    request_id: &str,
    use_agent: bool,
) -> Result<BackupCheck> {
    let gate_dir = tempfile::tempdir().map_err(|error| CoreError::io(error.to_string()))?;
    let gate = AppLock::with_previews(gate_dir.path().to_owned(), store.clone());
    let plan = PlanRequest {
        session: store.session(0)?,
        id,
        digest,
    };
    let claimed = claim_live(store, plan, request_id, &gate)?;
    verify_live(
        claimed,
        &Verification {
            plan,
            shown,
            fingerprint,
            request_id,
            use_agent,
        },
        &gate,
        &audit::Audits::default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_preview::{
        self,
        tests::{key_fingerprint, reference, Fixture},
        Preview,
    };
    use ssh_access_core::keys::fingerprint_of_blob;
    use std::cell::Cell;

    const FIRST: &str = "11111111111111111111111111111111";
    const SECOND: &str = "22222222222222222222222222222222";

    fn profile(fixture: &Fixture, name: &str) -> ServerProfile {
        ServerProfile {
            id: format!("profile-{name}"),
            alias: name.into(),
            user: "backup-account".into(),
            identity_path: Some(name.into()),
            ..fixture.profile.clone()
        }
    }

    fn request<'a>(store: &Previews, preview: &'a Preview) -> PlanRequest<'a> {
        let (id, digest) = reference(preview);
        PlanRequest {
            session: store.session(0).unwrap(),
            id,
            digest,
        }
    }

    fn verify(
        store: &Previews,
        request: Verification<'_>,
        inputs: &Inputs<'_>,
        inspect: &Inspect<'_>,
        authenticate: &Authenticate<'_>,
    ) -> Result<BackupCheck> {
        verify_with(
            store,
            &request,
            inputs,
            |_, _| ScanControl::default(),
            inspect,
            authenticate,
        )
    }

    fn no_authentication(
        _: &ServerProfile,
        _: &Path,
        _: &str,
        _: &Arc<ScanControl>,
        _: bool,
    ) -> Result<()> {
        panic!("refused backup check reached SSH")
    }

    fn recheck_request<'a>(
        plan: PlanRequest<'a>,
        host: &'a str,
        backup_request_id: Option<&'a str>,
    ) -> access_preview::RecheckRequest<'a> {
        access_preview::RecheckRequest {
            session: plan.session,
            id: plan.id,
            digest: plan.digest,
            host,
            english: true,
            backup_request_id,
        }
    }

    #[test]
    fn native_prompt_selects_only_the_latest_signed_check_on_its_plan() {
        for selector in [None, Some(FIRST), Some(SECOND), Some("invalid")] {
            let fixture = Fixture::new();
            let store = Previews::default();
            let preview = fixture.prepare(&store);
            let other = fixture.prepare(&store);
            let plan = request(&store, &preview);
            let profile = profile(&fixture, "eligible");
            let fingerprint = fingerprint_of_blob(b"backup");
            let signed = Cell::new(0);
            let inspected = Cell::new(0);
            let use_agent = Cell::new(false);
            let inspect = |_: &Path| {
                inspected.set(inspected.get() + 1);
                Ok((fingerprint.clone(), use_agent.get()))
            };
            fixture.with(|inputs| {
                let inputs = Inputs {
                    profile: &|shown| Ok(shown.clone()),
                    inspect_backup: &inspect,
                    read: &|_, _, _| panic!("declined prompt reached SSH"),
                    ..*inputs
                };
                for id in [FIRST, SECOND] {
                    use_agent.set(id == SECOND);
                    verify(
                        &store,
                        Verification {
                            plan,
                            shown: &profile,
                            fingerprint: &fingerprint,
                            request_id: id,
                            use_agent: use_agent.get(),
                        },
                        &inputs,
                        &inspect,
                        &|_, _, _, _, method| {
                            assert_eq!(method, use_agent.get());
                            signed.set(signed.get() + 1);
                            Ok(())
                        },
                    )
                    .unwrap();
                }
                inspected.set(0);
                for selected_plan in [request(&store, &other), plan] {
                    let is_selected = selected_plan.id == plan.id && selector == Some(SECOND);
                    let review = access_preview::recheck_with(
                        &store,
                        recheck_request(selected_plan, &fixture.profile.host, selector),
                        &inputs,
                        |prompt, _| {
                            assert_eq!(
                                prompt.backup.as_ref(),
                                is_selected
                                    .then(|| BackupSignIn {
                                        alias: profile.alias.clone(),
                                        user: profile.user.clone(),
                                        fingerprint: fingerprint.clone(),
                                        use_agent: true,
                                        checked_at_ms: fixture.clock.unix_ms,
                                    })
                                    .as_ref()
                            );
                            Ok(false)
                        },
                    )
                    .unwrap();
                    assert!(review.is_none());
                }
                assert_eq!(inspected.get(), usize::from(selector == Some(SECOND)));
                assert_eq!(signed.get(), 2);
            });
        }
    }

    #[test]
    fn completed_review_reports_only_the_time_of_the_shown_attempt_even_on_conflict() {
        for conflict in [true, false] {
            for selected in [true, false] {
                let fixture = Fixture::new();
                let store = Previews::default();
                let preview = fixture.prepare(&store);
                let plan = request(&store, &preview);
                let profile = profile(&fixture, "eligible");
                let fingerprint = fingerprint_of_blob(b"backup");
                let inspect = |_: &Path| Ok((fingerprint.clone(), false));
                fixture.with(|base| {
                    let inputs = Inputs {
                        profile: &|shown| Ok(shown.clone()),
                        inspect_backup: &inspect,
                        read: &|binding, line, control| {
                            let mut read = (base.read)(binding, line, control)?;
                            if conflict {
                                read.snapshot.policy_version = [42; 32];
                            }
                            Ok(read)
                        },
                        ..*base
                    };
                    let checked = verify(
                        &store,
                        Verification {
                            plan,
                            shown: &profile,
                            fingerprint: &fingerprint,
                            request_id: FIRST,
                            use_agent: false,
                        },
                        &inputs,
                        &inspect,
                        &|_, _, _, _, _| Ok(()),
                    )
                    .unwrap();
                    let expected = selected.then_some(checked.checked_at_ms);
                    let review = access_preview::recheck_with(
                        &store,
                        recheck_request(
                            plan,
                            &fixture.profile.host,
                            Some(if selected { FIRST } else { SECOND }),
                        ),
                        &inputs,
                        |prompt, _| {
                            assert_eq!(prompt.backup.as_ref().map(|b| b.checked_at_ms), expected);
                            Ok(true)
                        },
                    )
                    .unwrap()
                    .unwrap();
                    assert_eq!(review.conflict, conflict);
                    assert_eq!(review.backup_checked_at_ms, expected);
                    let wire = serde_json::to_value(review).unwrap();
                    assert_eq!(wire.as_object().unwrap().len(), 4);
                    assert_eq!(wire["backup_checked_at_ms"], serde_json::json!(expected));
                });
            }
        }
    }

    #[test]
    fn verification_retry_reload_and_cancellation_clear_old_evidence() {
        for invalidation in 0..5 {
            let fixture = Fixture::new();
            let store = Previews::default();
            let preview = fixture.prepare(&store);
            let plan = request(&store, &preview);
            let profile = profile(&fixture, "eligible");
            let fingerprint = fingerprint_of_blob(b"backup");
            let inspect = |_: &Path| Ok((fingerprint.clone(), false));
            let verification = |id| Verification {
                plan,
                shown: &profile,
                fingerprint: &fingerprint,
                request_id: id,
                use_agent: false,
            };
            fixture.with(|inputs| {
                let inputs = Inputs {
                    profile: &|shown| Ok(shown.clone()),
                    read: &|_, _, _| panic!("declined prompt reached SSH"),
                    ..*inputs
                };
                verify(
                    &store,
                    verification(FIRST),
                    &inputs,
                    &inspect,
                    &|_, _, _, _, _| Ok(()),
                )
                .unwrap();
                assert!(store.registry().unwrap().plans[plan.id].backup.is_some());
                match invalidation {
                    0 => cancel_check(&store, FIRST).unwrap(),
                    1 => {
                        assert!(verify(
                            &store,
                            verification(SECOND),
                            &inputs,
                            &inspect,
                            &|_, _, _, _, _| Err(CoreError::io("fixture refused sign-in")),
                        )
                        .is_err());
                    }
                    2 => {
                        cancel_check(&store, SECOND).unwrap();
                        assert!(verify(
                            &store,
                            verification(SECOND),
                            &inputs,
                            &inspect,
                            &no_authentication,
                        )
                        .is_err());
                    }
                    3 => {
                        list_with(&store, plan, &inputs, || Ok(vec![]), &inspect).unwrap();
                    }
                    _ => {
                        assert!(verify(
                            &store,
                            verification(FIRST),
                            &inputs,
                            &inspect,
                            &no_authentication,
                        )
                        .is_err());
                    }
                }
                assert!(store.registry().unwrap().plans[plan.id].backup.is_none());
                assert!(access_preview::recheck_with(
                    &store,
                    recheck_request(plan, &fixture.profile.host, Some(FIRST)),
                    &inputs,
                    |prompt, _| {
                        assert!(prompt.backup.is_none());
                        Ok(false)
                    },
                )
                .unwrap()
                .is_none());
            });
        }
    }

    #[test]
    fn native_recheck_checks_backup_profile_pin_key_method_and_both_clocks() {
        for after_prompt in [false, true] {
            for change in 0..6 {
                let fixture = Fixture::new();
                let store = Previews::default();
                let preview = fixture.prepare(&store);
                let plan = request(&store, &preview);
                let profile = profile(&fixture, "eligible");
                let fingerprint = fingerprint_of_blob(b"backup");
                let changed = Cell::new(false);
                let prompt_shown = Cell::new(false);
                let checked = PlanTime {
                    unix_ms: fixture.clock.unix_ms + 10,
                    monotonic: fixture.clock.monotonic + Duration::from_millis(10),
                };
                let inspect = |_: &Path| {
                    let fingerprint = if changed.get() && change == 2 {
                        fingerprint_of_blob(b"replacement key")
                    } else {
                        fingerprint.clone()
                    };
                    Ok((fingerprint, changed.get() && change == 3))
                };
                fixture.with(|inputs| {
                    let inputs = Inputs {
                        profile: &|shown| {
                            let mut current = shown.clone();
                            if shown == &profile && changed.get() && change == 0 {
                                current.user.push('2');
                            }
                            Ok(current)
                        },
                        trust: &|shown| {
                            let mut current = (inputs.trust)(shown.clone());
                            if shown == profile && changed.get() && change == 1 {
                                current.fingerprint = Some(fingerprint_of_blob(b"changed pin"));
                            }
                            current
                        },
                        clock: &|| {
                            let mut current = checked;
                            if changed.get() && change == 4 {
                                current.unix_ms -= 1;
                            }
                            if changed.get() && change == 5 {
                                current.monotonic -= Duration::from_millis(1);
                            }
                            current
                        },
                        inspect_backup: &inspect,
                        read: &|_, _, _| panic!("stale backup evidence allowed SSH"),
                        ..*inputs
                    };
                    verify(
                        &store,
                        Verification {
                            plan,
                            shown: &profile,
                            fingerprint: &fingerprint,
                            request_id: FIRST,
                            use_agent: false,
                        },
                        &inputs,
                        &inspect,
                        &|_, _, _, _, _| Ok(()),
                    )
                    .unwrap();
                    changed.set(!after_prompt);
                    let result = access_preview::recheck_with(
                        &store,
                        recheck_request(plan, &fixture.profile.host, Some(FIRST)),
                        &inputs,
                        |prompt, _| {
                            prompt_shown.set(true);
                            assert!(prompt.backup.is_some());
                            changed.set(true);
                            Ok(true)
                        },
                    );
                    let expected = match change {
                        1 => ErrorCode::HostKeyChanged,
                        3 => ErrorCode::KeyLocked,
                        4 | 5 => ErrorCode::PlanStale,
                        _ => ErrorCode::InvalidInput,
                    };
                    assert_eq!(result.unwrap_err().code, expected);
                    assert_eq!(prompt_shown.get(), after_prompt);
                });
            }
        }
    }

    #[test]
    fn cancelled_or_reloaded_evidence_cannot_authorize_an_open_prompt() {
        for invalidation in 0..3 {
            let fixture = Fixture::new();
            let store = Previews::default();
            let preview = fixture.prepare(&store);
            let plan = request(&store, &preview);
            let profile = profile(&fixture, "eligible");
            let fingerprint = fingerprint_of_blob(b"backup");
            let inspect = |_: &Path| Ok((fingerprint.clone(), false));
            let verification = |id| Verification {
                plan,
                shown: &profile,
                fingerprint: &fingerprint,
                request_id: id,
                use_agent: false,
            };
            fixture.with(|inputs| {
                let inputs = Inputs {
                    profile: &|shown| Ok(shown.clone()),
                    inspect_backup: &inspect,
                    read: &|_, _, _| panic!("revoked approval reached SSH"),
                    ..*inputs
                };
                verify(
                    &store,
                    verification(FIRST),
                    &inputs,
                    &inspect,
                    &|_, _, _, _, _| Ok(()),
                )
                .unwrap();
                let failure = access_preview::recheck_with(
                    &store,
                    recheck_request(plan, &fixture.profile.host, Some(FIRST)),
                    &inputs,
                    |prompt, approval| {
                        assert!(prompt.backup.is_some());
                        match invalidation {
                            0 => cancel_check(&store, FIRST)?,
                            1 => {
                                assert!(list_with(
                                    &store,
                                    plan,
                                    &inputs,
                                    || panic!("reload opened files"),
                                    &inspect,
                                )
                                .is_err());
                            }
                            _ => {
                                assert!(verify(
                                    &store,
                                    verification(SECOND),
                                    &inputs,
                                    &inspect,
                                    &no_authentication,
                                )
                                .is_err());
                            }
                        }
                        assert!(store.check_approval(approval, fixture.clock).is_err());
                        Ok(true)
                    },
                )
                .unwrap_err();
                assert_eq!(failure.code, ErrorCode::PlanStale);
            });
        }
    }

    #[test]
    fn primary_key_changes_during_backup_inspection_prevent_prompt_or_ssh() {
        for change_at in [1, 2] {
            let fixture = Fixture::new();
            let store = Previews::default();
            let preview = fixture.prepare(&store);
            let plan = request(&store, &preview);
            let shown = profile(&fixture, "eligible");
            let fingerprint = fingerprint_of_blob(b"backup");
            let changed = Cell::new(false);
            let inspected = Cell::new(0);
            let displayed = Cell::new(false);
            fixture.with(|inputs| {
                let inputs = Inputs {
                    profile: &|shown| Ok(shown.clone()),
                    pair: &|path| {
                        let mut line = (inputs.pair)(path)?;
                        if changed.get() {
                            line.push('!');
                        }
                        Ok(line)
                    },
                    inspect_backup: &|_| {
                        inspected.set(inspected.get() + 1);
                        changed.set(inspected.get() == change_at);
                        Ok((fingerprint.clone(), false))
                    },
                    read: &|_, _, _| panic!("changed primary key reached SSH"),
                    ..*inputs
                };
                verify(
                    &store,
                    Verification {
                        plan,
                        shown: &shown,
                        fingerprint: &fingerprint,
                        request_id: FIRST,
                        use_agent: false,
                    },
                    &inputs,
                    &|_| Ok((fingerprint.clone(), false)),
                    &|_, _, _, _, _| Ok(()),
                )
                .unwrap();
                let failure = access_preview::recheck_with(
                    &store,
                    recheck_request(plan, &fixture.profile.host, Some(FIRST)),
                    &inputs,
                    |prompt, _| {
                        displayed.set(true);
                        assert!(prompt.backup.is_some());
                        Ok(true)
                    },
                )
                .unwrap_err();
                assert_eq!(failure.code, ErrorCode::PlanStale);
                assert_eq!(displayed.get(), change_at == 2);
            });
        }
    }

    #[test]
    fn replacing_or_reloading_a_running_check_prevents_late_publication() {
        for reload in [false, true] {
            let fixture = Fixture::new();
            let store = Previews::default();
            let preview = fixture.prepare(&store);
            let plan = request(&store, &preview);
            let profile = profile(&fixture, "eligible");
            let fingerprint = fingerprint_of_blob(b"backup");
            let inspect = |_: &Path| Ok((fingerprint.clone(), false));
            let verification = |id| Verification {
                plan,
                shown: &profile,
                fingerprint: &fingerprint,
                request_id: id,
                use_agent: false,
            };
            fixture.with(|inputs| {
                let inputs = Inputs {
                    profile: &|shown| Ok(shown.clone()),
                    ..*inputs
                };
                let result = verify(
                    &store,
                    verification(FIRST),
                    &inputs,
                    &inspect,
                    &|_, _, _, _, _| {
                        if reload {
                            list_with(&store, plan, &inputs, || Ok(vec![]), &inspect)?;
                        } else {
                            assert!(verify(
                                &store,
                                verification(SECOND),
                                &inputs,
                                &inspect,
                                &no_authentication,
                            )
                            .is_err());
                        }
                        Ok(())
                    },
                );
                assert_eq!(result.unwrap_err().code, ErrorCode::InvalidInput);
                assert!(store.registry().unwrap().plans[plan.id].backup.is_none());
            });
        }
    }

    #[test]
    fn reloading_selection_cancels_a_claim_before_the_worker_starts() {
        let fixture = Fixture::new();
        let store = Previews::default();
        let preview = fixture.prepare(&store);
        let plan = request(&store, &preview);
        let shown = profile(&fixture, "eligible");
        let fingerprint = fingerprint_of_blob(b"backup");
        fixture.with(|inputs| {
            let claimed =
                claim(&store, plan, FIRST, inputs, |_, _| ScanControl::default()).unwrap();
            begin_list(&store, plan, inputs).unwrap();
            assert!(claimed.0.control.stopped());
            let failure = verify_claimed(
                claimed,
                &Verification {
                    plan,
                    shown: &shown,
                    fingerprint: &fingerprint,
                    request_id: FIRST,
                    use_agent: false,
                },
                inputs,
                &|_| panic!("cancelled worker inspected the backup key"),
                &no_authentication,
            )
            .unwrap_err();
            assert_eq!(failure.code, ErrorCode::InvalidInput);
        });
    }

    #[test]
    fn mismatched_public_sibling_prevents_listing_and_signing() {
        use russh::keys::ssh_key::{private::Ed25519Keypair, HashAlg, LineEnding, PrivateKey};
        use ssh_access_core::{guard, keys};

        let fixture = Fixture::new();
        let store = Previews::default();
        let preview = fixture.prepare(&store);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("backup-key");
        let identity =
            PrivateKey::new(Ed25519Keypair::from_seed(&[21; 32]).into(), "fixture").unwrap();
        let other = PrivateKey::new(Ed25519Keypair::from_seed(&[22; 32]).into(), "other").unwrap();
        guard::write_private_file(&path, identity.to_openssh(LineEnding::LF).unwrap().as_str())
            .unwrap();
        let fingerprint = identity.fingerprint(HashAlg::Sha256).to_string();
        let shown = ServerProfile {
            identity_path: Some(path.to_str().unwrap().into()),
            ..profile(&fixture, "eligible")
        };
        let approved = [temp.path().to_owned()];
        let inspect =
            |path: &Path| audit::receipt_check::selection::inspect_approved(path, &approved);

        fixture.with(|inputs| {
            let inputs = Inputs {
                profile: &|shown| Ok(shown.clone()),
                ..*inputs
            };
            let plan = request(&store, &preview);
            let list = || list_with(&store, plan, &inputs, || Ok(vec![shown.clone()]), &inspect);
            let public = keys::public_path(&path);
            std::fs::write(&public, identity.public_key().to_openssh().unwrap()).unwrap();
            assert_eq!(list().unwrap()[0].fingerprint, fingerprint);

            std::fs::write(&public, other.public_key().to_openssh().unwrap()).unwrap();
            assert!(list().unwrap().is_empty());
            let result = verify(
                &store,
                Verification {
                    plan,
                    shown: &shown,
                    fingerprint: &fingerprint,
                    request_id: "11111111111111111111111111111111",
                    use_agent: false,
                },
                &inputs,
                &inspect,
                &no_authentication,
            );
            assert_eq!(result.unwrap_err().code, ErrorCode::InvalidInput);
        });
    }

    #[test]
    fn list_reports_only_saved_trusted_and_independent_keys() {
        let fixture = Fixture::new();
        let store = Previews::default();
        let preview = fixture.prepare(&store);
        fixture.with(|inputs| {
            let eligible = profile(&fixture, "eligible");
            let encrypted = profile(&fixture, "encrypted");
            let unsaved = profile(&fixture, "unsaved");
            let wrong_port = ServerProfile {
                port: eligible.port + 1,
                ..profile(&fixture, "wrong-port")
            };
            let wrong_host = ServerProfile {
                host: "other.example.test".into(),
                ..profile(&fixture, "wrong-host")
            };
            let wrong_pin = ServerProfile {
                host_key_fingerprint: Some(fingerprint_of_blob(b"other host")),
                ..profile(&fixture, "wrong-pin")
            };
            let untrusted = ServerProfile {
                host_key_verified: false,
                ..profile(&fixture, "untrusted")
            };
            let password = ServerProfile {
                method: "password".into(),
                ..profile(&fixture, "password")
            };
            let duplicate_id = ServerProfile {
                id: fixture.profile.id.clone(),
                ..profile(&fixture, "duplicate")
            };
            let backup_inputs = Inputs {
                profile: &|shown| match shown.alias.as_str() {
                    "unsaved" => Err(stale()),
                    _ => Ok(shown.clone()),
                },
                read: &|_, _, _| panic!("backup candidate list initiated SSH"),
                ..*inputs
            };
            let fingerprint = fingerprint_of_blob(b"backup");
            let encrypted_fingerprint = fingerprint_of_blob(b"encrypted");
            let choices = list_with(
                &store,
                request(&store, &preview),
                &backup_inputs,
                || {
                    Ok(vec![
                        fixture.profile.clone(),
                        eligible.clone(),
                        profile(&fixture, "spoof\u{202e}name"),
                        wrong_port,
                        wrong_host,
                        wrong_pin,
                        untrusted,
                        password,
                        duplicate_id,
                        encrypted.clone(),
                        profile(&fixture, "current-login-key"),
                        profile(&fixture, "proposed-key"),
                        unsaved,
                    ])
                },
                &|path| match path.to_str().unwrap() {
                    "eligible" => Ok((fingerprint.clone(), false)),
                    "encrypted" => Ok((encrypted_fingerprint.clone(), true)),
                    "current-login-key" => Ok((fixture.login_fingerprint.clone(), false)),
                    "proposed-key" => Ok((key_fingerprint(), true)),
                    other => panic!("ineligible profile key inspected: {other}"),
                },
            )
            .unwrap();
            assert_eq!(choices.len(), 2);
            assert_eq!(choices[0].profile, eligible);
            assert_eq!(choices[0].fingerprint, fingerprint);
            assert!(!choices[0].encrypted);
            assert_eq!(choices[1].profile, encrypted);
            assert_eq!(choices[1].fingerprint, encrypted_fingerprint);
            assert!(choices[1].encrypted);
            assert_ne!(eligible.user, fixture.profile.user);
        });
    }

    #[test]
    fn backup_method_matches_encryption_before_and_after_authentication() {
        for use_agent in [false, true] {
            let fixture = Fixture::new();
            let store = Previews::default();
            let preview = fixture.prepare(&store);
            let plan = request(&store, &preview);
            let shown = profile(&fixture, "eligible");
            let fingerprint = fingerprint_of_blob(b"backup");
            let encrypted = Cell::new(use_agent);
            let inspect = |_: &Path| Ok((fingerprint.clone(), encrypted.get()));
            let expected = if use_agent {
                ErrorCode::InvalidInput
            } else {
                ErrorCode::KeyLocked
            };
            fixture.with(|inputs| {
                let inputs = Inputs {
                    profile: &|shown| Ok(shown.clone()),
                    ..*inputs
                };
                let choices =
                    list_with(&store, plan, &inputs, || Ok(vec![shown.clone()]), &inspect).unwrap();
                let choice = &choices[0];
                assert_eq!(choice.encrypted, use_agent);
                let verify_request = |request_id| Verification {
                    plan,
                    shown: &choice.profile,
                    fingerprint: &choice.fingerprint,
                    request_id,
                    use_agent,
                };

                // Changing the file's encryption preserves the SSH fingerprint.
                encrypted.set(!use_agent);
                let before = verify(
                    &store,
                    verify_request("11111111111111111111111111111111"),
                    &inputs,
                    &inspect,
                    &no_authentication,
                );
                assert_eq!(before.unwrap_err().code, expected);

                encrypted.set(use_agent);
                let after = verify(
                    &store,
                    verify_request("22222222222222222222222222222222"),
                    &inputs,
                    &inspect,
                    &|_, _, _, _, method| {
                        assert_eq!(method, use_agent);
                        encrypted.set(!use_agent);
                        Ok(())
                    },
                );
                assert_eq!(after.unwrap_err().code, expected);

                encrypted.set(use_agent);
                let checked = verify(
                    &store,
                    verify_request("33333333333333333333333333333333"),
                    &inputs,
                    &inspect,
                    &|_, _, selected, _, method| {
                        assert_eq!(selected, fingerprint);
                        assert_eq!(method, use_agent);
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!(checked.fingerprint, fingerprint);
                assert_eq!(checked.use_agent, use_agent);
            });
        }
    }

    #[test]
    fn backup_request_matches_exact_plan_and_profile_and_is_single_use() {
        let fixture = Fixture::new();
        let store = Previews::default();
        let preview = fixture.prepare(&store);
        fixture.with(|inputs| {
            let eligible = profile(&fixture, "eligible");
            let current_name = Cell::new(eligible.name.as_str());
            let backup_inputs = Inputs {
                profile: &|shown| {
                    let mut current = shown.clone();
                    if shown.alias == eligible.alias {
                        current.name = current_name.get().into();
                    }
                    Ok(current)
                },
                ..*inputs
            };
            let fingerprint = fingerprint_of_blob(b"backup");
            let inspect = |_: &Path| Ok((fingerprint.clone(), false));
            let plan = request(&store, &preview);
            let verify_request = |id| Verification {
                plan,
                shown: &eligible,
                fingerprint: &fingerprint,
                request_id: id,
                use_agent: false,
            };

            for (bad_plan, id) in [
                (
                    PlanRequest {
                        digest: "wrong",
                        ..plan
                    },
                    "11111111111111111111111111111111",
                ),
                (
                    PlanRequest {
                        session: store.session(1).unwrap(),
                        ..plan
                    },
                    "22222222222222222222222222222222",
                ),
            ] {
                let result = verify(
                    &store,
                    Verification {
                        plan: bad_plan,
                        ..verify_request(id)
                    },
                    &backup_inputs,
                    &inspect,
                    &no_authentication,
                );
                assert_eq!(result.unwrap_err().code, ErrorCode::PlanStale);
            }
            let id = "33333333333333333333333333333333";
            let result = verify(
                &store,
                Verification {
                    fingerprint: "wrong",
                    ..verify_request(id)
                },
                &backup_inputs,
                &inspect,
                &no_authentication,
            );
            assert_eq!(result.unwrap_err().code, ErrorCode::InvalidInput);

            let id = "44444444444444444444444444444444";
            current_name.set("Changed after listing");
            let result = verify(
                &store,
                verify_request(id),
                &backup_inputs,
                &inspect,
                &no_authentication,
            );
            assert_eq!(result.unwrap_err().code, ErrorCode::InvalidInput);
            current_name.set(&eligible.name);

            let id = "55555555555555555555555555555555";
            let result = verify(
                &store,
                verify_request(id),
                &backup_inputs,
                &inspect,
                &|shown, path, selected, control, use_agent| {
                    assert_eq!(shown, &eligible);
                    assert_eq!(path, Path::new("eligible"));
                    assert_eq!(selected, fingerprint);
                    assert!(!control.stopped());
                    assert!(!use_agent);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(result.fingerprint, fingerprint);
            assert_eq!(result.checked_at_ms, fixture.clock.unix_ms);
            assert!(!result.use_agent);
            assert_eq!(
                store.registry().unwrap().plans[plan.id].plan.state(),
                PlanState::Prepared
            );

            for id in ["33333333333333333333333333333333", id] {
                let result = verify(
                    &store,
                    verify_request(id),
                    &backup_inputs,
                    &inspect,
                    &no_authentication,
                );
                assert_eq!(result.unwrap_err().code, ErrorCode::InvalidInput);
            }
        });
    }

    #[test]
    fn cancellation_and_preview_invalidation_stop_a_running_attempt() {
        for invalidate in 0..7 {
            let fixture = Fixture::new();
            let store = Previews::default();
            let preview = fixture.prepare(&store);
            let other = fixture.prepare(&store);
            fixture.with(|inputs| {
                let eligible = profile(&fixture, "eligible");
                let fingerprint = fingerprint_of_blob(b"backup");
                let inspect = |_: &Path| Ok((fingerprint.clone(), false));
                let plan = request(&store, &preview);
                let clock = Cell::new(fixture.clock);
                let changed = Cell::new(false);
                let source_stale = Cell::new(false);
                let backup_inputs = Inputs {
                    profile: &|shown| {
                        let mut current = shown.clone();
                        if (shown.id == eligible.id && changed.get())
                            || (shown.id == fixture.profile.id && source_stale.get())
                        {
                            current.name.push('!');
                        }
                        Ok(current)
                    },
                    clock: &|| clock.get(),
                    ..*inputs
                };
                let id = "77777777777777777777777777777777";
                let result = verify(
                    &store,
                    Verification {
                        plan,
                        shown: &eligible,
                        fingerprint: &fingerprint,
                        request_id: id,
                        use_agent: false,
                    },
                    &backup_inputs,
                    &inspect,
                    &|_, _, _, control, _| {
                        let second = verify(
                            &store,
                            Verification {
                                plan: request(&store, &other),
                                shown: &eligible,
                                fingerprint: &fingerprint,
                                request_id: "88888888888888888888888888888888",
                                use_agent: false,
                            },
                            &backup_inputs,
                            &inspect,
                            &no_authentication,
                        );
                        assert_eq!(second.unwrap_err().code, ErrorCode::InvalidInput);
                        let approval = access_preview::recheck_with(
                            &store,
                            access_preview::RecheckRequest {
                                session: plan.session,
                                id: plan.id,
                                digest: plan.digest,
                                host: &fixture.profile.host,
                                english: true,
                                backup_request_id: None,
                            },
                            &backup_inputs,
                            |_, _| panic!("a preview prompt overlapped with backup SSH"),
                        );
                        assert_eq!(approval.unwrap_err().code, ErrorCode::InvalidInput);
                        match invalidate {
                            0 => store.registry()?.backups.cancel(id)?,
                            1 => access_preview::cancel(&store, plan.id, plan.digest)?,
                            2 => store.reset(),
                            3 => changed.set(true),
                            4 => source_stale.set(true),
                            5 => clock.set(PlanTime {
                                unix_ms: preview.expires_at_ms.unwrap(),
                                ..clock.get()
                            }),
                            _ => clock.set(PlanTime {
                                monotonic: clock.get().monotonic + Duration::from_secs(600),
                                ..clock.get()
                            }),
                        }
                        assert_eq!(control.stopped(), invalidate <= 2);
                        Ok(())
                    },
                );
                let expected = match invalidate {
                    0 | 3 => ErrorCode::InvalidInput,
                    _ => ErrorCode::PlanStale,
                };
                assert_eq!(result.unwrap_err().code, expected);
                let registry = store.registry().unwrap();
                assert!(registry.backups.active.is_none());
                if invalidate >= 5 {
                    assert!(!registry.plans.contains_key(plan.id));
                }
            });
        }
    }

    #[test]
    fn queued_cancellation_survives_reset_and_approval_excludes_backup() {
        let fixture = Fixture::new();
        let store = Previews::default();
        let cancelled = "99999999999999999999999999999999";
        store.registry().unwrap().backups.cancel(cancelled).unwrap();
        store.reset();
        let preview = fixture.prepare(&store);
        fixture.with(|inputs| {
            let eligible = profile(&fixture, "eligible");
            let fingerprint = fingerprint_of_blob(b"backup");
            let plan = request(&store, &preview);
            let verify_request = |id| Verification {
                plan,
                shown: &eligible,
                fingerprint: &fingerprint,
                request_id: id,
                use_agent: false,
            };
            let inspect = |_: &Path| panic!("refused check inspected the backup key");
            let cancelled = verify(
                &store,
                verify_request(cancelled),
                inputs,
                &inspect,
                &no_authentication,
            );
            assert_eq!(cancelled.unwrap_err().code, ErrorCode::InvalidInput);
            let declined = access_preview::recheck_with(
                &store,
                access_preview::RecheckRequest {
                    session: plan.session,
                    id: plan.id,
                    digest: plan.digest,
                    host: &fixture.profile.host,
                    english: true,
                    backup_request_id: None,
                },
                inputs,
                |_, _| {
                    let overlap = verify(
                        &store,
                        verify_request("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                        inputs,
                        &inspect,
                        &no_authentication,
                    );
                    assert_eq!(overlap.unwrap_err().code, ErrorCode::InvalidInput);
                    Ok(false)
                },
            )
            .unwrap();
            assert!(declined.is_none());
        });
    }

    #[test]
    fn stale_clock_during_listing_cannot_revive_the_plan() {
        for observed_before_io in [true, false] {
            let fixture = Fixture::new();
            let store = Previews::default();
            let preview = fixture.prepare(&store);
            let plan = request(&store, &preview);
            let clock = Cell::new(fixture.clock);
            fixture.with(|inputs| {
                let inputs = Inputs {
                    clock: &|| clock.get(),
                    ..*inputs
                };
                let before_creation = PlanTime {
                    unix_ms: fixture.clock.unix_ms - 1,
                    ..fixture.clock
                };
                if observed_before_io {
                    clock.set(before_creation);
                }
                let result = list_with(
                    &store,
                    plan,
                    &inputs,
                    || {
                        assert!(!observed_before_io);
                        clock.set(before_creation);
                        Ok(vec![])
                    },
                    &|_| unreachable!(),
                );
                assert_eq!(result.unwrap_err().code, ErrorCode::PlanStale);
                clock.set(fixture.clock);
                let retry = list_with(
                    &store,
                    plan,
                    &inputs,
                    || panic!("a rejected plan revived"),
                    &|_| unreachable!(),
                );
                assert_eq!(retry.unwrap_err().code, ErrorCode::PlanStale);
            });
        }
    }

    #[test]
    fn postflight_uses_the_login_time_and_rejects_clock_rollback() {
        for rollback in [false, true] {
            let fixture = Fixture::new();
            let store = Previews::default();
            let preview = fixture.prepare(&store);
            let plan = request(&store, &preview);
            let clock = Cell::new(fixture.clock);
            let checked = fixture.clock.unix_ms + 10;
            let authenticated = Cell::new(false);
            let shown = profile(&fixture, "eligible");
            let fingerprint = fingerprint_of_blob(b"backup");
            fixture.with(|inputs| {
                let inputs = Inputs {
                    profile: &|shown| Ok(shown.clone()),
                    clock: &|| clock.get(),
                    ..*inputs
                };
                let result = verify(
                    &store,
                    Verification {
                        plan,
                        shown: &shown,
                        fingerprint: &fingerprint,
                        request_id: "22222222222222222222222222222222",
                        use_agent: false,
                    },
                    &inputs,
                    &|_| {
                        if authenticated.get() {
                            clock.set(PlanTime {
                                unix_ms: if rollback { checked - 1 } else { checked + 1 },
                                ..fixture.clock
                            });
                        }
                        Ok((fingerprint.clone(), false))
                    },
                    &|_, _, _, _, _| {
                        authenticated.set(true);
                        clock.set(PlanTime {
                            unix_ms: checked,
                            ..fixture.clock
                        });
                        Ok(())
                    },
                );
                if rollback {
                    assert_eq!(result.unwrap_err().code, ErrorCode::PlanStale);
                    assert!(!store.registry().unwrap().plans.contains_key(plan.id));
                } else {
                    assert_eq!(result.unwrap().checked_at_ms, checked);
                }
            });
        }
    }

    #[test]
    fn host_key_alert_takes_precedence_over_a_changed_backup_profile() {
        let fixture = Fixture::new();
        let store = Previews::default();
        let preview = fixture.prepare(&store);
        let shown = profile(&fixture, "eligible");
        let fingerprint = fingerprint_of_blob(b"backup");
        let changed = Cell::new(false);
        fixture.with(|inputs| {
            let inputs = Inputs {
                profile: &|shown| {
                    if shown.alias == "eligible" && changed.get() {
                        return Err(stale());
                    }
                    Ok(shown.clone())
                },
                ..*inputs
            };
            let result = verify(
                &store,
                Verification {
                    plan: request(&store, &preview),
                    shown: &shown,
                    fingerprint: &fingerprint,
                    request_id: "33333333333333333333333333333333",
                    use_agent: false,
                },
                &inputs,
                &|_| Ok((fingerprint.clone(), false)),
                &|_, _, _, _, _| {
                    changed.set(true);
                    Err(access_preview::host_changed())
                },
            );
            assert_eq!(result.unwrap_err().code, ErrorCode::HostKeyChanged);
        });
    }

    #[test]
    fn source_changes_during_candidate_inspection_prevent_ssh() {
        let fixture = Fixture::new();
        let store = Previews::default();
        let preview = fixture.prepare(&store);
        fixture.with(|inputs| {
            let shown = profile(&fixture, "eligible");
            let fingerprint = fingerprint_of_blob(b"backup");
            let changed = Cell::new(false);
            let inputs = Inputs {
                profile: &|shown| {
                    if shown.id == fixture.profile.id && changed.get() {
                        return Err(stale());
                    }
                    Ok(shown.clone())
                },
                ..*inputs
            };
            let result = verify(
                &store,
                Verification {
                    plan: request(&store, &preview),
                    shown: &shown,
                    fingerprint: &fingerprint,
                    request_id: "44444444444444444444444444444444",
                    use_agent: false,
                },
                &inputs,
                &|_| {
                    changed.set(true);
                    Ok((fingerprint.clone(), false))
                },
                &no_authentication,
            );
            assert_eq!(result.unwrap_err().code, ErrorCode::PlanStale);
        });
    }
}
