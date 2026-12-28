//! In-memory consent for the local checkpoint of a managed access plan.

use super::{locked, AppLock, Session};
use ring::rand::{SecureRandom, SystemRandom};
use ssh_access_core::{
    access_plan::{
        AccessPlan, AccessSnapshot, ConfirmationNonce, ManagedTarget, PlanReference, PlanState,
        PlanTime,
    },
    CoreError, ErrorCode, Result,
};
use std::sync::MutexGuard;

pub(crate) struct ManagedPlan<'a> {
    gate: &'a AppLock,
    revision: u64,
    plan: AccessPlan,
    nonce: Option<ConfirmationNonce>,
}

impl<'a> ManagedPlan<'a> {
    pub(crate) fn attach(gate: &'a AppLock, plan: AccessPlan) -> Result<Self> {
        if plan.managed_target().is_none() || plan.state() != PlanState::Prepared {
            return Err(stale());
        }
        Ok(Self {
            gate,
            revision: session_revision(gate)?,
            plan,
            nonce: None,
        })
    }

    pub(crate) fn confirm(
        &mut self,
        reviewed: &PlanReference,
        host: &str,
        now: PlanTime,
    ) -> Result<()> {
        let _session = session_at_revision(self.gate, self.revision)?;
        let mut nonce = ConfirmationNonce::default();
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| CoreError::io("Не удалось создать подтверждение плана."))?;
        self.plan.confirm(reviewed, host, nonce, now)?;
        self.nonce = Some(nonce);
        Ok(())
    }

    pub(crate) fn cancel(&mut self, reviewed: &PlanReference) -> Result<()> {
        self.plan.cancel(reviewed)?;
        self.nonce = None;
        Ok(())
    }

    /// Begin once and hold the session lock through the local checkpoint.
    /// The callback must avoid network I/O and must not re-enter AppLock.
    pub(crate) fn start(
        mut self,
        reviewed: &PlanReference,
        current: &AccessSnapshot,
        target: &ManagedTarget,
        now: PlanTime,
        work: impl FnOnce(&AccessPlan) -> Result<()>,
    ) -> Result<()> {
        let session = session_at_revision(self.gate, self.revision)?;
        let nonce = self.nonce.take().ok_or_else(stale)?;
        self.plan
            .begin_managed(reviewed, nonce, current, target, now)?;
        let result = work(&self.plan);
        drop(session);
        result
    }
}

pub(crate) fn session_revision(gate: &AppLock) -> Result<u64> {
    Ok(unlocked_session(gate)?.revision)
}

/// Verify a revision obtained from this same live gate.
pub(crate) fn ensure_revision(gate: &AppLock, expected: u64) -> Result<()> {
    session_at_revision(gate, expected).map(drop)
}

fn unlocked_session(gate: &AppLock) -> Result<MutexGuard<'_, Session>> {
    let session = gate.current()?;
    if session.blocked || session.policy.is_none() {
        return Err(locked());
    }
    Ok(session)
}

fn session_at_revision(gate: &AppLock, expected: u64) -> Result<MutexGuard<'_, Session>> {
    let session = unlocked_session(gate)?;
    if session.revision != expected {
        return Err(stale());
    }
    Ok(session)
}

fn stale() -> CoreError {
    CoreError::new(
        ErrorCode::PlanStale,
        "План устарел или уже закрыт. Подготовьте новый план.",
    )
}

#[cfg(test)]
const FIXTURE_PASSWORD: &str = "synthetic managed-plan password";

#[cfg(test)]
pub(crate) fn fixture_gate(root: &std::path::Path) -> Result<AppLock> {
    let gate = AppLock::new(root.into());
    gate.change(
        super::Options {
            enabled: true,
            minutes: 1,
            blur: false,
            touch: false,
        },
        "",
        FIXTURE_PASSWORD,
    )?;
    Ok(gate)
}

#[cfg(test)]
pub(crate) fn fixture_relock(gate: &AppLock) -> Result<()> {
    gate.manual_lock()?;
    fixture_unlock(gate)
}

#[cfg(test)]
pub(crate) fn fixture_unlock(gate: &AppLock) -> Result<()> {
    let status = gate.unlock(Some(FIXTURE_PASSWORD), || false)?;
    if !status.enabled || status.locked {
        return Err(locked());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_access_core::{
        access_plan::{AccessPlanDraft, ChangeKind, FileVersion, SuccessCheck},
        connect::Target,
        hostkey::{HostTrust, TrustStatus},
        keys::fingerprint::fingerprint_of_blob,
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        sync::TryLockError,
        time::{Duration, Instant},
    };

    const HOST: &str = "host.example";
    const PATH: &str = "/var/lib/access-managed/tester";

    struct Fixture {
        draft: AccessPlanDraft,
        target: ManagedTarget,
        now: PlanTime,
    }

    impl Fixture {
        fn new() -> Self {
            let fingerprint = fingerprint_of_blob(b"test host");
            Self {
                draft: AccessPlanDraft {
                    id: "local-managed-test".into(),
                    initiator: "fixture".into(),
                    kind: ChangeKind::Addition,
                    before: AccessSnapshot {
                        endpoint: Target {
                            host: HOST.into(),
                            port: 2222,
                            user: Some("tester".into()),
                        },
                        account: "tester".into(),
                        host_trust: HostTrust {
                            status: TrustStatus::Verified,
                            fingerprint: Some(fingerprint.clone()),
                            source: Some("console".into()),
                        },
                        observed_host_fingerprint: fingerprint,
                        source: "192.0.2.1".parse().unwrap(),
                        policy_version: [4; 32],
                        authorization_version: [5; 32],
                        files: BTreeMap::from([(PATH.into(), file(1))]),
                    },
                    desired_files: BTreeMap::from([(PATH.into(), file(2))]),
                    success_checks: BTreeSet::from([
                        SuccessCheck::IndependentSshLogin,
                        SuccessCheck::EffectiveSshPolicy,
                    ]),
                },
                target: ManagedTarget {
                    path: PATH.into(),
                    login: fingerprint_of_blob(b"test login"),
                    candidate: fingerprint_of_blob(b"test candidate"),
                    recovery: fingerprint_of_blob(b"test recovery"),
                    recovery_policy: [6; 32],
                    sequence: 0,
                    head: [0; 32],
                },
                now: PlanTime {
                    unix_ms: 1_000,
                    monotonic: Instant::now(),
                },
            }
        }

        fn prepare(&self) -> AccessPlan {
            AccessPlan::prepare_managed(self.draft.clone(), self.target.clone(), self.now).unwrap()
        }

        fn attach<'a>(&self, gate: &'a AppLock) -> (ManagedPlan<'a>, PlanReference) {
            let plan = self.prepare();
            let reference = plan.reference().clone();
            (ManagedPlan::attach(gate, plan).unwrap(), reference)
        }

        fn confirm<'a>(&self, gate: &'a AppLock) -> (ManagedPlan<'a>, PlanReference) {
            let (mut plan, reference) = self.attach(gate);
            plan.confirm(&reference, HOST, self.now).unwrap();
            (plan, reference)
        }

        fn denied(&self, plan: ManagedPlan<'_>, reference: &PlanReference, now: PlanTime) {
            assert!(plan
                .start(reference, &self.draft.before, &self.target, now, denied)
                .is_err());
        }
    }

    fn file(content: u8) -> FileVersion {
        FileVersion::Present {
            content: [content; 32],
            metadata: [3; 32],
        }
    }

    fn denied(_: &AccessPlan) -> Result<()> {
        panic!("a denied plan reached its checkpoint");
    }

    #[test]
    fn attach_requires_an_unlocked_protected_gate_and_a_prepared_managed_plan() {
        let root = tempfile::tempdir().unwrap();
        let fixture = Fixture::new();
        let unprotected = AppLock::new(root.path().into());
        assert!(ManagedPlan::attach(&unprotected, fixture.prepare()).is_err());

        let gate = fixture_gate(root.path()).unwrap();
        let ordinary_path = "/home/tester/.ssh/authorized_keys";
        let mut ordinary_draft = fixture.draft.clone();
        ordinary_draft.before.files = BTreeMap::from([(ordinary_path.into(), file(1))]);
        ordinary_draft.desired_files = BTreeMap::from([(ordinary_path.into(), file(2))]);
        let ordinary = AccessPlan::prepare(ordinary_draft, fixture.now).unwrap();
        assert!(ManagedPlan::attach(&gate, ordinary).is_err());

        let mut already_confirmed = fixture.prepare();
        let reference = already_confirmed.reference().clone();
        already_confirmed
            .confirm(&reference, HOST, [1; 16], fixture.now)
            .unwrap();
        assert!(ManagedPlan::attach(&gate, already_confirmed).is_err());

        gate.manual_lock().unwrap();
        assert!(ManagedPlan::attach(&gate, fixture.prepare()).is_err());
    }

    #[test]
    fn begin_invokes_the_checkpoint_once_under_the_session_lock() {
        let root = tempfile::tempdir().unwrap();
        let gate = fixture_gate(root.path()).unwrap();
        let fixture = Fixture::new();
        let (mut plan, reference) = fixture.confirm(&gate);
        assert!(plan.confirm(&reference, HOST, fixture.now).is_err());

        let mut calls = 0;
        plan.start(
            &reference,
            &fixture.draft.before,
            &fixture.target,
            fixture.now,
            |started| {
                calls += 1;
                assert_eq!(started.state(), PlanState::Started);
                assert_eq!(started.reference(), &reference);
                assert_eq!(started.managed_target(), Some(&fixture.target));
                assert!(matches!(
                    gate.session.try_lock(),
                    Err(TryLockError::WouldBlock)
                ));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(calls, 1);
        assert!(!gate.current().unwrap().blocked);
    }

    #[test]
    fn absent_mismatched_and_cancelled_consent_do_not_begin() {
        let root = tempfile::tempdir().unwrap();
        let gate = fixture_gate(root.path()).unwrap();
        let fixture = Fixture::new();
        let (mut plan, reference) = fixture.attach(&gate);
        let mut wrong = reference.clone();
        wrong.digest[0] ^= 1;
        assert!(plan.confirm(&wrong, HOST, fixture.now).is_err());
        assert!(plan
            .confirm(&reference, "other.example", fixture.now)
            .is_err());
        fixture.denied(plan, &reference, fixture.now);

        let (plan, _) = fixture.confirm(&gate);
        fixture.denied(plan, &wrong, fixture.now);

        let (mut plan, reference) = fixture.confirm(&gate);
        plan.cancel(&reference).unwrap();
        assert!(plan.confirm(&reference, HOST, fixture.now).is_err());
        fixture.denied(plan, &reference, fixture.now);
    }

    #[test]
    fn changed_target_or_snapshot_do_not_reach_the_checkpoint() {
        let root = tempfile::tempdir().unwrap();
        let gate = fixture_gate(root.path()).unwrap();
        let fixture = Fixture::new();
        let (plan, reference) = fixture.confirm(&gate);
        let changed_target = ManagedTarget {
            sequence: 2,
            head: [7; 32],
            ..fixture.target.clone()
        };
        assert!(plan
            .start(
                &reference,
                &fixture.draft.before,
                &changed_target,
                fixture.now,
                denied
            )
            .is_err());

        let (plan, reference) = fixture.confirm(&gate);
        let mut current = fixture.draft.before.clone();
        current.authorization_version = [8; 32];
        assert!(plan
            .start(&reference, &current, &fixture.target, fixture.now, denied)
            .is_err());
    }

    #[test]
    fn a_later_unlock_cannot_revive_a_review_or_consent() {
        let root = tempfile::tempdir().unwrap();
        let gate = fixture_gate(root.path()).unwrap();
        let fixture = Fixture::new();
        let revision = session_revision(&gate).unwrap();
        ensure_revision(&gate, revision).unwrap();
        let (mut unconfirmed, reference) = fixture.attach(&gate);
        let (confirmed, _) = fixture.confirm(&gate);
        fixture_relock(&gate).unwrap();
        assert!(ensure_revision(&gate, revision).is_err());
        assert!(unconfirmed.confirm(&reference, HOST, fixture.now).is_err());
        fixture.denied(confirmed, &reference, fixture.now);
    }

    #[test]
    fn restarting_does_not_restore_consent_for_the_same_reference() {
        let root = tempfile::tempdir().unwrap();
        let fixture = Fixture::new();
        let previous_reference = {
            let gate = fixture_gate(root.path()).unwrap();
            let (_plan, reference) = fixture.confirm(&gate);
            reference
        };
        let gate = AppLock::new(root.path().into());
        assert!(ManagedPlan::attach(&gate, fixture.prepare()).is_err());
        fixture_unlock(&gate).unwrap();
        let (plan, reference) = fixture.attach(&gate);
        assert_eq!(reference, previous_reference);
        fixture.denied(plan, &previous_reference, fixture.now);
    }

    #[test]
    fn plan_lapse_and_idle_expiry_detect_wall_time_across_sleep() {
        let root = tempfile::tempdir().unwrap();
        let gate = fixture_gate(root.path()).unwrap();
        let fixture = Fixture::new();
        let (plan, reference) = fixture.confirm(&gate);
        let resumed = PlanTime {
            unix_ms: fixture.now.unix_ms + 600_000,
            ..fixture.now
        };
        fixture.denied(plan, &reference, resumed);
        assert!(!gate.current().unwrap().blocked);

        let (plan, reference) = fixture.confirm(&gate);
        gate.state().unwrap().wall -= Duration::from_secs(60);
        fixture.denied(plan, &reference, fixture.now);
        assert!(gate.current().unwrap().blocked);
    }
}
