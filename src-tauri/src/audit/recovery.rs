//! The adapter only persists a reference to a started operation and assesses
//! new observations. Restoring a receipt never constructs a runnable plan.
use super::{receipts::ReceiptStore, vault::VaultError};
use ring::rand::{SecureRandom, SystemRandom};
use ssh_access_core::{
    access_plan::{
        recovery::{RecoveryAssessment, RecoveryObservation, RecoveryReceipt},
        AccessPlan, ManagedTarget, PlanReference,
    },
    connect::Target,
    keygen::now_ms,
    CoreError, ErrorCode, Result,
};
use std::path::Path;

fn storage_error(error: VaultError) -> CoreError {
    match error {
        VaultError::Conflict => CoreError::new(ErrorCode::PlanStale, "Квитанция изменилась."),
        VaultError::Unavailable => CoreError::io("Защищённое хранилище квитанций недоступно."),
    }
}

/// Persist after local confirmation is consumed and before dispatch. Never
/// call this for the read-only preview, which does not start a remote change.
pub(crate) fn checkpoint(
    root: &Path,
    plan: &AccessPlan,
    login: &str,
    candidate: &str,
) -> Result<PlanReference> {
    let receipt = plan.recovery_receipt(login, candidate)?;
    ReceiptStore::default()
        .insert(root, &receipt)
        .map_err(storage_error)?;
    Ok(receipt.reference().clone())
}

pub(crate) fn references(root: &Path) -> Result<Vec<PlanReference>> {
    ReceiptStore::default()
        .references(root)
        .map_err(storage_error)
}

/// Independently reloaded, trusted profile data. The caller must enforce the
/// application lock and recheck host trust before issuing any status request.
#[derive(PartialEq, Eq)]
pub(crate) struct Context {
    pub endpoint: Target,
    pub operator: String,
    pub pin: String,
    pub login: String,
    pub candidate: String,
}

pub(crate) struct Check {
    receipt: RecoveryReceipt,
    revision: String,
    context: Context,
    started: u64,
    sessions: [String; 3],
}

impl Check {
    pub(crate) fn open(root: &Path, reference: &PlanReference, context: Context) -> Result<Self> {
        Self::open_checked(root, reference, context, None)
    }

    /// The caller loads the managed target independently alongside the profile.
    pub(crate) fn open_managed(
        root: &Path,
        reference: &PlanReference,
        context: Context,
        target: ManagedTarget,
    ) -> Result<Self> {
        Self::open_checked(root, reference, context, Some(&target))
    }

    fn open_checked(
        root: &Path,
        reference: &PlanReference,
        context: Context,
        target: Option<&ManagedTarget>,
    ) -> Result<Self> {
        let (receipt, revision) = ReceiptStore::default()
            .load_versioned(root, reference)
            .map_err(storage_error)?
            .ok_or_else(|| CoreError::new(ErrorCode::PlanStale, "Квитанция не найдена."))?;
        let started = now_ms();
        if let Some(target) = target {
            if context.login != target.login || context.candidate != target.candidate {
                return Err(CoreError::new(
                    ErrorCode::ResultUnknown,
                    "Ключи профиля не совпадают с ключами управляемого доступа.",
                ));
            }
            receipt.check_managed_context(
                target,
                &context.endpoint,
                &context.operator,
                &context.pin,
                started,
            )?;
        } else {
            receipt.check_context(
                &context.endpoint,
                &context.operator,
                &context.pin,
                &context.login,
                &context.candidate,
                started,
            )?;
        }
        // Each read and each proof must be bound to a different fresh
        // connection. Do not let a cached reply acquire a new timestamp.
        let mut bytes = [[0u8; 16]; 3];
        for nonce in &mut bytes {
            SystemRandom::new()
                .fill(nonce)
                .map_err(|_| CoreError::io("Генератор случайных чисел недоступен."))?;
        }
        Ok(Self {
            sessions: bytes.map(|b| format!("{:032x}", u128::from_be_bytes(b))),
            receipt,
            revision,
            context,
            started,
        })
    }

    pub(crate) fn reference(&self) -> &PlanReference {
        self.receipt.reference()
    }

    pub(crate) fn sessions(&self) -> &[String; 3] {
        &self.sessions
    }

    /// The transport supplies the independently read reference, including its
    /// digest. Discard a result if the trusted profile changed during the read.
    pub(crate) fn finish(
        self,
        current: &Context,
        status_session: &str,
        observation: RecoveryObservation<'_>,
    ) -> Result<RecoveryAssessment> {
        let observation = self.validate(current, None, status_session, observation)?;
        self.receipt.assess(observation)
    }

    /// Also recheck the managed target from the freshly loaded trusted context.
    pub(crate) fn finish_managed(
        self,
        current: &Context,
        target: &ManagedTarget,
        status_session: &str,
        observation: RecoveryObservation<'_>,
    ) -> Result<RecoveryAssessment> {
        let observation = self.validate(current, Some(target), status_session, observation)?;
        self.receipt.assess(observation)
    }

    /// Explicit local maintenance only. Ordinary recovery remains read-only.
    pub(crate) fn finish_and_record(
        self,
        root: &Path,
        current: &Context,
        status_session: &str,
        observation: RecoveryObservation<'_>,
    ) -> Result<RecoveryAssessment> {
        let observation = self.validate(current, None, status_session, observation)?;
        self.record(root, observation)
    }

    /// Explicit local maintenance after a managed check on the same vault revision.
    pub(crate) fn finish_managed_and_record(
        self,
        root: &Path,
        current: &Context,
        target: &ManagedTarget,
        status_session: &str,
        observation: RecoveryObservation<'_>,
    ) -> Result<RecoveryAssessment> {
        let observation = self.validate(current, Some(target), status_session, observation)?;
        self.record(root, observation)
    }

    fn record(
        self,
        root: &Path,
        observation: RecoveryObservation<'_>,
    ) -> Result<RecoveryAssessment> {
        // Preserve protocol errors before the vault checks the observation
        // against the encrypted checkpoint and its exact revision.
        self.receipt.assess(RecoveryObservation { ..observation })?;
        ReceiptStore::default()
            .record_assessment(root, &self.receipt, &self.revision, observation)
            .map_err(storage_error)
    }

    fn validate<'a>(
        &self,
        current: &Context,
        target: Option<&ManagedTarget>,
        status_session: &str,
        mut observation: RecoveryObservation<'a>,
    ) -> Result<RecoveryObservation<'a>> {
        if current != &self.context || self.receipt.managed_target() != target {
            return Err(CoreError::new(
                ErrorCode::PlanStale,
                "Профиль изменился во время проверки.",
            ));
        }
        if status_session != self.sessions[0] {
            return Err(CoreError::new(
                ErrorCode::ResultUnknown,
                "Не подтверждён сеанс проверки.",
            ));
        }
        observation.login = observation
            .login
            .filter(|proof| proof.session_id == self.sessions[1]);
        observation.candidate = observation
            .candidate
            .filter(|proof| proof.session_id == self.sessions[2]);
        observation.fresh_from_ms = self.started;
        observation.now_ms = now_ms();
        Ok(observation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{
        receipt_sample::{managed_plan, receipt},
        receipts::test_set_protector,
    };
    use ssh_access_core::access_plan::recovery::{
        CurrentContent, IndependentLogins, LoginProof, ObservedContent,
    };

    fn profile_context(saved: &RecoveryReceipt) -> Context {
        Context {
            endpoint: saved.draft().before.endpoint.clone(),
            operator: saved.draft().initiator.clone(),
            pin: saved.draft().before.observed_host_fingerprint.clone(),
            login: saved.login().to_owned(),
            candidate: saved.candidate().to_owned(),
        }
    }

    #[test]
    fn managed_recovery_rechecks_its_target_and_fresh_sessions_without_writing() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let plan = managed_plan("managed recovery", 7);
        let target = plan.managed_target().unwrap();
        let saved = plan
            .recovery_receipt(&target.login, &target.candidate)
            .unwrap();
        let reference = saved.reference();
        let legacy = receipt("legacy recovery", 7);
        let context = || profile_context(&saved);

        assert!(Check::open_managed(root, reference, context(), target.clone()).is_err());
        test_set_protector(root, [7; 32]).unwrap();
        assert_eq!(
            checkpoint(root, &plan, &target.login, &target.candidate).unwrap(),
            *reference
        );
        ReceiptStore::default().insert(root, &legacy).unwrap();
        assert_eq!(
            references(root).unwrap(),
            [reference.clone(), legacy.reference().clone()]
        );
        let revision = || {
            ReceiptStore::default()
                .load_versioned(root, reference)
                .unwrap()
                .unwrap()
                .1
        };
        let original_revision = revision();
        assert!(Check::open(root, reference, context()).is_err());
        assert!(Check::open_managed(root, legacy.reference(), context(), target.clone()).is_err());
        let mut changed_profile = context();
        changed_profile.candidate.clone_from(&target.recovery);
        assert!(Check::open_managed(root, reference, changed_profile, target.clone()).is_err());

        let open = || Check::open_managed(root, reference, context(), target.clone()).unwrap();
        let observation = || RecoveryObservation {
            reference,
            status: "committed",
            content: ObservedContent::Present([7; 32]),
            // The adapter derives the timing from its own check.
            fresh_from_ms: 0,
            now_ms: 0,
            login: None,
            candidate: None,
        };
        let mismatches: [fn(&mut ManagedTarget); 7] = [
            |t| t.path.push_str("/elsewhere"),
            |t| t.login.push('='),
            |t| t.candidate.push('='),
            |t| t.recovery.push('='),
            |t| t.recovery_policy[0] ^= 1,
            |t| t.sequence += 2,
            |t| t.head[0] ^= 1,
        ];
        for change in mismatches {
            let mut changed = target.clone();
            change(&mut changed);
            assert!(Check::open_managed(root, reference, context(), changed.clone()).is_err());
            let check = open();
            let status = check.sessions()[0].clone();
            assert_eq!(
                check
                    .finish_managed(&context(), &changed, &status, observation())
                    .unwrap_err()
                    .code,
                ErrorCode::PlanStale
            );
        }

        let check = open();
        let status = check.sessions()[0].clone();
        assert_eq!(
            check
                .finish(&context(), &status, observation())
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );
        let check = Check::open(root, legacy.reference(), context()).unwrap();
        let status = check.sessions()[0].clone();
        assert_eq!(
            check
                .finish_managed(&context(), target, &status, observation())
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );

        let check = open();
        assert_eq!(check.reference(), reference);
        let status = check.sessions()[0].clone();
        assert_eq!(
            open()
                .finish_managed(&context(), target, &status, observation())
                .unwrap_err()
                .code,
            ErrorCode::ResultUnknown
        );
        assert_eq!(
            check
                .finish_managed(
                    &context(),
                    target,
                    &status,
                    RecoveryObservation {
                        reference: legacy.reference(),
                        ..observation()
                    },
                )
                .unwrap_err()
                .code,
            ErrorCode::ResultUnknown
        );

        let check = open();
        let [status, login, candidate] = check.sessions().clone();
        let proof_at = check.started;
        let result = check
            .finish_managed(
                &context(),
                target,
                &status,
                RecoveryObservation {
                    login: Some(LoginProof {
                        reference,
                        fingerprint: &target.login,
                        session_id: &login,
                        observed_at_ms: proof_at,
                    }),
                    candidate: Some(LoginProof {
                        reference,
                        fingerprint: &target.candidate,
                        session_id: &candidate,
                        observed_at_ms: proof_at,
                    }),
                    ..observation()
                },
            )
            .unwrap();
        assert_eq!(result.content, CurrentContent::Desired);
        assert_eq!(result.logins, IndependentLogins::Verified);
        assert!(!result.write_allowed());
        assert_eq!(revision(), original_revision);

        let stale = open();
        let check = open();
        let status = check.sessions()[0].clone();
        let recorded = check
            .finish_managed_and_record(root, &context(), target, &status, observation())
            .unwrap();
        assert!(!recorded.write_allowed());
        let recorded_revision = revision();
        assert_ne!(recorded_revision, original_revision);
        let status = stale.sessions()[0].clone();
        assert_eq!(
            stale
                .finish_managed_and_record(root, &context(), target, &status, observation())
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );
        assert_eq!(revision(), recorded_revision);
    }

    #[test]
    fn maintenance_requires_a_fresh_check_on_the_same_vault_revision() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let saved = receipt("maintenance", 7);
        let reference = saved.reference();
        let context = || profile_context(&saved);
        let open = || Check::open(root, reference, context()).unwrap();
        let observation = |status| RecoveryObservation {
            reference,
            status,
            content: ObservedContent::Present([7; 32]),
            // Untrusted transport timestamps must be replaced by the adapter.
            fresh_from_ms: 0,
            now_ms: 0,
            login: None,
            candidate: None,
        };
        let mut store = ReceiptStore::default();
        store.insert(root, &saved).unwrap();
        let revision = || {
            ReceiptStore::default()
                .load_versioned(root, reference)
                .unwrap()
                .unwrap()
                .1
        };
        let before = revision();
        let stale = open();
        let check = open();
        let session = check.sessions()[0].clone();
        assert_eq!(
            check
                .finish_and_record(root, &context(), &session, observation("invalid"))
                .unwrap_err()
                .code,
            ErrorCode::ResultUnknown
        );
        assert_eq!(
            open()
                .finish_and_record(root, &context(), &session, observation("committed"))
                .unwrap_err()
                .code,
            ErrorCode::ResultUnknown
        );
        let check = open();
        let session = check.sessions()[0].clone();
        let mut changed = context();
        changed.pin.clear();
        assert_eq!(
            check
                .finish_and_record(root, &changed, &session, observation("committed"))
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );
        let check = open();
        let session = check.sessions()[0].clone();
        check
            .finish(&context(), &session, observation("committed"))
            .unwrap();
        assert_eq!(before, revision());
        let check = open();
        let session = check.sessions()[0].clone();
        let result = check
            .finish_and_record(root, &context(), &session, observation("committed"))
            .unwrap();
        assert!(!result.write_allowed());
        assert_ne!(before, revision());
        let session = stale.sessions()[0].clone();
        assert_eq!(
            stale
                .finish_and_record(root, &context(), &session, observation("unknown"))
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );
        assert_eq!(
            store.plan_cleanup(root, u64::MAX).unwrap().candidates(),
            std::slice::from_ref(reference)
        );
    }
}
