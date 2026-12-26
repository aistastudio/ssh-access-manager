//! Квитанция начатого добавления ключа и оценка повторной проверки (D03).

use super::{
    expiry, plan_reference, valid_fingerprint, validate_draft, validate_label, AccessPlan,
    AccessPlanDraft, ChangeKind, FileVersion, PlanReference, PlanState, Sha256Digest, SuccessCheck,
};
use crate::connect::Target;
use crate::{CoreError, ErrorCode, Result};
use serde::{Deserialize, Serialize};

const AUTHORIZED_KEYS: &str = ".ssh/authorized_keys";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RecordedState {
    Started,
    ResultUnknown,
}

/// Данные для повторного чтения состояния начатой операции после перезапуска.
/// Адаптер хранит квитанцию в доверенном хранилище и заново сверяет контекст.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryReceipt {
    draft: AccessPlanDraft,
    reference: PlanReference,
    created_at_ms: u64,
    expires_at_ms: u64,
    started_at_ms: u64,
    state: RecordedState,
    login: String,
    candidate: String,
}

impl AccessPlan {
    /// Сохраняет отпечатки проверенного входа и добавляемого ключа для диагностики.
    pub fn recovery_receipt(&self, login: &str, candidate: &str) -> Result<RecoveryReceipt> {
        let state = match self.state {
            PlanState::Started => RecordedState::Started,
            PlanState::ResultUnknown => RecordedState::ResultUnknown,
            _ => return Err(unverified_recovery()),
        };
        let receipt = RecoveryReceipt {
            draft: self.draft.clone(),
            reference: self.reference.clone(),
            created_at_ms: self.created_at_ms(),
            expires_at_ms: self.expires_at_ms(),
            // После успешного begin дальнейшие переходы не сверяют часы.
            started_at_ms: self.last_checked_at.unix_ms,
            state,
            login: login.to_owned(),
            candidate: candidate.to_owned(),
        };
        receipt.validate()?;
        Ok(receipt)
    }
}

impl RecoveryReceipt {
    /// Проверяет форму квитанции и исходный хеш плана с исходными датами.
    pub fn validate(&self) -> Result<()> {
        validate_draft(&self.draft)?;
        let before = &self.draft.before;
        if self.draft.kind != ChangeKind::Addition
            || before.endpoint.user.as_deref() != Some(before.account.as_str())
            || self.draft.desired_files.len() != 1
            || !self
                .draft
                .success_checks
                .contains(&SuccessCheck::IndependentSshLogin)
            || !valid_fingerprint(&self.login)
            || !valid_fingerprint(&self.candidate)
            || self.login == self.candidate
        {
            return Err(unverified_recovery());
        }
        let (Some(original), Some(desired @ FileVersion::Present { .. })) = (
            before.files.get(AUTHORIZED_KEYS),
            self.draft.desired_files.get(AUTHORIZED_KEYS),
        ) else {
            return Err(unverified_recovery());
        };
        if content(*original) == content(*desired)
            || self.expires_at_ms != expiry(self.created_at_ms)?
            || !(self.created_at_ms..self.expires_at_ms).contains(&self.started_at_ms)
            || self.reference
                != plan_reference(&self.draft, self.created_at_ms, self.expires_at_ms)?
        {
            return Err(unverified_recovery());
        }
        Ok(())
    }

    pub fn reference(&self) -> &PlanReference {
        &self.reference
    }

    pub fn draft(&self) -> &AccessPlanDraft {
        &self.draft
    }

    pub fn login(&self) -> &str {
        &self.login
    }

    pub fn candidate(&self) -> &str {
        &self.candidate
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    pub fn started_at_ms(&self) -> u64 {
        self.started_at_ms
    }

    /// Разрешает только чтение при совпадении заново удостоверенного контекста.
    /// Чтение доступно и после исходного срока начала плана.
    pub fn check_context(
        &self,
        endpoint: &Target,
        operator: &str,
        pin: &str,
        login: &str,
        candidate: &str,
        now_ms: u64,
    ) -> Result<()> {
        self.validate()?;
        if endpoint != &self.draft.before.endpoint
            || operator != self.draft.initiator
            || login != self.login
            || candidate != self.candidate
            || now_ms < self.started_at_ms
        {
            return Err(unverified_recovery());
        }
        if pin != self.draft.before.observed_host_fingerprint {
            return Err(CoreError::new(
                ErrorCode::HostKeyChanged,
                "ключ целевого сервера изменился",
            ));
        }
        Ok(())
    }

    /// Оценивает ответ о том же плане и отдельные свежие наблюдения.
    /// Транспорт вызывает метод после `check_context` и привязывает
    /// наблюдения к тому же адресу, учётке и ключу хоста.
    pub fn assess(&self, observation: RecoveryObservation<'_>) -> Result<RecoveryAssessment> {
        self.validate()?;
        if observation.reference != &self.reference
            || observation.fresh_from_ms < self.started_at_ms
            || observation.fresh_from_ms > observation.now_ms
        {
            return Err(unverified_recovery());
        }
        let status = RemoteStatus::parse(observation.status)?;
        let historical = match status {
            RemoteStatus::Committed | RemoteStatus::CommittedChanged => HistoricalResult::Committed,
            RemoteStatus::RolledBack => HistoricalResult::RolledBack,
            _ => HistoricalResult::Unestablished,
        };
        let version = match observation.content {
            ObservedContent::Unchecked => CurrentContent::Unchecked,
            observed if observed == content(self.draft.before.files[AUTHORIZED_KEYS]) => {
                CurrentContent::Original
            }
            observed if observed == content(self.draft.desired_files[AUTHORIZED_KEYS]) => {
                CurrentContent::Desired
            }
            _ => CurrentContent::Other,
        };
        let logins = match (&observation.login, &observation.candidate) {
            (Some(login), Some(candidate))
                if login.session_id != candidate.session_id
                    && observation.verifies(login, self.login())
                    && observation.verifies(candidate, self.candidate()) =>
            {
                IndependentLogins::Verified
            }
            _ => IndependentLogins::Unverified,
        };
        Ok(RecoveryAssessment {
            status,
            historical,
            content: version,
            logins,
        })
    }
}

fn content(version: FileVersion) -> ObservedContent {
    match version {
        FileVersion::Absent => ObservedContent::Absent,
        FileVersion::Present { content, .. } => ObservedContent::Present(content),
    }
}

fn unverified_recovery() -> CoreError {
    CoreError::new(
        ErrorCode::ResultUnknown,
        "не удалось подтвердить связь проверки с начатым планом",
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedContent {
    Unchecked,
    Absent,
    Present(Sha256Digest),
}

/// Свидетельство доверенного адаптера об успешном входе в новом SSH-сеансе.
/// Адаптер проверяет фактически использованный ключ, хост и учётку.
#[derive(Debug, Clone, Copy)]
pub struct LoginProof<'a> {
    pub reference: &'a PlanReference,
    pub fingerprint: &'a str,
    pub session_id: &'a str,
    pub observed_at_ms: u64,
}

/// Передаётся доверенным транспортом по результатам одной повторной проверки.
pub struct RecoveryObservation<'a> {
    pub reference: &'a PlanReference,
    pub status: &'a str,
    pub content: ObservedContent,
    /// Время начала текущей проверки по локальным часам адаптера.
    pub fresh_from_ms: u64,
    pub now_ms: u64,
    pub login: Option<LoginProof<'a>>,
    pub candidate: Option<LoginProof<'a>>,
}

impl RecoveryObservation<'_> {
    fn verifies(&self, proof: &LoginProof<'_>, expected: &str) -> bool {
        proof.reference == self.reference
            && proof.fingerprint == expected
            && validate_label(proof.session_id).is_ok()
            && (self.fresh_from_ms..=self.now_ms).contains(&proof.observed_at_ms)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteStatus {
    Staging,
    Prepared,
    Pending,
    Committed,
    CommittedChanged,
    RollingBack,
    RolledBack,
    Rejected,
    Conflict,
    Busy,
    Unknown,
}

impl RemoteStatus {
    fn parse(status: &str) -> Result<Self> {
        match status {
            "staging" => Ok(Self::Staging),
            "prepared" => Ok(Self::Prepared),
            "pending" => Ok(Self::Pending),
            "committed" => Ok(Self::Committed),
            "committed_changed" => Ok(Self::CommittedChanged),
            "rolling_back" => Ok(Self::RollingBack),
            "rolled_back" => Ok(Self::RolledBack),
            "rejected" => Ok(Self::Rejected),
            "conflict" => Ok(Self::Conflict),
            "busy" => Ok(Self::Busy),
            "unknown" => Ok(Self::Unknown),
            _ => Err(unverified_recovery()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoricalResult {
    Committed,
    RolledBack,
    Unestablished,
}

/// Совпадение содержимого файла. Метаданные и политика оцениваются отдельно.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CurrentContent {
    Unchecked,
    Original,
    Desired,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IndependentLogins {
    Verified,
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RecoveryAssessment {
    pub status: RemoteStatus,
    pub historical: HistoricalResult,
    pub content: CurrentContent,
    pub logins: IndependentLogins,
}

impl RecoveryAssessment {
    /// Повторная проверка не даёт полномочий на запись.
    pub fn write_allowed(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::access_plan::{AccessSnapshot, PlanTime};
    use crate::hostkey::{HostTrust, TrustStatus};
    use crate::keys::fingerprint::fingerprint_of_blob;

    const NONCE: [u8; 16] = [77; 16];
    const STARTED_AT: u64 = 1_003;

    fn profile_draft(original: FileVersion) -> AccessPlanDraft {
        let pin = fingerprint_of_blob(b"recovery host");
        AccessPlanDraft {
            id: "recovery-plan".to_owned(),
            initiator: "fixture requester".to_owned(),
            kind: ChangeKind::Addition,
            before: AccessSnapshot {
                endpoint: Target {
                    host: "host.example".to_owned(),
                    port: 2222,
                    user: Some("fixture".to_owned()),
                },
                account: "fixture".to_owned(),
                host_trust: HostTrust {
                    status: TrustStatus::Verified,
                    fingerprint: Some(pin.clone()),
                    source: Some("console".to_owned()),
                },
                observed_host_fingerprint: pin,
                source: "192.0.2.1".parse().unwrap(),
                policy_version: [4; 32],
                authorization_version: [5; 32],
                files: BTreeMap::from([(AUTHORIZED_KEYS.to_owned(), original)]),
            },
            desired_files: BTreeMap::from([(
                AUTHORIZED_KEYS.to_owned(),
                FileVersion::Present {
                    content: [2; 32],
                    metadata: [3; 32],
                },
            )]),
            success_checks: BTreeSet::from([SuccessCheck::IndependentSshLogin]),
        }
    }

    fn authorized_keys_before() -> FileVersion {
        FileVersion::Present {
            content: [1; 32],
            metadata: [3; 32],
        }
    }

    fn time() -> PlanTime {
        PlanTime {
            unix_ms: 1_000,
            monotonic: Instant::now(),
        }
    }

    fn begin(plan: &mut AccessPlan, prepared_at: PlanTime) {
        let reference = plan.reference().clone();
        let before = plan.draft().before.clone();
        plan.confirm(&reference, &before.endpoint.host, NONCE, prepared_at)
            .unwrap();
        plan.begin(
            &reference,
            NONCE,
            &before,
            PlanTime {
                unix_ms: STARTED_AT,
                monotonic: prepared_at.monotonic + Duration::from_millis(3),
            },
        )
        .unwrap();
    }

    fn issue(plan: &AccessPlan) -> Result<RecoveryReceipt> {
        plan.recovery_receipt(
            &fingerprint_of_blob(b"recovery login"),
            &fingerprint_of_blob(b"recovery candidate"),
        )
    }

    fn persisted_receipt(original: FileVersion) -> RecoveryReceipt {
        let prepared_at = time();
        let mut plan = AccessPlan::prepare(profile_draft(original), prepared_at).unwrap();
        begin(&mut plan, prepared_at);
        plan.mark_result_unknown().unwrap();
        let receipt = issue(&plan).unwrap();
        serde_json::from_slice(&serde_json::to_vec(&receipt).unwrap()).unwrap()
    }

    #[test]
    fn only_a_started_self_addition_can_issue_a_receipt() {
        let now = time();
        let mut plan = AccessPlan::prepare(profile_draft(authorized_keys_before()), now).unwrap();
        assert!(issue(&plan).is_err());
        let reference = plan.reference().clone();
        plan.confirm(&reference, "host.example", NONCE, now)
            .unwrap();
        assert!(issue(&plan).is_err());
        plan.cancel(&reference).unwrap();
        assert!(issue(&plan).is_err());

        let changes: [fn(&mut AccessPlanDraft); 5] = [
            |draft| draft.kind = ChangeKind::Revocation,
            |draft| draft.before.account = "another_account".to_owned(),
            |draft| {
                draft
                    .before
                    .files
                    .insert("another_file".to_owned(), FileVersion::Absent);
                let desired = *draft.desired_files.get(AUTHORIZED_KEYS).unwrap();
                draft
                    .desired_files
                    .insert("another_file".to_owned(), desired);
            },
            |draft| {
                draft
                    .desired_files
                    .insert(AUTHORIZED_KEYS.to_owned(), FileVersion::Absent);
            },
            |draft| {
                draft.desired_files.insert(
                    AUTHORIZED_KEYS.to_owned(),
                    FileVersion::Present {
                        content: [1; 32],
                        metadata: [9; 32],
                    },
                );
            },
        ];
        for change in changes {
            let mut draft = profile_draft(authorized_keys_before());
            change(&mut draft);
            let mut plan = AccessPlan::prepare(draft, now).unwrap();
            begin(&mut plan, now);
            assert!(issue(&plan).is_err());
        }
    }

    #[test]
    fn receipt_preserves_original_digest_dates_and_state_without_nonce() {
        let now = time();
        let mut plan = AccessPlan::prepare(profile_draft(authorized_keys_before()), now).unwrap();
        begin(&mut plan, now);
        let started = issue(&plan).unwrap();
        assert_eq!(started.state, RecordedState::Started);
        assert!(plan
            .begin(started.reference(), NONCE, &started.draft.before, now)
            .is_err());
        plan.mark_result_unknown().unwrap();
        let unknown = issue(&plan).unwrap();
        assert_eq!(unknown.state, RecordedState::ResultUnknown);
        assert_eq!(unknown.reference(), plan.reference());
        assert_eq!(unknown.draft(), plan.draft());
        assert_eq!(unknown.created_at_ms, plan.created_at_ms());
        assert_eq!(unknown.expires_at_ms(), plan.expires_at_ms());
        assert_eq!(unknown.started_at_ms(), STARTED_AT);

        let mut value = serde_json::to_value(&unknown).unwrap();
        assert!(value.get("nonce").is_none());
        assert_eq!(
            serde_json::from_value::<RecoveryReceipt>(value.clone()).unwrap(),
            unknown
        );
        value["state"] = serde_json::json!("confirmed");
        assert!(serde_json::from_value::<RecoveryReceipt>(value).is_err());
    }

    #[test]
    fn altered_draft_reference_times_and_key_formats_fail_validation() {
        let receipt = persisted_receipt(authorized_keys_before());
        let changes: [fn(&mut RecoveryReceipt); 12] = [
            |r| r.draft.initiator.push('x'),
            |r| r.draft.before.endpoint.host.push('x'),
            |r| r.draft.before.endpoint.port += 1,
            |r| r.draft.before.account.push('x'),
            |r| r.draft.before.observed_host_fingerprint = fingerprint_of_blob(b"another host"),
            |r| r.reference.id.push('x'),
            |r| r.reference.digest[0] ^= 1,
            |r| {
                r.created_at_ms -= 1;
                r.expires_at_ms -= 1;
            },
            |r| r.started_at_ms = r.expires_at_ms,
            |r| r.started_at_ms = r.created_at_ms - 1,
            |r| r.login.push('='),
            |r| r.candidate.clone_from(&r.login),
        ];
        for change in changes {
            let mut altered = receipt.clone();
            change(&mut altered);
            assert!(altered.validate().is_err(), "{altered:?}");
        }
    }

    #[test]
    fn restart_requires_matching_context_and_monotonic_unix_evidence() {
        let receipt = persisted_receipt(authorized_keys_before());
        let endpoint = &receipt.draft().before.endpoint;
        let operator = &receipt.draft().initiator;
        let pin = &receipt.draft().before.observed_host_fingerprint;
        let later = receipt.expires_at_ms() + 1;
        assert!(receipt
            .check_context(
                endpoint,
                operator,
                pin,
                receipt.login(),
                receipt.candidate(),
                later
            )
            .is_ok());
        assert!(receipt
            .check_context(
                endpoint,
                operator,
                pin,
                receipt.login(),
                receipt.candidate(),
                STARTED_AT - 1
            )
            .is_err());
        assert!(receipt
            .check_context(
                endpoint,
                "another operator",
                pin,
                receipt.login(),
                receipt.candidate(),
                later
            )
            .is_err());
        assert!(receipt
            .check_context(
                endpoint,
                operator,
                pin,
                receipt.candidate(),
                receipt.login(),
                later
            )
            .is_err());
        assert_eq!(
            receipt
                .check_context(
                    endpoint,
                    operator,
                    &fingerprint_of_blob(b"another host"),
                    receipt.login(),
                    receipt.candidate(),
                    later
                )
                .unwrap_err()
                .code,
            ErrorCode::HostKeyChanged
        );

        let changed = [
            Target {
                host: "elsewhere.example".to_owned(),
                ..endpoint.clone()
            },
            Target {
                port: 22,
                ..endpoint.clone()
            },
            Target {
                user: Some("another".to_owned()),
                ..endpoint.clone()
            },
        ];
        for endpoint in changed {
            assert!(receipt
                .check_context(
                    &endpoint,
                    operator,
                    pin,
                    receipt.login(),
                    receipt.candidate(),
                    later
                )
                .is_err());
        }
    }

    fn observation(receipt: &RecoveryReceipt) -> RecoveryObservation<'_> {
        let fresh_from_ms = receipt.expires_at_ms() + 1;
        RecoveryObservation {
            reference: receipt.reference(),
            status: "committed_changed",
            content: ObservedContent::Present([9; 32]),
            fresh_from_ms,
            now_ms: fresh_from_ms + 10,
            login: Some(LoginProof {
                reference: receipt.reference(),
                fingerprint: receipt.login(),
                session_id: "old-key-new-connection",
                observed_at_ms: fresh_from_ms + 1,
            }),
            candidate: Some(LoginProof {
                reference: receipt.reference(),
                fingerprint: receipt.candidate(),
                session_id: "new-key-new-connection",
                observed_at_ms: fresh_from_ms + 5,
            }),
        }
    }

    #[test]
    fn history_content_and_independent_logins_are_separate_and_read_only() {
        let receipt = persisted_receipt(FileVersion::Absent);
        let result = receipt.assess(observation(&receipt)).unwrap();
        assert_eq!(result.status, RemoteStatus::CommittedChanged);
        assert_eq!(result.historical, HistoricalResult::Committed);
        assert_eq!(result.content, CurrentContent::Other);
        assert_eq!(result.logins, IndependentLogins::Verified);
        assert!(!result.write_allowed());

        for (observed, expected) in [
            (ObservedContent::Absent, CurrentContent::Original),
            (ObservedContent::Present([2; 32]), CurrentContent::Desired),
            (ObservedContent::Present([9; 32]), CurrentContent::Other),
            (ObservedContent::Unchecked, CurrentContent::Unchecked),
        ] {
            let result = receipt
                .assess(RecoveryObservation {
                    content: observed,
                    login: None,
                    ..observation(&receipt)
                })
                .unwrap();
            assert_eq!(result.content, expected);
            assert_eq!(result.logins, IndependentLogins::Unverified);
            assert!(!result.write_allowed());
        }
        let receipt = persisted_receipt(authorized_keys_before());
        let result = receipt
            .assess(RecoveryObservation {
                content: ObservedContent::Absent,
                ..observation(&receipt)
            })
            .unwrap();
        assert_eq!(result.content, CurrentContent::Other);
    }

    #[test]
    fn all_remote_phases_are_reported_without_write_authorization() {
        let receipt = persisted_receipt(authorized_keys_before());
        for (status, historical) in [
            ("staging", HistoricalResult::Unestablished),
            ("prepared", HistoricalResult::Unestablished),
            ("pending", HistoricalResult::Unestablished),
            ("committed", HistoricalResult::Committed),
            ("committed_changed", HistoricalResult::Committed),
            ("rolling_back", HistoricalResult::Unestablished),
            ("rolled_back", HistoricalResult::RolledBack),
            ("rejected", HistoricalResult::Unestablished),
            ("conflict", HistoricalResult::Unestablished),
            ("busy", HistoricalResult::Unestablished),
            ("unknown", HistoricalResult::Unestablished),
        ] {
            let result = receipt
                .assess(RecoveryObservation {
                    status,
                    ..observation(&receipt)
                })
                .unwrap();
            assert_eq!(serde_json::to_value(result.status).unwrap(), status);
            assert_eq!(result.historical, historical);
            assert!(!result.write_allowed());
        }
        assert!(receipt
            .assess(RecoveryObservation {
                status: "unsupported",
                ..observation(&receipt)
            })
            .is_err());
        let wrong_id = PlanReference {
            id: "another".to_owned(),
            ..receipt.reference().clone()
        };
        let wrong_digest = PlanReference {
            digest: [0; 32],
            ..receipt.reference().clone()
        };
        for reference in [&wrong_id, &wrong_digest] {
            assert!(receipt
                .assess(RecoveryObservation {
                    reference,
                    ..observation(&receipt)
                })
                .is_err());
        }
    }

    #[test]
    fn reused_stale_cross_plan_and_wrong_key_logins_do_not_prove_access() {
        let receipt = persisted_receipt(authorized_keys_before());
        let fresh_from_ms = observation(&receipt).fresh_from_ms;
        let proof = observation(&receipt).candidate.unwrap();
        let wrong_reference = PlanReference {
            digest: [0; 32],
            ..receipt.reference().clone()
        };
        for candidate in [
            LoginProof {
                reference: &wrong_reference,
                ..proof
            },
            LoginProof {
                session_id: observation(&receipt).login.unwrap().session_id,
                ..proof
            },
            LoginProof {
                observed_at_ms: fresh_from_ms - 1,
                ..proof
            },
            LoginProof {
                observed_at_ms: observation(&receipt).now_ms + 1,
                ..proof
            },
            LoginProof {
                fingerprint: receipt.login(),
                ..proof
            },
        ] {
            let result = receipt
                .assess(RecoveryObservation {
                    candidate: Some(candidate),
                    ..observation(&receipt)
                })
                .unwrap();
            assert_eq!(result.logins, IndependentLogins::Unverified);
            assert!(!result.write_allowed());
        }
        assert!(receipt
            .assess(RecoveryObservation {
                fresh_from_ms: STARTED_AT - 1,
                ..observation(&receipt)
            })
            .is_err());
    }
}
