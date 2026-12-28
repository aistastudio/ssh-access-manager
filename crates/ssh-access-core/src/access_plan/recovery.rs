//! Квитанция начатого добавления ключа и оценка повторной проверки (D03).

use super::{
    expiry, plan_reference, valid_fingerprint, validate_draft, validate_label, AccessPlan,
    AccessPlanDraft, ChangeKind, FileVersion, ManagedTarget, PlanReference, PlanState,
    Sha256Digest, SuccessCheck,
};
use crate::connect::Target;
use crate::{CoreError, ErrorCode, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

const AUTHORIZED_KEYS: &str = ".ssh/authorized_keys";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RecordedState {
    Started,
    ResultUnknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "version", rename_all = "snake_case", deny_unknown_fields)]
enum ManagedBinding {
    V1 { target: ManagedTarget },
}

/// Данные для повторного чтения состояния начатой операции после перезапуска.
/// Адаптер хранит квитанцию в доверенном хранилище и заново сверяет контекст.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "ReceiptFields")]
pub struct RecoveryReceipt(ReceiptFields);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "RecoveryReceipt", deny_unknown_fields)]
struct ReceiptFields {
    draft: AccessPlanDraft,
    reference: PlanReference,
    created_at_ms: u64,
    expires_at_ms: u64,
    started_at_ms: u64,
    state: RecordedState,
    login: String,
    candidate: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_managed_binding"
    )]
    managed: Option<ManagedBinding>,
}

fn deserialize_managed_binding<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<ManagedBinding>, D::Error>
where
    D: Deserializer<'de>,
{
    ManagedBinding::deserialize(deserializer).map(Some)
}

impl TryFrom<ReceiptFields> for RecoveryReceipt {
    type Error = CoreError;

    fn try_from(fields: ReceiptFields) -> Result<Self> {
        let receipt = Self(fields);
        receipt.validate()?;
        Ok(receipt)
    }
}

impl Serialize for RecoveryReceipt {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl AccessPlan {
    /// Сохраняет отпечатки проверенного входа и добавляемого ключа для диагностики.
    pub fn recovery_receipt(&self, login: &str, candidate: &str) -> Result<RecoveryReceipt> {
        let state = match self.state {
            PlanState::Started => RecordedState::Started,
            PlanState::ResultUnknown => RecordedState::ResultUnknown,
            _ => return Err(unverified_recovery()),
        };
        RecoveryReceipt::try_from(ReceiptFields {
            draft: self.draft.clone(),
            reference: self.reference.clone(),
            created_at_ms: self.created_at_ms(),
            expires_at_ms: self.expires_at_ms(),
            // После успешного begin дальнейшие переходы не сверяют часы.
            started_at_ms: self.last_checked_at.unix_ms,
            state,
            login: login.to_owned(),
            candidate: candidate.to_owned(),
            managed: self
                .managed_target()
                .cloned()
                .map(|target| ManagedBinding::V1 { target }),
        })
    }
}

impl RecoveryReceipt {
    /// Проверяет форму квитанции и исходный хеш плана с исходными датами.
    pub fn validate(&self) -> Result<()> {
        let receipt = &self.0;
        let managed = self.managed_target();
        validate_draft(&receipt.draft, managed)?;
        let before = &receipt.draft.before;
        if receipt.draft.kind != ChangeKind::Addition
            || before.endpoint.user.as_deref() != Some(before.account.as_str())
            || receipt.draft.desired_files.len() != 1
            || !receipt
                .draft
                .success_checks
                .contains(&SuccessCheck::IndependentSshLogin)
            || !valid_fingerprint(&receipt.login)
            || !valid_fingerprint(&receipt.candidate)
            || receipt.login == receipt.candidate
            || managed.is_some_and(|target| {
                target.login != receipt.login || target.candidate != receipt.candidate
            })
        {
            return Err(unverified_recovery());
        }
        let path = self.keys_path();
        let (Some(original), Some(desired @ FileVersion::Present { .. })) = (
            before.files.get(path),
            receipt.draft.desired_files.get(path),
        ) else {
            return Err(unverified_recovery());
        };
        if content(*original) == content(*desired)
            || receipt.expires_at_ms != expiry(receipt.created_at_ms)?
            || !(receipt.created_at_ms..receipt.expires_at_ms).contains(&receipt.started_at_ms)
            || receipt.reference
                != plan_reference(
                    &receipt.draft,
                    managed,
                    receipt.created_at_ms,
                    receipt.expires_at_ms,
                )?
        {
            return Err(unverified_recovery());
        }
        Ok(())
    }

    pub fn reference(&self) -> &PlanReference {
        &self.0.reference
    }

    pub fn draft(&self) -> &AccessPlanDraft {
        &self.0.draft
    }

    pub fn managed_target(&self) -> Option<&ManagedTarget> {
        self.0
            .managed
            .as_ref()
            .map(|ManagedBinding::V1 { target }| target)
    }

    pub fn login(&self) -> &str {
        &self.0.login
    }

    pub fn candidate(&self) -> &str {
        &self.0.candidate
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.0.expires_at_ms
    }

    pub fn started_at_ms(&self) -> u64 {
        self.0.started_at_ms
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
        if self.managed_target().is_some() || login != self.login() || candidate != self.candidate()
        {
            return Err(unverified_recovery());
        }
        self.check_target_context(endpoint, operator, pin, now_ms)
    }

    /// Сверяет исходный управляемый контекст целиком перед повторным чтением.
    pub fn check_managed_context(
        &self,
        target: &ManagedTarget,
        endpoint: &Target,
        operator: &str,
        pin: &str,
        now_ms: u64,
    ) -> Result<()> {
        if self.managed_target() != Some(target) {
            return Err(unverified_recovery());
        }
        self.check_target_context(endpoint, operator, pin, now_ms)
    }

    fn check_target_context(
        &self,
        endpoint: &Target,
        operator: &str,
        pin: &str,
        now_ms: u64,
    ) -> Result<()> {
        self.validate()?;
        if endpoint != &self.draft().before.endpoint
            || operator != self.draft().initiator
            || now_ms < self.started_at_ms()
        {
            return Err(unverified_recovery());
        }
        if pin != self.draft().before.observed_host_fingerprint {
            return Err(CoreError::new(
                ErrorCode::HostKeyChanged,
                "ключ целевого сервера изменился",
            ));
        }
        Ok(())
    }

    fn keys_path(&self) -> &str {
        self.managed_target()
            .map_or(AUTHORIZED_KEYS, |target| target.path.as_str())
    }

    /// Оценивает ответ о том же плане и отдельные свежие наблюдения.
    /// Транспорт вызывает метод после проверки контекста и привязывает
    /// наблюдения к тому же адресу, учётке и ключу хоста.
    pub fn assess(&self, observation: RecoveryObservation<'_>) -> Result<RecoveryAssessment> {
        self.validate()?;
        if observation.reference != self.reference()
            || observation.fresh_from_ms < self.started_at_ms()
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
        let path = self.keys_path();
        let version = match observation.content {
            ObservedContent::Unchecked => CurrentContent::Unchecked,
            observed if observed == content(self.draft().before.files[path]) => {
                CurrentContent::Original
            }
            observed if observed == content(self.draft().desired_files[path]) => {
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

    use sha2::{Digest, Sha256};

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

    fn begin(plan: &mut AccessPlan, managed: Option<&ManagedTarget>, prepared_at: PlanTime) {
        let reference = plan.reference().clone();
        let before = plan.draft().before.clone();
        plan.confirm(&reference, &before.endpoint.host, NONCE, prepared_at)
            .unwrap();
        let started_at = PlanTime {
            unix_ms: STARTED_AT,
            monotonic: prepared_at.monotonic + Duration::from_millis(3),
        };
        match managed {
            Some(target) => plan.begin_managed(&reference, NONCE, &before, target, started_at),
            None => plan.begin(&reference, NONCE, &before, started_at),
        }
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
        begin(&mut plan, None, prepared_at);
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
            begin(&mut plan, None, now);
            assert!(issue(&plan).is_err());
        }
    }

    #[test]
    fn receipt_preserves_original_digest_dates_and_state_without_nonce() {
        let now = time();
        let mut plan = AccessPlan::prepare(profile_draft(authorized_keys_before()), now).unwrap();
        begin(&mut plan, None, now);
        let started = issue(&plan).unwrap();
        assert_eq!(started.0.state, RecordedState::Started);
        assert!(plan
            .begin(started.reference(), NONCE, &started.draft().before, now)
            .is_err());
        plan.mark_result_unknown().unwrap();
        let unknown = issue(&plan).unwrap();
        assert_eq!(unknown.0.state, RecordedState::ResultUnknown);
        assert_eq!(unknown.reference(), plan.reference());
        assert_eq!(unknown.draft(), plan.draft());
        assert_eq!(unknown.0.created_at_ms, plan.created_at_ms());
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
        let changes: [fn(&mut ReceiptFields); 12] = [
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
            change(&mut altered.0);
            assert!(altered.validate().is_err(), "{altered:?}");
            let bytes = serde_json::to_vec(&altered).unwrap();
            assert!(serde_json::from_slice::<RecoveryReceipt>(&bytes).is_err());
        }
    }

    #[test]
    fn legacy_receipt_preserves_serialized_bytes_and_digest() {
        let receipt = persisted_receipt(authorized_keys_before());
        assert_eq!(receipt.managed_target(), None);
        assert_eq!(
            receipt.reference().digest,
            [
                0x60, 0xd7, 0x7d, 0x68, 0x9f, 0x77, 0xb8, 0x51, 0x7d, 0x27, 0x6a, 0x66, 0x90, 0x02,
                0xbf, 0xaf, 0xd3, 0xec, 0xd5, 0x00, 0x7e, 0x9d, 0x6f, 0xdd, 0x13, 0xa8, 0x36, 0xa7,
                0xf9, 0xe0, 0x28, 0xf5,
            ]
        );
        let bytes = serde_json::to_vec(&receipt).unwrap();
        let serialized: Sha256Digest = Sha256::digest(bytes).into();
        assert_eq!(
            serialized,
            [
                0xf0, 0x4c, 0xb5, 0x34, 0x99, 0xf4, 0x93, 0xb0, 0x8d, 0xf2, 0x25, 0x8e, 0x79, 0xf8,
                0x1a, 0x60, 0x75, 0x7a, 0xc9, 0xf0, 0xd0, 0x21, 0x34, 0x71, 0xb5, 0x53, 0x64, 0x83,
                0x49, 0x9e, 0xbc, 0x1c,
            ]
        );
    }

    fn managed_draft() -> (AccessPlanDraft, ManagedTarget) {
        let target = ManagedTarget {
            path: "/var/lib/access-managed/fixture".into(),
            login: fingerprint_of_blob(b"recovery login"),
            candidate: fingerprint_of_blob(b"recovery candidate"),
            recovery: fingerprint_of_blob(b"independent recovery login"),
            recovery_policy: [6; 32],
            sequence: 0,
            head: [0; 32],
        };
        let mut draft = profile_draft(authorized_keys_before());
        let before = draft.before.files.remove(AUTHORIZED_KEYS).unwrap();
        draft.before.files.insert(target.path.clone(), before);
        let desired = draft.desired_files.remove(AUTHORIZED_KEYS).unwrap();
        draft.desired_files.insert(target.path.clone(), desired);
        draft
            .success_checks
            .insert(SuccessCheck::EffectiveSshPolicy);
        (draft, target)
    }

    #[test]
    fn managed_plan_targets_only_the_accounts_dedicated_file() {
        let (draft, target) = managed_draft();
        let now = time();
        assert!(AccessPlan::prepare(draft.clone(), now).is_err());
        let plan = AccessPlan::prepare_managed(draft.clone(), target.clone(), now).unwrap();
        assert_eq!(plan.managed_target(), Some(&target));

        for path in [
            "/var/lib/access-managed",
            "/var/lib/access-managed/fixture/other",
            "/var/lib/access-managed/another",
            "/var/lib/access-managed/./fixture",
            "/var//lib/access-managed/fixture",
            "/var/lib/another/../access-managed/fixture",
            "/var/lib/access-managed/fixture/",
        ] {
            let mut changed = draft.clone();
            let original = changed.before.files.remove(&target.path).unwrap();
            let desired = changed.desired_files.remove(&target.path).unwrap();
            changed.before.files.insert(path.into(), original);
            changed.desired_files.insert(path.into(), desired);
            let changed_target = ManagedTarget {
                path: path.into(),
                ..target.clone()
            };
            assert!(AccessPlan::prepare(changed.clone(), now).is_err(), "{path}");
            assert!(
                AccessPlan::prepare_managed(changed, changed_target, now).is_err(),
                "{path}"
            );
        }

        for account in [".", "..", "fixture/other", "fixture\\other"] {
            let mut changed = draft.clone();
            changed.before.account = account.into();
            changed.before.endpoint.user = Some(account.into());
            let path = format!("/var/lib/access-managed/{account}");
            let before = changed.before.files.remove(&target.path).unwrap();
            let desired = changed.desired_files.remove(&target.path).unwrap();
            changed.before.files.insert(path.clone(), before);
            changed.desired_files.insert(path.clone(), desired);
            let changed_target = ManagedTarget {
                path,
                ..target.clone()
            };
            assert!(
                AccessPlan::prepare_managed(changed, changed_target, now).is_err(),
                "{account}"
            );
        }

        let mut mixed = draft.clone();
        mixed
            .before
            .files
            .insert(AUTHORIZED_KEYS.into(), FileVersion::Absent);
        assert!(AccessPlan::prepare_managed(mixed, target.clone(), now).is_err());
        let mut mixed = profile_draft(authorized_keys_before());
        mixed
            .before
            .files
            .insert(target.path.clone(), authorized_keys_before());
        assert!(AccessPlan::prepare(mixed, now).is_err());
    }

    #[test]
    fn managed_plan_requires_addition_checks_file_content_and_witness() {
        let (draft, target) = managed_draft();
        let now = time();
        let draft_changes: [fn(&mut AccessPlanDraft, &ManagedTarget); 7] = [
            |draft, _| draft.kind = ChangeKind::Revocation,
            |draft, _| draft.before.endpoint.user = Some("another".into()),
            |draft, target| {
                draft
                    .before
                    .files
                    .insert(target.path.clone(), FileVersion::Absent);
            },
            |draft, target| {
                draft
                    .desired_files
                    .insert(target.path.clone(), FileVersion::Absent);
            },
            |draft, target| {
                draft.desired_files.insert(
                    target.path.clone(),
                    FileVersion::Present {
                        content: [1; 32],
                        metadata: [9; 32],
                    },
                );
            },
            |draft, _| {
                draft
                    .success_checks
                    .remove(&SuccessCheck::IndependentSshLogin);
            },
            |draft, _| {
                draft
                    .success_checks
                    .remove(&SuccessCheck::EffectiveSshPolicy);
            },
        ];
        for change in draft_changes {
            let mut changed = draft.clone();
            change(&mut changed, &target);
            assert!(AccessPlan::prepare_managed(changed, target.clone(), now).is_err());
        }

        let target_changes: [fn(&mut ManagedTarget); 6] = [
            |target| target.login.clone_from(&target.candidate),
            |target| target.recovery.clone_from(&target.login),
            |target| target.recovery.push('='),
            |target| target.sequence = 2,
            |target| target.head = [7; 32],
            |target| {
                target.sequence = 1;
                target.head = [7; 32];
            },
        ];
        for change in target_changes {
            let mut changed = target.clone();
            change(&mut changed);
            assert!(AccessPlan::prepare_managed(draft.clone(), changed, now).is_err());
        }

        let mut initialized = target;
        initialized.sequence = 2;
        initialized.head = [7; 32];
        assert!(AccessPlan::prepare_managed(draft, initialized, now).is_ok());
    }

    #[test]
    fn managed_plan_requires_host_pin_distinct_from_each_login_key() {
        let (draft, target) = managed_draft();
        let now = time();
        for fingerprint in [&target.login, &target.candidate, &target.recovery] {
            let mut changed = draft.clone();
            changed.before.host_trust.fingerprint = Some(fingerprint.clone());
            changed
                .before
                .observed_host_fingerprint
                .clone_from(fingerprint);
            assert!(AccessPlan::prepare_managed(changed, target.clone(), now).is_err());
        }
    }

    #[test]
    fn starting_through_the_wrong_target_type_consumes_confirmation() {
        let (managed, target) = managed_draft();
        let now = time();
        let mut plan = AccessPlan::prepare_managed(managed.clone(), target.clone(), now).unwrap();
        let reference = plan.reference().clone();
        plan.confirm(&reference, &managed.before.endpoint.host, NONCE, now)
            .unwrap();
        assert_eq!(
            plan.begin(&reference, NONCE, &managed.before, now)
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );
        assert_eq!(plan.state(), PlanState::Conflict);
        assert!(plan
            .begin_managed(&reference, NONCE, &managed.before, &target, now)
            .is_err());

        let legacy = profile_draft(authorized_keys_before());
        let mut plan = AccessPlan::prepare(legacy.clone(), now).unwrap();
        let reference = plan.reference().clone();
        plan.confirm(&reference, &legacy.before.endpoint.host, NONCE, now)
            .unwrap();
        assert_eq!(
            plan.begin_managed(&reference, NONCE, &legacy.before, &target, now)
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );
        assert_eq!(plan.state(), PlanState::Conflict);
        assert!(plan.begin(&reference, NONCE, &legacy.before, now).is_err());
    }

    #[test]
    fn changed_managed_context_consumes_confirmation_even_with_unchanged_snapshot() {
        let (draft, target) = managed_draft();
        let now = time();
        let changed_targets = [
            ManagedTarget {
                sequence: 2,
                head: [7; 32],
                ..target.clone()
            },
            ManagedTarget {
                recovery_policy: [9; 32],
                ..target.clone()
            },
            ManagedTarget {
                recovery: fingerprint_of_blob(b"another recovery key"),
                ..target.clone()
            },
        ];
        for changed in changed_targets {
            let mut plan = AccessPlan::prepare_managed(draft.clone(), target.clone(), now).unwrap();
            let reference = plan.reference().clone();
            plan.confirm(&reference, &draft.before.endpoint.host, NONCE, now)
                .unwrap();
            assert_eq!(
                plan.begin_managed(&reference, NONCE, &draft.before, &changed, now)
                    .unwrap_err()
                    .code,
                ErrorCode::PlanStale
            );
            assert_eq!(plan.state(), PlanState::Conflict);
            assert!(plan
                .begin_managed(&reference, NONCE, &draft.before, &target, now)
                .is_err());
            assert!(issue(&plan).is_err());
        }
    }

    #[test]
    fn managed_plan_expires_during_sleep_before_confirmation_or_start() {
        let (draft, target) = managed_draft();
        let now = time();
        let resumed = PlanTime {
            unix_ms: now.unix_ms + 601_000,
            monotonic: now.monotonic + Duration::from_secs(1),
        };
        let mut plan = AccessPlan::prepare_managed(draft.clone(), target.clone(), now).unwrap();
        let reference = plan.reference().clone();
        assert_eq!(
            plan.confirm(&reference, "host.example", NONCE, resumed)
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );

        let mut plan = AccessPlan::prepare_managed(draft.clone(), target.clone(), now).unwrap();
        plan.confirm(&reference, "host.example", NONCE, now)
            .unwrap();
        assert_eq!(
            plan.begin_managed(&reference, NONCE, &draft.before, &target, resumed)
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );
        assert!(issue(&plan).is_err());
    }

    fn managed_receipt() -> RecoveryReceipt {
        let (draft, mut target) = managed_draft();
        target.sequence = 2;
        target.head = [7; 32];
        let now = time();
        let mut plan = AccessPlan::prepare_managed(draft, target.clone(), now).unwrap();
        begin(&mut plan, Some(&target), now);
        assert!(plan
            .recovery_receipt(&target.recovery, &target.candidate)
            .is_err());
        assert!(plan
            .recovery_receipt(&target.login, &target.recovery)
            .is_err());
        let issued = issue(&plan).unwrap();
        assert_eq!(issued.managed_target(), Some(&target));
        let bytes = serde_json::to_vec(&issued).unwrap();
        let restored: RecoveryReceipt = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(restored, issued);
        restored
    }

    #[test]
    fn managed_receipt_rejects_stripped_version_and_tampered_bindings() {
        let receipt = managed_receipt();
        let encoded = serde_json::to_value(&receipt).unwrap();
        assert_eq!(encoded["managed"]["version"], "v1");
        let changes: [fn(&mut serde_json::Value); 10] = [
            |value| {
                value.as_object_mut().unwrap().remove("managed");
            },
            |value| value["managed"] = serde_json::Value::Null,
            |value| {
                value["managed"].as_object_mut().unwrap().remove("version");
            },
            |value| value["managed"]["version"] = "v2".into(),
            |value| value["managed"]["target"]["path"] = AUTHORIZED_KEYS.into(),
            |value| {
                value["managed"]["target"]["recovery"] =
                    fingerprint_of_blob(b"replacement key").into()
            },
            |value| value["managed"]["target"]["recovery_policy"][0] = 8.into(),
            |value| value["managed"]["target"]["sequence"] = 4.into(),
            |value| value["managed"]["target"]["head"][0] = 8.into(),
            |value| value["managed"]["target"]["extra"] = "unexpected".into(),
        ];
        for (index, change) in changes.into_iter().enumerate() {
            let mut changed = encoded.clone();
            change(&mut changed);
            assert!(
                serde_json::from_value::<RecoveryReceipt>(changed).is_err(),
                "change {index}"
            );
        }

        let mut downgraded = encoded;
        downgraded.as_object_mut().unwrap().remove("managed");
        downgraded["draft"] =
            serde_json::to_value(profile_draft(authorized_keys_before())).unwrap();
        assert!(serde_json::from_value::<RecoveryReceipt>(downgraded).is_err());
    }

    #[test]
    fn managed_recovery_requires_matching_context_and_assesses_the_dedicated_file() {
        let receipt = managed_receipt();
        let target = receipt.managed_target().unwrap();
        let endpoint = &receipt.draft().before.endpoint;
        let operator = &receipt.draft().initiator;
        let pin = &receipt.draft().before.observed_host_fingerprint;
        let later = receipt.expires_at_ms() + 1;
        assert!(receipt
            .check_managed_context(target, endpoint, operator, pin, later)
            .is_ok());
        assert!(receipt
            .check_context(
                endpoint,
                operator,
                pin,
                &target.login,
                &target.candidate,
                later
            )
            .is_err());
        let legacy = persisted_receipt(authorized_keys_before());
        assert!(legacy
            .check_managed_context(target, endpoint, operator, pin, later)
            .is_err());
        assert!(receipt
            .check_managed_context(target, endpoint, operator, pin, STARTED_AT - 1)
            .is_err());
        assert_eq!(
            receipt
                .check_managed_context(
                    target,
                    endpoint,
                    operator,
                    &fingerprint_of_blob(b"another host"),
                    later
                )
                .unwrap_err()
                .code,
            ErrorCode::HostKeyChanged
        );

        let changes: [fn(&mut ManagedTarget); 7] = [
            |target| target.path.push('x'),
            |target| target.login = fingerprint_of_blob(b"another login key"),
            |target| target.candidate = fingerprint_of_blob(b"another candidate"),
            |target| target.recovery = fingerprint_of_blob(b"another recovery key"),
            |target| target.recovery_policy[0] ^= 1,
            |target| target.sequence += 2,
            |target| target.head[0] ^= 1,
        ];
        for change in changes {
            let mut changed = target.clone();
            change(&mut changed);
            assert!(receipt
                .check_managed_context(&changed, endpoint, operator, pin, later)
                .is_err());
        }

        for (observed, expected) in [
            (ObservedContent::Present([1; 32]), CurrentContent::Original),
            (ObservedContent::Present([2; 32]), CurrentContent::Desired),
            (ObservedContent::Absent, CurrentContent::Other),
        ] {
            let result = receipt
                .assess(RecoveryObservation {
                    content: observed,
                    ..observation(&receipt)
                })
                .unwrap();
            assert_eq!(result.content, expected);
            assert_eq!(result.logins, IndependentLogins::Verified);
            assert!(!result.write_allowed());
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
