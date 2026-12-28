//! Локальная подготовка и проверка плана доступа к одному серверу (D01, D03).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::connect::Target;
use crate::hostkey::{HostTrust, TrustStatus};
use crate::sshconfig::validate;
use crate::{CoreError, ErrorCode, Result};

pub mod recovery;

const VALIDITY: Duration = Duration::from_secs(600);
const MANAGED_DIRECTORY: &str = "/var/lib/access-managed";

pub type Sha256Digest = [u8; 32];
pub type ConfirmationNonce = [u8; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FileVersion {
    Absent,
    Present {
        content: Sha256Digest,
        /// Хеш метаданных, включая владельца, режим, ссылки и атрибуты безопасности.
        metadata: Sha256Digest,
    },
}

/// Снимок от доверенного сборщика. Непроверенный файл отсутствует в карте,
/// проверенное отсутствие файла представлено `FileVersion::Absent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessSnapshot {
    /// SSH-адрес, порт и обязательное имя учётки оператора.
    pub endpoint: Target,
    /// Учётка, для которой меняется доступ.
    pub account: String,
    pub host_trust: HostTrust,
    /// Отпечаток ключа, предъявленного при получении снимка.
    pub observed_host_fingerprint: String,
    /// Источник соединения глазами сервера.
    pub source: IpAddr,
    /// Версия эффективной политики, включая её зависимости.
    pub policy_version: Sha256Digest,
    /// Версия удостоверенных учёток, ролей и полномочий в данном контексте.
    pub authorization_version: Sha256Digest,
    /// Затрагиваемые файлы и файловые зависимости по стабильным идентификаторам.
    pub files: BTreeMap<String, FileVersion>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChangeKind {
    Addition,
    Tightening,
    Relaxation,
    Revocation,
    Irreversible,
}

/// Проверки после будущего применения, помимо сверки желаемых версий файлов.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SuccessCheck {
    IndependentSshLogin,
    EffectiveSshPolicy,
    EffectiveSudoPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessPlanDraft {
    /// Уникальный идентификатор, выданный доверенной стороной Rust.
    pub id: String,
    pub initiator: String,
    pub kind: ChangeKind,
    pub before: AccessSnapshot,
    /// Версии файлов, которые предполагается изменить. Остальные файлы снимка — зависимости.
    pub desired_files: BTreeMap<String, FileVersion>,
    pub success_checks: BTreeSet<SuccessCheck>,
}

/// Контекст выделенного файла ключей, его независимого восстановления и
/// исходной версии во внешнем журнале.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedTarget {
    pub path: String,
    pub login: String,
    pub candidate: String,
    pub recovery: String,
    pub recovery_policy: Sha256Digest,
    /// Чётный номер завершённой версии, начиная с нулевой.
    pub sequence: u64,
    pub head: Sha256Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanReference {
    pub id: String,
    pub digest: Sha256Digest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanState {
    Prepared,
    Confirmed,
    Cancelled,
    Expired,
    Conflict,
    Started,
    ResultUnknown,
}

/// Пара показаний часов, полученная доверенным адаптером в одной точке проверки.
#[derive(Debug, Clone, Copy)]
pub struct PlanTime {
    pub unix_ms: u64,
    pub monotonic: Instant,
}

/// Содержимое плана неизменяемо. Владелец хранит единственный экземпляр и
/// последовательно выполняет переходы через `&mut self`.
pub struct AccessPlan {
    draft: AccessPlanDraft,
    managed_target: Option<ManagedTarget>,
    reference: PlanReference,
    prepared_at: PlanTime,
    last_checked_at: PlanTime,
    expires_at_ms: u64,
    state: PlanState,
    nonce: Option<ConfirmationNonce>,
}

impl AccessPlan {
    /// Готовит план на 10 минут по Unix-времени и монотонным часам.
    pub fn prepare(draft: AccessPlanDraft, now: PlanTime) -> Result<Self> {
        Self::prepare_target(draft, None, now)
    }

    /// Готовит план добавления ключа в выделенный управляемый файл.
    pub fn prepare_managed(
        draft: AccessPlanDraft,
        target: ManagedTarget,
        now: PlanTime,
    ) -> Result<Self> {
        Self::prepare_target(draft, Some(target), now)
    }

    fn prepare_target(
        draft: AccessPlanDraft,
        managed_target: Option<ManagedTarget>,
        now: PlanTime,
    ) -> Result<Self> {
        validate_draft(&draft, managed_target.as_ref())?;
        let expires_at_ms = expiry(now.unix_ms)?;
        let reference =
            plan_reference(&draft, managed_target.as_ref(), now.unix_ms, expires_at_ms)?;
        Ok(Self {
            draft,
            managed_target,
            reference,
            prepared_at: now,
            last_checked_at: now,
            expires_at_ms,
            state: PlanState::Prepared,
            nonce: None,
        })
    }

    pub fn draft(&self) -> &AccessPlanDraft {
        &self.draft
    }

    pub fn managed_target(&self) -> Option<&ManagedTarget> {
        self.managed_target.as_ref()
    }

    pub fn reference(&self) -> &PlanReference {
        &self.reference
    }

    pub fn created_at_ms(&self) -> u64 {
        self.prepared_at.unix_ms
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    pub fn state(&self) -> PlanState {
        self.state
    }

    /// Связывает согласие на показанный план с одноразовым идентификатором,
    /// созданным Rust после доверенного подтверждения.
    pub fn confirm(
        &mut self,
        reviewed: &PlanReference,
        entered_host: &str,
        nonce: ConfirmationNonce,
        now: PlanTime,
    ) -> Result<()> {
        self.require_state(reviewed, &[PlanState::Prepared])?;
        self.require_fresh(now)?;
        if entered_host != self.draft.before.endpoint.host {
            return Err(CoreError::invalid(
                "имя сервера не совпадает с показанным планом",
            ));
        }
        self.state = PlanState::Confirmed;
        self.nonce = Some(nonce);
        Ok(())
    }

    /// Отмена окончательна до начала операции, в том числе после согласования.
    pub fn cancel(&mut self, reviewed: &PlanReference) -> Result<()> {
        self.require_state(reviewed, &[PlanState::Prepared, PlanState::Confirmed])?;
        self.state = PlanState::Cancelled;
        self.nonce = None;
        Ok(())
    }

    /// Последняя локальная сверка со свежим снимком. Погашает согласие и при
    /// успешной сверке, и при конфликте. Адаптеру потребуется блокировка на хосте.
    pub fn begin(
        &mut self,
        reviewed: &PlanReference,
        nonce: ConfirmationNonce,
        current: &AccessSnapshot,
        now: PlanTime,
    ) -> Result<()> {
        self.begin_checked(reviewed, nonce, current, None, now)
    }

    /// Сверяет свежий снимок, отпечатки входа и исходную версию внешнего
    /// журнала с подтверждённым управляемым планом.
    pub fn begin_managed(
        &mut self,
        reviewed: &PlanReference,
        nonce: ConfirmationNonce,
        current: &AccessSnapshot,
        target: &ManagedTarget,
        now: PlanTime,
    ) -> Result<()> {
        self.begin_checked(reviewed, nonce, current, Some(target), now)
    }

    fn begin_checked(
        &mut self,
        reviewed: &PlanReference,
        nonce: ConfirmationNonce,
        current: &AccessSnapshot,
        target: Option<&ManagedTarget>,
        now: PlanTime,
    ) -> Result<()> {
        self.require_state(reviewed, &[PlanState::Confirmed])?;
        self.require_fresh(now)?;
        if self.nonce != Some(nonce) {
            return Err(stale());
        }
        self.nonce = None;
        if current != &self.draft.before || target != self.managed_target() {
            self.state = PlanState::Conflict;
            if current.endpoint == self.draft.before.endpoint
                && current.observed_host_fingerprint != self.draft.before.observed_host_fingerprint
            {
                return Err(CoreError::new(
                    ErrorCode::HostKeyChanged,
                    "ключ целевого сервера изменился",
                ));
            }
            return Err(stale());
        }
        self.state = PlanState::Started;
        Ok(())
    }

    /// При потере результата уже начатой операции разрешена последующая
    /// проверка состояния по `reference()`. Повторный запуск этого плана закрыт.
    pub fn mark_result_unknown(&mut self) -> Result<()> {
        self.require_state(&self.reference, &[PlanState::Started])?;
        self.state = PlanState::ResultUnknown;
        Ok(())
    }

    fn require_state(&self, reviewed: &PlanReference, allowed: &[PlanState]) -> Result<()> {
        if reviewed != &self.reference {
            return Err(stale());
        }
        if self.state == PlanState::ResultUnknown {
            return Err(CoreError::new(
                ErrorCode::ResultUnknown,
                "результат неизвестен, перечитайте состояние для этого плана",
            ));
        }
        if !allowed.contains(&self.state) {
            return Err(stale());
        }
        Ok(())
    }

    fn require_fresh(&mut self, now: PlanTime) -> Result<()> {
        if now.unix_ms >= self.last_checked_at.unix_ms
            && now.unix_ms < self.expires_at_ms
            && now.monotonic >= self.last_checked_at.monotonic
            && now.monotonic.duration_since(self.prepared_at.monotonic) < VALIDITY
        {
            self.last_checked_at = now;
            return Ok(());
        }
        self.state = PlanState::Expired;
        self.nonce = None;
        Err(stale())
    }
}

fn validate_draft(draft: &AccessPlanDraft, managed_target: Option<&ManagedTarget>) -> Result<()> {
    validate_label(&draft.id)?;
    validate_label(&draft.initiator)?;
    validate::validate_host_name(&draft.before.endpoint.host)?;
    validate::validate_port(draft.before.endpoint.port)?;
    validate::validate_user(draft.before.endpoint.user.as_deref().unwrap_or_default())?;
    validate::validate_user(&draft.before.account)?;
    let fingerprint = &draft.before.observed_host_fingerprint;
    if draft.before.host_trust.status != TrustStatus::Verified
        || draft.before.host_trust.fingerprint.as_ref() != Some(fingerprint)
        || !valid_fingerprint(fingerprint)
    {
        return Err(CoreError::invalid(
            "нужен подтверждённый ключ целевого сервера",
        ));
    }
    for id in draft.before.files.keys() {
        validate_label(id)?;
        if managed_target.is_none() && is_managed_path(id) {
            return Err(CoreError::invalid(
                "для управляемого пути нужен отдельный контекст плана",
            ));
        }
    }
    if draft.desired_files.is_empty()
        || !draft.desired_files.iter().all(|(id, desired)| {
            draft
                .before
                .files
                .get(id)
                .is_some_and(|before| before != desired)
        })
    {
        return Err(CoreError::invalid(
            "для каждого изменения нужна исходная и новая версия",
        ));
    }
    if let Some(target) = managed_target {
        validate_managed_target(draft, target)?;
    }
    Ok(())
}

fn is_managed_path(path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    // Пути относятся к удалённому POSIX-хосту независимо от платформы клиента.
    let mut components = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            _ => components.push(component),
        }
        if components == ["var", "lib", "access-managed"] {
            return true;
        }
    }
    false
}

fn validate_managed_target(draft: &AccessPlanDraft, target: &ManagedTarget) -> Result<()> {
    let invalid = || CoreError::invalid("недопустимый контекст управляемого добавления ключа");
    let before = &draft.before;
    let account = before.account.as_str();
    let host_pin = &before.observed_host_fingerprint;
    if matches!(account, "." | "..")
        || !account
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || target.path != format!("{MANAGED_DIRECTORY}/{account}")
        || before.endpoint.user.as_deref() != Some(account)
        || draft.kind != ChangeKind::Addition
        || before.files.len() != 1
        || draft.desired_files.len() != 1
        || !draft
            .success_checks
            .contains(&SuccessCheck::IndependentSshLogin)
        || !draft
            .success_checks
            .contains(&SuccessCheck::EffectiveSshPolicy)
        || !valid_fingerprint(&target.login)
        || !valid_fingerprint(&target.candidate)
        || !valid_fingerprint(&target.recovery)
        || target.login == target.candidate
        || target.login == target.recovery
        || target.candidate == target.recovery
        || [&target.login, &target.candidate, &target.recovery].contains(&host_pin)
        || !target.sequence.is_multiple_of(2)
        || (target.sequence == 0) != (target.head == [0; 32])
    {
        return Err(invalid());
    }
    match (
        before.files.get(&target.path),
        draft.desired_files.get(&target.path),
    ) {
        (
            Some(FileVersion::Present {
                content: original, ..
            }),
            Some(FileVersion::Present {
                content: desired, ..
            }),
        ) if original != desired => Ok(()),
        _ => Err(invalid()),
    }
}

fn valid_fingerprint(fingerprint: &str) -> bool {
    fingerprint.strip_prefix("SHA256:").is_some_and(|value| {
        value.len() == 43
            && STANDARD_NO_PAD
                .decode(value)
                .is_ok_and(|bytes| bytes.len() == 32)
    })
}

fn expiry(created_at_ms: u64) -> Result<u64> {
    created_at_ms
        .checked_add(VALIDITY.as_secs() * 1_000)
        .ok_or_else(|| CoreError::invalid("недопустимый срок действия плана"))
}

fn plan_reference(
    draft: &AccessPlanDraft,
    managed_target: Option<&ManagedTarget>,
    created_at_ms: u64,
    expires_at_ms: u64,
) -> Result<PlanReference> {
    let mut digest = Sha256::new();
    let encoded = match managed_target {
        Some(target) => {
            digest.update(b"ssh-access-core/access-plan/managed/v1\0");
            serde_json::to_vec(&(draft, target, created_at_ms, expires_at_ms))
        }
        None => {
            digest.update(b"ssh-access-core/access-plan/v1\0");
            serde_json::to_vec(&(draft, created_at_ms, expires_at_ms))
        }
    }
    .map_err(|_| CoreError::invalid("не удалось подготовить представление плана"))?;
    digest.update(encoded);
    Ok(PlanReference {
        id: draft.id.clone(),
        digest: digest.finalize().into(),
    })
}

fn validate_label(label: &str) -> Result<()> {
    if label.trim().is_empty() || label.len() > 4096 || label.chars().any(char::is_control) {
        return Err(CoreError::invalid("недопустимый идентификатор в плане"));
    }
    Ok(())
}

fn stale() -> CoreError {
    CoreError::new(
        ErrorCode::PlanStale,
        "план устарел или уже закрыт, подготовьте новый просмотр",
    )
}

#[cfg(test)]
mod tests {
    use std::sync::{Barrier, Mutex};

    use super::*;
    use crate::keys::fingerprint::fingerprint_of_blob;

    const FILE: &str = "/etc/ssh/sshd_config";
    const INCLUDE: &str = "/etc/ssh/sshd_config.d/site.conf";
    const NONCE: ConfirmationNonce = [1; 16];

    fn file(content: u8, metadata: u8) -> FileVersion {
        FileVersion::Present {
            content: [content; 32],
            metadata: [metadata; 32],
        }
    }

    fn draft() -> AccessPlanDraft {
        let fingerprint = fingerprint_of_blob(b"test host");
        AccessPlanDraft {
            id: "plan-1".into(),
            initiator: "operator-1".into(),
            kind: ChangeKind::Tightening,
            before: AccessSnapshot {
                endpoint: Target {
                    host: "host.example".into(),
                    port: 2222,
                    user: Some("admin".into()),
                },
                account: "guest".into(),
                host_trust: HostTrust {
                    status: TrustStatus::Verified,
                    fingerprint: Some(fingerprint.clone()),
                    source: Some("console".into()),
                },
                observed_host_fingerprint: fingerprint,
                source: "192.0.2.1".parse().unwrap(),
                policy_version: [4; 32],
                authorization_version: [5; 32],
                files: BTreeMap::from([
                    (FILE.into(), file(1, 2)),
                    (INCLUDE.into(), FileVersion::Absent),
                ]),
            },
            desired_files: BTreeMap::from([(FILE.into(), file(3, 2))]),
            success_checks: BTreeSet::from([SuccessCheck::IndependentSshLogin]),
        }
    }

    fn time() -> PlanTime {
        PlanTime {
            unix_ms: 1_000,
            monotonic: Instant::now(),
        }
    }

    fn after_ms(now: PlanTime, millis: u64) -> PlanTime {
        PlanTime {
            unix_ms: now.unix_ms + millis,
            monotonic: now.monotonic + Duration::from_millis(millis),
        }
    }

    fn confirmed(now: PlanTime) -> (AccessPlan, PlanReference) {
        let mut plan = AccessPlan::prepare(draft(), now).unwrap();
        let reference = plan.reference().clone();
        plan.confirm(&reference, "host.example", NONCE, now)
            .unwrap();
        (plan, reference)
    }

    #[test]
    fn prepare_requires_verified_target_and_known_before_versions() {
        let now = time();
        let mut changed = draft();
        changed.before.host_trust.status = TrustStatus::Withdrawn;
        assert!(AccessPlan::prepare(changed, now).is_err());

        let mut changed = draft();
        changed.before.observed_host_fingerprint = fingerprint_of_blob(b"another host");
        assert!(AccessPlan::prepare(changed, now).is_err());

        let mut changed = draft();
        changed.before.files.remove(FILE);
        assert!(AccessPlan::prepare(changed.clone(), now).is_err());
        changed
            .before
            .files
            .insert(FILE.into(), FileVersion::Absent);
        assert!(AccessPlan::prepare(changed, now).is_ok());
    }

    #[test]
    fn digest_binds_target_preconditions_desired_state_and_lifetime() {
        let now = time();
        let make =
            |draft, unix_ms| AccessPlan::prepare(draft, PlanTime { unix_ms, ..now }).unwrap();
        let plan = make(draft(), 1_000);
        assert_eq!(plan.reference(), make(draft(), 1_000).reference());
        assert_ne!(
            plan.reference().digest,
            make(draft(), 1_001).reference().digest
        );

        let changes: [fn(&mut AccessPlanDraft); 5] = [
            |draft| draft.before.endpoint.port += 1,
            |draft| draft.before.account = "other".into(),
            |draft| draft.before.authorization_version = [8; 32],
            |draft| {
                draft.desired_files.insert(FILE.into(), file(7, 2));
            },
            |draft| {
                draft
                    .success_checks
                    .insert(SuccessCheck::EffectiveSshPolicy);
            },
        ];
        for change in changes {
            let mut changed = draft();
            change(&mut changed);
            assert_ne!(
                plan.reference().digest,
                make(changed, 1_000).reference().digest
            );
        }
    }

    #[test]
    fn confirmation_requires_reviewed_id_digest_host_and_nonce() {
        let now = time();
        let mut plan = AccessPlan::prepare(draft(), now).unwrap();
        let reference = plan.reference().clone();
        let current = draft().before;
        for wrong in [
            PlanReference {
                id: "different-id".into(),
                ..reference.clone()
            },
            PlanReference {
                digest: [0; 32],
                ..reference.clone()
            },
        ] {
            assert!(plan.confirm(&wrong, "host.example", NONCE, now).is_err());
            assert!(plan.cancel(&wrong).is_err());
        }
        assert!(plan
            .confirm(&reference, "other.example", NONCE, now)
            .is_err());
        assert!(plan.begin(&reference, NONCE, &current, now).is_err());
        plan.confirm(&reference, "host.example", NONCE, now)
            .unwrap();
        assert!(plan
            .confirm(&reference, "host.example", [2; 16], now)
            .is_err());
        assert!(plan.begin(&reference, [2; 16], &current, now).is_err());
        plan.begin(&reference, NONCE, &current, now).unwrap();
        assert!(plan.cancel(&reference).is_err());
    }

    #[test]
    fn monotonic_deadline_blocks_confirmation_and_start() {
        let now = time();
        let deadline = PlanTime {
            monotonic: now.monotonic + VALIDITY,
            ..now
        };
        let mut plan = AccessPlan::prepare(draft(), now).unwrap();
        assert_eq!(plan.created_at_ms(), 1_000);
        assert_eq!(plan.expires_at_ms(), 601_000);
        let reference = plan.reference().clone();
        assert_eq!(
            plan.confirm(&reference, "host.example", NONCE, deadline)
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );
        assert_eq!(plan.state(), PlanState::Expired);

        let (mut plan, reference) = confirmed(now);
        assert_eq!(
            plan.begin(&reference, NONCE, &draft().before, deadline)
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );
        assert_eq!(plan.state(), PlanState::Expired);

        let (mut plan, reference) = confirmed(now);
        plan.begin(&reference, NONCE, &draft().before, after_ms(now, 599_999))
            .unwrap();
    }

    #[test]
    fn unix_deadline_blocks_confirmation_after_sleep() {
        let now = time();
        let mut plan = AccessPlan::prepare(draft(), now).unwrap();
        let reference = plan.reference().clone();
        let resumed = PlanTime {
            unix_ms: now.unix_ms + 601_000,
            monotonic: now.monotonic + Duration::from_secs(1),
        };
        assert_eq!(
            plan.confirm(&reference, "host.example", NONCE, resumed)
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );
        assert_eq!(plan.state(), PlanState::Expired);
    }

    #[test]
    fn unix_deadline_blocks_start_after_sleep() {
        let now = time();
        let (mut plan, reference) = confirmed(now);
        let resumed = PlanTime {
            unix_ms: now.unix_ms + 601_000,
            monotonic: now.monotonic + Duration::from_secs(1),
        };
        assert_eq!(
            plan.begin(&reference, NONCE, &draft().before, resumed)
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );
        assert_eq!(plan.state(), PlanState::Expired);
    }

    #[test]
    fn either_clock_rolling_back_since_confirmation_closes_the_plan() {
        let now = time();
        let reviewed_at = after_ms(now, 2_000);
        let earlier = after_ms(now, 1_000);
        for rolled_back in [
            PlanTime {
                unix_ms: earlier.unix_ms,
                ..reviewed_at
            },
            PlanTime {
                monotonic: earlier.monotonic,
                ..reviewed_at
            },
        ] {
            let mut plan = AccessPlan::prepare(draft(), now).unwrap();
            let reference = plan.reference().clone();
            plan.confirm(&reference, "host.example", NONCE, reviewed_at)
                .unwrap();
            assert_eq!(
                plan.begin(&reference, NONCE, &draft().before, rolled_back)
                    .unwrap_err()
                    .code,
                ErrorCode::PlanStale
            );
            assert_eq!(plan.state(), PlanState::Expired);
        }
    }

    #[test]
    fn t12_changed_preconditions_consume_confirmation_and_preserve_the_snapshot() {
        let changes: [fn(&mut AccessSnapshot); 9] = [
            |snapshot| {
                snapshot.files.insert(FILE.into(), file(9, 2));
            },
            |snapshot| {
                snapshot.files.insert(FILE.into(), file(1, 9));
            },
            |snapshot| {
                snapshot.files.insert(INCLUDE.into(), file(9, 2));
            },
            |snapshot| {
                snapshot.files.remove(INCLUDE);
            },
            |snapshot| snapshot.endpoint.port += 1,
            |snapshot| snapshot.source = "192.0.2.2".parse().unwrap(),
            |snapshot| snapshot.policy_version = [9; 32],
            |snapshot| snapshot.authorization_version = [9; 32],
            |snapshot| snapshot.host_trust.status = TrustStatus::Withdrawn,
        ];
        let baseline = draft().before;
        let now = time();
        for change in changes {
            let (mut plan, reference) = confirmed(now);
            let mut current = baseline.clone();
            change(&mut current);
            let changed = current.clone();
            assert_eq!(
                plan.begin(&reference, NONCE, &current, now)
                    .unwrap_err()
                    .code,
                ErrorCode::PlanStale
            );
            assert_eq!(current, changed);
            assert_eq!(plan.draft().before, baseline);
            assert_eq!(plan.state(), PlanState::Conflict);
            assert!(plan.begin(&reference, NONCE, &baseline, now).is_err());
            assert!(plan
                .confirm(&reference, "host.example", [2; 16], now)
                .is_err());
        }
    }

    #[test]
    fn changed_host_key_conflicts_before_start() {
        let now = time();
        let (mut plan, reference) = confirmed(now);
        let mut current = draft().before;
        current.observed_host_fingerprint = fingerprint_of_blob(b"replacement");
        assert_eq!(
            plan.begin(&reference, NONCE, &current, now)
                .unwrap_err()
                .code,
            ErrorCode::HostKeyChanged
        );
        assert_eq!(plan.state(), PlanState::Conflict);
    }

    #[test]
    fn t12_concurrent_requests_for_the_same_plan_can_begin_only_once() {
        let now = time();
        let (plan, reference) = confirmed(now);
        let plan = Mutex::new(plan);
        let current = draft().before;
        let barrier = Barrier::new(2);
        let request = || {
            barrier.wait();
            plan.lock()
                .unwrap()
                .begin(&reference, NONCE, &current, now)
                .map_err(|error| error.code)
        };
        let attempts = std::thread::scope(|scope| {
            let first = scope.spawn(request);
            let second = scope.spawn(request);
            [first.join().unwrap(), second.join().unwrap()]
        });
        assert!(attempts.contains(&Ok(())));
        assert!(attempts.contains(&Err(ErrorCode::PlanStale)));
        assert_eq!(plan.lock().unwrap().state(), PlanState::Started);
    }

    #[test]
    fn t19_cancel_during_review_or_after_confirmation_blocks_start() {
        let input = draft();
        let now = time();
        for confirm in [false, true] {
            let current = input.before.clone();
            let mut plan = AccessPlan::prepare(input.clone(), now).unwrap();
            let reference = plan.reference().clone();
            if confirm {
                plan.confirm(&reference, "host.example", NONCE, now)
                    .unwrap();
            }
            plan.cancel(&reference).unwrap();
            assert_eq!(plan.state(), PlanState::Cancelled);
            assert!(plan.begin(&reference, NONCE, &current, now).is_err());
            assert!(plan
                .confirm(&reference, "host.example", NONCE, now)
                .is_err());
            assert_eq!(plan.draft(), &input);
            assert_eq!(current, input.before);
        }
    }

    #[test]
    fn unknown_outcome_preserves_the_reference_and_forbids_replay() {
        let now = time();
        let (mut plan, reference) = confirmed(now);
        let current = draft().before;
        assert!(plan.mark_result_unknown().is_err());
        plan.begin(&reference, NONCE, &current, now).unwrap();
        plan.mark_result_unknown().unwrap();
        assert_eq!(plan.state(), PlanState::ResultUnknown);
        assert_eq!(plan.reference(), &reference);
        let error = plan
            .begin(&reference, NONCE, &current, after_ms(now, 600_000))
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::ResultUnknown);
        assert!(!error.retryable);
        assert!(plan.cancel(&reference).is_err());
        assert!(plan
            .confirm(&reference, "host.example", [2; 16], now)
            .is_err());
    }
}
