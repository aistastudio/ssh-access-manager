//! Локальные квитанции о начале изменений доступа для последующей сверки.

use super::vault::{self, VaultError};
use serde::{Deserialize, Serialize};
use ssh_access_core::{
    access_plan::{
        recovery::{
            HistoricalResult, RecoveryAssessment, RecoveryObservation, RecoveryReceipt,
            RemoteStatus,
        },
        PlanReference, Sha256Digest,
    },
    connect::Target,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
};
use zeroize::Zeroizing;

const FOLDER: &str = "access-receipts";
const VERSION: u8 = 2;
const MAX_BYTES: usize = 512 * 1024;
const MAX_RECEIPTS: usize = 64;
// V2 reserves a bounded, separate budget for per-receipt retention metadata.
const MAX_CONTAINER_BYTES: usize = MAX_BYTES + 32 * 1024;
const RETENTION_MS: u64 = 365 * 24 * 60 * 60 * 1_000;

type Result<T> = std::result::Result<T, VaultError>;
use VaultError::{Conflict, Unavailable};

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ReceiptSummary {
    pub receipt_id: String,
    pub started_at_ms: u64,
    pub checked_at_ms: Option<u64>,
    pub verified_at_ms: Option<u64>,
    pub outcome: ReceiptOutcome,
    historical_outcome: Option<TerminalOutcome>,
    pub held: bool,
    pub pin_matches: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReceiptOutcome {
    Unassessed,
    Unknown,
    Committed,
    RolledBack,
    Disputed,
}

fn receipt_id(reference: &PlanReference) -> String {
    use ring::digest::{Context, SHA256};

    let mut digest = Context::new(&SHA256);
    digest.update(b"ssh-access-manager/receipt-history/v1\0");
    digest.update(&reference.digest);
    digest
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Container {
    version: u8,
    receipts: Vec<RecoveryReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retention: Vec<Retention>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Retention {
    // The validated plan digest already covers the plan ID.
    digest: Sha256Digest,
    hold: bool,
    assessment: Option<RecordedAssessment>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TerminalOutcome {
    Committed,
    RolledBack,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoricalEvidence {
    outcome: TerminalOutcome,
    verified_at_ms: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedAssessment {
    checked_at_ms: u64,
    state: RecordedState,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RecordedState {
    Unestablished {
        historical: Option<HistoricalEvidence>,
    },
    Terminal {
        outcome: TerminalOutcome,
        verified_at_ms: u64,
    },
    Disputed,
}

impl RecordedAssessment {
    fn historical_evidence(&self) -> Option<HistoricalEvidence> {
        match self.state {
            RecordedState::Unestablished { historical } => historical,
            RecordedState::Terminal {
                outcome,
                verified_at_ms,
            } => Some(HistoricalEvidence {
                outcome,
                verified_at_ms: Some(verified_at_ms),
            }),
            RecordedState::Disputed => None,
        }
    }

    fn eligible(&self, now_ms: u64) -> bool {
        matches!(self.state, RecordedState::Terminal { verified_at_ms, .. }
            if now_ms >= self.checked_at_ms && now_ms - verified_at_ms >= RETENTION_MS)
    }

    fn validate(&self, receipt: &RecoveryReceipt) -> Result<()> {
        let valid_times = receipt.started_at_ms()..=self.checked_at_ms;
        if !valid_times.contains(&self.checked_at_ms)
            || self
                .historical_evidence()
                .and_then(|evidence| evidence.verified_at_ms)
                .is_some_and(|verified| !valid_times.contains(&verified))
        {
            return Err(Unavailable);
        }
        Ok(())
    }
}

pub(super) struct CleanupPlan {
    revision: Option<String>,
    planned_at_ms: u64,
    candidates: Vec<PlanReference>,
}

impl CleanupPlan {
    pub(super) fn candidates(&self) -> &[PlanReference] {
        &self.candidates
    }
}

impl Container {
    fn empty() -> Self {
        Self {
            version: VERSION,
            receipts: Vec::new(),
            retention: Vec::new(),
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CONTAINER_BYTES {
            return Err(Unavailable);
        }
        #[derive(Deserialize)]
        struct Header {
            version: u8,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct LegacyContainer {
            #[serde(rename = "version")]
            _version: u8,
            receipts: Vec<RecoveryReceipt>,
        }

        let header: Header = serde_json::from_slice(bytes).map_err(|_| Unavailable)?;
        let container = match header.version {
            1 if bytes.len() <= MAX_BYTES => {
                let legacy: LegacyContainer =
                    serde_json::from_slice(bytes).map_err(|_| Unavailable)?;
                if legacy.receipts.is_empty()
                    || legacy
                        .receipts
                        .iter()
                        .any(|receipt| receipt.managed_target().is_some())
                {
                    return Err(Unavailable);
                }
                Self {
                    receipts: legacy.receipts,
                    ..Self::empty()
                }
            }
            VERSION => serde_json::from_slice(bytes).map_err(|_| Unavailable)?,
            _ => return Err(Unavailable),
        };
        if container.receipts.len() > MAX_RECEIPTS || !container.valid_payload_size()? {
            return Err(Unavailable);
        }
        let mut ids = BTreeSet::new();
        let mut receipts_by_digest = BTreeMap::new();
        for receipt in &container.receipts {
            receipt.validate().map_err(|_| Unavailable)?;
            if !ids.insert(&receipt.reference().id)
                || receipts_by_digest
                    .insert(receipt.reference().digest, receipt)
                    .is_some()
            {
                return Err(Unavailable);
            }
        }
        for retention in &container.retention {
            let receipt = receipts_by_digest
                .remove(&retention.digest)
                .ok_or(Unavailable)?;
            if let Some(assessment) = &retention.assessment {
                assessment.validate(receipt)?;
            }
        }
        Ok(container)
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| Unavailable)?);
        if bytes.len() > MAX_CONTAINER_BYTES || !self.valid_payload_size()? {
            return Err(Unavailable);
        }
        Ok(bytes)
    }

    fn valid_payload_size(&self) -> Result<bool> {
        #[derive(Serialize)]
        struct Payload<'a> {
            version: u8,
            receipts: &'a [RecoveryReceipt],
        }

        #[derive(Default)]
        struct ByteCount(usize);

        impl io::Write for ByteCount {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0 += bytes.len();
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut count = ByteCount::default();
        let payload = Payload {
            version: self.version,
            receipts: &self.receipts,
        };
        serde_json::to_writer(&mut count, &payload).map_err(|_| Unavailable)?;
        Ok(count.0 <= MAX_BYTES)
    }

    fn receipt(&self, reference: &PlanReference) -> Result<Option<&RecoveryReceipt>> {
        let receipt = self
            .receipts
            .iter()
            .find(|receipt| receipt.reference().id == reference.id);
        if receipt.is_some_and(|receipt| receipt.reference() != reference) {
            return Err(Conflict);
        }
        Ok(receipt)
    }

    fn validate_history_times(&self, now_ms: u64) -> Result<()> {
        let future_start = self
            .receipts
            .iter()
            .any(|receipt| receipt.started_at_ms() > now_ms);
        let future_check = self.retention.iter().any(|retention| {
            retention
                .assessment
                .as_ref()
                .is_some_and(|assessment| assessment.checked_at_ms > now_ms)
        });
        if future_start || future_check {
            return Err(Unavailable);
        }
        Ok(())
    }

    fn summaries(&self, endpoint: &Target, pin: Option<&str>) -> Vec<ReceiptSummary> {
        let retention_by_digest: BTreeMap<_, _> = self
            .retention
            .iter()
            .map(|retention| (&retention.digest, retention))
            .collect();
        let mut summaries = Vec::new();
        for receipt in &self.receipts {
            let retention = retention_by_digest.get(&receipt.reference().digest);
            let assessment = retention.and_then(|retention| retention.assessment.as_ref());
            let checked_at_ms = assessment.map(|assessment| assessment.checked_at_ms);
            let started_at_ms = receipt.started_at_ms();
            let before = &receipt.draft().before;
            if before.endpoint != *endpoint
                || endpoint.user.as_deref() != Some(before.account.as_str())
            {
                continue;
            }
            let (outcome, historical_outcome, verified_at_ms) =
                match assessment.map(|assessment| &assessment.state) {
                    None => (ReceiptOutcome::Unassessed, None, None),
                    Some(RecordedState::Unestablished { historical }) => (
                        ReceiptOutcome::Unknown,
                        historical.map(|evidence| evidence.outcome),
                        historical.and_then(|evidence| evidence.verified_at_ms),
                    ),
                    Some(RecordedState::Terminal {
                        outcome,
                        verified_at_ms,
                    }) => {
                        let outcome = match outcome {
                            TerminalOutcome::Committed => ReceiptOutcome::Committed,
                            TerminalOutcome::RolledBack => ReceiptOutcome::RolledBack,
                        };
                        (outcome, None, Some(*verified_at_ms))
                    }
                    Some(RecordedState::Disputed) => (ReceiptOutcome::Disputed, None, None),
                };
            summaries.push(ReceiptSummary {
                receipt_id: receipt_id(receipt.reference()),
                started_at_ms,
                checked_at_ms,
                verified_at_ms,
                outcome,
                historical_outcome,
                held: retention.is_some_and(|retention| retention.hold),
                pin_matches: pin == Some(before.observed_host_fingerprint.as_str()),
            });
        }
        summaries.sort_by(|left, right| {
            right
                .started_at_ms
                .cmp(&left.started_at_ms)
                .then_with(|| left.receipt_id.cmp(&right.receipt_id))
        });
        summaries
    }

    fn retention_mut(&mut self, reference: &PlanReference) -> &mut Retention {
        let index = self
            .retention
            .iter()
            .position(|record| record.digest == reference.digest)
            .unwrap_or_else(|| {
                self.retention.push(Retention {
                    digest: reference.digest,
                    hold: false,
                    assessment: None,
                });
                self.retention.len() - 1
            });
        &mut self.retention[index]
    }

    fn eligible(&self, reference: &PlanReference, now_ms: u64) -> bool {
        self.retention.iter().any(|record| {
            record.digest == reference.digest
                && !record.hold
                && record
                    .assessment
                    .as_ref()
                    .is_some_and(|assessment| assessment.eligible(now_ms))
        })
    }
}

/// У каждого экземпляра свой сеанс хранилища каталога квитанций.
#[derive(Default)]
pub(super) struct ReceiptStore {
    vault: vault::Session,
}

impl ReceiptStore {
    fn read_history(&mut self, root: &Path, now_ms: u64) -> Result<Option<(Container, String)>> {
        let result = (|| {
            let Some(dir) = vault::private_child(root, FOLDER, false)? else {
                return Ok(None);
            };
            let Some((bytes, revision)) =
                self.vault.load_receipt_history(&dir, MAX_CONTAINER_BYTES)?
            else {
                return Ok(None);
            };
            let container = Container::decode(&Zeroizing::new(bytes))?;
            container.validate_history_times(now_ms)?;
            Ok(Some((container, revision)))
        })();
        if !matches!(&result, Ok(Some(_))) {
            self.vault.reset();
        }
        result
    }

    pub(crate) fn summaries(
        &mut self,
        root: &Path,
        endpoint: &Target,
        pin: Option<&str>,
        now_ms: u64,
    ) -> Result<Vec<ReceiptSummary>> {
        let Some((container, _)) = self.read_history(root, now_ms)? else {
            return Ok(Vec::new());
        };
        Ok(container.summaries(endpoint, pin))
    }

    pub(super) fn find_history(
        &mut self,
        root: &Path,
        id: &str,
        now_ms: u64,
    ) -> Result<Option<(RecoveryReceipt, String)>> {
        let Some((container, revision)) = self.read_history(root, now_ms)? else {
            return Ok(None);
        };
        Ok(container
            .receipts
            .into_iter()
            .find(|receipt| receipt_id(receipt.reference()) == id)
            .map(|receipt| (receipt, revision)))
    }

    pub(super) fn load(
        &mut self,
        root: &Path,
        reference: &PlanReference,
    ) -> Result<Option<RecoveryReceipt>> {
        Ok(self
            .load_versioned(root, reference)?
            .map(|(receipt, _)| receipt))
    }

    pub(super) fn load_versioned(
        &mut self,
        root: &Path,
        reference: &PlanReference,
    ) -> Result<Option<(RecoveryReceipt, String)>> {
        let Some((container, revision)) = self.read(root)? else {
            return Ok(None);
        };
        let result = container
            .receipt(reference)
            .map(|receipt| receipt.cloned().map(|receipt| (receipt, revision)));
        if result.is_err() {
            self.vault.reset();
        }
        result
    }

    pub(super) fn references(&mut self, root: &Path) -> Result<Vec<PlanReference>> {
        let Some((container, _)) = self.read(root)? else {
            return Ok(Vec::new());
        };
        Ok(container
            .receipts
            .iter()
            .map(|receipt| receipt.reference().clone())
            .collect())
    }

    pub(super) fn insert(&mut self, root: &Path, receipt: &RecoveryReceipt) -> Result<()> {
        self.update(root, true, |container, _| {
            receipt.validate().map_err(|_| Unavailable)?;
            if container.receipt(receipt.reference())?.is_some() {
                return Err(Conflict);
            }
            if container.receipts.len() == MAX_RECEIPTS {
                return Err(Unavailable);
            }
            container.receipts.push(receipt.clone());
            Ok(((), true))
        })
    }

    /// Call only after the trusted recovery adapter verifies context and session freshness.
    pub(super) fn record_assessment(
        &mut self,
        root: &Path,
        checked_receipt: &RecoveryReceipt,
        expected: &str,
        observation: RecoveryObservation<'_>,
    ) -> Result<RecoveryAssessment> {
        self.update(root, false, |container, revision| {
            if revision != Some(expected) {
                return Err(Conflict);
            }
            let reference = checked_receipt.reference();
            let receipt = container.receipt(reference)?.ok_or(Conflict)?;
            if receipt != checked_receipt || observation.reference != reference {
                return Err(Conflict);
            }
            let fresh_from_ms = observation.fresh_from_ms;
            let checked_at_ms = observation.now_ms;
            let assessment = receipt.assess(observation).map_err(|_| Unavailable)?;
            let retention = container.retention_mut(reference);
            let prior = retention.assessment.as_ref();
            if prior.is_some_and(|prior| {
                prior.checked_at_ms >= checked_at_ms || prior.checked_at_ms > fresh_from_ms
            }) {
                return Err(Conflict);
            }
            if prior.is_some_and(|prior| matches!(prior.state, RecordedState::Disputed)) {
                return Ok((assessment, false));
            }
            let outcome = match assessment.historical {
                HistoricalResult::Committed => Some(TerminalOutcome::Committed),
                HistoricalResult::RolledBack => Some(TerminalOutcome::RolledBack),
                HistoricalResult::Unestablished => None,
            };
            let previous = prior.and_then(RecordedAssessment::historical_evidence);
            let state = match outcome {
                Some(outcome) if previous.is_some_and(|evidence| evidence.outcome != outcome) => {
                    RecordedState::Disputed
                }
                Some(outcome) => {
                    let verified_at_ms = previous.and_then(|evidence| evidence.verified_at_ms);
                    if matches!(
                        assessment.status,
                        RemoteStatus::Committed | RemoteStatus::RolledBack
                    ) {
                        RecordedState::Terminal {
                            outcome,
                            verified_at_ms: verified_at_ms.unwrap_or(checked_at_ms),
                        }
                    } else {
                        RecordedState::Unestablished {
                            historical: Some(HistoricalEvidence {
                                outcome,
                                verified_at_ms,
                            }),
                        }
                    }
                }
                None => RecordedState::Unestablished {
                    historical: previous,
                },
            };
            retention.assessment = Some(RecordedAssessment {
                checked_at_ms,
                state,
            });
            Ok((assessment, true))
        })
    }

    pub(super) fn set_investigation_hold(
        &mut self,
        root: &Path,
        reference: &PlanReference,
        hold: bool,
    ) -> Result<()> {
        self.update(root, false, |container, _| {
            container.receipt(reference)?.ok_or(Conflict)?;
            let record = container.retention_mut(reference);
            let changed = record.hold != hold;
            record.hold = hold;
            container
                .retention
                .retain(|record| record.hold || record.assessment.is_some());
            Ok(((), changed))
        })
    }

    pub(super) fn plan_cleanup(&mut self, root: &Path, now_ms: u64) -> Result<CleanupPlan> {
        let mut plan = CleanupPlan {
            revision: None,
            planned_at_ms: now_ms,
            candidates: Vec::new(),
        };
        if let Some((container, revision)) = self.read(root)? {
            plan.revision = Some(revision);
            plan.candidates = container
                .receipts
                .iter()
                .map(RecoveryReceipt::reference)
                .filter(|reference| container.eligible(reference, now_ms))
                .cloned()
                .collect();
        }
        Ok(plan)
    }

    pub(super) fn apply_cleanup(
        &mut self,
        root: &Path,
        plan: &CleanupPlan,
        now_ms: u64,
    ) -> Result<Vec<PlanReference>> {
        self.update(root, false, |container, revision| {
            if revision != plan.revision.as_deref() || now_ms < plan.planned_at_ms {
                return Err(Conflict);
            }
            for reference in &plan.candidates {
                if container.receipt(reference)?.is_none() || !container.eligible(reference, now_ms)
                {
                    return Err(Conflict);
                }
            }
            container
                .receipts
                .retain(|receipt| !plan.candidates.contains(receipt.reference()));
            container.retention.retain(|record| {
                !plan
                    .candidates
                    .iter()
                    .any(|reference| reference.digest == record.digest)
            });
            // Even the last removal commits a sealed container at a new revision.
            Ok((plan.candidates.clone(), !plan.candidates.is_empty()))
        })
    }

    fn update<T>(
        &mut self,
        root: &Path,
        create: bool,
        change: impl FnOnce(&mut Container, Option<&str>) -> Result<(T, bool)>,
    ) -> Result<T> {
        let result = (|| {
            let dir = vault::private_child(root, FOLDER, create)?;
            let current = match dir.as_deref() {
                Some(dir) => self.read_dir(dir)?,
                None => {
                    self.vault.reset();
                    None
                }
            };
            let (mut container, revision) = match current {
                Some((container, revision)) => (container, Some(revision)),
                None => (Container::empty(), None),
            };
            let (result, changed) = change(&mut container, revision.as_deref())?;
            if changed {
                let dir = dir.ok_or(Conflict)?;
                let bytes = container.encode()?;
                self.vault
                    .save_receipts(&dir, revision.as_deref(), &bytes)?;
            }
            Ok(result)
        })();
        if result.is_err() {
            self.vault.reset();
        }
        result
    }

    fn read(&mut self, root: &Path) -> Result<Option<(Container, String)>> {
        let result = match vault::private_child(root, FOLDER, false) {
            Ok(Some(dir)) => self.read_dir(&dir),
            Ok(None) => Ok(None),
            Err(error) => Err(error),
        };
        if !matches!(&result, Ok(Some(_))) {
            self.vault.reset();
        }
        result
    }

    fn read_dir(&mut self, dir: &Path) -> Result<Option<(Container, String)>> {
        let Some((bytes, revision)) = self.vault.load_bounded(dir, MAX_CONTAINER_BYTES)? else {
            return Ok(None);
        };
        let bytes = Zeroizing::new(bytes);
        let container = Container::decode(&bytes)?;
        Ok(Some((container, revision)))
    }
}

#[cfg(test)]
pub(super) fn test_set_protector(root: &Path, key: [u8; 32]) -> Result<()> {
    let dir = vault::private_child(root, FOLDER, true)?.ok_or(Unavailable)?;
    vault::test_set_key(&dir, key)
}

#[cfg(test)]
mod tests {
    use super::super::receipt_sample::{managed_receipt, receipt};
    use super::*;
    use ring::digest::{digest, SHA256};
    use ssh_access_core::access_plan::{recovery::ObservedContent, AccessPlan, PlanTime};
    use std::{fs, time::Instant};

    const DATA_FILE: &str = "access-audits.vault";

    fn observation<'a>(
        receipt: &'a RecoveryReceipt,
        status: &'a str,
        now_ms: u64,
    ) -> RecoveryObservation<'a> {
        RecoveryObservation {
            reference: receipt.reference(),
            status,
            content: ObservedContent::Unchecked,
            fresh_from_ms: now_ms,
            now_ms,
            login: None,
            candidate: None,
        }
    }

    fn assess(
        store: &mut ReceiptStore,
        root: &Path,
        receipt: &RecoveryReceipt,
        status: &str,
        at: u64,
    ) {
        record(store, root, receipt, observation(receipt, status, at)).unwrap();
    }

    fn record(
        store: &mut ReceiptStore,
        root: &Path,
        receipt: &RecoveryReceipt,
        observation: RecoveryObservation<'_>,
    ) -> Result<RecoveryAssessment> {
        let (_, revision) = store.read(root).unwrap().unwrap();
        store.record_assessment(root, receipt, &revision, observation)
    }

    fn receipt_at(id: &str, endpoint: Target, started_at_ms: u64) -> RecoveryReceipt {
        let sample = receipt(id, 5);
        let mut draft = sample.draft().clone();
        draft.before.account = endpoint.user.clone().unwrap();
        draft.before.endpoint = endpoint;
        let before = draft.before.clone();
        let now = PlanTime {
            unix_ms: started_at_ms,
            monotonic: Instant::now(),
        };
        let mut plan = AccessPlan::prepare(draft, now).unwrap();
        let reference = plan.reference().clone();
        let nonce = [4; 16];
        plan.confirm(&reference, &before.endpoint.host, nonce, now)
            .unwrap();
        plan.begin(&reference, nonce, &before, now).unwrap();
        plan.recovery_receipt(sample.login(), sample.candidate())
            .unwrap()
    }

    #[test]
    fn history_reopens_encrypted_receipts_and_projects_only_the_exact_endpoint() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let first = receipt("/Users/fixture/.ssh/private-plan-label", 5);
        let before = &first.draft().before;
        let endpoint = &before.endpoint;
        let pin = before.observed_host_fingerprint.as_str();
        let now = first.started_at_ms() + 10;
        let newest = receipt_at("newest", endpoint.clone(), now);
        let other_endpoints = [
            Target {
                host: "EXAMPLE.test".into(),
                ..endpoint.clone()
            },
            Target {
                port: endpoint.port + 1,
                ..endpoint.clone()
            },
            Target {
                user: Some("other".into()),
                ..endpoint.clone()
            },
        ];
        assert_ne!(first.draft().initiator, before.account);
        let mut store = ReceiptStore::default();
        assert_eq!(store.summaries(root, endpoint, Some(pin), now), Ok(vec![]));
        assert!(!root.join(FOLDER).exists());

        test_set_protector(root, [7; 32]).unwrap();
        store.insert(root, &newest).unwrap();
        store.insert(root, &first).unwrap();
        for (index, other) in other_endpoints.into_iter().enumerate() {
            let other = receipt_at(&format!("other-{index}"), other, now);
            store.insert(root, &other).unwrap();
        }
        let path = root.join(FOLDER).join(DATA_FILE);
        let sealed = fs::read(&path).unwrap();
        let mut reopened = ReceiptStore::default();
        let history = reopened.summaries(root, endpoint, Some(pin), now).unwrap();
        let projected = |receipt: &RecoveryReceipt| {
            serde_json::json!({
                "receipt_id": receipt_id(receipt.reference()),
                "started_at_ms": receipt.started_at_ms(),
                "checked_at_ms": null,
                "verified_at_ms": null,
                "outcome": "unassessed",
                "historical_outcome": null,
                "held": false,
                "pin_matches": true,
            })
        };
        assert_eq!(
            serde_json::to_value(&history).unwrap(),
            serde_json::json!([projected(&newest), projected(&first)])
        );
        for item in &history {
            assert_eq!(item.receipt_id.len(), 64);
            assert!(item
                .receipt_id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
        }
        let raw_digest: String = first
            .reference()
            .digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_ne!(history[1].receipt_id, raw_digest);
        for pin in [None, Some(first.candidate())] {
            let expected: Vec<_> = history
                .iter()
                .map(|item| item.receipt_id.as_str())
                .collect();
            let mismatched = reopened.summaries(root, endpoint, pin, now).unwrap();
            assert_eq!(
                mismatched
                    .iter()
                    .map(|item| item.receipt_id.as_str())
                    .collect::<Vec<_>>(),
                expected
            );
            assert!(mismatched.iter().all(|item| !item.pin_matches));
        }
        let no_account = Target {
            user: None,
            ..endpoint.clone()
        };
        assert_eq!(
            reopened.summaries(root, &no_account, Some(pin), now),
            Ok(vec![])
        );
        assert_eq!(fs::read(path).unwrap(), sealed);
    }

    #[test]
    fn history_reports_only_stored_assessment_and_hold_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        test_set_protector(root, [7; 32]).unwrap();
        let unassessed = receipt("unassessed", 5);
        let unknown = receipt("unknown", 6);
        let unknown_after_commit = receipt("unknown_after_commit", 6);
        let changed = managed_receipt("changed", 7);
        let committed = managed_receipt("committed", 8);
        let rolled_back = managed_receipt("rolled_back", 9);
        let disputed = managed_receipt("disputed", 10);
        let mut store = ReceiptStore::default();
        for receipt in [
            &unassessed,
            &unknown,
            &unknown_after_commit,
            &changed,
            &committed,
            &rolled_back,
            &disputed,
        ] {
            store.insert(root, receipt).unwrap();
        }
        store
            .set_investigation_hold(root, unassessed.reference(), true)
            .unwrap();
        store
            .set_investigation_hold(root, disputed.reference(), true)
            .unwrap();
        let at = unassessed.expires_at_ms() + 100;
        assess(&mut store, root, &unknown, "unknown", at + 1);
        assess(&mut store, root, &unknown_after_commit, "committed", at);
        assess(&mut store, root, &unknown_after_commit, "unknown", at + 1);
        assess(&mut store, root, &changed, "committed_changed", at);
        assess(&mut store, root, &committed, "committed", at);
        assess(&mut store, root, &committed, "committed", at + 1);
        assess(&mut store, root, &rolled_back, "rolled_back", at + 1);
        assess(&mut store, root, &disputed, "rolled_back", at);
        assess(&mut store, root, &disputed, "committed", at + 1);

        let path = root.join(FOLDER).join(DATA_FILE);
        let sealed = fs::read(&path).unwrap();
        let before = &unassessed.draft().before;
        let summaries: BTreeMap<_, _> = ReceiptStore::default()
            .summaries(
                root,
                &before.endpoint,
                Some(&before.observed_host_fingerprint),
                at + RETENTION_MS + 2,
            )
            .unwrap()
            .into_iter()
            .map(|summary| (summary.receipt_id.clone(), summary))
            .collect();
        use ReceiptOutcome::{Committed, Disputed, RolledBack, Unassessed, Unknown};
        let serialized =
            serde_json::to_value(&summaries[&receipt_id(unknown_after_commit.reference())])
                .unwrap();
        assert_eq!(serialized["outcome"], "unknown");
        assert_eq!(serialized["historical_outcome"], "committed");
        assert_eq!(serialized["verified_at_ms"], at);
        let expected = [
            (unassessed, Unassessed, None, None, None, true),
            (unknown, Unknown, None, Some(at + 1), None, false),
            (
                unknown_after_commit,
                Unknown,
                Some(TerminalOutcome::Committed),
                Some(at + 1),
                Some(at),
                false,
            ),
            (
                changed,
                Unknown,
                Some(TerminalOutcome::Committed),
                Some(at),
                None,
                false,
            ),
            (committed, Committed, None, Some(at + 1), Some(at), false),
            (
                rolled_back,
                RolledBack,
                None,
                Some(at + 1),
                Some(at + 1),
                false,
            ),
            (disputed, Disputed, None, Some(at + 1), None, true),
        ];
        assert_eq!(summaries.len(), expected.len());
        for (receipt, outcome, historical_outcome, checked_at_ms, verified_at_ms, held) in expected
        {
            let id = receipt_id(receipt.reference());
            assert_eq!(
                summaries[&id],
                ReceiptSummary {
                    receipt_id: id,
                    started_at_ms: receipt.started_at_ms(),
                    checked_at_ms,
                    verified_at_ms,
                    outcome,
                    historical_outcome,
                    held,
                    pin_matches: true,
                }
            );
        }
        assert_eq!(fs::read(path).unwrap(), sealed);
    }

    #[test]
    fn history_fails_closed_for_future_starts_and_checks() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        test_set_protector(root, [7; 32]).unwrap();
        let first = receipt("first", 5);
        let id = receipt_id(first.reference());
        let endpoint = &first.draft().before.endpoint;
        let now = first.started_at_ms();
        let unrelated = receipt_at(
            "later",
            Target {
                user: Some("other".into()),
                ..endpoint.clone()
            },
            now + 1,
        );
        let mut store = ReceiptStore::default();
        store.insert(root, &first).unwrap();
        store.insert(root, &unrelated).unwrap();
        assert_eq!(store.summaries(root, endpoint, None, now), Err(Unavailable));
        assert_eq!(store.find_history(root, &id, now), Err(Unavailable));
        assert_eq!(
            store
                .summaries(root, endpoint, None, now + 1)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store.find_history(root, &id, now + 1).unwrap().unwrap().0,
            first
        );
        assess(&mut store, root, &unrelated, "committed", now + 2);
        let path = root.join(FOLDER).join(DATA_FILE);
        let sealed = fs::read(&path).unwrap();
        assert_eq!(
            store.summaries(root, endpoint, None, now + 1),
            Err(Unavailable)
        );
        assert_eq!(store.find_history(root, &id, now + 1), Err(Unavailable));
        assert_eq!(
            store
                .summaries(root, endpoint, None, now + 2)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store.find_history(root, &id, now + 2).unwrap().unwrap().0,
            first
        );
        assert_eq!(fs::read(path).unwrap(), sealed);
    }

    #[test]
    fn protected_container_reopens_without_replacing_a_receipt_or_audit() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let first = receipt("first", 5);
        let second = receipt("second", 6);
        let mut store = ReceiptStore::default();

        assert!(store.references(root).unwrap().is_empty());
        assert!(store.load(root, first.reference()).unwrap().is_none());
        assert!(!root.join(FOLDER).exists());
        let snapshot = b"synthetic snapshot";
        let revision = vault::save(root, None, snapshot).unwrap();
        let sealed_audit = fs::read(root.join(DATA_FILE)).unwrap();
        vault::test_lock(root, true);
        test_set_protector(root, [7; 32]).unwrap();
        store.insert(root, &first).unwrap();
        store.insert(root, &second).unwrap();

        let path = root.join(FOLDER).join(DATA_FILE);
        let ciphertext = fs::read(&path).unwrap();
        for marker in [first.candidate(), "example.test", "fixture actor"] {
            assert!(!ciphertext
                .windows(marker.len())
                .any(|p| p == marker.as_bytes()));
        }
        let mut restarted = ReceiptStore::default();
        assert_eq!(
            restarted.references(root).unwrap(),
            [first.reference().clone(), second.reference().clone()]
        );
        let loaded = restarted.load(root, first.reference()).unwrap().unwrap();
        assert_eq!(loaded.reference(), first.reference());
        assert_eq!(loaded.candidate(), first.candidate());
        assert_eq!(restarted.insert(root, &first), Err(Conflict));
        let same_id = receipt("first", 8);
        assert!(matches!(
            restarted.load(root, same_id.reference()),
            Err(Conflict)
        ));
        assert_eq!(restarted.insert(root, &same_id), Err(Conflict));
        assert_eq!(fs::read(path).unwrap(), ciphertext);

        vault::test_lock(root, false);
        vault::test_lock(&root.join(FOLDER), true);
        assert_eq!(restarted.references(root), Err(Unavailable));
        assert_eq!(
            restarted.summaries(root, &first.draft().before.endpoint, None, u64::MAX),
            Err(Unavailable)
        );
        assert_eq!(fs::read(root.join(DATA_FILE)).unwrap(), sealed_audit);
        assert_eq!(vault::load(root), Ok(Some((snapshot.to_vec(), revision))));
    }

    #[test]
    fn older_encrypted_containers_keep_legacy_receipt_bytes_when_mixed() {
        let legacy = receipt("legacy compatibility", 5);
        let legacy_json = serde_json::to_string(&legacy).unwrap();
        // SHA-256 of the legacy fixture's original serialized byte sequence.
        assert_eq!(
            digest(&SHA256, legacy_json.as_bytes()).as_ref(),
            [
                52, 28, 177, 240, 122, 227, 252, 126, 118, 51, 64, 251, 0, 96, 143, 12, 92, 25,
                190, 223, 125, 75, 54, 18, 134, 109, 19, 118, 229, 221, 12, 198,
            ]
        );
        let managed = managed_receipt("managed compatibility", 6);
        let target = managed.managed_target().unwrap();

        let legacy_digest = serde_json::to_string(&legacy.reference().digest).unwrap();
        let hold =
            format!(r#","retention":[{{"digest":{legacy_digest},"hold":true,"assessment":null}}]"#);
        for (version, retention) in [(1, ""), (2, hold.as_str())] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            let dir = root.join(FOLDER);
            let path = dir.join(DATA_FILE);
            test_set_protector(root, [7; 32]).unwrap();
            let old = format!(r#"{{"version":{version},"receipts":[{legacy_json}]{retention}}}"#);
            vault::save(&dir, None, old.as_bytes()).unwrap();
            let sealed_old = fs::read(&path).unwrap();
            let mut store = ReceiptStore::default();
            assert_eq!(
                store.load(root, legacy.reference()).unwrap(),
                Some(legacy.clone())
            );
            assert_eq!(store.load(root, managed.reference()).unwrap(), None);
            let summaries = store
                .summaries(root, &legacy.draft().before.endpoint, None, u64::MAX)
                .unwrap();
            assert_eq!(
                summaries,
                [ReceiptSummary {
                    receipt_id: receipt_id(legacy.reference()),
                    started_at_ms: legacy.started_at_ms(),
                    checked_at_ms: None,
                    verified_at_ms: None,
                    outcome: ReceiptOutcome::Unassessed,
                    historical_outcome: None,
                    held: version == VERSION,
                    pin_matches: false,
                }]
            );
            assert_eq!(fs::read(&path).unwrap(), sealed_old);

            store.insert(root, &managed).unwrap();
            let plaintext = vault::load(&dir).unwrap().unwrap().0;
            let encoded_managed = serde_json::to_string(&managed).unwrap();
            assert_eq!(
                plaintext,
                format!(r#"{{"version":{VERSION},"receipts":[{legacy_json},{encoded_managed}]{retention}}}"#)
                    .as_bytes()
            );
            let sealed_mixed = fs::read(&path).unwrap();
            assert_ne!(sealed_mixed, sealed_old);
            for marker in [
                &target.path,
                &target.login,
                &target.candidate,
                &target.recovery,
            ] {
                assert!(!sealed_mixed
                    .windows(marker.len())
                    .any(|p| p == marker.as_bytes()));
            }

            let mut restarted = ReceiptStore::default();
            assert_eq!(
                restarted.references(root).unwrap(),
                [legacy.reference().clone(), managed.reference().clone()]
            );
            assert_eq!(
                restarted.load(root, legacy.reference()).unwrap().as_ref(),
                Some(&legacy)
            );
            assert_eq!(
                restarted.load(root, managed.reference()).unwrap().as_ref(),
                Some(&managed)
            );
            let same_id = managed_receipt(&legacy.reference().id, 6);
            assert_eq!(restarted.insert(root, &same_id), Err(Conflict));
            assert_eq!(fs::read(&path).unwrap(), sealed_mixed);
        }
    }

    #[test]
    fn encrypted_managed_receipts_fail_closed_with_missing_or_altered_target() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let dir = root.join(FOLDER);
        let path = dir.join(DATA_FILE);
        let managed = managed_receipt("managed", 6);
        let legacy = receipt("legacy", 5);
        test_set_protector(root, [7; 32]).unwrap();
        let mut store = ReceiptStore::default();
        store.insert(root, &legacy).unwrap();
        store.insert(root, &managed).unwrap();
        let valid = serde_json::to_value(&managed).unwrap();

        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove("managed").unwrap();
        let mut invalid = vec![missing];
        for (field, value) in [
            ("path", serde_json::json!(".ssh/authorized_keys")),
            ("recovery_policy", serde_json::to_value([8u8; 32]).unwrap()),
            ("sequence", serde_json::json!(4)),
            ("head", serde_json::to_value([9u8; 32]).unwrap()),
            ("recovery", serde_json::json!(managed.login())),
            ("unknown", serde_json::json!(1)),
        ] {
            let mut altered = valid.clone();
            altered["managed"]["target"][field] = value;
            invalid.push(altered);
        }
        let mut missing = valid.clone();
        missing["managed"]["target"]
            .as_object_mut()
            .unwrap()
            .remove("head")
            .unwrap();
        invalid.push(missing);
        let mut version = valid.clone();
        version["managed"]["version"] = serde_json::json!("future");
        invalid.push(version);
        let mut null = valid.clone();
        null["managed"] = serde_json::Value::Null;
        invalid.push(null);

        let mut rejected = invalid
            .into_iter()
            .map(|receipt| serde_json::json!({"version": VERSION, "receipts": [&legacy, receipt]}))
            .collect::<Vec<_>>();
        rejected.push(serde_json::json!({"version": 1, "receipts": [&legacy, valid]}));
        for container in rejected {
            let (_, revision) = vault::load(&dir).unwrap().unwrap();
            let plaintext = serde_json::to_vec(&container).unwrap();
            vault::save(&dir, Some(&revision), &plaintext).unwrap();
            let sealed_invalid = fs::read(&path).unwrap();
            assert_eq!(store.load(root, managed.reference()), Err(Unavailable));
            assert_eq!(store.load(root, legacy.reference()), Err(Unavailable));
            assert_eq!(store.insert(root, &managed), Err(Unavailable));
            assert_eq!(fs::read(&path).unwrap(), sealed_invalid);
        }
    }

    #[test]
    fn unreadable_receipts_stay_in_place_and_never_fall_back_to_plaintext() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let dir = root.join(FOLDER);
        let path = dir.join(DATA_FILE);
        let first = receipt("first", 5);
        let second = receipt("second", 6);
        let mut store = ReceiptStore::default();
        test_set_protector(root, [7; 32]).unwrap();
        store.insert(root, &first).unwrap();
        let sealed = fs::read(&path).unwrap();

        test_set_protector(root, [8; 32]).unwrap();
        assert_eq!(store.references(root), Err(Unavailable));
        let endpoint = &first.draft().before.endpoint;
        assert_eq!(
            store.summaries(root, endpoint, None, u64::MAX),
            Err(Unavailable)
        );
        assert_eq!(store.insert(root, &second), Err(Unavailable));
        assert_eq!(fs::read(&path).unwrap(), sealed);
        test_set_protector(root, [7; 32]).unwrap();

        let valid = serde_json::to_vec(&Container {
            receipts: vec![first.clone()],
            ..Container::empty()
        })
        .unwrap();
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        for invalid in [valid, tampered] {
            fs::write(&path, &invalid).unwrap();
            assert_eq!(store.references(root), Err(Unavailable));
            assert_eq!(
                store.summaries(root, endpoint, None, u64::MAX),
                Err(Unavailable)
            );
            assert_eq!(store.insert(root, &second), Err(Unavailable));
            assert_eq!(fs::read(&path).unwrap(), invalid);
        }

        fs::write(&path, &sealed).unwrap();
        assert!(store.load(root, first.reference()).unwrap().is_some());
        let mut bad_digest = serde_json::to_value(&first).unwrap();
        bad_digest["reference"]["digest"] = serde_json::to_value([0u8; 32]).unwrap();
        let hold = serde_json::json!({"digest": first.reference().digest, "hold": true});
        let unbound = serde_json::json!({"digest": second.reference().digest, "hold": true});
        let impossible_time = serde_json::json!({
            "digest": first.reference().digest,
            "hold": false,
            "assessment": {
                "checked_at_ms": first.started_at_ms(),
                "state": {
                    "kind": "terminal",
                    "outcome": "committed",
                    "verified_at_ms": first.started_at_ms() - 1,
                },
            },
        });
        for invalid in [
            serde_json::to_vec(&Container {
                version: VERSION + 1,
                receipts: vec![first.clone()],
                ..Container::empty()
            })
            .unwrap(),
            serde_json::to_vec(&Container {
                receipts: vec![first.clone(), first.clone()],
                ..Container::empty()
            })
            .unwrap(),
            serde_json::to_vec(&serde_json::json!({"version": VERSION, "receipts": [bad_digest]}))
                .unwrap(),
            serde_json::to_vec(&serde_json::json!({
                "version": VERSION, "receipts": [&first], "retention": [&hold, &hold],
            }))
            .unwrap(),
            serde_json::to_vec(&serde_json::json!({
                "version": VERSION, "receipts": [&first], "retention": [&unbound],
            }))
            .unwrap(),
            serde_json::to_vec(&serde_json::json!({
                "version": VERSION, "receipts": [&first], "retention": [&impossible_time],
            }))
            .unwrap(),
            vec![0; MAX_CONTAINER_BYTES + 1],
        ] {
            let (_, revision) = vault::load(&dir).unwrap().unwrap();
            vault::save(&dir, Some(&revision), &invalid).unwrap();
            let sealed_invalid = fs::read(&path).unwrap();
            assert_eq!(store.references(root), Err(Unavailable));
            assert_eq!(
                store.summaries(root, endpoint, None, u64::MAX),
                Err(Unavailable)
            );
            assert_eq!(store.insert(root, &second), Err(Unavailable));
            assert!(matches!(
                store.plan_cleanup(root, u64::MAX),
                Err(Unavailable)
            ));
            assert_eq!(fs::read(&path).unwrap(), sealed_invalid);
        }
    }

    #[test]
    fn legacy_receipt_waits_365_days_from_verified_completion_and_can_be_the_last_removed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let dir = root.join(FOLDER);
        let first = receipt("legacy", 5);
        let reference = first.reference();
        let verified_at = first.expires_at_ms() + 90_000;
        let eligible_at = verified_at + RETENTION_MS;
        test_set_protector(root, [7; 32]).unwrap();
        let legacy =
            serde_json::to_vec(&serde_json::json!({"version": 1, "receipts": [&first]})).unwrap();
        let revision = vault::save(&dir, None, &legacy).unwrap();

        let mut store = ReceiptStore::default();
        assert_eq!(store.load(root, reference).unwrap().as_ref(), Some(&first));
        assert!(store
            .plan_cleanup(root, eligible_at)
            .unwrap()
            .candidates()
            .is_empty());
        assert_eq!(vault::load(&dir), Ok(Some((legacy, revision))));

        assess(&mut store, root, &first, "committed", verified_at);
        assert!(store
            .plan_cleanup(root, eligible_at - 1)
            .unwrap()
            .candidates()
            .is_empty());
        assess(&mut store, root, &first, "committed", eligible_at - 1);
        let mut restarted = ReceiptStore::default();
        let plan = restarted.plan_cleanup(root, eligible_at).unwrap();
        assert_eq!(plan.candidates(), std::slice::from_ref(reference));
        assert_eq!(
            restarted.apply_cleanup(root, &plan, eligible_at - 1),
            Err(Conflict)
        );
        let sealed_before = fs::read(dir.join(DATA_FILE)).unwrap();
        vault::test_lock(&dir, true);
        assert_eq!(
            restarted.apply_cleanup(root, &plan, eligible_at),
            Err(Unavailable)
        );
        assert_eq!(fs::read(dir.join(DATA_FILE)).unwrap(), sealed_before);
        vault::test_lock(&dir, false);

        assert_eq!(
            restarted.apply_cleanup(root, &plan, eligible_at).unwrap(),
            [reference.clone()]
        );
        assert!(dir.join(DATA_FILE).is_file());
        let (bytes, _) = vault::load(&dir).unwrap().unwrap();
        assert!(Container::decode(&bytes).unwrap().receipts.is_empty());
        assert_eq!(
            restarted.apply_cleanup(root, &plan, eligible_at),
            Err(Conflict)
        );
        assert_eq!(ReceiptStore::default().load(root, reference).unwrap(), None);
        restarted.insert(root, &first).unwrap();
        assert!(restarted
            .plan_cleanup(root, u64::MAX)
            .unwrap()
            .candidates()
            .is_empty());
    }

    #[test]
    fn unknown_active_changed_and_conflicting_outcomes_prevent_cleanup() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let first = managed_receipt("unknown", 5);
        let other = receipt("rollback", 6);
        test_set_protector(root, [7; 32]).unwrap();
        let mut store = ReceiptStore::default();
        store.insert(root, &first).unwrap();
        store.insert(root, &other).unwrap();

        let mut now = first.expires_at_ms() + 1;
        for status in [
            "staging",
            "prepared",
            "pending",
            "rolling_back",
            "rejected",
            "conflict",
            "busy",
            "unknown",
            "committed_changed",
        ] {
            assess(&mut store, root, &first, status, now);
            assert!(
                store
                    .plan_cleanup(root, now + RETENTION_MS)
                    .unwrap()
                    .candidates()
                    .is_empty(),
                "{status}"
            );
            now += 1;
        }
        assess(&mut store, root, &first, "committed", now);
        assess(&mut store, root, &other, "rolled_back", now);
        let eligible_at = now + RETENTION_MS;
        assert_eq!(
            store.plan_cleanup(root, eligible_at).unwrap().candidates(),
            [first.reference().clone(), other.reference().clone()]
        );

        let old_plan = store.plan_cleanup(root, eligible_at).unwrap();
        assess(&mut store, root, &first, "unknown", now + 1);
        assert_eq!(
            store.apply_cleanup(root, &old_plan, eligible_at),
            Err(Conflict)
        );
        assert_eq!(
            record(
                &mut store,
                root,
                &first,
                observation(&first, "committed", now)
            ),
            Err(Conflict)
        );
        assert_eq!(
            store.plan_cleanup(root, eligible_at).unwrap().candidates(),
            [other.reference().clone()]
        );
        assess(&mut store, root, &first, "committed", now + 2);
        assert_eq!(
            store
                .plan_cleanup(root, eligible_at)
                .unwrap()
                .candidates()
                .len(),
            2
        );

        assess(&mut store, root, &other, "committed", now + 2);
        assess(&mut store, root, &other, "rolled_back", now + 3);
        let plan = store
            .plan_cleanup(root, eligible_at + RETENTION_MS)
            .unwrap();
        assert_eq!(plan.candidates(), std::slice::from_ref(first.reference()));
        store
            .apply_cleanup(root, &plan, eligible_at + RETENTION_MS)
            .unwrap();
        assert_eq!(store.references(root).unwrap(), [other.reference().clone()]);
    }

    #[test]
    fn changed_commits_conflict_with_rollback_in_both_orders() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let first = receipt("changed first", 5);
        let other = receipt("rollback first", 6);
        let now = first.expires_at_ms() + 1;
        test_set_protector(root, [7; 32]).unwrap();
        let mut store = ReceiptStore::default();
        store.insert(root, &first).unwrap();
        store.insert(root, &other).unwrap();
        for (receipt, initial, later) in [
            (&first, "committed_changed", "rolled_back"),
            (&other, "rolled_back", "committed_changed"),
        ] {
            assess(&mut store, root, receipt, initial, now);
            assess(&mut store, root, receipt, "unknown", now + 1);
            assess(&mut store, root, receipt, later, now + 2);
            assess(&mut store, root, receipt, "rolled_back", now + 3);
        }
        assert!(ReceiptStore::default()
            .plan_cleanup(root, u64::MAX)
            .unwrap()
            .candidates()
            .is_empty());
    }

    #[test]
    fn deleting_and_reinserting_the_same_receipt_invalidates_open_checks() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let first = receipt("first", 5);
        let now = first.expires_at_ms() + 1;
        let eligible_at = now + RETENTION_MS;
        test_set_protector(root, [7; 32]).unwrap();
        let mut store = ReceiptStore::default();
        store.insert(root, &first).unwrap();
        assess(&mut store, root, &first, "committed", now);
        let mut checked = ReceiptStore::default();
        let (checked_receipt, revision) = checked
            .load_versioned(root, first.reference())
            .unwrap()
            .unwrap();
        let plan = store.plan_cleanup(root, eligible_at).unwrap();
        store.apply_cleanup(root, &plan, eligible_at).unwrap();
        store.insert(root, &first).unwrap();
        assert_eq!(
            checked.record_assessment(
                root,
                &checked_receipt,
                &revision,
                observation(&first, "committed", eligible_at)
            ),
            Err(Conflict)
        );
        assert!(store
            .plan_cleanup(root, u64::MAX)
            .unwrap()
            .candidates()
            .is_empty());
    }

    #[test]
    fn full_store_retains_eligible_receipts_until_explicit_cleanup() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let dir = root.join(FOLDER);
        test_set_protector(root, [7; 32]).unwrap();
        let container = Container {
            receipts: (0..MAX_RECEIPTS)
                .map(|id| receipt(&id.to_string(), 5))
                .collect(),
            ..Container::empty()
        };
        let first = &container.receipts[0];
        vault::save(&dir, None, &container.encode().unwrap()).unwrap();
        let mut store = ReceiptStore::default();
        let now = first.expires_at_ms() + 1;
        assess(&mut store, root, first, "committed", now);
        let eligible_at = now + RETENTION_MS;
        let extra = receipt("extra", 6);
        let path = dir.join(DATA_FILE);
        let sealed = fs::read(&path).unwrap();
        assert_eq!(store.insert(root, &extra), Err(Unavailable));
        assert_eq!(fs::read(&path).unwrap(), sealed);
        let plan = store.plan_cleanup(root, eligible_at).unwrap();
        assert_eq!(plan.candidates(), std::slice::from_ref(first.reference()));
        store.apply_cleanup(root, &plan, eligible_at).unwrap();
        store.insert(root, &extra).unwrap();
        assert_eq!(store.references(root).unwrap().len(), MAX_RECEIPTS);
    }

    #[test]
    fn legacy_receipt_at_byte_limit_has_room_for_retention_metadata() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let dir = root.join(FOLDER);
        let small = receipt("large", 5);
        let baseline =
            serde_json::to_vec(&serde_json::json!({"version": 1, "receipts": [&small]})).unwrap();
        let mut draft = small.draft().clone();
        draft.before.host_trust.source = Some("x".repeat(MAX_BYTES - baseline.len() - 70));
        let before = draft.before.clone();
        let time = PlanTime {
            unix_ms: small.started_at_ms(),
            monotonic: Instant::now(),
        };
        let mut plan = AccessPlan::prepare(draft, time).unwrap();
        let reference = plan.reference().clone();
        let nonce = [4; 16];
        plan.confirm(&reference, &before.endpoint.host, nonce, time)
            .unwrap();
        plan.begin(&reference, nonce, &before, time).unwrap();
        let first = plan
            .recovery_receipt(small.login(), small.candidate())
            .unwrap();
        let legacy =
            serde_json::to_vec(&serde_json::json!({"version": 1, "receipts": [&first]})).unwrap();
        assert!((MAX_BYTES - 150..=MAX_BYTES).contains(&legacy.len()));
        test_set_protector(root, [7; 32]).unwrap();
        vault::save(&dir, None, &legacy).unwrap();

        let mut store = ReceiptStore::default();
        let verified_at = first.expires_at_ms() + 1;
        assess(&mut store, root, &first, "committed", verified_at);
        let (payload, _) = vault::load(&dir).unwrap().unwrap();
        assert!(payload.len() > MAX_BYTES);
        let path = dir.join(DATA_FILE);
        let sealed = fs::read(&path).unwrap();
        assert_eq!(store.insert(root, &receipt("extra", 6)), Err(Unavailable));
        assert_eq!(fs::read(&path).unwrap(), sealed);
        let now = verified_at + RETENTION_MS;
        let mut restarted = ReceiptStore::default();
        let cleanup = restarted.plan_cleanup(root, now).unwrap();
        assert_eq!(cleanup.candidates(), [reference.clone()]);
        assert_eq!(
            restarted.apply_cleanup(root, &cleanup, now).unwrap(),
            [reference]
        );
    }

    #[test]
    fn evidence_requires_the_exact_reference_and_checkpoint() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let first = receipt("first", 5);
        let different_digest = receipt("first", 6);
        let different_id = receipt("other", 5);
        let now = first.expires_at_ms() + 1;
        test_set_protector(root, [7; 32]).unwrap();
        let mut store = ReceiptStore::default();
        store.insert(root, &first).unwrap();
        let path = root.join(FOLDER).join(DATA_FILE);
        let sealed = fs::read(&path).unwrap();

        for other in [&different_digest, &different_id] {
            assert_eq!(
                record(
                    &mut store,
                    root,
                    &first,
                    observation(other, "committed", now)
                ),
                Err(Conflict)
            );
            assert_eq!(
                record(
                    &mut store,
                    root,
                    other,
                    observation(other, "committed", now)
                ),
                Err(Conflict)
            );
            assert_eq!(
                store.set_investigation_hold(root, other.reference(), true),
                Err(Conflict)
            );
        }

        // The plan reference does not include the two recovery login fingerprints.
        let mut modified = serde_json::to_value(&first).unwrap();
        modified["login"] = serde_json::json!(first.candidate());
        modified["candidate"] = serde_json::json!(first.login());
        let modified: RecoveryReceipt = serde_json::from_value(modified).unwrap();
        assert!(modified.validate().is_ok());
        assert_eq!(modified.reference(), first.reference());
        assert_eq!(
            record(
                &mut store,
                root,
                &modified,
                observation(&modified, "committed", now)
            ),
            Err(Conflict)
        );

        for observation in [
            observation(&first, "committed", first.started_at_ms() - 1),
            observation(&first, "unsupported", now),
        ] {
            assert_eq!(
                record(&mut store, root, &first, observation),
                Err(Unavailable)
            );
        }
        assert_eq!(fs::read(&path).unwrap(), sealed);
        assert!(store
            .plan_cleanup(root, u64::MAX)
            .unwrap()
            .candidates()
            .is_empty());
    }

    #[test]
    fn investigation_hold_wins_a_write_race_and_invalidates_the_cleanup_plan() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let first = managed_receipt("first", 5);
        let reference = first.reference();
        let observed_at = first.expires_at_ms() + 1;
        let eligible_at = observed_at + RETENTION_MS;
        let mut cleanup = ReceiptStore::default();
        let mut concurrent = ReceiptStore::default();
        test_set_protector(root, [7; 32]).unwrap();
        cleanup.insert(root, &first).unwrap();
        assess(&mut cleanup, root, &first, "rolled_back", observed_at);
        let plan = cleanup.plan_cleanup(root, eligible_at).unwrap();

        // Put a second store's write between eligibility recheck and commit.
        let result = cleanup.update(root, false, |container, revision| {
            assert_eq!(revision, plan.revision.as_deref());
            assert!(container.eligible(reference, eligible_at));
            container.receipts.clear();
            container.retention.clear();
            concurrent.set_investigation_hold(root, reference, true)?;
            Ok(((), true))
        });
        assert_eq!(result, Err(Conflict));
        assert_eq!(
            cleanup.apply_cleanup(root, &plan, eligible_at),
            Err(Conflict)
        );
        let mut restarted = ReceiptStore::default();
        assert_eq!(
            restarted.load(root, reference).unwrap(),
            Some(first.clone())
        );
        assert!(restarted
            .plan_cleanup(root, eligible_at)
            .unwrap()
            .candidates()
            .is_empty());

        concurrent
            .set_investigation_hold(root, reference, false)
            .unwrap();
        let next_plan = cleanup.plan_cleanup(root, eligible_at).unwrap();
        let other = receipt("concurrent insert", 6);
        concurrent.insert(root, &other).unwrap();
        assert_eq!(
            cleanup.apply_cleanup(root, &next_plan, eligible_at),
            Err(Conflict)
        );
        assert_eq!(
            cleanup.references(root).unwrap(),
            [reference.clone(), other.reference().clone()]
        );
    }

    #[cfg(unix)]
    #[test]
    fn receipt_directory_must_be_private_and_cannot_redirect_into_audits() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let dir = root.join(FOLDER);
        let first = receipt("first", 5);
        vault::save(root, None, b"synthetic snapshot").unwrap();
        let sealed_audit = fs::read(root.join(DATA_FILE)).unwrap();
        let mut store = ReceiptStore::default();

        symlink(root, &dir).unwrap();
        assert_eq!(store.references(root), Err(Unavailable));
        assert_eq!(store.insert(root, &first), Err(Unavailable));
        assert_eq!(fs::read(root.join(DATA_FILE)).unwrap(), sealed_audit);

        fs::remove_file(&dir).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(store.references(root), Err(Unavailable));
        assert_eq!(store.insert(root, &first), Err(Unavailable));
        assert!(!dir.join(DATA_FILE).exists());
    }
}
