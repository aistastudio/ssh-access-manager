//! Shared deterministic example for synthetic and hosted native vault tests.
use ssh_access_core::access_plan::recovery::RecoveryReceipt;
use ssh_access_core::{
    access_plan::{
        AccessPlan, AccessPlanDraft, AccessSnapshot, ChangeKind, FileVersion, PlanTime,
        SuccessCheck,
    },
    connect::Target,
    hostkey::{HostTrust, TrustStatus},
    keys::fingerprint::fingerprint_of_blob,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

const AUTHORIZED_KEYS: &str = ".ssh/authorized_keys";

pub(super) fn receipt(id: &str, content: u8) -> RecoveryReceipt {
    let host = "example.test";
    let user = "fixture";
    let pin = fingerprint_of_blob(b"fixture host");
    let before = AccessSnapshot {
        endpoint: Target {
            host: host.into(),
            port: 2222,
            user: Some(user.into()),
        },
        account: user.into(),
        host_trust: HostTrust {
            status: TrustStatus::Verified,
            fingerprint: Some(pin.clone()),
            source: Some("fixture".into()),
        },
        observed_host_fingerprint: pin,
        source: "192.0.2.1".parse().unwrap(),
        policy_version: [1; 32],
        authorization_version: [2; 32],
        files: BTreeMap::from([(AUTHORIZED_KEYS.into(), FileVersion::Absent)]),
    };
    let now = PlanTime {
        unix_ms: 10_000,
        monotonic: Instant::now(),
    };
    let mut plan = AccessPlan::prepare(
        AccessPlanDraft {
            id: id.into(),
            initiator: "fixture actor".into(),
            kind: ChangeKind::Addition,
            before: before.clone(),
            desired_files: BTreeMap::from([(
                AUTHORIZED_KEYS.into(),
                FileVersion::Present {
                    content: [content; 32],
                    metadata: [3; 32],
                },
            )]),
            success_checks: BTreeSet::from([SuccessCheck::IndependentSshLogin]),
        },
        now,
    )
    .unwrap();
    let reference = plan.reference().clone();
    let nonce = [4; 16];
    plan.confirm(&reference, host, nonce, now).unwrap();
    plan.begin(&reference, nonce, &before, now).unwrap();
    plan.recovery_receipt(
        &fingerprint_of_blob(b"fixture login"),
        &fingerprint_of_blob(b"fixture candidate"),
    )
    .unwrap()
}
