//! Shared deterministic example for synthetic and hosted native vault tests.
use ssh_access_core::access_plan::recovery::RecoveryReceipt;
#[cfg(test)]
use ssh_access_core::access_plan::ManagedTarget;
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
    let now = sample_time();
    let plan = AccessPlan::prepare(draft(id, content), now).unwrap();
    begin(plan, now)
        .recovery_receipt(
            &fingerprint_of_blob(b"fixture login"),
            &fingerprint_of_blob(b"fixture candidate"),
        )
        .unwrap()
}

#[cfg(test)]
pub(super) fn managed_plan(id: &str, content: u8) -> AccessPlan {
    let target = ManagedTarget {
        path: "/var/lib/access-managed/fixture".into(),
        login: fingerprint_of_blob(b"fixture login"),
        candidate: fingerprint_of_blob(b"fixture candidate"),
        recovery: fingerprint_of_blob(b"fixture recovery"),
        recovery_policy: [5; 32],
        sequence: 2,
        head: [6; 32],
    };
    let mut draft = draft(id, content);
    let desired = draft.desired_files.remove(AUTHORIZED_KEYS).unwrap();
    draft.desired_files.insert(target.path.clone(), desired);
    draft.before.files = BTreeMap::from([(
        target.path.clone(),
        FileVersion::Present {
            content: [content.wrapping_add(1); 32],
            metadata: [3; 32],
        },
    )]);
    draft
        .success_checks
        .insert(SuccessCheck::EffectiveSshPolicy);
    let now = sample_time();
    begin(
        AccessPlan::prepare_managed(draft, target, now).unwrap(),
        now,
    )
}

#[cfg(test)]
pub(super) fn managed_receipt(id: &str, content: u8) -> RecoveryReceipt {
    let plan = managed_plan(id, content);
    let target = plan.managed_target().unwrap();
    plan.recovery_receipt(&target.login, &target.candidate)
        .unwrap()
}

fn draft(id: &str, content: u8) -> AccessPlanDraft {
    let user = "fixture";
    let pin = fingerprint_of_blob(b"fixture host");
    let before = AccessSnapshot {
        endpoint: Target {
            host: "example.test".into(),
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
    AccessPlanDraft {
        id: id.into(),
        initiator: "fixture actor".into(),
        kind: ChangeKind::Addition,
        before,
        desired_files: BTreeMap::from([(
            AUTHORIZED_KEYS.into(),
            FileVersion::Present {
                content: [content; 32],
                metadata: [3; 32],
            },
        )]),
        success_checks: BTreeSet::from([SuccessCheck::IndependentSshLogin]),
    }
}

fn sample_time() -> PlanTime {
    PlanTime {
        unix_ms: 10_000,
        monotonic: Instant::now(),
    }
}

fn begin(mut plan: AccessPlan, now: PlanTime) -> AccessPlan {
    let before = plan.draft().before.clone();
    let reference = plan.reference().clone();
    let nonce = [4; 16];
    plan.confirm(&reference, &before.endpoint.host, nonce, now)
        .unwrap();
    match plan.managed_target().cloned() {
        Some(target) => plan.begin_managed(&reference, nonce, &before, &target, now),
        None => plan.begin(&reference, nonce, &before, now),
    }
    .unwrap();
    plan
}
