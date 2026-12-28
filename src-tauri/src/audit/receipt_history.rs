//! Read a local snapshot only. No remote recovery, profile repair or key inspection.
use super::receipts::{ReceiptStore, ReceiptSummary};
use crate::{
    app_lock::{managed_plan::ensure_revision, AppLock},
    changes, commands, connect,
};
use serde::Serialize;
use ssh_access_core::{
    connect::Target,
    hostkey::{HostTrust, TrustStatus},
    keygen::now_ms,
    profiles::ServerProfile,
};
use std::path::Path;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "code")]
pub(crate) enum ReadError {
    AppLocked,
    PlanStale,
    Unavailable,
}

type Result<T> = std::result::Result<T, ReadError>;

fn snapshot(root: &Path, shown: &ServerProfile) -> Result<HostTrust> {
    let current = changes::read_profile_snapshot(root, shown).map_err(|_| ReadError::PlanStale)?;
    // Local pin + known_hosts only. There is deliberately no login key check.
    Ok(connect::host_trust(current))
}

fn read_history(
    gate: &AppLock,
    revision: u64,
    shown: &ServerProfile,
    current: impl Fn() -> Result<HostTrust>,
    load: impl FnOnce(&Target, Option<&str>) -> Result<Vec<ReceiptSummary>>,
) -> Result<Vec<ReceiptSummary>> {
    let check = || ensure_revision(gate, revision).map_err(|_| ReadError::AppLocked);
    check()?;
    let before = current()?;
    let target = Target {
        host: shown.host.clone(),
        port: shown.port,
        user: Some(shown.user.clone()),
    };
    let pin = before
        .fingerprint
        .as_deref()
        .filter(|_| before.status == TrustStatus::Verified);
    // Opening the platform protector can block. Do not retain the AppLock
    // mutex or the profile lock while waiting for it.
    check()?;
    let result = load(&target, pin);
    check()?;
    if current()? != before {
        return Err(ReadError::PlanStale);
    }
    check()?;
    result
}

#[tauri::command]
pub(crate) async fn list_access_receipts(
    gate: tauri::State<'_, AppLock>,
    revision: u64,
    shown: ServerProfile,
) -> Result<Vec<ReceiptSummary>> {
    let gate = gate.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let root = commands::app_paths().data_dir;
        read_history(
            &gate,
            revision,
            &shown,
            || snapshot(&root, &shown),
            |endpoint, pin| {
                ReceiptStore::default()
                    .summaries(&root, endpoint, pin, now_ms())
                    .map_err(|_| ReadError::Unavailable)
            },
        )
    })
    .await
    .map_err(|_| ReadError::Unavailable)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app_lock::managed_plan::{fixture_gate, fixture_relock, fixture_unlock, session_revision},
        audit::receipt_sample::receipt,
    };
    use ssh_access_core::profiles;
    use std::{cell::Cell, fs};

    fn profile() -> ServerProfile {
        ServerProfile {
            id: "p1".into(),
            alias: "test".into(),
            name: "Synthetic profile".into(),
            config_source: None,
            host: "example.test".into(),
            port: 2222,
            user: "fixture".into(),
            method: "password".into(),
            identity_path: None,
            host_key_verified: false,
            host_key_fingerprint: None,
            created_at_ms: 10,
            last_checked_ms: None,
        }
    }

    fn trust() -> HostTrust {
        receipt("history", 7).draft().before.host_trust.clone()
    }

    #[test]
    fn only_a_current_protected_session_can_read_or_receive_history() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let list = |gate: &AppLock, revision| {
            read_history(
                gate,
                revision,
                &profile(),
                || panic!("profile lookup"),
                |_, _| panic!("vault read"),
            )
        };
        let disabled = AppLock::new(root.into());
        assert_eq!(list(&disabled, 0), Err(ReadError::AppLocked));
        let gate = fixture_gate(root).unwrap();
        let revision = session_revision(&gate).unwrap();
        let result = read_history(
            &gate,
            revision,
            &profile(),
            || Ok(trust()),
            |_, _| {
                fixture_relock(&gate).unwrap();
                Ok(vec![])
            },
        );
        assert_eq!(result, Err(ReadError::AppLocked));
        assert_eq!(list(&gate, revision), Err(ReadError::AppLocked));
    }

    #[test]
    fn changed_local_trust_discards_the_response() {
        let temp = tempfile::tempdir().unwrap();
        let gate = fixture_gate(temp.path()).unwrap();
        let initial = trust();
        let changed = Cell::new(false);
        let result = read_history(
            &gate,
            session_revision(&gate).unwrap(),
            &profile(),
            || {
                let mut snapshot = initial.clone();
                if changed.get() {
                    snapshot.status = TrustStatus::Compromised;
                }
                Ok(snapshot)
            },
            |_, pin| {
                assert_eq!(pin, initial.fingerprint.as_deref());
                changed.set(true);
                Ok(vec![])
            },
        );
        assert_eq!(result, Err(ReadError::PlanStale));
    }

    #[test]
    fn restart_rechecks_profile_and_never_repairs_files() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let p = profile();
        let gate = fixture_gate(root).unwrap();
        profiles::save(root, std::slice::from_ref(&p)).unwrap();
        #[cfg(windows)]
        fs::File::create(root.join("profiles.lock")).unwrap();
        let load = |endpoint: &Target, pin: Option<&str>| {
            ReceiptStore::default()
                .summaries(root, endpoint, pin, now_ms())
                .map_err(|_| ReadError::Unavailable)
        };
        let read = |gate: &AppLock, revision| {
            read_history(gate, revision, &p, || snapshot(root, &p), load)
        };
        let revision = session_revision(&gate).unwrap();
        assert_eq!(read(&gate, revision), Ok(vec![]));
        assert!(!root.join("access-receipts").exists());
        ReceiptStore::default()
            .insert(root, &receipt("history", 7))
            .unwrap();
        let file = root.join("access-receipts/access-audits.vault");
        let sealed = fs::read(&file).unwrap();
        drop(gate);

        let gate = AppLock::new(root.into());
        assert_eq!(read(&gate, revision), Err(ReadError::AppLocked));
        fixture_unlock(&gate).unwrap();
        let revision = session_revision(&gate).unwrap();
        let rows = read(&gate, revision).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].pin_matches);
        assert_eq!(fs::read(&file).unwrap(), sealed);
        let journal = root.join("profile-change.json");
        fs::write(&journal, b"unfinished").unwrap();
        assert_eq!(read(&gate, revision), Err(ReadError::PlanStale));
        assert_eq!(fs::read(&journal).unwrap(), b"unfinished");
        fs::remove_file(journal).unwrap();
        let result = read_history(
            &gate,
            revision,
            &p,
            || snapshot(root, &p),
            |endpoint, pin| {
                let rows = load(endpoint, pin)?;
                let mut different = p.clone();
                different.host = "other.example.test".into();
                profiles::save(root, &[different]).unwrap();
                Ok(rows)
            },
        );
        assert_eq!(result, Err(ReadError::PlanStale));
        assert_eq!(read(&gate, revision), Err(ReadError::PlanStale));
        profiles::save(root, std::slice::from_ref(&p)).unwrap();
        fs::write(&file, b"damaged").unwrap();
        assert_eq!(read(&gate, revision), Err(ReadError::Unavailable));
        assert_eq!(fs::read(file).unwrap(), b"damaged");
    }
}
