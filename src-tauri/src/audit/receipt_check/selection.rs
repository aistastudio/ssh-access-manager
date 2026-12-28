//! The chooser projects only approved local identities that belong to this receipt.
//! No receipt fingerprint without a matching local identity is disclosed here.
use super::{
    receipt_login, session, AppLock, CheckError, Login, ReceiptStore, RecoveryReceipt, Request,
    Result, ScanControl, ServerProfile, LIVE_LOGIN,
};
use crate::{audit::receipt_auth, commands};
use serde::Serialize;
use ssh_access_core::{keys, CoreError};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Serialize)]
pub(crate) struct Choice {
    path: String,
    name: String,
    fingerprint: String,
    login: Login,
    encrypted: bool,
}

fn mismatch() -> CoreError {
    CoreError::invalid("Не удалось подтвердить соответствие файлов ключа.")
}

// Derive the fingerprint from the same raw OpenSSH format used for signing.
// A sibling .pub can disqualify an identity, never provide the proof itself.
pub(crate) fn inspect(path: &Path) -> ssh_access_core::Result<(String, bool)> {
    inspect_approved(path, &commands::approved_directories())
}

pub(crate) fn inspect_approved(
    path: &Path,
    approved: &[PathBuf],
) -> ssh_access_core::Result<(String, bool)> {
    let (path, identity) = receipt_auth::inspect_key(path, approved)?;
    #[cfg(windows)]
    let _pinned =
        receipt_auth::pin_directory(path.parent().ok_or_else(mismatch)?).ok_or_else(mismatch)?;
    let public = keys::public_path(&path);
    match fs::symlink_metadata(&public) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(identity),
        Ok(meta) if meta.is_file() && meta.len() <= 1024 * 1024 => {}
        _ => return Err(mismatch()),
    }
    #[cfg(windows)]
    let file = receipt_auth::open_public(&public).ok_or_else(mismatch)?;
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&public)
            .map_err(|_| mismatch())?
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(mismatch());
    }
    let mut text = zeroize::Zeroizing::new(String::new());
    file.take(1024 * 1024 + 1)
        .read_to_string(&mut text)
        .map_err(|_| mismatch())?;
    if text.len() > 1024 * 1024 || !matches_public(&text, &identity.0) {
        return Err(mismatch());
    }
    Ok(identity)
}

fn matches_public(text: &str, fingerprint: &str) -> bool {
    !keys::looks_like_private_material(text)
        && text
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .count()
            == 1
        && keys::parse_public_key_file(text).is_ok_and(|k| {
            k.options.is_empty()
                && !k.key_type.contains("-cert-")
                && k.fingerprint_sha256() == fingerprint
        })
}

pub(super) fn fingerprint(path: &Path) -> ssh_access_core::Result<String> {
    inspect(path).map(|(fingerprint, _)| fingerprint)
}

#[cfg(unix)]
fn local_directory(path: PathBuf) -> Option<PathBuf> {
    // Resolve system aliases above an approved directory (e.g. /var on macOS).
    if !path.is_absolute() || !path.symlink_metadata().ok()?.is_dir() {
        return None;
    }
    path.canonicalize().ok()
}

fn choice(
    receipt: &RecoveryReceipt,
    path: PathBuf,
    (fingerprint, encrypted): (String, bool),
) -> Option<Choice> {
    let login = receipt_login(receipt, &fingerprint)?;
    Some(Choice {
        name: path.file_name()?.to_str()?.into(),
        path: path.into_os_string().into_string().ok()?,
        fingerprint,
        login,
        encrypted,
    })
}

fn choices(request: &Request<'_>, receipt: &RecoveryReceipt) -> Result<Vec<Choice>> {
    let mut keys = Vec::new();
    for dir in commands::approved_directories() {
        request.check()?;
        #[cfg(unix)]
        let Some(dir) = local_directory(dir) else {
            continue;
        };
        #[cfg(windows)]
        let Some(_pinned) = receipt_auth::pin_directory(&dir) else {
            continue;
        };
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            request.check()?;
            let path = entry.path();
            if !entry.file_type().is_ok_and(|kind| kind.is_file())
                || path.extension().is_some_and(|ext| ext == "pub")
            {
                continue;
            }
            if let Ok(identity) = inspect(&path) {
                if let Some(key) = choice(receipt, path, identity) {
                    keys.push(key);
                }
            }
        }
    }
    keys.sort_by(|a, b| a.path.cmp(&b.path));
    keys.dedup_by(|a, b| a.path == b.path);
    Ok(keys)
}

pub(in crate::audit) fn local_choices(
    root: &Path,
    gate: &AppLock,
    revision: u64,
    shown: &ServerProfile,
    receipt_id: &str,
) -> Result<Vec<Choice>> {
    let request = Request {
        root,
        gate,
        revision,
        shown,
        receipt_id,
        control: &ScanControl::for_receipt(gate, revision),
    };
    let mut store = ReceiptStore::default();
    let bound = request.bind(&mut store, &LIVE_LOGIN)?;
    let keys = choices(&request, &bound.receipt)?;
    request.revalidate(&mut store, &bound, &LIVE_LOGIN)?;
    Ok(keys)
}

#[tauri::command]
pub(crate) async fn list_receipt_login_keys(
    gate: tauri::State<'_, AppLock>,
    revision: u64,
    shown: ServerProfile,
    receipt_id: String,
) -> Result<Vec<Choice>> {
    let worker = gate.inner().clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        local_choices(
            &commands::app_paths().data_dir,
            &worker,
            revision,
            &shown,
            &receipt_id,
        )
    })
    .await
    .map_err(|_| CheckError::Unavailable)?;
    session(&gate, revision)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::receipt_sample::receipt;

    #[test]
    fn only_receipt_fingerprints_are_projected_with_their_role() {
        let receipt = receipt("selection", 7);
        let row =
            |name: &str, fp: &str, encrypted| choice(&receipt, name.into(), (fp.into(), encrypted));
        assert!(row(
            "other",
            &receipt.draft().before.observed_host_fingerprint,
            false
        )
        .is_none());
        let rows = [
            row("a", receipt.login(), false).unwrap(),
            row("b", receipt.candidate(), true).unwrap(),
        ];
        assert_eq!(
            serde_json::to_value(rows).unwrap(),
            serde_json::json!([
                {"path":"a","name":"a","fingerprint":receipt.login(),"login":"profile","encrypted":false},
                {"path":"b","name":"b","fingerprint":receipt.candidate(),"login":"candidate","encrypted":true},
            ])
        );
    }

    #[test]
    fn public_sibling_requires_one_matching_key_without_options() {
        use russh::keys::ssh_key::{private::Ed25519Keypair, HashAlg, PrivateKey};
        let key = PrivateKey::new(Ed25519Keypair::from_seed(&[21; 32]).into(), "fixture").unwrap();
        let line = key.public_key().to_openssh().unwrap();
        let fp = key.fingerprint(HashAlg::Sha256).to_string();
        assert!(matches_public(&format!("# label\n{line}"), &fp));
        assert!(!matches_public(&line, "SHA256:other"));
        for bad in [
            format!("{line}\n{line}"),
            format!("restrict {line}"),
            "bad".into(),
        ] {
            assert!(!matches_public(&bad, &fp));
        }
    }
}
