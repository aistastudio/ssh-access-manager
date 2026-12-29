//! Device-local references to managed offers the user agreed to sign.
//! A stored reference only establishes local signing intent.

use super::{
    fingerprint,
    vault::{self, ReceiptReplacement, Session, VaultError},
};
use crate::plans::stale;
use serde::{Deserialize, Serialize};
use ssh_access_core::{sshconfig::validate::validate_host_name, CoreError, Result};
use std::{collections::HashSet, path::Path};
use zeroize::Zeroizing;

const FOLDER: &str = "managed-refs";
const VERSION: u8 = 1;
pub(crate) const MAX_REFERENCES: usize = 512;
pub(crate) const MAX_BYTES: usize = 512 * 1024;
const MAX_JSON_INTEGER: u64 = (1 << 53) - 1;
const OFFER_TTL_MS: u64 = 600_000;

type VaultResult<T> = std::result::Result<T, VaultError>;

#[derive(Default)]
#[cfg_attr(test, derive(Debug))]
pub(crate) struct Inventory {
    pub(crate) references: Vec<Reference>,
    pub(crate) revision: Option<String>,
    pub(crate) bytes: usize,
}

#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(test, derive(Debug))]
#[serde(deny_unknown_fields)]
pub(crate) struct Reference {
    pub(crate) profile_id: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) account: String,
    pub(crate) host_fingerprint: String,
    pub(crate) key_fingerprint: String,
    pub(crate) registrar_key: [u8; 32],
    pub(crate) operation: String,
    pub(crate) digest: String,
    pub(crate) generation: u64,
    pub(crate) created_ms: u64,
    pub(crate) expires_ms: u64,
}

impl Reference {
    fn validate(&self) -> VaultResult<()> {
        if !valid_profile_id(&self.profile_id)
            || validate_host_name(&self.host).is_err()
            || self.port == 0
            || !valid_account(&self.account)
            || !fingerprint(&self.host_fingerprint)
            || !fingerprint(&self.key_fingerprint)
            || self.host_fingerprint == self.key_fingerprint
            || !lower_hex(&self.operation, 32)
            || !lower_hex(&self.digest, 64)
            || self.generation > MAX_JSON_INTEGER
            || self.created_ms == 0
            || self.expires_ms > MAX_JSON_INTEGER
            || self.created_ms.checked_add(OFFER_TTL_MS) != Some(self.expires_ms)
        {
            return Err(VaultError::Unavailable);
        }
        Ok(())
    }

    fn id(&self) -> (&str, &str) {
        (&self.profile_id, &self.operation)
    }
}

fn valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_account(account: &str) -> bool {
    !account.is_empty()
        && account.len() <= 32
        && account != "root"
        && account.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_lowercase()
                || byte == b'_'
                || (index > 0 && (byte.is_ascii_digit() || byte == b'-'))
        })
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Store {
    version: u8,
    references: Vec<Reference>,
}

impl Store {
    fn load(session: &mut Session, dir: &Path) -> VaultResult<Inventory> {
        let Some((bytes, revision)) = session.load_receipt_history(dir, MAX_BYTES)? else {
            return Ok(Inventory::default());
        };
        let bytes = Zeroizing::new(bytes);
        Ok(Inventory {
            references: Self::decode(&bytes)?.references,
            revision: Some(revision),
            bytes: bytes.len(),
        })
    }

    fn decode(bytes: &[u8]) -> VaultResult<Self> {
        let mut store: Self = serde_json::from_slice(bytes).map_err(|_| VaultError::Unavailable)?;
        if store.version != VERSION || store.references.len() > MAX_REFERENCES {
            return Err(VaultError::Unavailable);
        }
        for reference in &store.references {
            reference.validate()?;
        }
        store
            .references
            .sort_unstable_by(|left, right| left.id().cmp(&right.id()));
        if store
            .references
            .windows(2)
            .any(|pair| pair[0].id() == pair[1].id() && pair[0] != pair[1])
        {
            return Err(VaultError::Unavailable);
        }
        store.references.dedup();
        Ok(store)
    }

    fn encode(&self) -> VaultResult<Zeroizing<Vec<u8>>> {
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| VaultError::Unavailable)?);
        if bytes.len() > MAX_BYTES {
            return Err(VaultError::Unavailable);
        }
        Ok(bytes)
    }

    fn insert(&mut self, reference: &Reference) -> VaultResult<()> {
        if let Some(existing) = self
            .references
            .iter()
            .find(|row| row.id() == reference.id())
        {
            return if existing == reference {
                Ok(())
            } else {
                Err(VaultError::Conflict)
            };
        }
        if self.references.len() == MAX_REFERENCES {
            return Err(VaultError::Unavailable);
        }
        self.references.push(reference.clone());
        Ok(())
    }
}

fn store_reference(root: &Path, reference: &Reference) -> VaultResult<String> {
    reference.validate()?;
    let dir = vault::private_child(root, FOLDER, true)?.ok_or(VaultError::Unavailable)?;
    let mut session = Session::default();
    let Inventory {
        references,
        revision,
        ..
    } = Store::load(&mut session, &dir)?;
    let mut store = Store {
        version: VERSION,
        references,
    };
    store.insert(reference)?;
    // A previous failed sync can leave an identical row visible. Every
    // successful save still requires a strict publication before dispatch.
    session.save_receipts(&dir, revision.as_deref(), &store.encode()?)
}

#[cfg_attr(test, derive(Debug))]
pub(crate) enum Publication {
    Saved(std::path::PathBuf, String),
    #[cfg(test)]
    Simulated,
}

impl Publication {
    // Bind release to the exact version returned by the original CAS. Never
    // adopt an intervening maintenance write as proof that our row survived.
    pub(crate) fn while_current<T>(self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        match self {
            Self::Saved(root, revision) => with_revision(&root, &revision, work),
            #[cfg(test)]
            Self::Simulated => work(),
        }
    }
}

pub(crate) fn save(root: &Path, reference: &Reference) -> Result<Publication> {
    store_reference(root, reference)
        .map(|revision| Publication::Saved(root.to_owned(), revision))
        .map_err(|_| CoreError::io("Не удалось сохранить ссылку на согласование."))
}

fn map_read_error(error: VaultError) -> CoreError {
    match error {
        VaultError::Conflict => stale(),
        VaultError::Unavailable => CoreError::io("Не удалось прочитать ссылки на согласование."),
    }
}

pub(crate) fn inventory(root: &Path) -> Result<Inventory> {
    let Some(dir) = vault::private_child(root, FOLDER, false).map_err(map_read_error)? else {
        return Ok(Inventory::default());
    };
    let mut inventory = Store::load(&mut Session::default(), &dir).map_err(map_read_error)?;
    inventory.references.sort_unstable_by(|left, right| {
        right
            .created_ms
            .cmp(&left.created_ms)
            .then_with(|| left.profile_id.cmp(&right.profile_id))
            .then_with(|| left.operation.cmp(&right.operation))
    });
    Ok(inventory)
}

fn locked_revision(root: &Path) -> Result<Option<(String, vault::Lock)>> {
    let Some(dir) = vault::private_child(root, FOLDER, false).map_err(map_read_error)? else {
        return Ok(None);
    };
    vault::lock_receipt_revision(&dir, MAX_BYTES).map_err(map_read_error)
}

#[cfg(test)]
pub(crate) fn current_revision(root: &Path) -> Result<Option<String>> {
    Ok(locked_revision(root)?.map(|(revision, _)| revision))
}

pub(crate) fn with_revision<T>(
    root: &Path,
    expected: &str,
    work: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let (revision, _lock) = locked_revision(root)?.ok_or_else(stale)?;
    if revision != expected {
        return Err(stale());
    }
    work()
}

fn map_remove_error(error: VaultError) -> CoreError {
    match error {
        VaultError::Conflict => stale(),
        VaultError::Unavailable => CoreError::io("Не удалось удалить ссылки на согласование."),
    }
}

pub(crate) fn remove(
    root: &Path,
    expected: &str,
    selected: &[(String, String)],
    guard: impl FnOnce(&mut dyn FnMut() -> Result<()>) -> Result<()>,
) -> Result<()> {
    if selected.is_empty() || selected.len() > MAX_REFERENCES {
        return Err(stale());
    }
    let ids: HashSet<_> = selected
        .iter()
        .map(|(profile, operation)| (profile.as_str(), operation.as_str()))
        .collect();
    if ids.len() != selected.len() {
        return Err(stale());
    }
    let dir = vault::private_child(root, FOLDER, false)
        .map_err(map_remove_error)?
        .ok_or_else(stale)?;
    let replacement =
        ReceiptReplacement::open(&dir, expected, MAX_BYTES).map_err(map_remove_error)?;
    let mut store = Store::decode(replacement.plaintext()).map_err(map_remove_error)?;
    let original_count = store.references.len();
    store.references.retain(|row| !ids.contains(&row.id()));
    if original_count - store.references.len() != ids.len() {
        return Err(stale());
    }
    let bytes = store.encode().map_err(map_remove_error)?;
    let mut publication = Some(replacement.prepare(&bytes).map_err(map_remove_error)?);
    let mut outcome = None;
    guard(&mut || {
        let publish = publication.take().ok_or_else(stale)?;
        let result = publish().map_err(map_remove_error);
        outcome = Some(result.clone());
        result
    })?;
    outcome.ok_or_else(stale)?
}

#[cfg(test)]
pub(crate) fn list(root: &Path, profile_id: &str) -> Result<Vec<Reference>> {
    if !valid_profile_id(profile_id) {
        return Err(map_read_error(VaultError::Unavailable));
    }
    let mut references = inventory(root)?.references;
    references.retain(|reference| reference.profile_id == profile_id);
    Ok(references)
}

#[cfg(test)]
pub(crate) fn fixture_key(root: &Path, key: [u8; 32]) {
    let dir = vault::private_child(root, FOLDER, true).unwrap().unwrap();
    vault::test_set_key(&dir, key).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_access_core::{keys::fingerprint_of_blob, ErrorCode};
    use std::{fs, path::PathBuf};

    fn reference(profile_id: &str, operation: usize, created_ms: u64) -> Reference {
        Reference {
            profile_id: profile_id.into(),
            host: "managed.example".into(),
            port: 2222,
            account: "operator".into(),
            host_fingerprint: fingerprint_of_blob(b"managed host"),
            key_fingerprint: fingerprint_of_blob(b"selected key"),
            registrar_key: [37; 32],
            operation: format!("{operation:032x}"),
            digest: "a1".repeat(32),
            generation: 0,
            created_ms,
            expires_ms: created_ms + OFFER_TTL_MS,
        }
    }

    fn data_file(root: &Path) -> PathBuf {
        root.join(FOLDER).join("access-audits.vault")
    }

    fn seed(root: &Path, bytes: &[u8]) {
        let dir = vault::private_child(root, FOLDER, true).unwrap().unwrap();
        Session::default().save_receipts(&dir, None, bytes).unwrap();
    }

    fn selected(reference: &Reference) -> (String, String) {
        (reference.profile_id.clone(), reference.operation.clone())
    }

    fn publish_without_session_guard(publish: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        publish()
    }

    fn save_error(error: CoreError) {
        assert_eq!(error.code, ErrorCode::Io);
        assert_eq!(
            error.message,
            "Не удалось сохранить ссылку на согласование."
        );
    }

    fn read_error(error: CoreError) {
        assert_eq!(error.code, ErrorCode::Io);
        assert_eq!(
            error.message,
            "Не удалось прочитать ссылки на согласование."
        );
    }

    #[test]
    fn fresh_sessions_keep_multiple_operations_on_each_device_by_profile() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let profile_id = "same-profile";
        assert!(list(first.path(), profile_id).unwrap().is_empty());
        assert!(!first.path().join(FOLDER).exists());

        let oldest = reference(profile_id, 1, 1);
        let tied = reference(profile_id, 2, 2);
        let newest = reference(profile_id, 3, 2);
        let other_profile = reference("other-profile", 1, 3);
        save(first.path(), &newest).unwrap();
        save(first.path(), &oldest).unwrap();
        save(first.path(), &other_profile).unwrap();
        save(first.path(), &tied).unwrap();
        assert!(list(second.path(), profile_id).unwrap().is_empty());
        assert!(!second.path().join(FOLDER).exists());

        let second_device = reference(profile_id, 1, 4);
        save(second.path(), &second_device).unwrap();
        assert_eq!(list(second.path(), profile_id).unwrap(), [second_device]);
        assert!(list(second.path(), "other-profile").unwrap().is_empty());
        assert_eq!(
            list(first.path(), profile_id).unwrap(),
            [tied, newest, oldest]
        );
        assert_eq!(
            list(first.path(), "other-profile").unwrap(),
            [other_profile]
        );
    }

    #[test]
    fn identical_rows_deduplicate_and_conflicting_rows_cannot_replace_them() {
        let root = tempfile::tempdir().unwrap();
        let row = reference("profile", 1, 123);
        save(root.path(), &row).unwrap();
        save(root.path(), &row).unwrap();
        let before = fs::read(data_file(root.path())).unwrap();
        let rows = [
            Reference {
                port: 22,
                ..row.clone()
            },
            Reference {
                digest: "c2".repeat(32),
                ..row.clone()
            },
            Reference {
                registrar_key: [44; 32],
                ..row.clone()
            },
            Reference {
                generation: 1,
                ..row.clone()
            },
        ];
        for conflict in rows {
            save_error(save(root.path(), &conflict).unwrap_err());
            assert_eq!(fs::read(data_file(root.path())).unwrap(), before);
        }
        assert_eq!(list(root.path(), &row.profile_id).unwrap(), [row]);
    }

    #[test]
    fn bounds_fail_closed_without_removing_stored_rows() {
        let root = tempfile::tempdir().unwrap();
        let row = reference("profile", 1, 123);
        let store = Store {
            version: VERSION,
            references: (0..MAX_REFERENCES)
                .map(|index| reference("other-profile", index, 123))
                .collect(),
        };
        seed(root.path(), &serde_json::to_vec(&store).unwrap());
        let before = fs::read(data_file(root.path())).unwrap();
        save_error(save(root.path(), &row).unwrap_err());
        assert_eq!(fs::read(data_file(root.path())).unwrap(), before);
        assert_eq!(
            list(root.path(), "other-profile").unwrap().len(),
            MAX_REFERENCES
        );
        save(root.path(), &store.references[0]).unwrap();
        assert_eq!(
            list(root.path(), "other-profile").unwrap().len(),
            MAX_REFERENCES
        );

        let oversized = tempfile::tempdir().unwrap();
        seed(oversized.path(), &vec![b' '; MAX_BYTES + 1]);
        let before = fs::read(data_file(oversized.path())).unwrap();
        read_error(list(oversized.path(), &row.profile_id).unwrap_err());
        read_error(current_revision(oversized.path()).unwrap_err());
        let error = remove(
            oversized.path(),
            &vault::revision(&before),
            &[selected(&row)],
            |_| panic!("Invalid data reached the publication guard"),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Io);
        save_error(save(oversized.path(), &row).unwrap_err());
        assert_eq!(fs::read(data_file(oversized.path())).unwrap(), before);
    }

    #[test]
    fn removing_an_orphan_reclaims_capacity_and_preserves_every_other_reference() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let empty = inventory(root).unwrap();
        assert!(empty.references.is_empty());
        assert!(empty.revision.is_none());
        assert_eq!(empty.bytes, 0);
        assert!(current_revision(root).unwrap().is_none());
        assert!(!root.join(FOLDER).exists());

        let orphan = reference("deleted-profile", 0, 1);
        let active = reference("active-profile", 0, MAX_REFERENCES as u64 + 1);
        let store = Store {
            version: VERSION,
            references: (1..MAX_REFERENCES - 1)
                .map(|index| reference("deleted-profile", index, index as u64 + 1))
                .chain([orphan.clone(), active.clone()])
                .collect(),
        };
        let bytes = serde_json::to_vec(&store).unwrap();
        seed(root, &bytes);
        let full = inventory(root).unwrap();
        assert_eq!(full.references.len(), MAX_REFERENCES);
        assert_eq!(full.references.first(), Some(&active));
        assert_eq!(full.references.last(), Some(&orphan));
        assert_eq!(full.bytes, bytes.len());
        assert_eq!(full.revision, current_revision(root).unwrap());

        let next = reference("active-profile", 1, MAX_REFERENCES as u64 + 2);
        save_error(save(root, &next).unwrap_err());
        remove(
            root,
            full.revision.as_deref().unwrap(),
            &[selected(&orphan)],
            publish_without_session_guard,
        )
        .unwrap();
        let reopened = inventory(root).unwrap();
        assert_eq!(reopened.references, full.references[..MAX_REFERENCES - 1]);
        assert!(reopened.bytes < full.bytes);
        assert_ne!(reopened.revision, full.revision);
        save(root, &next).unwrap();
        let reopened = inventory(root).unwrap();
        assert_eq!(reopened.references.len(), MAX_REFERENCES);
        assert_eq!(reopened.references.first(), Some(&next));
        assert_eq!(reopened.references.get(1), Some(&active));
    }

    #[test]
    fn removing_the_last_row_from_a_byte_full_vault_publishes_authenticated_empty_storage() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let row = reference("deleted-profile", 1, 123);
        let mut bytes = serde_json::to_vec(&Store {
            version: VERSION,
            references: vec![row.clone()],
        })
        .unwrap();
        bytes.resize(MAX_BYTES, b' ');
        seed(root, &bytes);
        let full = inventory(root).unwrap();
        assert_eq!(full.references, [row.clone()]);
        assert_eq!(full.bytes, MAX_BYTES);
        let before = fs::read(data_file(root)).unwrap();

        remove(
            root,
            full.revision.as_deref().unwrap(),
            &[selected(&row)],
            publish_without_session_guard,
        )
        .unwrap();
        let empty = inventory(root).unwrap();
        assert!(empty.references.is_empty());
        assert_eq!(empty.bytes, br#"{"version":1,"references":[]}"#.len());
        assert!(empty.revision.is_some());
        assert_eq!(empty.revision, current_revision(root).unwrap());
        assert_ne!(empty.revision, full.revision);
        let empty_bytes = fs::read(data_file(root)).unwrap();
        assert_ne!(empty_bytes, before);
        assert!(!empty_bytes
            .windows(b"references".len())
            .any(|part| part == b"references"));
        save(root, &row).unwrap();
        assert_eq!(inventory(root).unwrap().references, [row]);
    }

    #[test]
    fn invalid_subsets_and_stale_revisions_never_reach_the_guard() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let row = reference("first", 1, 123);
        save(root, &row).unwrap();
        let revision = current_revision(root).unwrap().unwrap();
        let original = fs::read(data_file(root)).unwrap();
        let invalid = [
            Vec::new(),
            vec![selected(&row); 2],
            vec![selected(&row), ("missing".into(), row.operation.clone())],
            vec![selected(&row); MAX_REFERENCES + 1],
        ];
        for selected in invalid {
            let error = remove(root, &revision, &selected, |_| {
                panic!("Invalid selection reached the publication guard")
            })
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::PlanStale);
            assert_eq!(fs::read(data_file(root)).unwrap(), original);
        }

        let later = reference("second", 1, 124);
        save(root, &later).unwrap();
        let before = fs::read(data_file(root)).unwrap();
        let dir = root.join(FOLDER);
        let reads = vault::test_read_count(&dir);
        let error = remove(root, &revision, &[selected(&row)], |_| {
            panic!("Stale deletion reached the publication guard")
        })
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::PlanStale);
        assert_eq!(fs::read(data_file(root)).unwrap(), before);
        assert_eq!(vault::test_read_count(&dir), reads);
        assert_eq!(inventory(root).unwrap().references, [later, row]);
    }

    #[test]
    fn guarded_publication_holds_cas_lock_and_uses_no_protector() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let row = reference("first", 1, 123);
        let retained = reference("second", 1, 124);
        let competing = reference("third", 1, 125);
        save(root, &row).unwrap();
        save(root, &retained).unwrap();
        let dir = root.join(FOLDER);
        let revision = current_revision(root).unwrap().unwrap();
        let before = fs::read(data_file(root)).unwrap();
        let count = vault::test_read_count(&dir);
        let error = remove(root, &revision, &[selected(&row)], |_| Err(stale())).unwrap_err();
        assert_eq!(error.code, ErrorCode::PlanStale);
        assert_eq!(fs::read(data_file(root)).unwrap(), before);
        assert_eq!(vault::test_read_count(&dir), count + 1);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);

        let mut guard_calls = 0;
        remove(root, &revision, &[selected(&row)], |publish| {
            guard_calls += 1;
            assert_eq!(vault::test_read_count(&dir), count + 2);
            assert_eq!(
                current_revision(root).unwrap_err().code,
                ErrorCode::PlanStale
            );
            save_error(save(root, &competing).unwrap_err());
            vault::test_lock(&dir, true);
            let result = publish();
            assert_eq!(publish().unwrap_err().code, ErrorCode::PlanStale);
            assert_eq!(vault::test_read_count(&dir), count + 2);
            vault::test_lock(&dir, false);
            result
        })
        .unwrap();
        assert_eq!(guard_calls, 1);
        assert_eq!(inventory(root).unwrap().references, [retained]);
        assert_ne!(
            current_revision(root).unwrap().as_deref(),
            Some(revision.as_str())
        );
    }

    #[test]
    fn shared_revision_guard_prevents_deletion_until_the_work_returns() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let row = reference("first", 1, 123);
        save(root, &row).unwrap();
        let revision = current_revision(root).unwrap().unwrap();
        let dir = root.join(FOLDER);
        let count = vault::test_read_count(&dir);
        with_revision(root, &revision, || {
            let error = remove(root, &revision, &[selected(&row)], |_| {
                panic!("Competing deletion reached the publication guard")
            })
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::PlanStale);
            assert_eq!(vault::test_read_count(&dir), count);
            Ok(())
        })
        .unwrap();
        remove(
            root,
            &revision,
            &[selected(&row)],
            publish_without_session_guard,
        )
        .unwrap();
        let error = with_revision(root, &revision, || -> Result<()> {
            panic!("Stale revision reached the work")
        })
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::PlanStale);
    }

    #[test]
    fn locked_protector_allows_revision_checks_but_blocks_deletion() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let row = reference("first", 1, 123);
        save(root, &row).unwrap();
        let revision = inventory(root).unwrap().revision.unwrap();
        let original = fs::read(data_file(root)).unwrap();
        let dir = root.join(FOLDER);
        let count = vault::test_read_count(&dir);
        vault::test_lock(&dir, true);
        assert_eq!(
            current_revision(root).unwrap().as_deref(),
            Some(revision.as_str())
        );
        assert_eq!(vault::test_read_count(&dir), count);
        let error = remove(root, &revision, &[selected(&row)], |_| {
            panic!("Locked storage reached the publication guard")
        })
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Io);
        assert_eq!(fs::read(data_file(root)).unwrap(), original);
        vault::test_lock(&dir, false);
        assert_eq!(inventory(root).unwrap().references, [row]);
    }

    #[test]
    fn failed_strict_deletion_sync_preserves_unselected_rows_and_requires_reload() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let row = reference("first", 1, 123);
        let retained = reference("second", 1, 124);
        save(root, &row).unwrap();
        save(root, &retained).unwrap();
        let revision = current_revision(root).unwrap().unwrap();
        let result = remove(root, &revision, &[selected(&row)], |publish| {
            vault::FAILED_DIRECTORY_SYNCS.with(|state| state.set(Some(0)));
            let result = publish();
            assert_eq!(
                vault::FAILED_DIRECTORY_SYNCS.with(|state| state.replace(None)),
                Some(1)
            );
            result
        });
        assert_eq!(result.unwrap_err().code, ErrorCode::Io);
        let after = inventory(root).unwrap();
        assert_eq!(after.references, [retained]);
        assert_ne!(after.revision.as_deref(), Some(revision.as_str()));
        let error = remove(root, &revision, &[selected(&row)], |_| {
            panic!("Stale retry reached the publication guard")
        })
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::PlanStale);
    }

    #[test]
    fn failed_atomic_replace_leaves_the_previous_vault_usable() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let row = reference("first", 1, 123);
        let retained = reference("second", 1, 124);
        save(root, &row).unwrap();
        save(root, &retained).unwrap();
        let revision = current_revision(root).unwrap().unwrap();
        let file = data_file(root);
        let original = fs::read(&file).unwrap();
        let parked = file.with_extension("before");

        let error = remove(root, &revision, &[selected(&row)], |publish| {
            // A directory at the destination forces the atomic file rename to fail.
            fs::rename(&file, &parked).unwrap();
            fs::create_dir(&file).unwrap();
            let result = publish();
            fs::remove_dir(&file).unwrap();
            fs::rename(&parked, &file).unwrap();
            result
        })
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Io);
        assert_eq!(fs::read(&file).unwrap(), original);
        assert_eq!(fs::read_dir(root.join(FOLDER)).unwrap().count(), 2);
        assert_eq!(inventory(root).unwrap().references, [retained, row]);
        assert_eq!(
            current_revision(root).unwrap().as_deref(),
            Some(revision.as_str())
        );
    }

    #[test]
    fn invalid_rows_are_rejected_on_write_without_creating_storage() {
        let root = tempfile::tempdir().unwrap();
        let row = reference("profile", 1, 123);
        let rows = [
            Reference {
                profile_id: "/fixture-private-path".into(),
                ..row.clone()
            },
            Reference {
                host: "managed.example\nother.example".into(),
                ..row.clone()
            },
            Reference {
                port: 0,
                ..row.clone()
            },
            Reference {
                account: "root".into(),
                ..row.clone()
            },
            Reference {
                key_fingerprint: row.host_fingerprint.clone(),
                ..row.clone()
            },
            Reference {
                host_fingerprint: "SHA256:fixture".into(),
                ..row.clone()
            },
            Reference {
                operation: "A1".repeat(16),
                ..row.clone()
            },
            Reference {
                digest: "9".repeat(63),
                ..row.clone()
            },
            Reference {
                generation: MAX_JSON_INTEGER + 1,
                ..row.clone()
            },
            Reference {
                created_ms: 0,
                expires_ms: OFFER_TTL_MS,
                ..row.clone()
            },
            Reference {
                expires_ms: row.created_ms,
                ..row.clone()
            },
            Reference {
                created_ms: MAX_JSON_INTEGER,
                expires_ms: MAX_JSON_INTEGER + OFFER_TTL_MS,
                ..row.clone()
            },
        ];
        for invalid in rows {
            save_error(save(root.path(), &invalid).unwrap_err());
            assert!(!root.path().join(FOLDER).exists());
        }
    }

    #[test]
    fn invalid_authenticated_schema_blocks_reads_and_writes() {
        let row = reference("profile", 1, 123);
        let encoded = serde_json::to_value(&row).unwrap();
        assert_eq!(encoded.as_object().unwrap().len(), 12);
        let invalid = [
            serde_json::json!({"version": VERSION + 1, "references": [encoded]}),
            serde_json::json!({"version": VERSION, "references": vec![&encoded; MAX_REFERENCES + 1]}),
            serde_json::json!({
                "version": VERSION, "references": [
                    row, Reference { port: 44, ..row.clone() },
                ]
            }),
            serde_json::json!({
                "version": VERSION, "references": [
                    row, Reference { host: "/fixture-private-path".into(), ..reference("other", 2, 12) }
                ]
            }),
            {
                let mut unexpected = encoded;
                unexpected["private_path"] = "/fixture-private-path".into();
                serde_json::json!({"version": VERSION, "references": [unexpected]})
            },
        ];
        for malformed in invalid {
            let root = tempfile::tempdir().unwrap();
            seed(root.path(), &serde_json::to_vec(&malformed).unwrap());
            let before = fs::read(data_file(root.path())).unwrap();
            read_error(list(root.path(), &row.profile_id).unwrap_err());
            save_error(save(root.path(), &row).unwrap_err());
            assert_eq!(fs::read(data_file(root.path())).unwrap(), before);
        }
    }

    #[test]
    fn relocated_or_corrupted_vault_cannot_be_read_or_replaced() {
        let original = tempfile::tempdir().unwrap();
        let displaced = tempfile::tempdir().unwrap();
        let row = reference("profile", 1, 123);
        fixture_key(original.path(), [17; 32]);
        fixture_key(displaced.path(), [17; 32]);
        save(original.path(), &row).unwrap();
        let original_file = data_file(original.path());
        let original_ciphertext = fs::read(&original_file).unwrap();
        assert!(!original_ciphertext
            .windows(row.host.len())
            .any(|part| part == row.host.as_bytes()));

        for name in ["access-audits.vault", "access-audits.lock"] {
            fs::copy(
                original.path().join(FOLDER).join(name),
                displaced.path().join(FOLDER).join(name),
            )
            .unwrap();
        }
        read_error(list(displaced.path(), &row.profile_id).unwrap_err());
        save_error(save(displaced.path(), &row).unwrap_err());
        assert_eq!(
            fs::read(data_file(displaced.path())).unwrap(),
            original_ciphertext
        );

        let mut corrupted = original_ciphertext;
        *corrupted.last_mut().unwrap() ^= 1;
        fs::write(&original_file, &corrupted).unwrap();
        read_error(list(original.path(), &row.profile_id).unwrap_err());
        save_error(save(original.path(), &row).unwrap_err());
        assert_eq!(fs::read(&original_file).unwrap(), corrupted);
    }

    #[test]
    fn strict_sync_error_blocks_return_even_for_duplicate_visible_rows() {
        let root = tempfile::tempdir().unwrap();
        let row = reference("profile", 1, 123);
        vault::FAILED_DIRECTORY_SYNCS.with(|state| state.set(Some(0)));
        let initial = save(root.path(), &row);
        let duplicate = save(root.path(), &row);
        let sync_attempts = vault::FAILED_DIRECTORY_SYNCS.with(|state| state.replace(None));
        assert_eq!(sync_attempts, Some(2));
        save_error(initial.unwrap_err());
        save_error(duplicate.unwrap_err());
        assert_eq!(list(root.path(), &row.profile_id).unwrap(), [row.clone()]);
        save(root.path(), &row).unwrap();
        assert_eq!(list(root.path(), &row.profile_id).unwrap(), [row]);
    }

    #[test]
    fn missing_or_locked_reference_storage_does_not_open_other_protected_keys() {
        let root = tempfile::tempdir().unwrap();
        let row = reference("profile", 1, 123);
        let audit_dir = root.path();
        let receipts_dir = vault::private_child(audit_dir, "access-receipts", true)
            .unwrap()
            .unwrap();
        Session::default().save(audit_dir, None, b"audit").unwrap();
        Session::default()
            .save_receipts(&receipts_dir, None, b"receipt")
            .unwrap();
        assert!(list(root.path(), &row.profile_id).unwrap().is_empty());

        let dir = vault::private_child(root.path(), FOLDER, true)
            .unwrap()
            .unwrap();
        assert!(list(root.path(), &row.profile_id).unwrap().is_empty());
        assert_eq!(vault::test_read_count(&dir), 0);
        vault::test_lock(&dir, true);
        save_error(save(root.path(), &row).unwrap_err());
        assert!(!data_file(root.path()).exists());
        vault::test_lock(&dir, false);
        save(root.path(), &row).unwrap();
        vault::test_lock(&dir, true);
        let before = fs::read(data_file(root.path())).unwrap();
        read_error(list(root.path(), &row.profile_id).unwrap_err());
        save_error(save(root.path(), &row).unwrap_err());
        assert_eq!(fs::read(data_file(root.path())).unwrap(), before);
        assert_eq!(vault::test_read_count(audit_dir), 1);
        assert_eq!(vault::test_read_count(&receipts_dir), 1);
    }
}
