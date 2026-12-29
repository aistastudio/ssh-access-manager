//! Hosted CI acceptance test for the production Keychain and DPAPI protectors.

#[cfg(all(not(test), any(target_os = "macos", windows)))]
mod key_fingerprint;
#[cfg(all(not(test), any(target_os = "macos", windows)))]
use key_fingerprint::fingerprint;
#[cfg(all(not(test), any(target_os = "macos", windows)))]
mod managed_refs;
#[cfg(all(not(test), any(target_os = "macos", windows)))]
#[allow(dead_code)]
#[path = "../plans.rs"]
mod plans;

#[cfg(all(not(test), any(target_os = "macos", windows)))]
#[allow(dead_code)]
mod vault;

#[cfg(all(not(test), any(target_os = "macos", windows)))]
mod receipt_sample;
#[cfg(all(not(test), any(target_os = "macos", windows)))]
mod receipts;

fn main() {
    #[cfg(all(not(test), any(target_os = "macos", windows)))]
    acceptance::run();
    #[cfg(not(all(not(test), any(target_os = "macos", windows))))]
    panic!("native-vault requires a hosted macOS or Windows job and cargo run --example");
}

#[cfg(all(not(test), any(target_os = "macos", windows)))]
mod acceptance {
    use super::managed_refs::{self, Reference};
    use super::vault::{Session, Transcript, VaultError};
    use super::{
        receipt_sample::receipt,
        receipts::{ReceiptOutcome, ReceiptStore},
    };
    use ssh_access_core::access_plan::recovery::{ObservedContent, RecoveryObservation};
    use std::{
        env, fs,
        io::{self, Read, Write},
        path::{Path, PathBuf},
        process::{Command, Stdio},
    };

    const INITIAL: &[u8] = b"native-vault synthetic initial snapshot";
    const UPDATED: &[u8] = b"native-vault synthetic updated snapshot";
    const STALE_UPDATE: &[u8] = b"native-vault rejected stale update";
    const DIR_PREFIX: &str = "native-vault-";
    const DATA_FILE: &str = "access-audits.vault";
    const TRANSCRIPT_DIR: &str = "SSH сеансы";
    const TRANSCRIPT_ID: &str = "fixture-session";
    const TRANSCRIPT_TEXT: &str = "native-vault synthetic SSH session transcript";

    pub(super) fn run() {
        for (variable, expected) in [
            ("GITHUB_ACTIONS", "true"),
            ("RUNNER_ENVIRONMENT", "github-hosted"),
            ("SSH_ACCESS_NATIVE_VAULT", "1"),
        ] {
            assert_eq!(
                env::var(variable).as_deref(),
                Ok(expected),
                "{variable} must opt in"
            );
        }
        let runner_temp = required_path("RUNNER_TEMP");
        let protector = Protector::checked(&runner_temp);

        let mut args = env::args_os().skip(1);
        if let Some(mode) = args.next() {
            let root = PathBuf::from(args.next().expect("missing fixture directory"))
                .canonicalize()
                .expect("resolve fixture directory");
            assert_eq!(root.parent(), Some(runner_temp.as_path()));
            assert!(root
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(DIR_PREFIX)));
            let revision = args.next().expect("missing fixture revision");
            let revision = revision.to_str().expect("fixture revision must be UTF-8");
            assert!(args.next().is_none(), "unexpected fixture argument");
            match mode.to_str() {
                Some("stale-client") => stale_client(&root, revision),
                Some("remove-reference") => {
                    let inventory = managed_refs::inventory(&root).unwrap();
                    assert_eq!(inventory.revision.as_deref(), Some(revision));
                    assert_eq!(inventory.references.len(), 2);
                    let selected = [(String::from("first"), "a".repeat(32))];
                    managed_refs::remove(&root, revision, &selected, |commit| commit()).unwrap();
                }
                Some("read-updated") => {
                    assert_snapshot(&mut Session::default(), &root, UPDATED, revision);
                    assert_transcript(&root.join(TRANSCRIPT_DIR));
                    let expected = receipt("native-access-plan", 7);
                    let mut store = ReceiptStore::default();
                    let before = &expected.draft().before;
                    let history = store
                        .summaries(
                            &root,
                            &before.endpoint,
                            Some(&before.observed_host_fingerprint),
                            expected.started_at_ms(),
                        )
                        .expect("read local history after restart");
                    assert_eq!(history.len(), 1);
                    assert!(history[0].pin_matches);
                    assert_eq!(history[0].outcome, ReceiptOutcome::Unassessed);
                    let (selected, _) = store
                        .find_history(&root, &history[0].receipt_id, expected.started_at_ms())
                        .expect("look up the protected receipt after restart")
                        .expect("the full history ID selects a receipt");
                    assert_eq!(selected, expected);
                    assert_eq!(
                        store.references(&root).unwrap(),
                        [expected.reference().clone()]
                    );
                    assert_eq!(
                        store.load(&root, expected.reference()).unwrap(),
                        Some(expected.clone())
                    );
                    assert_eq!(store.insert(&root, &expected), Err(VaultError::Conflict));
                }
                _ => panic!("unknown native vault fixture mode"),
            }
            return;
        }

        let temp = tempfile::Builder::new()
            .prefix(DIR_PREFIX)
            .tempdir_in(runner_temp)
            .expect("create isolated fixture directory");
        let root = temp.path();
        let container = root.join(DATA_FILE);
        let mut session = Session::default();
        assert_eq!(session.load(root), Ok(None));
        let initial_revision = session
            .save(root, None, INITIAL)
            .expect("save initial fixture");
        assert_encrypted(&container, INITIAL);

        // The second process reads this revision independently before the first saves.
        let mut stale = child("stale-client", root, &initial_revision)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start stale writer");
        let mut ready = [0];
        stale
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .expect("wait for second reader");
        assert_eq!(ready, [1]);
        let updated_revision = session
            .save(root, Some(&initial_revision), UPDATED)
            .expect("save newer revision");
        assert_ne!(updated_revision, initial_revision);
        stale
            .stdin
            .take()
            .unwrap()
            .write_all(&[1])
            .expect("release stale writer");
        assert!(stale.wait().expect("wait for stale result").success());

        let encrypted = assert_encrypted(&container, UPDATED);
        assert_snapshot(&mut session, root, UPDATED, &updated_revision);

        // Warm the Keychain session after the item creation timestamp has passed.
        #[cfg(target_os = "macos")]
        {
            std::thread::sleep(std::time::Duration::from_secs(1));
            session.reset();
            assert_snapshot(&mut session, root, UPDATED, &updated_revision);
        }
        let restore = protector.make_unavailable(root);
        let unavailable_read = session.load(root);
        let unavailable_save = session.save(root, Some(&updated_revision), STALE_UPDATE);
        let unavailable_clear = session.clear(root, Some(&updated_revision));
        restore();

        assert_eq!(unavailable_read, Err(VaultError::Unavailable));
        assert_eq!(unavailable_save, Err(VaultError::Unavailable));
        assert_eq!(unavailable_clear, Err(VaultError::Unavailable));
        assert_eq!(
            fs::read(&container).expect("read preserved ciphertext"),
            encrypted
        );

        assert_snapshot(&mut session, root, UPDATED, &updated_revision);
        check_managed_references(root, &protector);
        let transcript_dir = root.join(TRANSCRIPT_DIR);
        prepare_transcript(&transcript_dir);

        let operation = receipt("native-access-plan", 7);
        ReceiptStore::default()
            .insert(root, &operation)
            .expect("save encrypted receipt");
        let receipts_dir = root.join("access-receipts");
        let receipt_path = receipts_dir.join(DATA_FILE);
        let sealed = assert_encrypted(&receipt_path, operation.reference().id.as_bytes());
        let restore_receipts = protector.make_unavailable(&receipts_dir);
        let locked = ReceiptStore::default().references(root);
        let history = ReceiptStore::default().summaries(
            root,
            &operation.draft().before.endpoint,
            None,
            operation.started_at_ms(),
        );
        restore_receipts();
        assert_eq!(locked, Err(VaultError::Unavailable));
        assert_eq!(history, Err(VaultError::Unavailable));
        assert_eq!(fs::read(&receipt_path).unwrap(), sealed);

        assert!(child("read-updated", root, &updated_revision)
            .status()
            .expect("start recovery reader")
            .success());
        assert_eq!(fs::read(&receipt_path).unwrap(), sealed);
        // Check the production protector through a protected update, a stale
        // cleanup request and deletion of the last eligible checkpoint.
        let mut store = ReceiptStore::default();
        let reference = operation.reference();
        let (checkpoint, rev) = store.load_versioned(root, reference).unwrap().unwrap();
        let now = 20_000;
        let due = now + 365 * 86_400_000;
        store
            .record_assessment(
                root,
                &checkpoint,
                &rev,
                RecoveryObservation {
                    reference,
                    status: "committed",
                    content: ObservedContent::Present([7; 32]),
                    fresh_from_ms: now - 1,
                    now_ms: now,
                    login: None,
                    candidate: None,
                },
            )
            .unwrap();
        assert!(store
            .plan_cleanup(root, due - 1)
            .unwrap()
            .candidates()
            .is_empty());
        let stale_plan = store.plan_cleanup(root, due).unwrap();
        assert_eq!(stale_plan.candidates(), std::slice::from_ref(reference));
        ReceiptStore::default()
            .set_investigation_hold(root, reference, true)
            .unwrap();
        assert_eq!(
            store.apply_cleanup(root, &stale_plan, due),
            Err(VaultError::Conflict)
        );
        assert!(store
            .plan_cleanup(root, due)
            .unwrap()
            .candidates()
            .is_empty());
        store
            .set_investigation_hold(root, reference, false)
            .unwrap();
        let plan = store.plan_cleanup(root, due).unwrap();
        assert_eq!(
            store.apply_cleanup(root, &plan, due).unwrap(),
            [reference.clone()]
        );
        assert!(ReceiptStore::default().references(root).unwrap().is_empty());
        assert_encrypted(&receipt_path, reference.id.as_bytes());
        session
            .clear(root, Some(&updated_revision))
            .expect("clear recovered fixture");
        assert_eq!(Session::default().load(root), Ok(None));
        assert!(!container
            .try_exists()
            .expect("check that ciphertext was removed"));

        assert_transcript(&transcript_dir);
        let mut transcripts = Session::default();
        assert_eq!(
            transcripts.transcript(&transcript_dir, TRANSCRIPT_ID, Transcript::Delete),
            Ok(None)
        );
        assert!(!transcript_dir
            .join(format!("{TRANSCRIPT_ID}.vault"))
            .try_exists()
            .expect("check that transcript ciphertext was removed"));
        assert_eq!(
            transcripts.transcript(&transcript_dir, TRANSCRIPT_ID, Transcript::Read),
            Err(VaultError::Unavailable)
        );
        println!("Native vault acceptance passed");
    }

    fn prepare_transcript(dir: &Path) {
        const OTHER_ID: &str = "different-session";
        let mut session = Session::default();
        session
            .transcript(dir, TRANSCRIPT_ID, Transcript::Save(TRANSCRIPT_TEXT, true))
            .expect("save synthetic session transcript");
        let ciphertext = dir.join(format!("{TRANSCRIPT_ID}.vault"));
        assert_encrypted(&ciphertext, TRANSCRIPT_TEXT.as_bytes());

        let reidentified = dir.join(format!("{OTHER_ID}.vault"));
        fs::copy(ciphertext, &reidentified).expect("copy ciphertext to a different transcript ID");
        assert_eq!(
            session.transcript(dir, OTHER_ID, Transcript::Read),
            Err(VaultError::Unavailable)
        );
        fs::remove_file(reidentified).expect("remove the copied transcript ciphertext");
    }

    fn assert_transcript(dir: &Path) {
        let actual = Session::default()
            .transcript(dir, TRANSCRIPT_ID, Transcript::Read)
            .expect("read synthetic session transcript");
        assert_eq!(actual.as_deref(), Some(TRANSCRIPT_TEXT));
    }

    fn stale_client(root: &Path, revision: &str) {
        let mut session = Session::default();
        assert_snapshot(&mut session, root, INITIAL, revision);
        let mut stdout = io::stdout();
        stdout
            .write_all(&[1])
            .expect("notify parent of observed revision");
        stdout.flush().expect("flush fixture notification");
        let mut ready = [0];
        io::stdin()
            .read_exact(&mut ready)
            .expect("wait for the newer revision");
        assert_eq!(ready, [1]);
        assert_eq!(
            session.save(root, Some(revision), STALE_UPDATE),
            Err(VaultError::Conflict)
        );
    }

    fn check_managed_references(root: &Path, protector: &Protector) {
        use ssh_access_core::keys::fingerprint_of_blob;
        let first = Reference {
            profile_id: "first".into(),
            host: "fixture.example".into(),
            port: 2222,
            account: "tester".into(),
            host_fingerprint: fingerprint_of_blob(b"native host"),
            key_fingerprint: fingerprint_of_blob(b"native client"),
            registrar_key: [19; 32],
            operation: "a".repeat(32),
            digest: "b".repeat(64),
            generation: 1,
            created_ms: 10,
            expires_ms: 600_010,
        };
        // Same operation ID in another profile must survive a targeted removal.
        let second = Reference {
            profile_id: "second".into(),
            ..first.clone()
        };
        managed_refs::save(root, &first).unwrap();
        let publication = managed_refs::save(root, &second).unwrap();
        let before = managed_refs::inventory(root).unwrap();
        assert!(before.bytes > 0);
        let revision = before.revision.unwrap();
        let folder = root.join("managed-refs");
        let data = folder.join(DATA_FILE);
        let sealed = assert_encrypted(&data, first.host.as_bytes());
        let target = [(second.profile_id.clone(), second.operation.clone())];
        let unlock = protector.make_unavailable(&folder);
        let denied = managed_refs::remove(root, &revision, &target, |commit| commit());
        unlock();
        assert!(denied.is_err());
        assert_eq!(fs::read(data).unwrap(), sealed);
        assert!(child("remove-reference", root, &revision)
            .status()
            .unwrap()
            .success());
        assert!(
            matches!(publication.while_current(|| Ok(())), Err(e) if e.code == ssh_access_core::ErrorCode::PlanStale)
        );
        let stale = managed_refs::remove(root, &revision, &target, |commit| commit());
        assert!(matches!(stale, Err(error) if error.code == ssh_access_core::ErrorCode::PlanStale));
        let remaining = managed_refs::inventory(root).unwrap();
        assert!(remaining.references == [second]);
        managed_refs::remove(root, &remaining.revision.unwrap(), &target, |commit| {
            commit()
        })
        .unwrap();
        let empty = managed_refs::inventory(root).unwrap();
        assert!(empty.references.is_empty());
        // Seed the bounded fixture in one write instead of opening the OS
        // protector once for each row on the hosted runner.
        let rows: Vec<_> = (0..managed_refs::MAX_REFERENCES)
            .map(|index| Reference {
                operation: format!("{index:032x}"),
                ..first.clone()
            })
            .collect();
        let full =
            serde_json::to_vec(&serde_json::json!({"version": 1, "references": rows})).unwrap();
        let revision = Session::default()
            .save_receipts(&folder, empty.revision.as_deref(), &full)
            .unwrap();
        assert!(managed_refs::save(root, &first).is_err());
        let selected = [(first.profile_id.clone(), rows[0].operation.clone())];
        managed_refs::remove(root, &revision, &selected, |commit| commit()).unwrap();
        managed_refs::save(root, &first).unwrap();
        let restored = managed_refs::inventory(root).unwrap().references;
        assert_eq!(restored.len(), managed_refs::MAX_REFERENCES);
        assert!(restored.contains(&first) && !restored.contains(&rows[0]));
    }

    fn assert_snapshot(session: &mut Session, root: &Path, expected: &[u8], revision: &str) {
        let (actual, actual_revision) = session
            .load(root)
            .expect("open fixture vault")
            .expect("fixture exists");
        assert_eq!(actual, expected);
        assert_eq!(actual_revision, revision);
    }

    fn assert_encrypted(path: &Path, plaintext: &[u8]) -> Vec<u8> {
        let bytes = fs::read(path).expect("read fixture ciphertext");
        assert!(bytes.len() > plaintext.len());
        assert!(!bytes
            .windows(plaintext.len())
            .any(|window| window == plaintext));
        bytes
    }

    fn child(mode: &str, root: &Path, revision: &str) -> Command {
        let mut command = Command::new(env::current_exe().expect("locate fixture executable"));
        command.arg(mode).arg(root).arg(revision);
        command
    }

    fn required_path(variable: &str) -> PathBuf {
        PathBuf::from(env::var_os(variable).expect("missing fixture path"))
            .canonicalize()
            .expect("resolve fixture path")
    }

    #[cfg(target_os = "macos")]
    struct Protector(PathBuf);

    #[cfg(target_os = "macos")]
    impl Protector {
        fn checked(runner_temp: &Path) -> Self {
            use security_framework_sys::keychain::SecKeychainSetUserInteractionAllowed;

            assert_eq!(unsafe { SecKeychainSetUserInteractionAllowed(0) }, 0);
            let path = required_path("SSH_ACCESS_TEST_KEYCHAIN");
            assert!(path.starts_with(runner_temp) && path != runner_temp);
            assert!(path.is_file());
            for operation in ["default-keychain", "list-keychains"] {
                let result = Command::new("/usr/bin/security")
                    .args([operation, "-d", "user"])
                    .output()
                    .expect("inspect the fixture Keychain configuration");
                assert!(result.status.success());
                let output =
                    std::str::from_utf8(&result.stdout).expect("read Keychain configuration");
                let listed = output
                    .trim()
                    .strip_prefix('"')
                    .and_then(|value| value.strip_suffix('"'))
                    .expect("expected exactly one fixture Keychain");
                assert!(!listed.contains(['"', '\n', '\r']));
                assert_eq!(
                    Path::new(listed)
                        .canonicalize()
                        .expect("resolve Keychain configuration"),
                    path
                );
            }
            Self(path)
        }

        fn make_unavailable(&self, _: &Path) -> impl FnOnce() + '_ {
            let password =
                env::var_os("SSH_ACCESS_TEST_PASSWORD").expect("missing fixture Keychain password");
            assert!(Command::new("/usr/bin/security")
                .arg("lock-keychain")
                .arg(&self.0)
                .stderr(Stdio::null())
                .status()
                .expect("lock the fixture Keychain")
                .success());
            move || {
                assert!(Command::new("/usr/bin/security")
                    .args(["unlock-keychain", "-p"])
                    .arg(password)
                    .arg(&self.0)
                    .stderr(Stdio::null())
                    .status()
                    .expect("unlock the fixture Keychain")
                    .success());
            }
        }
    }

    #[cfg(windows)]
    struct Protector;

    #[cfg(windows)]
    impl Protector {
        fn checked(_: &Path) -> Self {
            Self
        }

        fn make_unavailable(&self, root: &Path) -> impl FnOnce() {
            const INVALID_WRAPPER: &[u8] = b"invalid synthetic DPAPI wrapper";
            let path = root.join("access-audits.dpapi");
            let wrapped = fs::read(&path).expect("read the fixture DPAPI wrapper");
            assert!(!wrapped.is_empty());
            fs::write(&path, INVALID_WRAPPER).expect("damage the fixture DPAPI wrapper");
            move || {
                let after = fs::read(&path);
                fs::write(path, wrapped).expect("restore the fixture DPAPI wrapper");
                assert_eq!(
                    after.expect("read preserved DPAPI wrapper"),
                    INVALID_WRAPPER
                );
            }
        }
    }
}
