//! Disposable SSH server and temporary T05 data directory. No application IPC.
mod interruption;

use super::{
    receipt_check::{
        integration_check, integration_login, integration_marker, selection::local_choices,
        CheckError,
    },
    receipts::ReceiptStore,
};
use crate::{
    app_lock::{
        managed_plan::{fixture_gate, fixture_unlock, session_revision},
        AppLock,
    },
    history::{assert_logged, Kind, Status},
    preview_probe,
};
use ssh_access_core::{
    access_plan::{
        AccessPlan, AccessPlanDraft, AccessSnapshot, ChangeKind, FileVersion, PlanTime,
        SuccessCheck,
    },
    keygen::now_ms,
    profiles::ServerProfile,
};
use std::{ffi::OsStr, fs, path::Path, process::Command, time::Instant};

const FILE: &str = ".ssh/authorized_keys";

// Every cut starts the same SSH command. Only the client chooses whether
// to disconnect before sending consent or after the replacement.
fn cut_ssh(profile: &ServerProfile, inspect: &OsStr, cut: &str, operation: &str) {
    use std::{
        io::{Read, Write},
        process::Stdio,
        sync::mpsc,
        time::Duration,
    };

    assert!(
        matches!(cut, "before" | "after" | "conflict" | "lost" | "version")
            || interruption::PUBLICATION_CUTS.contains(&cut)
    );
    assert!(
        operation.len() == 64
            && operation
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert_eq!(profile.host, "127.0.0.1");
    assert_eq!(profile.user, "tester");
    assert_eq!(
        profile.port.to_string(),
        std::env::var("FIXTURE_PORT").unwrap()
    );
    assert_eq!(
        profile.host_key_fingerprint.as_deref(),
        Some(std::env::var("FIXTURE_PIN").unwrap().as_str())
    );
    let identity = Path::new(profile.identity_path.as_ref().unwrap());
    let (args, fingerprint) =
        crate::connect::ssh_args_with_identity(profile, Some(identity)).unwrap();
    let fingerprint = fingerprint.unwrap();
    let witness = |action: &str| {
        assert!(Command::new(inspect)
            .args([action, fingerprint.as_str()])
            .status()
            .unwrap()
            .success());
    };
    witness("mark_login");
    let mut child = Command::new("/usr/bin/ssh")
        .env_clear()
        .args(["-T", "-o", "BatchMode=yes", "-o", "AddKeysToAgent=no"])
        .args(args)
        .arg("exec /usr/bin/python3 -I -B /run/receipt-interruption/apply.py")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // Keep both pipes open until the process is killed. Closing stdin
    // ourselves would manufacture EOF without any connection loss.
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let (sender, receiver) = mpsc::sync_channel(1);
    let (ready, killed, status) = std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut first = [0; 6];
            let mut second = [0; 4];
            let ready = writeln!(stdin, "{operation}").is_ok()
                && stdout.read_exact(&mut first).is_ok()
                && &first == b"READY\n"
                && (cut == "before"
                    || (stdin.write_all(b"1").is_ok()
                        && stdout.read_exact(&mut second).is_ok()
                        && &second == b"CUT\n"));
            let _ = sender.send(ready);
        });
        let ready = receiver.recv_timeout(Duration::from_secs(20));
        let killed = child.kill();
        (ready, killed, child.wait().unwrap())
    });
    assert_eq!(ready, Ok(true), "SSH operation did not reach its barrier");
    killed.unwrap();
    assert!(!status.success());
    #[cfg(unix)]
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(libc::SIGKILL)
    );
    witness("assert_cut");
}

fn seed(
    root: &Path,
    id: &str,
    before: &AccessSnapshot,
    desired: FileVersion,
    login: &str,
    candidate: &str,
) {
    let now = PlanTime {
        unix_ms: now_ms(),
        monotonic: Instant::now(),
    };
    let mut plan = AccessPlan::prepare(
        AccessPlanDraft {
            id: id.into(),
            initiator: before.account.clone(),
            kind: ChangeKind::Addition,
            before: before.clone(),
            desired_files: [(FILE.into(), desired)].into(),
            success_checks: [SuccessCheck::IndependentSshLogin].into(),
        },
        now,
    )
    .unwrap();
    let reference = plan.reference().clone();
    plan.confirm(&reference, &before.endpoint.host, [7; 16], now)
        .unwrap();
    plan.begin(&reference, [7; 16], before, now).unwrap();
    let receipt = plan.recovery_receipt(login, candidate).unwrap();
    ReceiptStore::default().insert(root, &receipt).unwrap();
}

// The ignored loopback test already holds ENV_LOCK and IsolatedEnv. Keep the
// agent lifetime strictly inside that scope. Only disposable test keys enter it.
#[cfg(target_os = "macos")]
struct FixtureAgent {
    child: std::process::Child,
    directory: tempfile::TempDir,
}

#[cfg(target_os = "macos")]
impl FixtureAgent {
    fn start() -> Self {
        use std::{os::unix::fs::PermissionsExt, process::Stdio};
        assert!(std::env::var_os("SSH_AUTH_SOCK").is_none());
        let directory = tempfile::tempdir_in("/tmp").unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let socket = directory.path().canonicalize().unwrap().join("a");
        let child = Command::new("/usr/bin/ssh-agent")
            .env_clear()
            .env("SSH_ASKPASS", "/usr/bin/false")
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DISPLAY", "fixture")
            .args(["-D", "-a"])
            .arg(&socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut agent = Self { child, directory };
        for _ in 0..100 {
            assert!(
                agent.child.try_wait().unwrap().is_none(),
                "test agent exited"
            );
            if socket.exists() {
                std::env::set_var("SSH_AUTH_SOCK", &socket);
                return agent;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!("test agent socket did not appear");
    }

    fn add(&self, key: &Path) {
        let socket = self.directory.path().canonicalize().unwrap().join("a");
        assert_eq!(
            std::env::var_os("SSH_AUTH_SOCK").unwrap(),
            socket.as_os_str()
        );
        // Load the unencrypted original only into the isolated agent. The
        // app is given a separate encrypted copy of the same identity.
        assert!(Command::new("/usr/bin/ssh-add")
            .env_clear()
            .env("SSH_AUTH_SOCK", &socket)
            .env("APPLE_SSH_ADD_BEHAVIOR", "openssh")
            .env("SSH_ASKPASS_REQUIRE", "never")
            .arg(key)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
            .status
            .success());
    }
}

#[cfg(target_os = "macos")]
impl Drop for FixtureAgent {
    fn drop(&mut self) {
        std::env::remove_var("SSH_AUTH_SOCK");
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(target_os = "macos")]
fn protected_copy(source: &Path) -> std::path::PathBuf {
    let path = source.with_extension("encrypted");
    fs::copy(source, &path).unwrap();
    assert!(Command::new("/usr/bin/ssh-keygen")
        .env_clear()
        .args(["-p", "-P", "", "-N", "fixture-only", "-f"])
        .arg(&path)
        .output()
        .unwrap()
        .status
        .success());
    path
}

pub(crate) fn check(profile: &ServerProfile, candidate: &Path, inspect: &OsStr) {
    let witness = |action: &str| {
        let output = Command::new(inspect).arg(action).output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 65);
        output.stdout
    };
    let root = crate::commands::app_paths().data_dir;
    let original = witness("inspect");
    let profile_path = Path::new(profile.identity_path.as_ref().unwrap());
    let login = crate::keygen::inspect_identity(profile_path)
        .unwrap()
        .fingerprint;
    let other = crate::keygen::inspect_identity(candidate).unwrap();
    let line = other
        .public_line
        .unwrap()
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let probe =
        preview_probe::read(profile, &login, &line, &super::ScanControl::default()).unwrap();
    assert!(!probe.present);
    let mut snapshot = probe.snapshot;
    let list = || {
        ReceiptStore::default()
            .summaries(
                &root,
                &snapshot.endpoint,
                profile.host_key_fingerprint.as_deref(),
                now_ms(),
            )
            .unwrap()
    };
    use ring::rand::{SecureRandom, SystemRandom};
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    SystemRandom::new().fill(&mut key[..]).unwrap();
    super::receipts::test_set_protector(&root, *key).unwrap();
    let gate = fixture_gate(&root).unwrap();
    seed(
        &root,
        "uninstalled",
        &snapshot,
        probe.proposed,
        &login,
        &other.fingerprint,
    );
    let uninstalled = list().pop().unwrap().receipt_id;

    // Model an earlier addition of the key that is already on this server.
    // Only the synthetic local receipt changes, never the server's keys.
    let actual = snapshot
        .files
        .insert(FILE.into(), FileVersion::Absent)
        .unwrap();
    seed(
        &root,
        "present",
        &snapshot,
        actual,
        &other.fingerprint,
        &login,
    );
    let installed = list()
        .into_iter()
        .find(|row| row.receipt_id != uninstalled)
        .unwrap()
        .receipt_id;
    let vault = root.join("access-receipts/access-audits.vault");
    let sealed = fs::read(&vault).unwrap();
    drop(gate);
    let gate = AppLock::new(root.clone());
    fixture_unlock(&gate).unwrap();
    let check = |id: &str| integration_check(&root, &gate, profile, id);
    let connections = witness("connections");
    let choices = local_choices(
        &root,
        &gate,
        session_revision(&gate).unwrap(),
        profile,
        &uninstalled,
    )
    .unwrap();
    assert_eq!(choices.len(), 2);
    let rows = serde_json::to_value(choices).unwrap();
    // Use the canonical paths offered to the user. On macOS the temporary
    // home can sit under /var, an alias of /private/var.
    let path_for = |role: &str| {
        let row = rows
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["login"] == role)
            .unwrap();
        Path::new(row["path"].as_str().unwrap())
    };
    let profile_path = path_for("profile");
    let candidate = path_for("candidate");
    for (fingerprint, role) in [(&login, "profile"), (&other.fingerprint, "candidate")] {
        assert!(rows.as_array().unwrap().iter().any(|row| {
            row["fingerprint"] == fingerprint.as_str()
                && row["login"] == role
                && row["encrypted"] == false
        }));
    }
    assert!(check(&"0".repeat(64)).is_err());
    // Simulate a session change after logging but before spawning SSH.
    let stale = super::ScanControl::for_receipt(&gate, u64::MAX);
    assert!(preview_probe::read_receipt(profile, &login, &other.fingerprint, &stale).is_err());
    assert!(stale.stopped());
    assert_logged(Kind::ReceiptCheck, Status::Stopped, 1);
    assert_logged(Kind::ReceiptCheck, Status::Failed, 0);
    assert_eq!(connections, witness("connections"));
    let first = check(&uninstalled).unwrap();
    assert_eq!(first["file"], "original");
    assert_eq!(first["listed"], false);
    assert_eq!(first["login"], "profile");
    assert_eq!(first["context_changed"], false);
    let second = check(&installed).unwrap();
    assert_eq!(second["file"], "desired");
    assert_eq!(second["listed"], true);
    assert_eq!(second["login"], "candidate");
    assert_eq!(original, witness("inspect"));

    // Even when the current file equals the plan, an unprovisioned source
    // is not a missing record, and neither is proof of a completed change.
    let marker = || integration_marker(&root, &gate, profile, &installed).unwrap();
    let (receipt, _) = ReceiptStore::default()
        .find_history(&root, &installed, now_ms())
        .unwrap()
        .unwrap();
    let reference = receipt.reference();
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let operation =
        hex(ring::digest::digest(&ring::digest::SHA256, reference.id.as_bytes()).as_ref());
    let mut record = serde_json::json!({
        "version":1, "operation":operation, "plan_digest":hex(&reference.digest),
        "account":profile.user, "host":profile.host, "port":profile.port,
        "host_fingerprint":profile.host_key_fingerprint, "started_at_ms":receipt.started_at_ms(),
        "updated_at_ms":receipt.started_at_ms(), "phase":"pending"
    });
    let stale = super::ScanControl::for_receipt(&gate, u64::MAX);
    let no_connection = witness("connections");
    assert!(super::receipt_marker::read(profile, &login, &receipt, &stale).is_err());
    assert_eq!(no_connection, witness("connections"));
    assert_logged(Kind::ReceiptMarker, Status::Stopped, 1);
    let run_witness = |action: &str| {
        assert!(Command::new(inspect)
            .arg(action)
            .status()
            .unwrap()
            .success());
    };
    run_witness("mark_login");
    let absent = witness("marker_inspect");
    assert_eq!(marker()["status"], "unavailable");
    assert_eq!(absent, witness("marker_inspect"));
    let empty = witness("marker_empty");
    assert_eq!(marker()["status"], "missing");
    assert_eq!(empty, witness("marker_inspect"));
    let observe = |record: &serde_json::Value| {
        let seeded = Command::new(inspect)
            .arg("marker_seed")
            .arg(record.to_string())
            .arg(&operation)
            .output()
            .unwrap();
        assert!(seeded.status.success());
        let reply = marker();
        assert_eq!(seeded.stdout, witness("marker_inspect"));
        assert_eq!(sealed, fs::read(&vault).unwrap());
        assert_eq!(original, witness("inspect"));
        reply
    };
    let matched = observe(&record);
    assert_eq!(matched["status"], "matched");
    assert_eq!(matched["phase"], "pending");
    record["started_at_ms"] = (receipt.started_at_ms() - 1).into();
    assert_eq!(observe(&record)["status"], "stale");
    record["started_at_ms"] = receipt.started_at_ms().into();
    record["operation"] = "0".repeat(64).into();
    assert_eq!(observe(&record)["status"], "conflict");
    run_witness("assert_marker_reads");
    assert_logged(Kind::ReceiptMarker, Status::Done, 4);
    assert_logged(Kind::ReceiptMarker, Status::Failed, 1);
    eprintln!(
        "Receipt marker: unavailable, missing, pending, stale and foreign, no writes or retries"
    );

    let edited = witness("edit");
    let third = check(&installed).unwrap();
    assert_eq!(third["file"], "different");
    assert_eq!(third["listed"], true);
    assert_eq!(edited, witness("inspect"));
    assert_logged(Kind::ReceiptCheck, Status::Done, 3);
    let forced = witness("force");
    // The operator's key is present but is restricted to a forced command.
    // Authentication alone must never run it, even when .pub is missing.
    let auth_log = |action: &str, fingerprint: &str| {
        assert!(Command::new(inspect)
            .args([action, fingerprint])
            .status()
            .unwrap()
            .success());
    };
    let verify = |id: &str, path: &Path, fingerprint: &str| {
        integration_login(&root, &gate, profile, id, path, fingerprint, false)
    };
    let connections = witness("connections");
    assert!(verify(&installed, candidate, &login).is_err());
    assert_eq!(connections, witness("connections"));
    for (id, role) in [(&installed, "candidate"), (&uninstalled, "profile")] {
        auth_log("mark_login", "");
        let started = now_ms();
        let result = verify(id, profile_path, &login).unwrap();
        let checked = result["checked_at_ms"].as_u64().unwrap();
        assert!((started..=now_ms()).contains(&checked));
        assert_eq!(result["login"], role);
        auth_log("accepted", &login);
        assert_eq!(witness("inspect"), forced);
    }
    assert_logged(Kind::ReceiptLogin, Status::Done, 2);
    #[cfg(target_os = "macos")]
    {
        let key = protected_copy(profile_path);
        let encrypted = fs::read(&key).unwrap();
        let via_agent =
            |path: &Path| integration_login(&root, &gate, profile, &installed, path, &login, true);
        let before = witness("connections");
        assert_eq!(via_agent(&key), Err(CheckError::AgentUnavailable));
        let agent = FixtureAgent::start();
        agent.add(candidate);
        // An unrelated unlocked key must not be used, even as a probe.
        assert_eq!(via_agent(&key), Err(CheckError::AgentKeyMissing));
        agent.add(profile_path);
        assert_eq!(verify(&installed, &key, &login), Err(CheckError::KeyLocked));
        assert!(via_agent(profile_path).is_err());
        let choices = local_choices(
            &root,
            &gate,
            session_revision(&gate).unwrap(),
            profile,
            &installed,
        )
        .unwrap();
        assert!(serde_json::to_value(choices)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["path"] == key.to_str().unwrap()
                && row["encrypted"] == true
                && row["login"] == "candidate"));
        assert_eq!(witness("connections"), before);
        auth_log("mark_login", "");
        let result = via_agent(&key).unwrap();
        assert_eq!(result["login"], "candidate");
        auth_log("accepted", &login);
        assert_eq!(fs::read(&key).unwrap(), encrypted);
        assert_eq!(witness("inspect"), forced);
        assert_logged(Kind::ReceiptAgentLogin, Status::Done, 1);
        assert_logged(Kind::ReceiptAgentLogin, Status::Failed, 3);
        eprintln!("Receipt agent: unavailable, unrelated, explicit modes and one signed login without a channel");
    }
    assert!(check(&installed).is_err());
    witness("assert_empty");
    assert_logged(Kind::ReceiptCheck, Status::Failed, 1);
    // A real rejection with a different, uninstalled fixture identity. The
    // working profile key must not hide this outcome by being tried next.
    auth_log("mark_login", "");
    let before = witness("inspect");
    assert_eq!(
        verify(&uninstalled, candidate, &other.fingerprint),
        Err(CheckError::AuthRejected)
    );
    auth_log("rejected", &other.fingerprint);
    assert_logged(
        Kind::ReceiptLogin,
        Status::Failed,
        if cfg!(target_os = "macos") { 2 } else { 1 },
    );
    assert_eq!(witness("inspect"), before);
    assert_eq!(sealed, fs::read(&vault).unwrap());
    eprintln!(
        "Receipt login: sshd confirmed both roles, rejection, no fallback, command or vault write"
    );
    eprintln!("Receipt check: restart, original/desired/edited content, failed read, immutable vault and mandatory history");

    // T05 still needs the old uninstalled identity for its rejection test.
    // The interruption fixture generates separate disposable identities.
    drop(gate);
    interruption::check(profile, candidate, inspect, &key);
    // Each restart adds two reads and one signed attempt. Cancellation and
    // reuse of the consumed ID happen before any network request is made.
    assert_logged(Kind::ReceiptMarker, Status::Done, 17);
    assert_logged(Kind::ReceiptCheck, Status::Done, 16);
    assert_logged(Kind::ReceiptLogin, Status::Done, 14);
    assert_logged(
        Kind::ReceiptLogin,
        Status::Failed,
        if cfg!(target_os = "macos") { 3 } else { 2 },
    );
}

pub(crate) fn check_preview_backup(profile: &ServerProfile, candidate: &Path, inspect: &OsStr) {
    use crate::access_preview::{self, backup, Previews};
    use ssh_access_core::{profiles, ErrorCode};

    let paths = crate::commands::app_paths();
    let root = &paths.data_dir;
    let saved = profiles::load(root).unwrap();
    let backup_key = candidate.with_file_name("interrupted-addition");
    let (fingerprint, encrypted) = super::inspect_backup_key(&backup_key).unwrap();
    assert!(!encrypted);
    // The restart fixture proved that the disposable server already accepts
    // this identity. Give it its own saved profile on the same pinned host.
    let backup_profile = ServerProfile {
        id: "fixture-preview-backup".into(),
        alias: "fixture-preview-backup".into(),
        name: "Fixture backup".into(),
        identity_path: Some(backup_key.to_str().unwrap().into()),
        config_source: None,
        ..profile.clone()
    };
    let rejected_profile = ServerProfile {
        id: "fixture-rejected-backup".into(),
        alias: "fixture-rejected-backup".into(),
        name: "Fixture rejected backup".into(),
        identity_path: Some(candidate.to_str().unwrap().into()),
        ..backup_profile.clone()
    };
    let mut with_backup = saved.clone();
    with_backup.push(backup_profile.clone());
    with_backup.push(rejected_profile.clone());
    #[cfg(target_os = "macos")]
    let (encrypted_profile, encrypted_key) = {
        let key = protected_copy(&backup_key);
        fs::copy(
            ssh_access_core::keys::public_path(&backup_key),
            ssh_access_core::keys::public_path(&key),
        )
        .unwrap();
        let profile = ServerProfile {
            id: "fixture-encrypted-backup".into(),
            alias: "fixture-encrypted-backup".into(),
            name: "Fixture encrypted backup".into(),
            identity_path: Some(key.to_str().unwrap().into()),
            ..backup_profile.clone()
        };
        with_backup.push(profile.clone());
        (profile, key)
    };
    profiles::save(root, &with_backup).unwrap();

    let witness = |action: &str| {
        let output = Command::new(inspect).arg(action).output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 65);
        output.stdout
    };
    let auth_log = |action: &str, fingerprint: &str| {
        assert!(Command::new(inspect)
            .args([action, fingerprint])
            .status()
            .unwrap()
            .success());
    };
    let local_state = || {
        [
            profiles::profiles_path(root),
            paths.managed_config.clone(),
            crate::connect::pin_path(profile),
            root.join("access-receipts/access-audits.vault"),
        ]
        .map(|path| fs::read(path).unwrap())
    };
    let local = local_state();
    let remote = witness("inspect");
    let store = Previews::default();
    let preview =
        access_preview::prepare(&store, &profile.alias, candidate.to_str().unwrap()).unwrap();
    let id = preview.plan_id.unwrap();
    let digest = preview.digest.unwrap();
    let connections = witness("connections");
    let choices = backup::list_for_test(&store, &id, &digest).unwrap();
    let encrypted_count = usize::from(cfg!(target_os = "macos"));
    assert_eq!(choices.len(), 1 + encrypted_count);
    assert!(choices.iter().any(|choice| choice.profile == backup_profile
        && choice.fingerprint == fingerprint
        && !choice.encrypted));
    #[cfg(target_os = "macos")]
    assert!(choices
        .iter()
        .any(|choice| choice.profile == encrypted_profile
            && choice.fingerprint == fingerprint
            && choice.encrypted));
    assert_eq!(witness("connections"), connections);

    // The local pair can change between opening the list and pressing Verify.
    // A mismatched public sibling must also disqualify an earlier selection.
    let sibling = ssh_access_core::keys::public_path(&backup_key);
    let original = fs::read(&sibling).unwrap();
    fs::copy(ssh_access_core::keys::public_path(candidate), &sibling).unwrap();
    let choices = backup::list_for_test(&store, &id, &digest).unwrap();
    assert_eq!(choices.len(), encrypted_count);
    assert!(choices.iter().all(|choice| choice.encrypted));
    let mismatch = backup::verify_for_test(
        &store,
        &id,
        &digest,
        &backup_profile,
        &fingerprint,
        "00000000000000000000000000000000",
    )
    .unwrap_err();
    assert_eq!(mismatch.code, ErrorCode::InvalidInput);
    assert_eq!(witness("connections"), connections);
    fs::write(sibling, original).unwrap();

    // A real attempt is forbidden when its mandatory history entry cannot
    // be created. Restore the log before verifying the same still-open plan.
    let history = root.join("connection-log");
    let aside = root.join("connection-log-fixture");
    fs::rename(&history, &aside).unwrap();
    fs::write(&history, "").unwrap();
    let denied = backup::verify_for_test(
        &store,
        &id,
        &digest,
        &backup_profile,
        &fingerprint,
        "11111111111111111111111111111111",
    );
    #[cfg(target_os = "macos")]
    let denied_agent = backup::verify_with_method_for_test(
        &store,
        &id,
        &digest,
        &encrypted_profile,
        &fingerprint,
        "44444444444444444444444444444444",
        true,
    );
    fs::remove_file(history).unwrap();
    fs::rename(aside, root.join("connection-log")).unwrap();
    assert_eq!(denied.unwrap_err().code, ErrorCode::Io);
    #[cfg(target_os = "macos")]
    assert_eq!(denied_agent.unwrap_err().code, ErrorCode::Io);
    assert_eq!(witness("connections"), connections);

    auth_log("mark_login", "");
    let request_id = "22222222222222222222222222222222";
    let started = now_ms();
    let check = backup::verify_for_test(
        &store,
        &id,
        &digest,
        &backup_profile,
        &fingerprint,
        request_id,
    )
    .unwrap();
    assert_eq!(check.fingerprint, fingerprint);
    assert!(!check.use_agent);
    assert!((started..=now_ms()).contains(&check.checked_at_ms));
    auth_log("accepted", &fingerprint);
    let connections = witness("connections");
    // Capture the data supplied to the system dialog, then decline. Opening
    // the dialog must neither run the recheck nor repeat the signed login.
    let direct =
        access_preview::decline_with_backup(&store, &id, &digest, &profile.host, request_id)
            .unwrap()
            .unwrap();
    assert_eq!(direct.alias, backup_profile.alias);
    assert_eq!(direct.user, backup_profile.user);
    assert_eq!(direct.fingerprint, fingerprint);
    assert_eq!(direct.checked_at_ms, check.checked_at_ms);
    assert!(!direct.use_agent);
    assert!(backup::list_for_test(&store, &id, &digest).is_err());
    assert_eq!(witness("connections"), connections);

    // Reusing the request ID must fail even against a fresh plan for this host.
    let preview =
        access_preview::prepare(&store, &profile.alias, candidate.to_str().unwrap()).unwrap();
    let id = preview.plan_id.unwrap();
    let digest = preview.digest.unwrap();
    let connections = witness("connections");
    let rejected = backup::verify_for_test(
        &store,
        &id,
        &digest,
        &backup_profile,
        &fingerprint,
        request_id,
    )
    .unwrap_err();
    assert_eq!(rejected.code, ErrorCode::InvalidInput);
    assert_eq!(witness("connections"), connections);
    assert_eq!(
        backup::list_for_test(&store, &id, &digest).unwrap().len(),
        1 + encrypted_count
    );

    #[cfg(target_os = "macos")]
    {
        let verify = |profile: &ServerProfile, request_id, use_agent| {
            backup::verify_with_method_for_test(
                &store,
                &id,
                &digest,
                profile,
                &fingerprint,
                request_id,
                use_agent,
            )
        };
        let encrypted = fs::read(&encrypted_key).unwrap();
        let public = ssh_access_core::keys::public_path(&encrypted_key);
        let public_bytes = fs::read(&public).unwrap();
        assert!(std::env::var_os("SSH_AUTH_SOCK").is_none());
        assert_eq!(
            verify(&encrypted_profile, "55555555555555555555555555555555", true)
                .unwrap_err()
                .code,
            ErrorCode::AgentUnavailable
        );
        let agent = FixtureAgent::start();
        // The normal login is known to work on this host. It must not be used
        // for the selected backup even when it is loaded first in the agent.
        agent.add(Path::new(profile.identity_path.as_ref().unwrap()));
        assert_eq!(
            verify(&encrypted_profile, "66666666666666666666666666666666", true)
                .unwrap_err()
                .code,
            ErrorCode::AgentKeyMissing
        );
        agent.add(&backup_key);
        assert_eq!(
            verify(
                &encrypted_profile,
                "77777777777777777777777777777777",
                false
            )
            .unwrap_err()
            .code,
            ErrorCode::KeyLocked
        );
        assert_eq!(
            verify(&backup_profile, "88888888888888888888888888888888", true)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(witness("connections"), connections);

        auth_log("mark_login", "");
        let request_id = "99999999999999999999999999999999";
        let started = now_ms();
        let verified = verify(&encrypted_profile, request_id, true).unwrap();
        assert_eq!(verified.fingerprint, fingerprint);
        assert!(verified.use_agent);
        assert!((started..=now_ms()).contains(&verified.checked_at_ms));
        auth_log("accepted", &fingerprint);
        let after = witness("connections");
        // The confirmation uses only the signed observation. It must still be
        // available with this disposable agent stopped.
        drop(agent);
        assert!(std::env::var_os("SSH_AUTH_SOCK").is_none());
        let signed =
            access_preview::decline_with_backup(&store, &id, &digest, &profile.host, request_id)
                .unwrap()
                .unwrap();
        assert_eq!(signed.alias, encrypted_profile.alias);
        assert_eq!(signed.user, encrypted_profile.user);
        assert_eq!(signed.fingerprint, fingerprint);
        assert_eq!(signed.checked_at_ms, verified.checked_at_ms);
        assert!(signed.use_agent);
        assert!(backup::list_for_test(&store, &id, &digest).is_err());
        for use_agent in [true, false] {
            assert_eq!(
                verify(&encrypted_profile, request_id, use_agent)
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidInput
            );
        }
        assert_eq!(witness("connections"), after);
        assert_logged(Kind::PreviewBackupAgent, Status::Done, 1);
        assert_logged(Kind::PreviewBackupAgent, Status::Failed, 2);
        assert_eq!(fs::read(encrypted_key).unwrap(), encrypted);
        assert_eq!(fs::read(public).unwrap(), public_bytes);
    }

    // On a separate preview the original proposed key becomes eligible as
    // a local backup. sshd must reject it without trying the working login.
    let another = candidate.with_file_name("backup-preview-proposed");
    assert!(Command::new("/usr/bin/ssh-keygen")
        .env_clear()
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&another)
        .status()
        .unwrap()
        .success());
    let preview =
        access_preview::prepare(&store, &profile.alias, another.to_str().unwrap()).unwrap();
    let id = preview.plan_id.unwrap();
    let digest = preview.digest.unwrap();
    let rejected_key = super::inspect_backup_key(candidate).unwrap().0;
    auth_log("mark_login", "");
    let error = backup::verify_for_test(
        &store,
        &id,
        &digest,
        &rejected_profile,
        &rejected_key,
        "33333333333333333333333333333333",
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::AuthRejected);
    auth_log("rejected", &rejected_key);
    let after = witness("connections");
    assert!(access_preview::decline_with_backup(
        &store,
        &id,
        &digest,
        &profile.host,
        "33333333333333333333333333333333",
    )
    .unwrap()
    .is_none());
    assert_eq!(witness("connections"), after);
    assert_logged(Kind::PreviewBackup, Status::Done, 1);
    assert_logged(Kind::PreviewBackup, Status::Failed, 1);
    assert_eq!(witness("inspect"), remote);
    assert_eq!(local_state(), local);
    profiles::save(root, &saved).unwrap();
    println!("PASS backup verified");
    #[cfg(target_os = "macos")]
    println!("PASS backup agent verified");
    println!("PASS native backup evidence");
}
