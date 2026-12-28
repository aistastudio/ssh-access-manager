//! Disposable fixture for receipt recovery across SSH and controller interruptions.
use super::{seed, AppLock, ReceiptStore, FILE};
use crate::{
    app_lock::managed_plan::{fixture_unlock, session_revision},
    audit::{
        receipt_check::{
            integration_cancel, integration_check, integration_login_once, integration_marker,
            CheckError, ReceiptChecks,
        },
        receipt_fixture::try_receive,
        receipts::{test_set_protector, ReceiptSummary},
        ScanControl,
    },
    commands::app_paths,
    preview_probe,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use ssh_access_core::{
    access_plan::{FileVersion, PlanReference},
    keygen::now_ms,
    profiles::{self, ServerProfile},
};
use std::{
    ffi::OsStr,
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

const PREFIX: &[u8] = b"INTERRUPTION ";
const RECONCILE_PREFIX: &[u8] = b"RECONCILE ";
const VAULT: &str = "access-receipts/access-audits.vault";
const CANCELLED_REQUEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const LOGIN_REQUEST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub(super) const PUBLICATION_CUTS: [&str; 4] = ["published", "substituted", "modified", "unlogged"];

#[derive(Deserialize, Serialize)]
struct RestartRequest {
    profile_id: String,
    receipt_id: String,
    candidate: PathBuf,
    protector: [u8; 32],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ControllerRequest {
    operation: String,
    plan_digest: String,
}

impl From<&PlanReference> for ControllerRequest {
    fn from(reference: &PlanReference) -> Self {
        let operation = ring::digest::digest(&ring::digest::SHA256, reference.id.as_bytes());
        Self {
            operation: hex(operation.as_ref()),
            plan_digest: hex(&reference.digest),
        }
    }
}

fn send(input: &mut impl Write, message: impl Serialize) {
    let bytes = Zeroizing::new(serde_json::to_vec(&message).unwrap());
    assert!(bytes.len() < 4096);
    input.write_all(&bytes).unwrap();
    input.write_all(b"\n").unwrap();
    input.flush().unwrap();
}

fn receive_frame<T: DeserializeOwned>(output: &mut impl BufRead, prefix: &[u8]) -> T {
    for _ in 0..8 {
        let mut line = Zeroizing::new(Vec::new());
        let count = output
            .by_ref()
            .take(4096)
            .read_until(b'\n', &mut line)
            .unwrap();
        assert!(count > 0 && line.ends_with(b"\n"), "restart child lost");
        if let Some(value) = line.strip_prefix(prefix) {
            return serde_json::from_slice(value).unwrap();
        }
    }
    panic!("missing restart observation");
}

fn receive(output: &mut impl BufRead) -> Value {
    receive_frame(output, PREFIX)
}

fn report(value: Value) {
    println!("\nINTERRUPTION {value}");
    std::io::stdout().flush().unwrap();
}

fn wait_for(action: &str) {
    assert_eq!(try_receive::<String>().as_deref(), Some(action));
}

#[test]
#[ignore = "scripts/test-install-loopback.sh drives the isolated restart"]
fn restart_client() {
    let mut request: RestartRequest = try_receive().expect("missing restart request");
    let paths = app_paths();
    let home = paths.home.canonicalize().unwrap();
    let root = paths.data_dir.canonicalize().unwrap();
    assert_eq!(
        home.parent(),
        Some(std::env::temp_dir().canonicalize().unwrap().as_path())
    );
    assert_eq!(root, home.join("data"));
    let candidate = request.candidate.canonicalize().unwrap();
    assert_eq!(candidate.parent(), Some(home.join(".ssh").as_path()));
    assert!(std::env::var_os("SSH_AUTH_SOCK").is_none());
    let profile = profiles::load(&root)
        .unwrap()
        .into_iter()
        .find(|profile| profile.id == request.profile_id)
        .unwrap();
    assert_eq!(profile.host, "127.0.0.1");
    assert_eq!(profile.user, "tester");
    let protector = Zeroizing::new(std::mem::take(&mut request.protector));
    let mut store = ReceiptStore::default();
    assert!(store
        .find_history(&root, &request.receipt_id, now_ms())
        .is_err());
    test_set_protector(&root, *protector).unwrap();
    let checks = ReceiptChecks::default();
    let gate = AppLock::with_checks(root.clone(), Default::default(), checks.clone());
    assert!(session_revision(&gate).is_err());
    fixture_unlock(&gate).unwrap();
    let (receipt, _) = store
        .find_history(&root, &request.receipt_id, now_ms())
        .unwrap()
        .unwrap();
    let mut row = store
        .summaries(
            &root,
            &receipt.draft().before.endpoint,
            profile.host_key_fingerprint.as_deref(),
            now_ms(),
        )
        .unwrap()
        .into_iter()
        .find(|row| row.receipt_id == request.receipt_id)
        .unwrap();

    let login = |id| {
        integration_login_once(
            &gate,
            &profile,
            &request.receipt_id,
            &checks,
            id,
            (&candidate, receipt.candidate()),
        )
    };
    integration_cancel(&checks, CANCELLED_REQUEST).unwrap();
    let cancelled = login(CANCELLED_REQUEST).unwrap_err();
    assert_eq!(cancelled, CheckError::Cancelled);
    report(serde_json::to_value(cancelled).unwrap());

    wait_for("read");
    let marker = integration_marker(&root, &gate, &profile, &request.receipt_id).unwrap();
    let file = integration_check(&root, &gate, &profile, &request.receipt_id).unwrap();
    row.receipt_id = "0".repeat(64);
    report(json!({"receipt": row, "marker": marker, "file": file}));

    wait_for("login");
    let result = match login(LOGIN_REQUEST) {
        Ok(login) => login,
        Err(error) => {
            assert_eq!(error, CheckError::AuthRejected);
            serde_json::to_value(error).unwrap()
        }
    };
    let authenticated = result["login"] == "candidate";
    report(result);

    wait_for("replay");
    let replay = login(LOGIN_REQUEST).unwrap_err();
    assert_eq!(replay, CheckError::PlanStale);
    report(serde_json::to_value(replay).unwrap());

    if let Some(action) = try_receive::<String>() {
        assert_eq!(action, "reconcile");
        assert!(authenticated);
        // The controller request goes to the Rust parent on a separate frame.
        // The summary checker receives only the redacted observations above.
        let mut pipe = std::io::stdout().lock();
        pipe.write_all(b"\n").unwrap();
        pipe.write_all(RECONCILE_PREFIX).unwrap();
        send(&mut pipe, ControllerRequest::from(receipt.reference()));
    }
}

fn witness(inspect: &OsStr, action: &str) -> Vec<u8> {
    let output = Command::new(inspect).arg(action).output().unwrap();
    assert!(output.status.success(), "{action} witness failed");
    assert_eq!(output.stdout.len(), 65);
    assert_eq!(output.stdout[64], b'\n');
    assert!(output.stdout[..64].iter().all(u8::is_ascii_hexdigit));
    output.stdout
}

fn run_inspect(inspect: &OsStr, args: &[&str]) {
    expect_inspect_status(inspect, args, 0);
}

fn expect_inspect_status(inspect: &OsStr, args: &[&str], expected: i32) {
    let status = Command::new(inspect).args(args).status().unwrap();
    assert_eq!(status.code(), Some(expected), "{} fixture action", args[0]);
}

#[derive(PartialEq, Eq)]
struct Snapshot {
    file: Vec<u8>,
    marker: Vec<u8>,
    ledger: Vec<u8>,
    vault: Vec<u8>,
}

impl Snapshot {
    fn read(root: &Path, inspect: &OsStr) -> Self {
        Self {
            file: witness(inspect, "inspect"),
            marker: witness(inspect, "marker_inspect"),
            ledger: witness(inspect, "q_snapshot"),
            vault: fs::read(root.join(VAULT)).unwrap(),
        }
    }

    fn assert_current(&self, root: &Path, inspect: &OsStr, action: &str) {
        assert!(
            *self == Self::read(root, inspect),
            "{action} changed fixture state"
        );
    }

    fn assert_only_ledger_changed(&self, before: &Self) {
        assert!(self.file == before.file && self.marker == before.marker);
        assert!(self.vault == before.vault && self.ledger != before.ledger);
    }
}

fn observe(
    inspect: &OsStr,
    request: &RestartRequest,
    login: &str,
    fingerprint: &str,
    scenario: &str,
    reconcile: bool,
) -> Option<ControllerRequest> {
    let paths = app_paths();
    let module = module_path!().split_once("::").unwrap().1;
    let mut restart = Command::new(std::env::current_exe().unwrap());
    restart
        .args([
            &format!("{module}::restart_client"),
            "--ignored",
            "--exact",
            "--nocapture",
        ])
        .env_clear()
        .env("HOME", &paths.home)
        .env("USERPROFILE", &paths.home)
        .env("SSH_ACCESS_DATA_DIR", &paths.data_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    for name in ["PATH", "TMPDIR", "TMP", "TEMP", "SystemRoot"] {
        if let Some(value) = std::env::var_os(name) {
            restart.env(name, value);
        }
    }
    let mut child = restart.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let connections = witness(inspect, "connections");
    send(&mut input, request);
    assert_eq!(receive(&mut output), json!({"code": "Cancelled"}));
    assert_eq!(witness(inspect, "connections"), connections);

    run_inspect(inspect, &["mark_login"]);
    send(&mut input, "read");
    let mut evidence = receive(&mut output);
    run_inspect(inspect, &["assert_recovery_reads", login]);
    run_inspect(inspect, &["mark_login"]);
    send(&mut input, "login");
    evidence["login"] = receive(&mut output);
    let outcome = if scenario == "before" {
        "rejected"
    } else {
        "accepted"
    };
    run_inspect(inspect, &[outcome, fingerprint]);

    let connections = witness(inspect, "connections");
    send(&mut input, "replay");
    assert_eq!(receive(&mut output), json!({"code": "PlanStale"}));
    let controller_request = reconcile.then(|| {
        send(&mut input, "reconcile");
        receive_frame(&mut output, RECONCILE_PREFIX)
    });
    drop(input);
    assert!(child.wait().unwrap().success(), "restart child failed");

    evidence["scenario"] = scenario.into();
    verify_summary(&evidence, scenario);
    // Replay, receipt handoff and summary assessment must all stay local.
    assert_eq!(witness(inspect, "connections"), connections);
    controller_request
}

fn verify_summary(evidence: &Value, scenario: &str) {
    let node = PathBuf::from(std::env::var_os("FIXTURE_NODE").unwrap());
    let script = PathBuf::from(std::env::var_os("FIXTURE_SUMMARY").unwrap());
    assert!(node.is_absolute() && script.is_absolute());
    let mut child = Command::new(node)
        .arg(script)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    send(&mut child.stdin.take().unwrap(), evidence);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "summary check failed");
    let expected = match scenario {
        "before" | "pending" | "conflict" | "lost" | "version" => "incomplete",
        "after" | "published" | "confirmed" | "copied" | "unlogged" => "consistent",
        "edited" | "substituted" | "modified" => "conflict",
        _ => unreachable!(),
    };
    let expected = format!("PASS {scenario} {expected}\n");
    assert_eq!(output.stdout, expected.as_bytes());
    print!("{expected}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn content(version: FileVersion) -> String {
    let FileVersion::Present { content, .. } = version else {
        panic!("fixture key file missing");
    };
    hex(&content)
}

fn check_publication(
    root: &Path,
    inspect: &OsStr,
    cut: &str,
    prepared: &ControllerRequest,
    replaced: &Snapshot,
    observe: impl Fn(&str, &Snapshot, bool) -> Option<ControllerRequest>,
) {
    let controller = |args: &[&str], expected| {
        let connections = witness(inspect, "connections");
        expect_inspect_status(inspect, args, expected);
        assert_eq!(connections, witness(inspect, "connections"));
    };
    let timestamp = now_ms().to_string();
    let crash = [
        "s_crash",
        cut,
        &prepared.operation,
        &prepared.plan_digest,
        &timestamp,
    ];
    controller(&crash, 137);
    let pending = Snapshot::read(root, inspect);
    assert!(pending.file == replaced.file && pending.vault == replaced.vault);
    assert!(pending.marker != replaced.marker && pending.ledger != replaced.ledger);
    controller(&["s_pending", cut], 0);
    pending.assert_current(root, inspect, "published marker probe");

    let reconcile = |operation: &str, digest: &str, expected| {
        controller(&["s_reconcile", cut, operation, digest], expected);
    };
    let refuse = |state: &Snapshot, operation: &str, digest: &str, expected| {
        reconcile(operation, digest, expected);
        state.assert_current(root, inspect, "refused reconciliation");
    };
    let reopen = |scenario: &str, state: &Snapshot| observe(scenario, state, true).unwrap();
    match cut {
        "published" => {
            let request = reopen("published", &pending);
            let wrong = "0".repeat(64);
            assert!(wrong != request.operation && wrong != request.plan_digest);
            refuse(&pending, &wrong, &request.plan_digest, 20);
            refuse(&pending, &request.operation, &wrong, 20);

            reconcile(&request.operation, &request.plan_digest, 0);
            let finished = Snapshot::read(root, inspect);
            finished.assert_only_ledger_changed(&pending);
            controller(&["s_finished", cut], 0);
            finished.assert_current(root, inspect, "finished marker probe");
            refuse(&finished, &request.operation, &request.plan_digest, 21);
            assert!(observe("confirmed", &finished, false).is_none());
        }
        "substituted" => {
            let replace_marker = |action, previous: &Snapshot| {
                controller(&[action, cut], 0);
                let state = Snapshot::read(root, inspect);
                assert!(state.file == previous.file && state.vault == previous.vault);
                assert!(state.marker != previous.marker && state.ledger != previous.ledger);
                state
            };
            let copied = replace_marker("s_copy", &pending);
            let request = reopen("copied", &copied);
            refuse(&copied, &request.operation, &request.plan_digest, 24);
            let substituted = replace_marker("s_foreign", &copied);
            let request = reopen("substituted", &substituted);
            refuse(&substituted, &request.operation, &request.plan_digest, 24);
        }
        "modified" => {
            controller(&["s_edit", cut], 0);
            let modified = Snapshot::read(root, inspect);
            assert!(modified.file != pending.file && modified.ledger != pending.ledger);
            assert!(modified.marker == pending.marker && modified.vault == pending.vault);
            let request = reopen("modified", &modified);
            refuse(&modified, &request.operation, &request.plan_digest, 23);
        }
        "unlogged" => {
            controller(&["s_lose", cut], 0);
            let unlogged = Snapshot::read(root, inspect);
            unlogged.assert_only_ledger_changed(&pending);
            let request = reopen("unlogged", &unlogged);
            refuse(&unlogged, &request.operation, &request.plan_digest, 22);
            controller(&crash, 1);
            unlogged.assert_current(root, inspect, "repeated publication crash");
        }
        _ => unreachable!(),
    }
}

pub(super) fn check(profile: &ServerProfile, uninstalled: &Path, inspect: &OsStr, key: &[u8; 32]) {
    assert_eq!(profile.host, "127.0.0.1");
    assert_eq!(profile.user, "tester");
    assert_eq!(
        std::env::var("FIXTURE_PORT").unwrap(),
        profile.port.to_string()
    );
    let root = app_paths().data_dir;
    let gate = AppLock::new(root.clone());
    fixture_unlock(&gate).unwrap();
    let private = profile.identity_path.as_deref().unwrap();
    let login = crate::keygen::inspect_identity(Path::new(private))
        .unwrap()
        .fingerprint;

    for cut in ["before", "after", "conflict", "lost", "version"]
        .into_iter()
        .chain(PUBLICATION_CUTS)
    {
        let name = match cut {
            "before" | "after" => "addition",
            _ => cut,
        };
        let candidate = uninstalled.with_file_name(format!("interrupted-{name}"));
        if cut != "after" {
            assert!(Command::new("/usr/bin/ssh-keygen")
                .env_clear()
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&candidate)
                .status()
                .unwrap()
                .success());
        }
        let other = crate::keygen::inspect_identity(&candidate).unwrap();
        let line = other
            .public_line
            .unwrap()
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        let original = witness(inspect, "inspect");
        let probe = preview_probe::read(profile, &login, &line, &ScanControl::default()).unwrap();
        assert!(!probe.present);
        let summaries = || -> Vec<ReceiptSummary> {
            ReceiptStore::default()
                .summaries(
                    &root,
                    &probe.snapshot.endpoint,
                    profile.host_key_fingerprint.as_deref(),
                    now_ms(),
                )
                .unwrap()
        };
        let prior = summaries();
        let id = format!("fixture-interruption-{cut}");
        seed(
            &root,
            &id,
            &probe.snapshot,
            probe.proposed,
            &login,
            &other.fingerprint,
        );
        let added: Vec<_> = summaries()
            .into_iter()
            .filter(|row| {
                prior
                    .iter()
                    .all(|previous| previous.receipt_id != row.receipt_id)
            })
            .collect();
        assert_eq!(added.len(), 1);
        let receipt_id = added.into_iter().next().unwrap().receipt_id;
        let (receipt, _) = ReceiptStore::default()
            .find_history(&root, &receipt_id, now_ms())
            .unwrap()
            .unwrap();
        let reference = receipt.reference();
        assert_eq!(reference.id, id);
        let controller_request = ControllerRequest::from(reference);
        let operation = &controller_request.operation;
        let plan_digest = &controller_request.plan_digest;
        let marker = json!({
            "version": 1,
            "operation": operation,
            "plan_digest": plan_digest,
            "account": profile.user,
            "host": profile.host,
            "port": profile.port,
            "host_fingerprint": profile.host_key_fingerprint,
            "started_at_ms": receipt.started_at_ms(),
            "updated_at_ms": receipt.started_at_ms(),
            "phase": "pending"
        });
        let vault = fs::read(root.join(VAULT)).unwrap();
        run_inspect(
            inspect,
            &[
                "q_prepare",
                cut,
                &marker.to_string(),
                &content(receipt.draft().before.files[FILE]),
                &content(receipt.draft().desired_files[FILE]),
                &line,
            ],
        );
        let request = RestartRequest {
            profile_id: profile.id.clone(),
            candidate,
            receipt_id,
            protector: *key,
        };
        let restart = |scenario: &str, state: &Snapshot, reconcile| {
            let request = observe(
                inspect,
                &request,
                &login,
                &other.fingerprint,
                scenario,
                reconcile,
            );
            state.assert_current(&root, inspect, scenario);
            request
        };
        let observe_unchanged = |scenario: &str, state: &Snapshot| {
            assert!(restart(scenario, state, false).is_none());
        };

        let prepared_marker = witness(inspect, "marker_inspect");
        super::cut_ssh(profile, inspect, cut, operation);
        if cut == "before" {
            let finish = ["q_finish", cut, &now_ms().to_string()];
            run_inspect(inspect, &finish);
            let state = Snapshot::read(&root, inspect);
            assert!(state.file == original && state.vault == vault);
            expect_inspect_status(inspect, &finish, 1);
            state.assert_current(&root, inspect, "repeated finish");
            observe_unchanged("before", &state);
            continue;
        }

        let replaced = witness(inspect, "inspect");
        assert!(replaced != original, "SSH replacement did not reach disk");
        assert_eq!(witness(inspect, "marker_inspect"), prepared_marker);
        if PUBLICATION_CUTS.contains(&cut) {
            let state = Snapshot::read(&root, inspect);
            assert!(state.vault == vault, "SSH cut changed the vault");
            check_publication(&root, inspect, cut, &controller_request, &state, restart);
            continue;
        }

        let crash = ["r_crash", cut, operation, plan_digest];
        expect_inspect_status(inspect, &crash, 137);
        let pending = Snapshot::read(&root, inspect);
        assert!(pending.file == replaced && pending.marker == prepared_marker);
        assert!(pending.vault == vault, "interruption changed the vault");

        let recover = |operation: &str, digest: &str, expected| {
            expect_inspect_status(
                inspect,
                &["r_recover", cut, operation, digest, &now_ms().to_string()],
                expected,
            );
        };
        let edit = |prior: &Snapshot| {
            run_inspect(inspect, &["q_edit", cut]);
            let edited = Snapshot::read(&root, inspect);
            assert!(edited.file != prior.file);
            assert!(edited.marker == prior.marker && edited.vault == prior.vault);
            edited
        };

        match cut {
            "after" => {
                observe_unchanged("pending", &pending);
                let wrong = "0".repeat(64);
                assert!(&wrong != operation && &wrong != plan_digest);
                recover(&wrong, plan_digest, 20);
                pending.assert_current(&root, inspect, "wrong operation");
                recover(operation, &wrong, 20);
                pending.assert_current(&root, inspect, "wrong digest");

                recover(operation, plan_digest, 0);
                let committed = Snapshot::read(&root, inspect);
                assert!(committed.file == pending.file && committed.vault == pending.vault);
                assert!(committed.marker != pending.marker);
                recover(operation, plan_digest, 21);
                committed.assert_current(&root, inspect, "replayed recovery");
                observe_unchanged("after", &committed);
                observe_unchanged("edited", &edit(&committed));
            }
            "conflict" => {
                let edited = edit(&pending);
                recover(operation, plan_digest, 23);
                edited.assert_current(&root, inspect, "conflicting recovery");
                observe_unchanged("conflict", &edited);
            }
            "lost" => {
                run_inspect(inspect, &["r_lose", "lost"]);
                let lost = Snapshot::read(&root, inspect);
                assert!(lost.file == pending.file && lost.marker == pending.marker);
                assert!(lost.ledger != pending.ledger && lost.vault == pending.vault);
                recover(operation, plan_digest, 22);
                lost.assert_current(&root, inspect, "recovery without journal");
                expect_inspect_status(inspect, &crash, 1);
                lost.assert_current(&root, inspect, "recreated crash journal");
                observe_unchanged("lost", &lost);
            }
            "version" => {
                run_inspect(inspect, &["r_replace", cut]);
                let replaced = Snapshot::read(&root, inspect);
                assert!(replaced.file != pending.file);
                assert!(replaced.marker == pending.marker && replaced.vault == pending.vault);
                recover(operation, plan_digest, 23);
                replaced.assert_current(&root, inspect, "byte-identical replacement recovery");
                observe_unchanged("version", &replaced);
            }
            _ => unreachable!(),
        }
    }
}
