use super::*;
use crate::history::assert_logged;
use std::{ffi::OsStr, fs, process::Command};

fn no_ssh(_: &Binding, _: &[String]) -> Result<Vec<u8>> {
    panic!("a denied install reached SSH");
}

fn no_prompt(_: &InstallPrompt, _: &Pending) -> Result<bool> {
    panic!("a denied or read-only install reached write confirmation");
}

impl InstallPlan {
    fn request<'a>(&'a self, host: &'a str) -> Apply<'a> {
        Apply {
            id: &self.plan_id,
            digest: &self.digest,
            host,
            english: true,
        }
    }
}

fn witness(exe: &OsStr, action: &str) -> Vec<u8> {
    let output = Command::new(exe).arg(action).output().unwrap();
    assert!(
        output.status.success(),
        "fixture witness {action}: {:?}",
        output.stderr
    );
    output.stdout
}

fn history() -> Vec<(PathBuf, Vec<u8>)> {
    let mut records: Vec<_> = fs::read_dir(app_paths().data_dir.join("connection-log"))
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let bytes = fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect();
    records.sort();
    records
}

pub(in crate::install) fn loopback_checks(
    profile: &ServerProfile,
    candidate: &Path,
    fingerprint: &str,
    run: crate::install::Exchange,
    local: &Registry<LocalPlan>,
) -> changes::Preview {
    let store = Installs::default();
    let gate = AppLock::new(app_paths().data_dir);
    let session = Session::new(&store, &gate, 0).unwrap();
    let run = |_: &Binding, args: &[String]| run(args, &[]);
    let plan = || prepare(&session, profile, candidate, fingerprint, run).unwrap();
    let host = &profile.host;
    let inspect = std::env::var_os("FIXTURE_INSPECT").expect("independent fixture witness");
    let inspect = inspect.as_os_str();
    let before = witness(inspect, "inspect");
    let cancelled = plan();
    assert!(cancelled.create_directory);
    assert!(!cancelled.blocked && !cancelled.already_present);
    assert_eq!(before, witness(inspect, "inspect"));
    let connections = witness(inspect, "connections");
    let records = history();
    let result = apply(
        &session,
        cancelled.request(host),
        no_ssh,
        local,
        |prompt, _| {
            assert_eq!(prompt.host_fingerprint, cancelled.host_fingerprint);
            assert_eq!(prompt.digest, cancelled.digest);
            assert_eq!(prompt.key_fingerprint, fingerprint);
            assert_eq!(prompt.port, profile.port);
            assert_eq!(prompt.user, profile.user);
            assert_eq!(prompt.expires_at_ms, cancelled.expires_at_ms);
            assert!(prompt.create_directory);
            Ok(false)
        },
    )
    .unwrap();
    assert!(result.is_none());
    assert_eq!(
        apply(&session, cancelled.request(host), no_ssh, local, no_prompt)
            .err()
            .unwrap()
            .code,
        ErrorCode::PlanStale,
    );
    assert_eq!(before, witness(inspect, "inspect"));
    assert_eq!(connections, witness(inspect, "connections"));
    assert_eq!(records, history());

    let stale_plan = plan();
    let foreign = witness(inspect, "install_foreign");
    let connections = witness(inspect, "connections");
    assert_eq!(
        apply(&session, stale_plan.request(host), run, local, |_, _| Ok(
            true
        ))
        .err()
        .unwrap()
        .code,
        ErrorCode::PlanStale,
    );
    assert_eq!(foreign, witness(inspect, "inspect"));
    assert_ne!(connections, witness(inspect, "connections"));
    assert_logged(Kind::InstallKey, Status::Failed, 1);
    assert!(apply(&session, stale_plan.request(host), no_ssh, local, no_prompt).is_err());
    let blocked = plan();
    assert!(blocked.blocked && !blocked.already_present);
    assert!(!blocked.public_key.is_empty() && blocked.diff.is_empty() && blocked.script == SCRIPT);
    assert!(apply(&session, blocked.request(host), no_ssh, local, no_prompt).is_err());
    assert_eq!(foreign, witness(inspect, "inspect"));
    witness(inspect, "install_clear_foreign");

    let swapped = plan();
    let connections = witness(inspect, "connections");
    let public = keys::public_path(candidate);
    let old = fs::read_to_string(&public).unwrap();
    assert_eq!(
        apply(&session, swapped.request(host), no_ssh, local, |_, _| {
            fs::write(&public, format!("{} changed", old.trim())).unwrap();
            Ok(true)
        })
        .err()
        .unwrap()
        .code,
        ErrorCode::PlanStale,
    );
    fs::write(public, old).unwrap();
    assert_eq!(connections, witness(inspect, "connections"));
    assert_logged(Kind::InstallKey, Status::Failed, 2);
    let first = plan();
    let simultaneous = plan();
    let result = apply(&session, first.request(host), run, local, |_, _| {
        assert!(apply(
            &session,
            simultaneous.request(host),
            no_ssh,
            local,
            no_prompt
        )
        .is_err());
        Ok(true)
    })
    .unwrap()
    .unwrap();
    assert!(result.installed && result.verified);
    assert_eq!(profile_by_alias_for_test(&profile.alias), *profile);
    assert!(apply(&session, first.request(host), no_ssh, local, no_prompt).is_err());
    store
        .cancel(&simultaneous.plan_id, &simultaneous.digest)
        .unwrap();
    let repeat = plan();
    assert!(repeat.already_present);
    assert!(repeat.diff.is_empty());
    let result = apply(&session, repeat.request(host), run, local, no_prompt)
        .unwrap()
        .unwrap();
    assert!(!result.installed && result.verified);
    println!("PASS first installation T12 and T19");
    result.profile_plan.unwrap()
}

fn profile_by_alias_for_test(alias: &str) -> ServerProfile {
    connect::profile_by_alias(alias).unwrap()
}

#[test]
fn response_is_strict_and_bound_to_a_fresh_request() {
    let value = serde_json::json!({
        "request_hash": "hash",
        "version": "a".repeat(64),
        "present": false,
        "create": true,
        "mkdir": true,
        "separator": false,
        "written": false,
    });
    let bytes = serde_json::to_vec(&value).unwrap();
    let snapshot = parse_reply(&bytes, "hash", None).unwrap();
    assert!(snapshot.valid(None));
    let stale =
        serde_json::to_vec(&serde_json::json!({"error": "stale", "request_hash": "hash"})).unwrap();
    assert_eq!(
        parse_reply(&stale, "hash", Some(&snapshot))
            .err()
            .unwrap()
            .code,
        ErrorCode::PlanStale
    );
    assert_eq!(
        parse_reply(&stale, "different", Some(&snapshot))
            .err()
            .unwrap()
            .code,
        ErrorCode::ResultUnknown
    );
    let mut extra = value;
    extra["error"] = "stale".into();
    let extra = serde_json::to_vec(&extra).unwrap();
    assert!(parse_reply(&extra, "hash", None).is_err());
}

#[test]
fn plan_expires_on_either_clock_and_detects_wall_clock_rollback() {
    let created = PlanTime {
        unix_ms: 100,
        monotonic: Instant::now(),
    };
    let end = 100 + TTL.as_millis() as u64;
    assert!(fresh(created, end, created));
    assert!(!fresh(
        created,
        end,
        PlanTime {
            unix_ms: end,
            ..created
        }
    ));
    assert!(!fresh(
        created,
        end,
        PlanTime {
            unix_ms: 99,
            ..created
        }
    ));
    assert!(!fresh(
        created,
        end,
        PlanTime {
            monotonic: created.monotonic + TTL,
            ..created
        }
    ));
}

fn pending(session: &Session<'_>, id: &str, host: &str) -> Pending {
    let created = now();
    let mut profile = ServerProfile::from_draft(
        &ssh_access_core::connect::ConnectDraft {
            name: "Entry".into(),
            target: ssh_access_core::connect::Target {
                host: host.into(),
                port: 2222,
                user: Some("tester".into()),
            },
            method: ssh_access_core::connect::LoginMethod::Password,
        },
        id.into(),
        id.into(),
    );
    profile.host_key_fingerprint = Some("SHA256:fixture-server".into());
    Pending {
        id: id.into(),
        digest: format!("digest-{id}"),
        epoch: session.epoch,
        revision: session.revision,
        created,
        expires_at_ms: created.unix_ms + TTL.as_millis() as u64,
        binding: Binding {
            profile,
            pin: String::new(),
            private: PathBuf::from("fixture-key"),
            line: String::new(),
            fingerprint: String::new(),
            login_fingerprint: None,
        },
        snapshot: Snapshot {
            version: "a".repeat(64),
            present: false,
            create: true,
            mkdir: true,
            separator: false,
            written: false,
        },
    }
}

#[test]
fn cancel_reset_and_same_host_exclusion_are_checked_at_dispatch() {
    let root = tempfile::tempdir().unwrap();
    let store = Installs::default();
    let gate = AppLock::new(root.path().to_path_buf());
    let session = Session::new(&store, &gate, 0).unwrap();
    store
        .register(pending(&session, "first", "host.test"))
        .unwrap();
    store
        .register(pending(&session, "second", "alternate.test"))
        .unwrap();
    let wrong = Apply {
        id: "first",
        digest: "wrong",
        host: "host.test",
        english: true,
    };
    assert!(store.claim(&wrong, &session).is_err());
    let wrong_host = Apply {
        digest: "digest-first",
        host: "alternate.test",
        ..wrong
    };
    assert!(store.claim(&wrong_host, &session).is_err());
    let first = Apply {
        host: "host.test",
        ..wrong_host
    };
    let (claimed, lease) = store.claim(&first, &session).unwrap();
    assert!(store.claim(&first, &session).is_err());
    let second = Apply {
        id: "second",
        digest: "digest-second",
        host: "alternate.test",
        english: true,
    };
    assert!(store.claim(&second, &session).is_err());
    assert!(store.cancel(first.id, "wrong").is_err());
    assert!(store.waiting(first.id, session.epoch));
    store.cancel(first.id, first.digest).unwrap();
    assert!(!store.can_dispatch(&claimed, true).unwrap());
    assert!(store.claim(&second, &session).is_err());
    drop(lease);
    let (claimed, _lease) = store.claim(&second, &session).unwrap();
    store.reset();
    assert!(!store.can_dispatch(&claimed, true).unwrap());
    assert!(session.verify().is_err());
    assert!(store
        .register(pending(&session, "queued", "host.test"))
        .is_err());
}

#[test]
fn relock_invalidates_register_claim_and_dispatch_for_old_revision() {
    use crate::app_lock::managed_plan::{fixture_gate, fixture_relock, session_revision};
    let root = tempfile::tempdir().unwrap();
    let gate = fixture_gate(root.path()).unwrap();
    let store = Installs::default();
    let session = Session::new(&store, &gate, session_revision(&gate).unwrap()).unwrap();
    let record = pending(&session, "first", "host.test");
    store.register(record).unwrap();
    let request = Apply {
        id: "first",
        digest: "digest-first",
        host: "host.test",
        english: true,
    };
    let (claimed, _lease) = store.claim(&request, &session).unwrap();
    fixture_relock(&gate).unwrap();
    assert!(session.verify().is_err());
    assert!(gate
        .at_preview_revision(session.revision, || { store.can_dispatch(&claimed, true) })
        .is_err());
    assert!(store.waiting(request.id, session.epoch));
}
