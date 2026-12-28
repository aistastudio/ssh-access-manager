//! Host half of the typed managed-path test. No production transport or IPC.
mod reconciliation;

use super::{
    receipt_fixture::{context, field, hash, receive, reference},
    receipts,
    recovery::{self, Check},
};
use crate::{
    app_lock::{
        managed_plan::{
            ensure_revision, fixture_gate, fixture_relock, fixture_unlock, session_revision,
            ManagedPlan,
        },
        AppLock,
    },
    history::{self, Attempt, Kind, Status},
    test_support::{IsolatedEnv, ENV_LOCK},
};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{json, Value};
use ssh_access_core::{
    access_plan::{
        recovery::{ObservedContent, RecoveryObservation},
        AccessPlan, AccessPlanDraft, AccessSnapshot, ChangeKind, FileVersion, ManagedTarget,
        PlanReference, PlanTime, Sha256Digest, SuccessCheck,
    },
    hostkey::{HostTrust, TrustStatus},
    keygen::now_ms,
    CoreError, ErrorCode, Result,
};
use std::{
    io::{self, Write},
    path::Path,
    time::Instant,
};

fn send(body: Value) {
    println!("TYPED {body}");
    io::stdout().flush().unwrap();
}

fn invalid() -> CoreError {
    CoreError::new(ErrorCode::ResultUnknown, "Unverified fixture reply")
}

fn proof_step(frame: &Value) -> Result<Option<&Value>> {
    match frame.get("proof_step") {
        Some(step) if !lowercase_hex(step, 32) => Err(invalid()),
        step => Ok(step),
    }
}

fn send_ack(key: &str, granted: bool, step: Option<&Value>) {
    let mut ack = json!({(key):granted});
    if let Some(step) = step {
        ack["proof_step"] = step.clone();
    }
    send(ack);
}

struct Channel<'a> {
    gate: &'a AppLock,
    revision: u64,
}

impl Channel<'_> {
    // Each actual SSH probe waits for a persisted Attempt. The Python runner
    // relays the result before the next probe, including rejected logins.
    fn request(&self, body: Value) -> Result<Value> {
        ensure_revision(self.gate, self.revision)?;
        send(body);
        self.response()
    }

    fn response(&self) -> Result<Value> {
        loop {
            let frame = receive();
            if let Some(reply) = frame.get("reply") {
                ensure_revision(self.gate, self.revision)?;
                return Ok(reply.clone());
            }
            let step = match proof_step(&frame) {
                Ok(step) => step,
                Err(error) => {
                    send_ack("logged", false, None);
                    return Err(error);
                }
            };
            let kind = match field(&frame, "probe") {
                "preview" => Kind::AccessPreview,
                "reserve" | "apply" | "rolled_back" | "cleanup" => Kind::Login,
                "pending" => Kind::InspectKeys,
                _ => panic!("unexpected lab probe"),
            };
            let port = match frame["port"].as_u64() {
                Some(port @ (2222 | 2223)) => port as u16,
                _ => panic!("unexpected lab endpoint"),
            };
            let logged = ensure_revision(self.gate, self.revision)
                .and_then(|_| Attempt::host(kind, "127.0.0.1", port))
                .and_then(|attempt| {
                    ensure_revision(self.gate, self.revision)?;
                    Ok(attempt)
                });
            send_ack("logged", logged.is_ok(), step);
            let attempt = logged?;
            let outcome = receive();
            let step = proof_step(&outcome);
            let recorded = match (&step, outcome.get("reply"), outcome["verified"].as_bool()) {
                (Ok(_), None, Some(true)) => attempt.complete(Ok(()), Status::Done),
                (Ok(_), None, Some(false)) => {
                    attempt.failed(ErrorCode::AuthRejected);
                    Ok(())
                }
                _ => attempt.complete(Err(invalid()), Status::Unknown),
            };
            let permit = recorded.and_then(|_| ensure_revision(self.gate, self.revision));
            send_ack("continue", permit.is_ok(), step.unwrap_or(None));
            permit?;
        }
    }
}

fn target(ctx: &Value, base: &Value) -> ManagedTarget {
    ManagedTarget {
        path: field(ctx, "path").into(),
        login: field(ctx, "login").into(),
        candidate: field(ctx, "candidate").into(),
        recovery: field(ctx, "recovery").into(),
        recovery_policy: hash(field(ctx, "recovery_policy")),
        sequence: base["seq"].as_u64().unwrap(),
        head: hash(field(base, "head")),
    }
}

fn fingerprint(bytes: &[u8]) -> [u8; 32] {
    digest::digest(&digest::SHA256, bytes)
        .as_ref()
        .try_into()
        .unwrap()
}

fn version(ctx: &Value, name: &str) -> FileVersion {
    // The guest computes the version over the fixed ownership prefix and
    // the exact managed bytes. It also checks xattrs and single-link status.
    FileVersion::Present {
        content: hash(field(ctx, name)),
        metadata: fingerprint(b"root:root:0644\n"),
    }
}

fn snapshot(ctx: &Value, authorization_version: Sha256Digest) -> AccessSnapshot {
    let c = context(ctx);
    AccessSnapshot {
        endpoint: c.endpoint,
        account: c.operator,
        host_trust: HostTrust {
            status: TrustStatus::Verified,
            fingerprint: Some(c.pin.clone()),
            source: None,
        },
        observed_host_fingerprint: c.pin,
        source: "127.0.0.1".parse().unwrap(),
        policy_version: hash(field(ctx, "policy")),
        authorization_version,
        files: [(field(ctx, "path").to_owned(), version(ctx, "before"))].into(),
    }
}

fn now() -> PlanTime {
    PlanTime {
        unix_ms: now_ms(),
        monotonic: Instant::now(),
    }
}

fn draft(id: String, ctx: &Value, authorization_version: Sha256Digest) -> AccessPlanDraft {
    AccessPlanDraft {
        id,
        initiator: "tester".into(),
        kind: ChangeKind::Addition,
        before: snapshot(ctx, authorization_version),
        desired_files: [(field(ctx, "path").to_owned(), version(ctx, "after"))].into(),
        success_checks: [
            SuccessCheck::IndependentSshLogin,
            SuccessCheck::EffectiveSshPolicy,
        ]
        .into(),
    }
}

fn launch(root: &Path, req: &Value, channel: &Channel<'_>) -> Result<Value> {
    let mode = field(req, "mode");
    let base = &req["base"];
    let coordinated = req.get("coordinated");
    let authorization_version = match coordinated {
        None => fingerprint(b"tester:managed-fixture:root-controller"),
        Some(challenge) => challenge_version(challenge).ok_or_else(invalid)?,
    };
    let review = channel.request(json!({"action":"review"}))?;
    if review["base"] != *base {
        return Err(invalid());
    }
    let ctx = &review["context"];
    let mut random = [0; 16];
    SystemRandom::new().fill(&mut random).unwrap();
    let id = format!("{:032x}", u128::from_be_bytes(random));
    let plan = AccessPlan::prepare_managed(
        draft(id, ctx, authorization_version),
        target(ctx, base),
        now(),
    )?;
    let reference_id = plan.reference().clone();
    let created_at_ms = plan.created_at_ms();
    let expiry = plan.expires_at_ms();
    let mut attached = ManagedPlan::attach(channel.gate, plan)?;
    attached.confirm(&reference_id, "127.0.0.1", now())?;
    let fresh = if mode == "cancel" {
        attached.cancel(&reference_id)?;
        review.clone()
    } else {
        channel.request(json!({"action":"review"}))?
    };
    if fresh["context"] != *ctx {
        return Err(CoreError::new(ErrorCode::PlanStale, "Changed review"));
    }
    let mut time = now();
    match mode {
        "relock" => fixture_relock(channel.gate)?,
        "sleep" => time.unix_ms = expiry,
        "start" | "cancel" | "checkpoint_relock" => (),
        _ => return Err(invalid()),
    }
    let current = target(&fresh["context"], &fresh["base"]);
    attached.start(
        &reference_id,
        &snapshot(&fresh["context"], authorization_version),
        &current,
        time,
        |started| {
            recovery::checkpoint(root, started, &current.login, &current.candidate)?;
            Ok(())
        },
    )?;
    if mode == "checkpoint_relock" {
        fixture_relock(channel.gate)?;
    }
    ensure_revision(channel.gate, channel.revision)?;
    let mut attempt = Attempt::host(Kind::InstallKey, "127.0.0.1", 2222)?;
    attempt.check(ensure_revision(channel.gate, channel.revision))?;
    let mut dispatch = json!({"action":"dispatch","reference":reference(&reference_id),
        "context":ctx,"base":base});
    if coordinated.is_some() {
        dispatch["created_at_ms"] = json!(created_at_ms);
    }
    send(dispatch);
    match channel.response() {
        Ok(reply) if coordinated.is_some() && reply == json!({"refused":true}) => attempt.complete(
            Err(CoreError::new(
                ErrorCode::PlanStale,
                "Coordinator refused reservation",
            )),
            Status::Failed,
        ),
        // A lost response or a session change after dispatch cannot establish
        // whether the remote write took place.
        _ => attempt.complete(Err(invalid()), Status::Unknown),
    }
}

fn lowercase_hex(value: &Value, size: usize) -> bool {
    value.as_str().is_some_and(|s| is_lowercase_hex(s, size))
}

fn is_lowercase_hex(s: &str, size: usize) -> bool {
    s.len() == size
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn challenge_version(challenge: &Value) -> Option<Sha256Digest> {
    lowercase_hex(challenge, 64).then(|| hash(challenge.as_str().unwrap()))
}

fn valid_dispatch(req: &Value, checked_at: PlanTime) -> bool {
    let ctx = &req["context"];
    let base = &req["base"];
    let plan = &req["plan"];
    let reported = &plan["reference"];
    let Some(created_at_ms) = req["created_at_ms"].as_u64() else {
        return false;
    };
    let Some(authorization_version) = challenge_version(&req["coordinated"]) else {
        return false;
    };
    if req.as_object().is_none_or(|o| o.len() != 5)
        || plan.as_object().is_none_or(|o| o.len() != 3)
        || plan["context"] != *ctx
        || plan["base"] != *base
        || !lowercase_hex(&reported["id"], 32)
        || created_at_ms > checked_at.unix_ms
        || ctx.as_object().is_none_or(|o| o.len() != 12)
        || ctx["port"]
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .is_none()
        || [
            "host",
            "user",
            "path",
            "pin",
            "login",
            "candidate",
            "recovery",
        ]
        .iter()
        .any(|k| !ctx[*k].is_string())
        || ["policy", "recovery_policy", "before", "after"]
            .iter()
            .any(|k| !lowercase_hex(&ctx[*k], 64))
        || base.as_object().is_none_or(|o| o.len() != 2)
        || !base["seq"].is_u64()
        || !lowercase_hex(&base["head"], 64)
    {
        return false;
    }

    // The creation timestamp is included in the reference. Only the local
    // client has a monotonic reading from when it prepared the plan.
    let prepared_at = PlanTime {
        unix_ms: created_at_ms,
        monotonic: checked_at.monotonic,
    };
    AccessPlan::prepare_managed(
        draft(field(reported, "id").into(), ctx, authorization_version),
        target(ctx, base),
        prepared_at,
    )
    .is_ok_and(|plan| {
        checked_at.unix_ms < plan.expires_at_ms() && reference(plan.reference()) == *reported
    })
}

fn restore(root: &Path, req: &Value, channel: &Channel<'_>) -> Result<Value> {
    let refs = recovery::references(root)?;
    let [saved] = refs.as_slice() else {
        return Err(invalid());
    };
    let ctx = &req["context"];
    let managed = target(ctx, &req["base"]);
    let check = Check::open_managed(root, saved, context(ctx), managed)?;
    let session = check.sessions()[0].clone();
    let reply = channel
        .request(json!({"action":"pending","reference":reference(saved),"session":session}))?;
    if reply.get("status").and_then(Value::as_str) != Some("pending") {
        return Err(invalid());
    }
    let reported = PlanReference {
        id: field(&reply["reference"], "id").into(),
        digest: hash(field(&reply["reference"], "digest")),
    };
    let fresh = channel.request(json!({"action":"reload"}))?;
    if fresh["context"] != *ctx || fresh["base"] != req["base"] {
        return Err(invalid());
    }
    let result = check.finish_managed(
        &context(&fresh["context"]),
        &target(&fresh["context"], &fresh["base"]),
        field(&reply, "session"),
        RecoveryObservation {
            reference: &reported,
            status: field(&reply, "status"),
            content: ObservedContent::Present(hash(field(&reply, "content"))),
            fresh_from_ms: 0,
            now_ms: 0,
            login: None,
            candidate: None,
        },
    )?;
    assert!(!result.write_allowed());
    history::assert_logged(Kind::InstallKey, Status::Unknown, 1);
    Ok(json!({"status":result.status,"content":result.content,"write":false}))
}

fn run(root: &Path, req: &Value) -> Result<Value> {
    let mode = field(req, "mode");
    let restarting = matches!(mode, "restore" | "locked");
    let gate = if restarting {
        let gate = AppLock::new(root.to_owned());
        assert!(session_revision(&gate).is_err());
        if mode == "restore" {
            fixture_unlock(&gate)?;
        }
        gate
    } else {
        fixture_gate(root)?
    };
    let channel = Channel {
        gate: &gate,
        revision: session_revision(&gate)?,
    };
    if mode == "backup_history" {
        // The backup lab has a separate, live AppLock prompt for cleanup.
        // This channel only records its SSH probes and never starts a plan.
        return channel.response();
    }
    receipts::test_set_protector(root, hash(field(req, "key"))).map_err(|_| invalid())?;
    if restarting {
        restore(root, req, &channel)
    } else {
        launch(root, req, &channel)
    }
}

#[test]
#[ignore = "scripts/test-access-typed.sh provides disposable storage and a Docker SSH host"]
fn typed_client() {
    assert_eq!(
        std::env::var("SSH_ACCESS_TYPED_FIXTURE").as_deref(),
        Ok("1")
    );
    let req = receive();
    let root = Path::new(field(&req, "root")).canonicalize().unwrap();
    assert_eq!(
        root.parent(),
        Some(std::env::temp_dir().canonicalize().unwrap().as_path())
    );
    assert!(root
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("access-typed-"));
    let _env = IsolatedEnv::new(ENV_LOCK.blocking_lock(), &root, &root);
    let outcome = run(&root, &req).unwrap_or_else(|e| json!({"blocked":e.code.as_str()}));
    send(json!({"outcome":outcome}));
}

#[test]
#[ignore = "the coordinated fixture supplies independently trusted context and base"]
fn verify_dispatch() {
    assert_eq!(
        std::env::var("SSH_ACCESS_TYPED_FIXTURE").as_deref(),
        Ok("1")
    );
    let req = receive();
    send(json!({"valid":valid_dispatch(&req, now())}));
}

#[test]
#[ignore = "the backup reconciliation fixture supplies the read-only observation"]
fn reconcile_client() {
    assert_eq!(
        std::env::var("SSH_ACCESS_TYPED_FIXTURE").as_deref(),
        Ok("1")
    );
    reconciliation::exchange();
}

fn dispatch_request(prepared_at: PlanTime) -> (Value, u64) {
    use ssh_access_core::keys::fingerprint::fingerprint_of_blob;

    let ctx = json!({
        "host":"127.0.0.1", "port":2222, "user":"tester", "path":"/var/lib/access-managed/tester",
        "pin":fingerprint_of_blob(b"host"), "login":fingerprint_of_blob(b"login"),
        "candidate":fingerprint_of_blob(b"candidate"), "recovery":fingerprint_of_blob(b"recovery"),
        "before":"1".repeat(64), "after":"2".repeat(64), "policy":"3".repeat(64),
        "recovery_policy":"4".repeat(64),
    });
    let base = json!({"seq":0, "head":"0".repeat(64)});
    let coordinated = "5".repeat(64);
    let plan = AccessPlan::prepare_managed(
        draft("a".repeat(32), &ctx, [0x55; 32]),
        target(&ctx, &base),
        prepared_at,
    )
    .unwrap();
    (
        json!({
            "plan":{"reference":reference(plan.reference()), "context":ctx, "base":base},
            "context":ctx, "base":base, "coordinated":coordinated,
            "created_at_ms":plan.created_at_ms(),
        }),
        plan.expires_at_ms(),
    )
}

#[test]
fn coordinated_dispatch_is_bound_to_trusted_review_and_session() {
    let checked_at = now();
    let (request, _) = dispatch_request(checked_at);
    assert!(valid_dispatch(&request, checked_at));

    let mut changed = request.clone();
    changed["coordinated"] = json!("6".repeat(64));
    assert!(!valid_dispatch(&changed, checked_at));

    let mut changed = request.clone();
    changed["plan"]["context"]["candidate"] = changed["context"]["recovery"].clone();
    assert!(!valid_dispatch(&changed, checked_at));

    let mut changed = request.clone();
    changed["plan"]["base"] = json!({"seq":2, "head":"a".repeat(64)});
    assert!(!valid_dispatch(&changed, checked_at));
    changed["base"] = changed["plan"]["base"].clone();
    assert!(!valid_dispatch(&changed, checked_at));

    let mut changed = request.clone();
    changed["plan"]["reference"]["digest"] = json!("0".repeat(64));
    assert!(!valid_dispatch(&changed, checked_at));

    let mut malformed = request;
    malformed["context"]["port"] = json!(65536);
    malformed["plan"]["context"] = malformed["context"].clone();
    assert!(!valid_dispatch(&malformed, checked_at));
}

#[test]
fn coordinated_dispatch_requires_bound_and_current_creation_time() {
    let prepared_at = now();
    let (mut request, expires_at_ms) = dispatch_request(prepared_at);
    let at = |unix_ms| PlanTime {
        unix_ms,
        ..prepared_at
    };
    assert!(valid_dispatch(&request, at(expires_at_ms - 1)));
    assert!(!valid_dispatch(&request, at(expires_at_ms)));
    assert!(!valid_dispatch(&request, at(prepared_at.unix_ms - 1)));

    request["created_at_ms"] = json!(prepared_at.unix_ms - 1);
    assert!(!valid_dispatch(&request, prepared_at));
}
