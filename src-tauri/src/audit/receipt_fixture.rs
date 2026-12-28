//! Host side of the disposable Docker acceptance test. Each invocation is a
//! separate test binary. The synthetic protector key crosses an anonymous pipe.
use super::{
    receipts,
    recovery::{self, Check, Context},
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use ssh_access_core::{
    access_plan::{
        recovery::{LoginProof, ObservedContent, RecoveryObservation},
        AccessPlan, AccessPlanDraft, AccessSnapshot, ChangeKind, FileVersion, PlanReference,
        PlanTime, Sha256Digest, SuccessCheck,
    },
    connect::Target,
    hostkey::{HostTrust, TrustStatus},
    keygen::now_ms,
};
use std::{
    io::{self, BufRead, Read, Write},
    path::Path,
    time::Instant,
};
use zeroize::Zeroizing;

const FILE: &str = ".ssh/authorized_keys";

pub(super) fn receive() -> Value {
    try_receive().expect("fixture response")
}

pub(super) fn try_receive<T: DeserializeOwned>() -> Option<T> {
    const LIMIT: usize = 16384;
    let mut line = Zeroizing::new(Vec::new());
    io::stdin()
        .lock()
        .take(LIMIT as u64)
        .read_until(b'\n', &mut line)
        .ok()?;
    if line.len() == LIMIT || !line.ends_with(b"\n") {
        return None;
    }
    serde_json::from_slice(&line).ok()
}

fn send(message: Value) {
    println!("RECOVERY {message}");
    io::stdout().flush().unwrap();
}

pub(super) fn field<'a>(message: &'a Value, key: &str) -> &'a str {
    message[key].as_str().expect("required fixture string")
}

pub(super) fn hash(s: &str) -> Sha256Digest {
    assert_eq!(s.len(), 64);
    assert!(s.bytes().all(|b| b.is_ascii_hexdigit()));
    std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
}

pub(super) fn context(source: &Value) -> Context {
    Context {
        endpoint: Target {
            host: field(source, "host").into(),
            port: source["port"].as_u64().unwrap().try_into().unwrap(),
            user: Some(field(source, "user").into()),
        },
        operator: field(source, "user").into(),
        pin: field(source, "pin").into(),
        login: field(source, "login").into(),
        candidate: field(source, "candidate").into(),
    }
}

fn snapshot(ctx: &Context, value: &Value) -> AccessSnapshot {
    let dir = |name| FileVersion::Present {
        content: [0; 32],
        metadata: hash(field(value, name)),
    };
    assert_eq!(value["present"], false);
    AccessSnapshot {
        endpoint: ctx.endpoint.clone(),
        account: field(value, "account").into(),
        host_trust: HostTrust {
            status: TrustStatus::Verified,
            fingerprint: Some(ctx.pin.clone()),
            source: None,
        },
        observed_host_fingerprint: ctx.pin.clone(),
        source: field(value, "source").parse().unwrap(),
        policy_version: hash(field(value, "policy_version")),
        authorization_version: hash(field(value, "authorization_version")),
        files: [
            ("home".into(), dir("home_metadata")),
            (".ssh".into(), dir("directory_metadata")),
            (
                FILE.into(),
                FileVersion::Present {
                    content: hash(field(value, "content")),
                    metadata: hash(field(value, "metadata")),
                },
            ),
        ]
        .into(),
    }
}

pub(super) fn reference(r: &PlanReference) -> Value {
    let digest: String = r.digest.iter().map(|b| format!("{b:02x}")).collect();
    json!({"id": r.id, "digest": digest})
}

fn prepare(root: &Path, ctx: &Context, req: &Value) {
    let plan = &req["plan"];
    let before = &plan["snapshot"];
    assert_eq!(plan["login"], ctx.login);
    assert_eq!(plan["candidate"], ctx.candidate);
    assert_eq!(plan["pin"], ctx.pin);
    assert_eq!(before, &req["current"]);
    let now = || PlanTime {
        unix_ms: now_ms(),
        monotonic: Instant::now(),
    };
    let mut operation = AccessPlan::prepare(
        AccessPlanDraft {
            id: field(plan, "id").into(),
            initiator: ctx.operator.clone(),
            kind: ChangeKind::Addition,
            before: snapshot(ctx, before),
            desired_files: [(
                FILE.into(),
                FileVersion::Present {
                    content: hash(field(before, "proposed_content")),
                    metadata: hash(field(before, "proposed_metadata")),
                },
            )]
            .into(),
            success_checks: [SuccessCheck::IndependentSshLogin].into(),
        },
        now(),
    )
    .unwrap();
    let shown = operation.reference().clone();
    let mut nonce = [0; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce).unwrap();
    operation
        .confirm(&shown, &ctx.endpoint.host, nonce, now())
        .unwrap();
    operation
        .begin(&shown, nonce, &snapshot(ctx, &req["current"]), now())
        .unwrap();
    // Two processes can build the same logical operation. Only one gets to
    // reserve this ID in the encrypted store, even with different timestamps.
    send(json!({"ready":true}));
    assert_eq!(receive()["go"], true);
    match recovery::checkpoint(root, &operation, &ctx.login, &ctx.candidate) {
        Ok(saved) => send(reference(&saved)),
        Err(_) => send(json!({"blocked":true})),
    }
}

fn restore(root: &Path, ctx: Context, invalid: bool) {
    let refs = recovery::references(root).unwrap();
    assert_eq!(refs.len(), 1);
    let check = Check::open(root, &refs[0], ctx);
    if invalid {
        assert!(check.is_err());
        return send(json!({"blocked":true}));
    }
    let check = check.unwrap();
    send(json!({"reference": reference(check.reference()), "sessions": check.sessions()}));
    let response = receive();
    let status = &response["report"];
    let valid_digest = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    let (Some(id), Some(digest), Some(phase), Some(session)) = (
        status["id"].as_str(),
        status["digest"].as_str().filter(|s| valid_digest(s)),
        status["status"].as_str(),
        status["session"].as_str(),
    ) else {
        return send(json!({"blocked":true}));
    };
    let observed = PlanReference {
        id: id.into(),
        digest: hash(digest),
    };
    let content = match status.get("content") {
        Some(Value::Null) => ObservedContent::Absent,
        Some(Value::String(s)) if s == "unavailable" => ObservedContent::Unchecked,
        Some(Value::String(s)) if valid_digest(s) => ObservedContent::Present(hash(s)),
        _ => return send(json!({"blocked":true})),
    };
    let proof = &response["proof"];
    let now = now_ms();
    let login = |key: &str| {
        Some(LoginProof {
            reference: &observed,
            fingerprint: proof[key].as_str()?,
            session_id: proof[format!("{key}_session")].as_str()?,
            observed_at_ms: now,
        })
    };
    let outcome = check.finish(
        &context(&response["context"]),
        session,
        RecoveryObservation {
            reference: &observed,
            status: phase,
            content,
            fresh_from_ms: 0,
            now_ms: 0,
            login: login("login"),
            candidate: login("candidate"),
        },
    );
    match outcome {
        Ok(assessment) => {
            assert!(!assessment.write_allowed());
            send(serde_json::to_value(assessment).unwrap());
        }
        Err(_) => send(json!({"blocked":true})),
    }
}

#[test]
#[ignore = "scripts/test-access-recovery.sh supplies a synthetic vault key and isolated SSH evidence"]
fn restart_client() {
    assert_eq!(
        std::env::var("SSH_ACCESS_RECEIPT_FIXTURE").as_deref(),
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
        .starts_with("access-restart-"));
    receipts::test_set_protector(&root, hash(field(&req, "key"))).unwrap();
    let ctx = context(&req["context"]);
    match field(&req, "mode") {
        "prepare" => prepare(&root, &ctx, &req),
        "restore" => restore(&root, ctx, false),
        "invalid" => restore(&root, ctx, true),
        "unavailable" => {
            assert!(recovery::references(&root).is_err());
            send(json!({"blocked":true}));
        }
        _ => panic!("unknown fixture mode"),
    }
}
