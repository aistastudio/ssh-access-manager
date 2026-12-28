//! Fixed, read-only SSH probe for the current user's authorized_keys.
//! No file contents, remote comments or arbitrary messages cross this boundary.
use crate::{
    audit, connect,
    history::{Attempt, Kind},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use ssh_access_core::{
    access_plan::{AccessSnapshot, FileVersion, Sha256Digest},
    connect::Target,
    hostkey::{HostTrust, TrustStatus},
    keys,
    profiles::ServerProfile,
    CoreError, ErrorCode, Result,
};
use std::net::IpAddr;

pub(crate) const SCRIPT: &str = include_str!("access_preview.py");
const AUTHORIZED_KEYS: &str = ".ssh/authorized_keys";

pub(crate) struct Observation {
    pub snapshot: AccessSnapshot,
    pub proposed: FileVersion,
    pub present: bool,
    pub separator: bool,
}

// A required, explicitly nullable field. Omission is not proof of absence.
#[derive(Deserialize)]
#[serde(untagged)]
enum Version {
    Hash(String),
    Absent(()),
}

impl Version {
    fn parse(self) -> Result<Option<Sha256Digest>> {
        match self {
            Self::Hash(value) => digest(&value).map(Some),
            Self::Absent(()) => Ok(None),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    request_hash: String,
    account: String,
    source: IpAddr,
    policy_version: String,
    authorization_version: String,
    home_metadata: String,
    directory_metadata: Version,
    content: Version,
    metadata: Version,
    proposed_content: String,
    proposed_metadata: String,
    present: bool,
    separator: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotReply {
    account: String,
    source: IpAddr,
    policy_version: String,
    authorization_version: String,
    home_metadata: String,
    directory_metadata: Version,
    content: Version,
    metadata: Version,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptReply {
    kind: ReceiptKind,
    request_hash: String,
    snapshot: SnapshotReply,
    candidate_present: bool,
}

#[derive(Deserialize)]
enum ReceiptKind {
    #[serde(rename = "receipt/v1")]
    V1,
}

fn invalid() -> CoreError {
    CoreError::new(
        ErrorCode::PartialCoverage,
        "Сервер вернул неполный или некорректный отчёт проверки.",
    )
}

fn digest(value: &str) -> Result<Sha256Digest> {
    if value.len() != 64 || !value.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut result = [0; 32];
    for (i, byte) in result.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).map_err(|_| invalid())?;
    }
    Ok(result)
}

fn directory(metadata: Sha256Digest) -> FileVersion {
    // Directories are dependencies. Their unrelated contents are not enumerated.
    FileVersion::Present {
        content: [0; 32],
        metadata,
    }
}

fn sha256(bytes: &[u8]) -> Sha256Digest {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 length")
}

impl SnapshotReply {
    fn parse(self, endpoint: Target, host_trust: HostTrust) -> Result<AccessSnapshot> {
        if endpoint.user.as_deref() != Some(&self.account)
            || self.source.is_unspecified()
            || self.source.is_multicast()
        {
            return Err(invalid());
        }
        let folder = self
            .directory_metadata
            .parse()?
            .map(directory)
            .unwrap_or(FileVersion::Absent);
        let file = match (self.content.parse()?, self.metadata.parse()?) {
            (None, None) => FileVersion::Absent,
            (Some(content), Some(metadata)) if folder != FileVersion::Absent => {
                FileVersion::Present { content, metadata }
            }
            _ => return Err(invalid()),
        };
        Ok(AccessSnapshot {
            endpoint,
            account: self.account,
            observed_host_fingerprint: host_trust.fingerprint.clone().ok_or_else(invalid)?,
            host_trust,
            source: self.source,
            policy_version: digest(&self.policy_version)?,
            authorization_version: digest(&self.authorization_version)?,
            files: [
                ("home".into(), directory(digest(&self.home_metadata)?)),
                (".ssh".into(), folder),
                (AUTHORIZED_KEYS.into(), file),
            ]
            .into(),
        })
    }
}

fn is_empty(file: FileVersion) -> bool {
    file == FileVersion::Absent
        || matches!(file, FileVersion::Present {content, ..} if content == sha256(b""))
}

fn decode<T: serde::de::DeserializeOwned>(output: &[u8], host_trust: &HostTrust) -> Result<T> {
    if output.len() > 4096 || host_trust.status != TrustStatus::Verified {
        return Err(invalid());
    }
    serde_json::from_slice(output).map_err(|_| invalid())
}

fn parse(
    output: &[u8],
    endpoint: Target,
    host_trust: HostTrust,
    request_hash: Sha256Digest,
    first_line_hash: Sha256Digest,
) -> Result<Observation> {
    let reply: Reply = decode(output, &host_trust)?;
    if digest(&reply.request_hash)? != request_hash {
        return Err(invalid());
    }
    let snapshot = SnapshotReply {
        account: reply.account,
        source: reply.source,
        policy_version: reply.policy_version,
        authorization_version: reply.authorization_version,
        home_metadata: reply.home_metadata,
        directory_metadata: reply.directory_metadata,
        content: reply.content,
        metadata: reply.metadata,
    }
    .parse(endpoint, host_trust)?;
    let file = snapshot.files[AUTHORIZED_KEYS];
    let proposed_content = digest(&reply.proposed_content)?;
    if is_empty(file) && (reply.present || reply.separator || proposed_content != first_line_hash) {
        return Err(invalid());
    }
    let proposed = FileVersion::Present {
        content: proposed_content,
        metadata: digest(&reply.proposed_metadata)?,
    };
    if (reply.present && reply.separator)
        || reply.present != (file == proposed)
        || matches!((file, proposed),
        (FileVersion::Present {content: old, ..}, FileVersion::Present {content: new, ..}) if !reply.present && old == new)
    {
        return Err(invalid());
    }
    Ok(Observation {
        snapshot,
        proposed,
        present: reply.present,
        separator: reply.separator,
    })
}

fn parse_receipt(
    output: &[u8],
    endpoint: Target,
    host_trust: HostTrust,
    request_hash: Sha256Digest,
) -> Result<(AccessSnapshot, bool)> {
    let ReceiptReply {
        kind: ReceiptKind::V1,
        request_hash: echoed_hash,
        snapshot,
        candidate_present,
    } = decode(output, &host_trust)?;
    if digest(&echoed_hash)? != request_hash {
        return Err(invalid());
    }
    let snapshot = snapshot.parse(endpoint, host_trust)?;
    if candidate_present && is_empty(snapshot.files[AUTHORIZED_KEYS]) {
        return Err(invalid());
    }
    Ok((snapshot, candidate_present))
}

fn nonce() -> Result<u128> {
    let mut random = [0; 16];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| CoreError::io("Генератор случайных чисел недоступен."))?;
    Ok(u128::from_be_bytes(random))
}

fn endpoint(profile: &ServerProfile) -> Target {
    Target {
        host: profile.host.clone(),
        user: Some(profile.user.clone()),
        port: profile.port,
    }
}

pub(crate) fn read(
    profile: &ServerProfile,
    login_fingerprint: &str,
    line: &str,
    control: &audit::ScanControl,
) -> Result<Observation> {
    let key = keys::parse_public_key_line(line)?;
    if line.len() > 8192
        || key.comment.is_some()
        || !key.options.is_empty()
        || key.is_certificate
        || key.to_authorized_line() != line
    {
        return Err(invalid());
    }
    let nonce = nonce()?;
    let bytes = serde_json::to_vec(&serde_json::json!({
        "line": line, "account": profile.user, "nonce": format!("{nonce:032x}")
    }))
    .map_err(|_| invalid())?;
    let request_hash = sha256(&bytes);
    Attempt::profile(Kind::AccessPreview, profile)?.run(|| {
        let output = audit::preview_read(
            profile,
            login_fingerprint,
            audit::PreviewRequest { nonce, bytes },
            control,
        )?;
        parse(
            &output,
            endpoint(profile),
            connect::host_trust(profile.clone()),
            request_hash,
            sha256(format!("{line}\n").as_bytes()),
        )
    })
}

fn receipt_request(account: &str, candidate: &str, nonce: u128) -> Result<audit::PreviewRequest> {
    if !audit::fingerprint(candidate) {
        return Err(invalid());
    }
    let bytes = serde_json::to_vec(&serde_json::json!({
        "candidate_fingerprint": candidate, "account": account, "nonce": format!("{nonce:032x}")
    }))
    .map_err(|_| invalid())?;
    Ok(audit::PreviewRequest { nonce, bytes })
}

/// Observes a fingerprint in the standard file of the pinned profile's account.
pub(crate) fn read_receipt(
    profile: &ServerProfile,
    login_fingerprint: &str,
    candidate: &str,
    control: &audit::ScanControl,
) -> Result<(AccessSnapshot, bool)> {
    let request = receipt_request(&profile.user, candidate, nonce()?)?;
    let request_hash = sha256(&request.bytes);
    let attempt = Attempt::profile(Kind::ReceiptCheck, profile)?;
    let result =
        audit::preview_read(profile, login_fingerprint, request, control).and_then(|output| {
            parse_receipt(
                &output,
                endpoint(profile),
                connect::host_trust(profile.clone()),
                request_hash,
            )
        });
    if control.stopped() {
        attempt.complete(Ok(()), crate::history::Status::Stopped)?;
        return Err(CoreError::invalid("Проверка отменена."));
    }
    attempt.complete(result, crate::history::Status::Done)
}

/// Called only from the opt-in disposable Debian fixture, after T05 has
/// established a pinned profile and created a distinct, uninstalled key.
#[cfg(test)]
pub(crate) fn loopback_checks(
    profile: &ServerProfile,
    candidate: &std::path::Path,
    inspect: &std::ffi::OsStr,
) {
    use crate::{
        access_preview::{self, Previews},
        history::{assert_logged, Status},
    };
    let witness = |action: &str| {
        let output = std::process::Command::new(inspect)
            .arg(action)
            .output()
            .unwrap();
        assert!(output.status.success(), "fixture witness failed");
        assert_eq!(output.stdout.len(), 65);
        output.stdout
    };
    let store = Previews::default();
    let prepare = || {
        let preview =
            access_preview::prepare(&store, &profile.alias, candidate.to_str().unwrap()).unwrap();
        (preview.plan_id.unwrap(), preview.digest.unwrap())
    };
    let verify =
        |id: &str, digest: &str| access_preview::recheck(&store, id, digest, &profile.host);
    let initial = witness("inspect");
    // Use the uninstalled candidate as the expected *login* identity. Even
    // with an otherwise valid profile this must fail before spawning SSH.
    let other_login = crate::keygen::inspect_identity(candidate)
        .unwrap()
        .fingerprint;
    let control = audit::ScanControl::default();
    control.cancel();
    let fail = audit::preview_read(
        profile,
        &other_login,
        audit::PreviewRequest {
            nonce: 0,
            bytes: Vec::new(),
        },
        &control,
    )
    .unwrap_err();
    assert_eq!(fail.code, ErrorCode::PlanStale);
    eprintln!("Replaced login key rejected before SSH spawn");
    let (id, digest) = prepare();
    access_preview::cancel(&store, &id, &digest).unwrap();
    assert_eq!(verify(&id, &digest).unwrap_err().code, ErrorCode::PlanStale);
    assert_logged(Kind::AccessPreview, Status::Done, 1);
    assert_eq!(witness("inspect"), initial);
    eprintln!("T19: cancellation preserves files, users and sshd; one preflight logged");

    // Exercise the same native refusal branch as the desktop. Only the
    // system dialog is substituted. OpenSSH and history are real here.
    let before = witness("connections");
    let (id, digest) = prepare();
    let after_prepare = witness("connections");
    assert_ne!(before, after_prepare);
    assert_eq!(witness("inspect"), initial);
    access_preview::decline(&store, &id, &digest, &profile.host).unwrap();
    assert_eq!(verify(&id, &digest).unwrap_err().code, ErrorCode::PlanStale);
    assert_eq!(witness("connections"), after_prepare);
    assert_eq!(witness("inspect"), initial);
    crate::history::assert_preview_history(profile, 2);
    let root = crate::commands::app_paths().data_dir;
    assert!(!root.join("access-receipts").try_exists().unwrap());
    eprintln!("T19: final refusal consumed the plan, no new SSH, receipt or server change");

    let (id, digest) = prepare();
    assert!(!verify(&id, &digest).unwrap().conflict);
    assert_eq!(verify(&id, &digest).unwrap_err().code, ErrorCode::PlanStale);
    assert_eq!(witness("inspect"), initial);

    let (id, digest) = prepare();
    let edited = witness("edit");
    assert_ne!(edited, initial);
    let result = verify(&id, &digest).unwrap();
    assert!(result.conflict);
    let view = serde_json::to_value(result).unwrap();
    assert!(view["changed"]
        .as_array()
        .unwrap()
        .iter()
        .any(|change| change == "content"));
    assert_eq!(verify(&id, &digest).unwrap_err().code, ErrorCode::PlanStale);
    crate::history::assert_preview_history(profile, 6);
    assert_logged(Kind::InstallKey, Status::Done, 1);
    assert_eq!(witness("inspect"), edited);
    eprintln!("T12: independent edit preserved; automatic replay blocked");

    witness("force");
    let failure = access_preview::prepare(&store, &profile.alias, candidate.to_str().unwrap())
        .err()
        .unwrap();
    assert_eq!(failure.code, ErrorCode::PartialCoverage);
    witness("assert_empty");
    assert_logged(Kind::AccessPreview, Status::Failed, 1);
    eprintln!("Forced command: no request data on stdin, failed preflight logged");
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn reply() -> Value {
        json!({
            "request_hash": "f".repeat(64), "account": "tester", "source": "2001:db8::1",
            "policy_version": "a".repeat(64), "authorization_version": "b".repeat(64),
            "home_metadata": "c".repeat(64), "directory_metadata": null,
            "content": null, "metadata": null, "proposed_content": "d".repeat(64),
            "proposed_metadata": "e".repeat(64), "present": false, "separator": false
        })
    }

    fn receipt_reply() -> Value {
        let mut snapshot = reply();
        let fields = snapshot.as_object_mut().unwrap();
        for field in [
            "request_hash",
            "proposed_content",
            "proposed_metadata",
            "present",
            "separator",
        ] {
            fields.remove(field);
        }
        json!({
            "kind": "receipt/v1", "request_hash": "f".repeat(64),
            "snapshot": snapshot, "candidate_present": false,
        })
    }

    fn target() -> Target {
        Target {
            host: "host.example".into(),
            port: 2222,
            user: Some("tester".into()),
        }
    }

    fn trust() -> HostTrust {
        HostTrust {
            status: TrustStatus::Verified,
            fingerprint: Some("SHA256:fixture".into()),
            source: None,
        }
    }

    fn decode(value: &Value) -> Result<Observation> {
        parse(
            &serde_json::to_vec(value).unwrap(),
            target(),
            trust(),
            [0xff; 32],
            [0xdd; 32],
        )
    }

    fn decode_receipt(value: &Value) -> Result<(AccessSnapshot, bool)> {
        parse_receipt(
            &serde_json::to_vec(value).unwrap(),
            target(),
            trust(),
            [0xff; 32],
        )
    }

    #[test]
    fn only_explicit_absence_allows_a_proposed_creation() {
        let v = reply();
        let data = decode(&v).unwrap();
        assert_eq!(
            data.snapshot.files[".ssh/authorized_keys"],
            FileVersion::Absent
        );
        for field in v.as_object().unwrap().keys() {
            let mut broken = v.clone();
            broken.as_object_mut().unwrap().remove(field);
            assert!(decode(&broken).is_err(), "missing {field}");
        }
    }

    #[test]
    fn reject_inconsistent_or_unexpected_wire_data_without_reflecting_it() {
        for (field, bad) in [
            ("request_hash", json!("1".repeat(64))),
            ("proposed_content", json!("2".repeat(64))),
            ("account", json!("another-user")),
            ("source", json!("0.0.0.0")),
            ("content", json!("0".repeat(64))),
            ("metadata", json!("a".repeat(64))),
            ("present", json!(true)),
            ("separator", json!(true)),
            ("proposed_metadata", json!("é".repeat(32))),
            ("proposed_content", json!("x".repeat(64))),
            ("extra", json!("private diagnostic")),
        ] {
            let mut value = reply();
            value[field] = bad;
            let error = decode(&value).err().unwrap();
            assert_eq!(error.code, ErrorCode::PartialCoverage);
            assert!(!error.message.contains("private diagnostic"));
        }
        let mut v = reply();
        v["directory_metadata"] = json!("c".repeat(64));
        v["content"] = v["proposed_content"].clone();
        v["metadata"] = v["proposed_metadata"].clone();
        assert!(decode(&v).is_err());
        v["present"] = json!(true);
        assert!(decode(&v).unwrap().present);
        v["separator"] = json!(true);
        assert!(decode(&v).is_err());
    }

    #[test]
    fn receipt_request_contains_only_a_validated_candidate_fingerprint_and_session_binding() {
        let candidate = format!("SHA256:{}", "A".repeat(43));
        let request = receipt_request("tester", &candidate, 7).unwrap();
        assert_eq!(request.nonce, 7);
        assert_eq!(
            serde_json::from_slice::<Value>(&request.bytes).unwrap(),
            json!({
                "account": "tester", "nonce": "00000000000000000000000000000007",
                "candidate_fingerprint": candidate,
            })
        );
        assert_ne!(
            sha256(&request.bytes),
            sha256(&receipt_request("tester", &candidate, 8).unwrap().bytes)
        );
        for invalid in [
            format!("{candidate}="),
            format!("SHA256:{}B", "A".repeat(42)),
            "ssh-ed25519 invalid".to_string(),
            "private diagnostic".to_string(),
        ] {
            assert!(receipt_request("tester", &invalid, 7).is_err());
        }
    }

    #[test]
    fn receipt_response_requires_strict_schema_and_fresh_request_binding() {
        let value = receipt_reply();
        assert!(!decode_receipt(&value).unwrap().1);
        for field in value.as_object().unwrap().keys() {
            let mut broken = value.clone();
            broken.as_object_mut().unwrap().remove(field);
            assert!(decode_receipt(&broken).is_err(), "missing {field}");
        }
        for field in value["snapshot"].as_object().unwrap().keys() {
            let mut broken = value.clone();
            broken["snapshot"].as_object_mut().unwrap().remove(field);
            assert!(decode_receipt(&broken).is_err(), "missing snapshot {field}");
        }
        for (field, bad) in [
            ("kind", json!("receipt/v2")),
            ("request_hash", json!("0".repeat(64))),
            ("candidate_present", json!("true")),
            ("proposed_content", json!("private diagnostic")),
        ] {
            let mut broken = value.clone();
            broken[field] = bad;
            let error = decode_receipt(&broken).unwrap_err();
            assert_eq!(error.code, ErrorCode::PartialCoverage);
            assert!(!error.message.contains("private diagnostic"));
        }
        assert!(decode_receipt(&reply()).is_err());
        assert!(decode(&value).is_err());
    }

    #[test]
    fn receipt_presence_requires_a_nonempty_file_under_the_authenticated_account() {
        let mut value = receipt_reply();
        value["candidate_present"] = json!(true);
        assert!(decode_receipt(&value).is_err());
        value["snapshot"]["content"] = json!("d".repeat(64));
        value["snapshot"]["metadata"] = json!("e".repeat(64));
        assert!(decode_receipt(&value).is_err());
        value["snapshot"]["directory_metadata"] = json!("c".repeat(64));
        let (snapshot, present) = decode_receipt(&value).unwrap();
        assert!(present);
        assert_eq!(
            snapshot.files[AUTHORIZED_KEYS],
            FileVersion::Present {
                content: [0xdd; 32],
                metadata: [0xee; 32],
            }
        );
        for (field, bad) in [
            ("content", json!(null)),
            (
                "content",
                json!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            ),
            ("account", json!("other")),
            ("source", json!("224.0.0.1")),
            ("home_metadata", json!("broken")),
            ("extra", json!(true)),
        ] {
            let mut broken = value.clone();
            broken["snapshot"][field] = bad;
            assert!(decode_receipt(&broken).is_err(), "bad snapshot {field}");
        }
        assert!(parse_receipt(
            &serde_json::to_vec(&value).unwrap(),
            target(),
            HostTrust {
                fingerprint: None,
                ..trust()
            },
            [0xff; 32],
        )
        .is_err());
    }
}
