//! A receipt-bound observation of a remote marker.

use super::{cancelled, context_id, fingerprint, marker_read, pin_changed, safe_name, stale};
use super::{PreviewRequest, ScanControl};
use crate::history::{Attempt, Kind, Status};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use ssh_access_core::{
    access_plan::recovery::RecoveryReceipt, keygen::now_ms, profiles::ServerProfile,
    sshconfig::validate::validate_host_name, CoreError, ErrorCode, Result,
};

const MAX_REPLY_BYTES: usize = 4096;

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct MarkerResult {
    pub(super) checked_at_ms: u64,
    status: MarkerStatus,
    phase: Option<Phase>,
    updated_at_ms: Option<u64>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum MarkerStatus {
    Matched,
    Missing,
    Conflict,
    Stale,
    Unavailable,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Pending,
    Committed,
    RolledBack,
    Conflict,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    kind: ReplyKind,
    request_hash: String,
    account: String,
    status: ReplyStatus,
    marker: MarkerValue,
}

#[derive(Deserialize)]
enum ReplyKind {
    #[serde(rename = "marker/v1")]
    V1,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReplyStatus {
    Present,
    Missing,
    Unavailable,
}

// Require the field explicitly even for a missing or unavailable marker.
#[derive(Deserialize)]
#[serde(untagged)]
enum MarkerValue {
    Present(Marker),
    Absent(()),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    version: u8,
    operation: String,
    plan_digest: String,
    account: String,
    host: String,
    port: u16,
    host_fingerprint: String,
    started_at_ms: u64,
    updated_at_ms: u64,
    phase: Phase,
}

fn invalid() -> CoreError {
    CoreError::new(
        ErrorCode::PartialCoverage,
        "Сервер вернул неполные или некорректные данные маркера операции.",
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha256(bytes: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

fn operation(receipt: &RecoveryReceipt) -> String {
    sha256(receipt.reference().id.as_bytes())
}

fn request(receipt: &RecoveryReceipt, nonce: u128) -> Result<PreviewRequest> {
    let bytes = serde_json::to_vec(&serde_json::json!({
        "nonce": format!("{nonce:032x}"),
        "account": receipt.draft().before.account,
        "operation": operation(receipt),
    }))
    .map_err(|_| invalid())?;
    Ok(PreviewRequest { nonce, bytes })
}

fn parse(
    output: &[u8],
    receipt: &RecoveryReceipt,
    request_hash: &str,
    checked_at_ms: u64,
) -> Result<MarkerResult> {
    if output.len() > MAX_REPLY_BYTES {
        return Err(invalid());
    }
    // Serde also accepts positional structs and object-form enum tags.
    // Require named fields and plain string tags, then decode the original
    // JSON so duplicate fields are still rejected.
    let shape: Value = serde_json::from_slice(output).map_err(|_| invalid())?;
    if !shape["kind"].is_string()
        || !shape["status"].is_string()
        || !shape.get("marker").is_some_and(|marker| {
            marker.is_null() || (marker.is_object() && marker["phase"].is_string())
        })
    {
        return Err(invalid());
    }
    let Reply {
        kind: ReplyKind::V1,
        request_hash: echoed_hash,
        account,
        status,
        marker,
    } = serde_json::from_slice(output).map_err(|_| invalid())?;
    let before = &receipt.draft().before;
    if echoed_hash != request_hash || account != before.account {
        return Err(invalid());
    }
    let result = |status| MarkerResult {
        checked_at_ms,
        status,
        phase: None,
        updated_at_ms: None,
    };
    let marker = match (status, marker) {
        (ReplyStatus::Present, MarkerValue::Present(marker)) => marker,
        (ReplyStatus::Missing, MarkerValue::Absent(())) => {
            return Ok(result(MarkerStatus::Missing))
        }
        (ReplyStatus::Unavailable, MarkerValue::Absent(())) => {
            return Ok(result(MarkerStatus::Unavailable))
        }
        _ => return Err(invalid()),
    };
    if marker.version != 1
        || !context_id(&marker.operation)
        || !context_id(&marker.plan_digest)
        || !safe_name(&marker.account)
        || validate_host_name(&marker.host).is_err()
        || marker.port == 0
        || !fingerprint(&marker.host_fingerprint)
    {
        return Err(invalid());
    }
    if marker.operation != operation(receipt)
        || marker.plan_digest != hex(&receipt.reference().digest)
        || marker.account != before.account
        || marker.host != before.endpoint.host
        || marker.port != before.endpoint.port
        || marker.host_fingerprint != before.observed_host_fingerprint
        || marker.phase == Phase::Conflict
    {
        return Ok(result(MarkerStatus::Conflict));
    }
    if marker.started_at_ms != receipt.started_at_ms()
        || !(marker.started_at_ms..=checked_at_ms).contains(&marker.updated_at_ms)
    {
        return Ok(result(MarkerStatus::Stale));
    }
    Ok(MarkerResult {
        checked_at_ms,
        status: MarkerStatus::Matched,
        phase: Some(marker.phase),
        updated_at_ms: Some(marker.updated_at_ms),
    })
}

pub(super) fn read(
    profile: &ServerProfile,
    login_fingerprint: &str,
    receipt: &RecoveryReceipt,
    control: &ScanControl,
) -> Result<MarkerResult> {
    receipt.validate()?;
    let before = &receipt.draft().before;
    if profile.user != before.account
        || profile.host != before.endpoint.host
        || profile.port != before.endpoint.port
        || (login_fingerprint != receipt.login() && login_fingerprint != receipt.candidate())
    {
        return Err(stale());
    }
    if profile.host_key_fingerprint.as_deref() != Some(&before.observed_host_fingerprint) {
        return Err(pin_changed());
    }
    let mut random = [0; 16];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| CoreError::io("Генератор случайных чисел недоступен."))?;
    let request = request(receipt, u128::from_be_bytes(random))?;
    let request_hash = sha256(&request.bytes);
    let attempt = Attempt::profile(Kind::ReceiptMarker, profile)?;
    let result = marker_read(profile, login_fingerprint, request, control)
        .and_then(|output| parse(&output, receipt, &request_hash, now_ms()));
    if control.stopped() {
        attempt.complete(Ok(()), Status::Stopped)?;
        return Err(cancelled());
    }
    if result
        .as_ref()
        .is_ok_and(|value| value.status == MarkerStatus::Unavailable)
    {
        attempt.failed(ErrorCode::PartialCoverage);
        return result;
    }
    attempt.complete(result, Status::Done)
}

#[cfg(test)]
pub(super) fn marker_result(checked_at_ms: u64) -> MarkerResult {
    MarkerResult {
        checked_at_ms,
        status: MarkerStatus::Matched,
        phase: Some(Phase::Pending),
        updated_at_ms: Some(checked_at_ms),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::receipt_sample::receipt;
    use serde_json::json;
    use ssh_access_core::keys::fingerprint::fingerprint_of_blob;

    fn reply(receipt: &RecoveryReceipt) -> Value {
        let before = &receipt.draft().before;
        json!({
            "kind": "marker/v1",
            "request_hash": sha256(&request(receipt, 7).unwrap().bytes),
            "account": before.account,
            "status": "present",
            "marker": {
                "version": 1,
                "operation": operation(receipt),
                "plan_digest": hex(&receipt.reference().digest),
                "account": before.account,
                "host": before.endpoint.host,
                "port": before.endpoint.port,
                "host_fingerprint": before.observed_host_fingerprint,
                "started_at_ms": receipt.started_at_ms(),
                "updated_at_ms": receipt.started_at_ms() + 1,
                "phase": "pending"
            }
        })
    }

    fn decode(value: &Value, receipt: &RecoveryReceipt) -> Result<MarkerResult> {
        decode_bytes(&serde_json::to_vec(value).unwrap(), receipt)
    }

    fn decode_bytes(output: &[u8], receipt: &RecoveryReceipt) -> Result<MarkerResult> {
        parse(
            output,
            receipt,
            &sha256(&request(receipt, 7).unwrap().bytes),
            receipt.expires_at_ms() + 1,
        )
    }

    #[test]
    fn request_contains_only_account_nonce_and_hashed_utf8_id() {
        let receipt = receipt("проба", 5);
        let first = request(&receipt, 7).unwrap();
        let second = request(&receipt, 8).unwrap();
        assert_eq!(first.nonce, 7);
        assert_eq!(
            serde_json::from_slice::<Value>(&first.bytes).unwrap(),
            json!({
                "account": "fixture",
                "nonce": "00000000000000000000000000000007",
                "operation": "e8f1207a473aebe47d6d05ee40d6c40c5d8749ca2c2337cea817c245848b46ed"
            })
        );
        assert_ne!(sha256(&first.bytes), sha256(&second.bytes));
    }

    #[test]
    fn matches_only_expose_a_phase_and_timestamp_even_after_expiry() {
        let receipt = receipt("operation", 5);
        for phase in ["pending", "committed", "rolled_back"] {
            let mut reply = reply(&receipt);
            reply["marker"]["phase"] = json!(phase);
            assert_eq!(
                serde_json::to_value(decode(&reply, &receipt).unwrap()).unwrap(),
                json!({
                    "checked_at_ms": receipt.expires_at_ms() + 1,
                    "status": "matched",
                    "phase": phase,
                    "updated_at_ms": receipt.started_at_ms() + 1,
                })
            );
        }
        for status in ["missing", "unavailable"] {
            let mut reply = reply(&receipt);
            reply["status"] = json!(status);
            reply["marker"] = Value::Null;
            assert_eq!(
                serde_json::to_value(decode(&reply, &receipt).unwrap()).unwrap(),
                json!({
                    "checked_at_ms": receipt.expires_at_ms() + 1,
                    "status": status,
                    "phase": null,
                    "updated_at_ms": null,
                })
            );
        }
    }

    #[test]
    fn records_conflicts_without_exposing_foreign_marker_data() {
        let receipt = receipt("operation", 5);
        for (field, value) in [
            ("operation", json!("1".repeat(64))),
            ("plan_digest", json!("2".repeat(64))),
            ("account", json!("foreign")),
            ("host", json!("elsewhere.test")),
            ("port", json!(22)),
            ("host_fingerprint", json!(fingerprint_of_blob(b"foreign"))),
            ("phase", json!("conflict")),
        ] {
            let mut reply = reply(&receipt);
            reply["marker"][field] = value;
            let result = decode(&reply, &receipt).unwrap();
            assert_eq!(result.status, MarkerStatus::Conflict, "{field}");
            assert_eq!(result.phase, None);
            assert_eq!(result.updated_at_ms, None);
        }
    }

    #[test]
    fn reports_stale_for_replayed_early_late_or_future_times() {
        let receipt = receipt("operation", 5);
        let start = receipt.started_at_ms();
        for (started_at_ms, updated_at_ms) in [
            (start - 1, start),
            (start + 1, start + 1),
            (start, start - 1),
            (start, receipt.expires_at_ms() + 2),
        ] {
            let mut reply = reply(&receipt);
            reply["marker"]["started_at_ms"] = json!(started_at_ms);
            reply["marker"]["updated_at_ms"] = json!(updated_at_ms);
            let result = decode(&reply, &receipt).unwrap();
            assert_eq!(result.status, MarkerStatus::Stale);
            assert_eq!(result.phase, None);
            assert_eq!(result.updated_at_ms, None);
        }
    }

    #[test]
    fn rejects_foreign_and_malformed_replies_without_echoing_input() {
        let receipt = receipt("operation", 5);
        let valid = reply(&receipt);
        for (field, value) in [
            ("kind", json!("receipt/v1")),
            (
                "request_hash",
                json!(sha256(&request(&receipt, 8).unwrap().bytes)),
            ),
            ("account", json!("foreign")),
            ("kind", json!({"marker/v1": null})),
            ("status", json!({"present": null})),
            ("status", json!("missing")),
            ("status", json!("unavailable")),
            ("marker", Value::Null),
            ("marker", json!([])),
            ("extra", json!("private diagnostic")),
        ] {
            let mut wrong = valid.clone();
            wrong[field] = value;
            let error = decode(&wrong, &receipt).unwrap_err();
            assert_eq!(error.code, ErrorCode::PartialCoverage, "{field}");
            assert!(!error.message.contains("private diagnostic"));
        }
        for (field, value) in [
            ("version", json!(2)),
            ("version", json!(true)),
            ("operation", json!("A".repeat(64))),
            ("plan_digest", json!("1".repeat(63))),
            ("account", json!("two words")),
            ("host", json!("[2001:db8::1]")),
            ("port", json!(0)),
            ("port", json!(65536)),
            (
                "host_fingerprint",
                json!(format!("SHA256:{}B", "A".repeat(42))),
            ),
            ("started_at_ms", json!(-1)),
            ("updated_at_ms", json!(1.5)),
            ("phase", json!("done")),
            ("phase", json!({"committed": null})),
            ("extra", json!("private diagnostic")),
        ] {
            let mut wrong = valid.clone();
            wrong["marker"][field] = value;
            assert!(decode(&wrong, &receipt).is_err(), "{field}");
        }
        for field in valid.as_object().unwrap().keys() {
            let mut wrong = valid.clone();
            wrong.as_object_mut().unwrap().remove(field);
            assert!(decode(&wrong, &receipt).is_err(), "{field}");
        }
        for field in valid["marker"].as_object().unwrap().keys() {
            let mut wrong = valid.clone();
            wrong["marker"].as_object_mut().unwrap().remove(field);
            assert!(decode(&wrong, &receipt).is_err(), "{field}");
        }
        let mut missing = valid.clone();
        missing["status"] = json!("missing");
        missing.as_object_mut().unwrap().remove("marker");
        assert!(decode(&missing, &receipt).is_err());
        assert!(decode(
            &json!([
                valid["kind"],
                valid["request_hash"],
                valid["account"],
                valid["status"],
                valid["marker"],
            ]),
            &receipt,
        )
        .is_err());
        let mut positional = valid.clone();
        let marker = &valid["marker"];
        positional["marker"] = json!([
            marker["version"],
            marker["operation"],
            marker["plan_digest"],
            marker["account"],
            marker["host"],
            marker["port"],
            marker["host_fingerprint"],
            marker["started_at_ms"],
            marker["updated_at_ms"],
            marker["phase"],
        ]);
        assert!(decode(&positional, &receipt).is_err());

        let raw = valid.to_string();
        for wrong in [
            raw.replacen(
                r#""status":"present""#,
                r#""status":"present","status":"present""#,
                1,
            ),
            raw.replacen(r#""version":1"#, r#""version":1,"version":1"#, 1),
            format!("{raw}{{}}"),
            format!("{raw}{}", " ".repeat(MAX_REPLY_BYTES)),
        ] {
            assert_ne!(wrong, raw);
            assert!(decode_bytes(wrong.as_bytes(), &receipt).is_err());
        }
    }
}
