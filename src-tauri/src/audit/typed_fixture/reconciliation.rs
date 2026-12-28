//! Read-only backup reports for the disposable typed fixture.
use super::{
    ensure_revision, fixture_gate, fixture_relock, invalid, is_lowercase_hex, send,
    session_revision, AppLock,
};
use crate::audit::receipt_fixture::try_receive;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use ssh_access_core::Result;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Owner {
    Left,
    Right,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Locked,
    Unlock,
    Relock,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    mode: Mode,
    owner: Owner,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    owner: Owner,
    nonce: String,
    items: Vec<Item>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    // The catalog reaches Removed only after durably journaling an acknowledgement.
    Removed,
    Pending,
    Retained,
    Unknown,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Observation {
    Present,
    Absent,
    Changed,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Item {
    id: String,
    status: Status,
    held: bool,
    observation: Observation,
}

#[derive(Serialize)]
struct Finding {
    result: &'static str,
    reason: &'static str,
    action_en: &'static str,
    action_ru: &'static str,
}

#[derive(Serialize)]
struct ReportItem {
    #[serde(flatten)]
    item: Item,
    #[serde(flatten)]
    finding: Finding,
}

fn classify(item: &Item) -> Finding {
    use Observation::{Absent, Changed, Present};
    use Status::{Pending, Removed, Retained, Unknown};

    match (item.held, item.status, item.observation) {
        (_, _, Changed) => Finding {
            result: "intervention",
            reason: "identity_changed",
            action_en: "Preserve the observed object and investigate the identity change.",
            action_ru: "Сохраните обнаруженный объект и выясните причину изменения его идентичности.",
        },
        (true, _, Absent) => Finding {
            result: "intervention",
            reason: "held_missing",
            action_en: "The backup is missing. Keep the hold and investigate with its owner.",
            action_ru: "Копия не найдена. Сохраните запрет на удаление и вместе с инициатором выясните, что произошло.",
        },
        (true, _, Present) => Finding {
            result: "intervention",
            reason: "hold",
            action_en: "Keep the hold in place and ask its owner to review the backup.",
            action_ru: "Оставьте запрет на удаление в силе и попросите его инициатора проверить копию.",
        },
        (false, Removed, Absent) => Finding {
            result: "confirmed",
            reason: "acknowledged_removal",
            action_en: "Keep the recorded removal acknowledgement with the audit evidence.",
            action_ru: "Сохраните подтверждение удаления вместе с материалами аудита.",
        },
        (false, Retained, Present) => Finding {
            result: "confirmed",
            reason: "retained_present",
            action_en: "Keep the backup according to the retention policy.",
            action_ru: "Храните резервную копию в соответствии с политикой хранения.",
        },
        (false, Pending, Present) => Finding {
            result: "confirmed",
            reason: "pending_not_attempted",
            action_en: "Keep the pending backup and review it before authorizing a new cleanup.",
            action_ru: "Сохраните копию и проверьте её перед подтверждением новой очистки.",
        },
        (false, Unknown, Absent) => Finding {
            result: "unknown",
            reason: "unknown_absent",
            action_en: "Check for independent evidence of deletion before assigning a final status.",
            action_ru: "Проверьте независимые подтверждения удаления перед уточнением статуса.",
        },
        (false, Unknown, Present) => Finding {
            result: "unknown",
            reason: "unknown_present",
            action_en: "Verify the backup and investigate the interrupted attempt before approving cleanup.",
            action_ru: "Проверьте копию и обстоятельства прерванной попытки перед подтверждением очистки.",
        },
        (false, Removed, Present) | (false, Pending | Retained, Absent) => Finding {
            result: "intervention",
            reason: "observation_conflict",
            action_en: "Compare the audit record with guest evidence and escalate the discrepancy.",
            action_ru: "Сверьте запись аудита с данными сервера и сообщите о расхождении.",
        },
    }
}

fn report(owner: Owner, nonce: &str, response: Response) -> Result<Value> {
    if response.owner != owner || response.nonce != nonce || response.items.is_empty() {
        return Err(invalid());
    }

    let mut ids = BTreeSet::new();
    for item in &response.items {
        if !is_lowercase_hex(&item.id, 32) || !ids.insert(&item.id) {
            return Err(invalid());
        }
    }
    let items: Vec<_> = response
        .items
        .into_iter()
        .map(|item| ReportItem {
            finding: classify(&item),
            item,
        })
        .collect();
    Ok(json!({"write":false, "items":items}))
}

fn run(request: Request, observe: impl FnOnce(Value) -> Option<Response>) -> Result<Value> {
    let root = tempfile::tempdir().map_err(|_| invalid())?;
    let gate = fixture_gate(root.path())?;
    let gate = if matches!(request.mode, Mode::Locked) {
        // A new instance over the configured fixture root starts locked.
        AppLock::new(root.path().into())
    } else {
        gate
    };
    let revision = session_revision(&gate)?;
    let mut random = [0; 16];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| invalid())?;
    let nonce = format!("{:032x}", u128::from_be_bytes(random));
    ensure_revision(&gate, revision)?;
    let response = observe(json!({"action":"observe", "nonce":nonce}));
    if matches!(request.mode, Mode::Relock) {
        fixture_relock(&gate)?;
    }
    ensure_revision(&gate, revision)?;
    let result = report(request.owner, &nonce, response.ok_or_else(invalid)?)?;
    ensure_revision(&gate, revision)?;
    Ok(result)
}

pub(super) fn exchange() {
    let result = try_receive().and_then(|request| {
        run(request, |command| {
            send(command);
            try_receive()
        })
        .ok()
    });
    send(result.unwrap_or_else(|| json!({"blocked":true})));
}

#[test]
fn reconciliation_distinguishes_catalog_and_observation_pairs() {
    use Observation::{Absent, Changed, Present};
    use Status::{Pending, Removed, Retained, Unknown};

    for (status, observation, result, reason) in [
        (Removed, Absent, "confirmed", "acknowledged_removal"),
        (Removed, Present, "intervention", "observation_conflict"),
        (Removed, Changed, "intervention", "identity_changed"),
        (Pending, Absent, "intervention", "observation_conflict"),
        (Pending, Present, "confirmed", "pending_not_attempted"),
        (Pending, Changed, "intervention", "identity_changed"),
        (Retained, Absent, "intervention", "observation_conflict"),
        (Retained, Present, "confirmed", "retained_present"),
        (Retained, Changed, "intervention", "identity_changed"),
        (Unknown, Absent, "unknown", "unknown_absent"),
        (Unknown, Present, "unknown", "unknown_present"),
        (Unknown, Changed, "intervention", "identity_changed"),
    ] {
        let mut item = Item {
            id: "a".repeat(32),
            status,
            held: false,
            observation,
        };
        let finding = classify(&item);
        assert_eq!((finding.result, finding.reason), (result, reason));
        assert!(!finding.action_en.is_empty() && !finding.action_ru.is_ascii());
        item.held = true;
        let finding = classify(&item);
        assert_eq!(finding.result, "intervention");
        assert_eq!(
            finding.reason,
            match observation {
                Changed => "identity_changed",
                Absent => "held_missing",
                Present => "hold",
            }
        );
    }
}

fn sample(nonce: &str) -> Value {
    json!({
        "owner":"left", "nonce":nonce,
        "items":[{"id":"a".repeat(32), "status":"pending", "held":false, "observation":"present"}]
    })
}

#[test]
fn reconciliation_rejects_an_unbound_or_malformed_report() {
    let nonce = "b".repeat(32);
    let response = sample(&nonce);
    let collect = |response| {
        serde_json::from_value(response)
            .map_err(|_| invalid())
            .and_then(|response| report(Owner::Left, &nonce, response))
    };
    let result = collect(response.clone()).unwrap();
    assert_eq!(result["write"], false);
    assert_eq!(result["items"][0]["id"], response["items"][0]["id"]);
    assert_eq!(result["items"][0]["result"], "confirmed");

    for (key, value) in [
        ("owner", json!("right")),
        ("nonce", json!("c".repeat(32))),
        ("items", json!([])),
        ("items", json!([response["items"][0], response["items"][0]])),
        ("items", json!([{"id":"a".repeat(32)}])),
        ("write", json!(true)),
    ] {
        let mut changed = response.clone();
        changed[key] = value;
        assert!(collect(changed).is_err());
    }
    for (key, value) in [
        ("id", json!("A".repeat(32))),
        ("id", json!("a".repeat(31))),
        ("status", json!("attempted")),
        ("held", json!("false")),
        ("observation", json!("untrusted")),
        ("extra", json!(true)),
    ] {
        let mut changed = response.clone();
        changed["items"][0][key] = value;
        assert!(collect(changed).is_err());
    }
    assert!(collect(json!({"blocked":true})).is_err());
    assert!(serde_json::from_str::<Response>(
        r#"{"owner":"left","owner":"right","nonce":"","items":[]}"#
    )
    .is_err());
}

#[test]
fn reconciliation_requires_the_same_live_unlocked_session() {
    let request = |mode| Request {
        mode,
        owner: Owner::Left,
    };
    let observe = |command: Value| {
        assert_eq!(command["action"], "observe");
        let nonce = command["nonce"].as_str().unwrap();
        assert!(is_lowercase_hex(nonce, 32));
        serde_json::from_value(sample(nonce)).ok()
    };
    assert!(run(request(Mode::Locked), |_| panic!("requested while locked")).is_err());
    let result = run(request(Mode::Unlock), observe).unwrap();
    assert_eq!(result["write"], false);
    assert_eq!(result["items"][0]["reason"], "pending_not_attempted");
    assert!(run(request(Mode::Relock), observe).is_err());
}
