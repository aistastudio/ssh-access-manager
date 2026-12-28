use super::{hex, new_gate, read_message, send, LockedChallenge, Mode};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{
    collections::HashSet,
    io::{self, BufRead, Write},
};

const REVIEW_LIMIT: usize = 1024 * 1024;

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Review {
    head: Value,
    context: Value,
    revision: Value,
    items: Vec<Item>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Item {
    plan: Map<String, Value>,
    identity: Value,
    terminal: Value,
    completed_at: Value,
}

impl Review {
    fn ids(&self) -> Option<Vec<String>> {
        let mut seen = HashSet::new();
        self.items
            .iter()
            .map(|item| {
                let id = item.plan.get("id")?.as_str()?;
                (hex(id, 32) && seen.insert(id)).then(|| id.to_owned())
            })
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    mode: Mode,
    review: Review,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    review: Review,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    index: usize,
    id: String,
    review: Review,
    #[serde(default)]
    relock: bool,
}

pub(super) fn exchange(input: &mut impl BufRead, output: &mut impl Write) -> io::Result<()> {
    if input.fill_buf()?.is_empty() {
        return Ok(());
    }
    let Some(Begin { mode, review }) = read_message(input, REVIEW_LIMIT)? else {
        return send(output, json!({"approved": false}));
    };
    let Some(ids) = review.ids() else {
        return send(output, json!({"approved": false}));
    };

    let (_dir, gate) = new_gate()?;
    let mut challenge = LockedChallenge::issue(&gate, &review).map_err(io::Error::other)?;
    if !matches!(mode, Mode::Locked) {
        challenge.unlock().map_err(io::Error::other)?;
    }
    send(output, json!({"ready": true}))?;

    if input.fill_buf()?.is_empty() {
        return Ok(());
    }
    let confirm: Option<Confirm> = read_message(input, REVIEW_LIMIT)?;
    challenge.apply_mode(mode).map_err(io::Error::other)?;
    let response = confirm.as_ref().map(|message| &message.review);
    let mut unlocked = challenge.redeem(response.as_ref());
    send(output, json!({"approved": unlocked.is_some()}))?;
    if unlocked.is_none() {
        return Ok(());
    }

    let mut next = 0;
    while !input.fill_buf()?.is_empty() {
        let Some(Step {
            index,
            id,
            review: step_review,
            relock,
        }) = read_message(input, REVIEW_LIMIT)?
        else {
            return send(output, json!({"approved": false}));
        };
        if relock {
            gate.manual_lock().map_err(io::Error::other)?;
        }
        let approved = index == next
            && ids.get(next) == Some(&id)
            && step_review == review
            && unlocked
                .as_ref()
                .is_some_and(|session| session.is_current());
        if approved {
            next += 1;
        } else {
            // A denied step ends the approval for the entire batch.
            unlocked = None;
        }
        send(output, json!({"approved": approved}))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = "00000000000000000000000000000001";
    const SECOND: &str = "00000000000000000000000000000002";

    fn review() -> Value {
        json!({
            "head": {"seq": 5},
            "context": {"path": "fixture", "host": "local"},
            "revision": "snapshot",
            "items": [
                {"plan": {"id": FIRST, "source": "source1"}, "identity": {"inode": 1}, "terminal": "restored", "completed_at": 10},
                {"plan": {"id": SECOND, "source": "source2"}, "identity": {"inode": 2}, "terminal": "committed", "completed_at": 20},
            ],
        })
    }

    fn step(index: usize, id: &str) -> Value {
        json!({"index": index, "id": id, "review": review()})
    }

    fn run(mode: &str, confirmation: Value, steps: &[Value]) -> Vec<Value> {
        let input = [
            json!({"mode": mode, "review": review()}),
            json!({"review": confirmation}),
        ]
        .iter()
        .chain(steps)
        .fold(Vec::new(), |mut input, value| {
            writeln!(input, "{value}").unwrap();
            input
        });
        let mut output = Vec::new();
        exchange(&mut input.as_slice(), &mut output).unwrap();
        String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line.strip_prefix("MANAGED ").unwrap()).unwrap())
            .collect()
    }

    fn expect(output: Vec<Value>, approvals: &[bool]) {
        let mut expected = vec![json!({"ready": true})];
        expected.extend(approvals.iter().map(|result| json!({"approved": result})));
        assert_eq!(output, expected);
    }

    #[test]
    fn changed_cleanup_review_is_denied() {
        let mut altered = review();
        altered["items"][0]["plan"]["source"] = json!("different source");
        expect(run("unlock", altered, &[]), &[false]);
    }

    #[test]
    fn cleanup_can_approve_each_reviewed_item_once() {
        let steps = [step(0, FIRST), step(1, SECOND), step(1, SECOND)];
        expect(run("unlock", review(), &steps), &[true, true, true, false]);
    }

    #[test]
    fn wrong_cleanup_order_invalidates_the_batch() {
        let steps = [step(1, SECOND), step(0, FIRST)];
        expect(run("unlock", review(), &steps), &[true, false, false]);
    }

    #[test]
    fn changed_cleanup_revision_invalidates_the_batch_with_the_same_ids() {
        let mut changed = step(1, SECOND);
        changed["review"]["revision"] = json!("changed snapshot");
        let steps = [step(0, FIRST), changed, step(1, SECOND)];
        expect(run("unlock", review(), &steps), &[true, true, false, false]);
    }

    #[test]
    fn relocking_between_cleanup_steps_invalidates_the_batch() {
        let mut relock = step(1, SECOND);
        relock["relock"] = json!(true);
        let steps = [step(0, FIRST), relock, step(1, SECOND)];
        expect(run("unlock", review(), &steps), &[true, true, false, false]);
    }
}
