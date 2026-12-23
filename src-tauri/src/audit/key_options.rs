//! Comparison of option names only. Rows are a multiset; option order within
//! an individual row is significant.
use super::{fingerprint, Key, Report, Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

type Lists = Vec<Vec<String>>;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    fingerprint: String,
    lists: Lists,
}
pub(super) type Baseline = Vec<Entry>;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    fingerprint: String,
    before: Lists,
    after: Lists,
}

fn valid_names(names: &[String]) -> bool {
    names.len() <= 32
        && names.iter().all(|name| {
            matches!(
                name.as_str(),
                "restrict"
                    | "cert-authority"
                    | "agent-forwarding"
                    | "no-agent-forwarding"
                    | "port-forwarding"
                    | "no-port-forwarding"
                    | "pty"
                    | "no-pty"
                    | "user-rc"
                    | "no-user-rc"
                    | "x11-forwarding"
                    | "no-x11-forwarding"
                    | "verify-required"
                    | "no-touch-required"
                    | "command"
                    | "environment"
                    | "expiry-time"
                    | "from"
                    | "permitlisten"
                    | "permitopen"
                    | "principals"
                    | "tunnel"
            )
        })
}

pub(super) fn valid_key(key: &Key) -> bool {
    key.options.as_ref().map_or(true, |options| {
        valid_names(options) && key.restricted != options.is_empty()
    })
}

pub(super) fn collect(report: &Report) -> Option<Baseline> {
    if !report.keys_state.complete() {
        return None;
    }
    let mut keys: BTreeMap<String, Lists> = BTreeMap::new();
    for key in &report.keys {
        let options = match &key.options {
            Some(names) => names.clone(),
            None if !key.restricted => Vec::new(),
            None => return None,
        };
        keys.entry(key.fingerprint.clone())
            .or_default()
            .push(options);
    }
    Some(
        keys.into_iter()
            .map(|(fingerprint, mut lists)| {
                lists.sort();
                Entry { fingerprint, lists }
            })
            .collect(),
    )
}

pub(super) fn compare(before: &Baseline, after: &Baseline) -> Vec<Change> {
    let before: BTreeMap<_, _> = before
        .iter()
        .map(|entry| (&entry.fingerprint, &entry.lists))
        .collect();
    after
        .iter()
        .filter_map(|entry| {
            let lists = *before.get(&entry.fingerprint)?;
            (lists != &entry.lists).then(|| Change {
                fingerprint: entry.fingerprint.clone(),
                before: lists.clone(),
                after: entry.lists.clone(),
            })
        })
        .collect()
}

fn valid_lists(lists: &Lists) -> bool {
    !lists.is_empty()
        && lists.len() <= 128
        && lists.iter().all(|names| valid_names(names))
        && lists.windows(2).all(|pair| pair[0] <= pair[1])
}

pub(super) fn valid_snapshot(snapshot: &Snapshot) -> bool {
    let Some(latest) = &snapshot.latest else {
        return false;
    };
    let current = collect(&latest.report);
    if let Some(base) = &snapshot.option_base {
        if snapshot.baselines.is_none()
            || base.len() > 128
            || base.iter().map(|entry| entry.lists.len()).sum::<usize>() > 128
            || !base
                .iter()
                .all(|entry| fingerprint(&entry.fingerprint) && valid_lists(&entry.lists))
            || !base
                .windows(2)
                .all(|pair| pair[0].fingerprint < pair[1].fingerprint)
            || snapshot.complete.as_ref().map(|(_, keys)| keys)
                != Some(
                    &base
                        .iter()
                        .map(|entry| entry.fingerprint.clone())
                        .collect::<BTreeSet<_>>(),
                )
            || (latest.report.keys_state.complete() && current.as_ref() != Some(base))
        {
            return false;
        }
    }

    let Some(changes) = &latest.option_changes else {
        return true;
    };
    let Some(current) = &current else {
        return false;
    };
    if !latest.comparable
        || snapshot.option_base.as_ref() != Some(current)
        || changes.len() > 128
        || !changes
            .windows(2)
            .all(|pair| pair[0].fingerprint < pair[1].fingerprint)
    {
        return false;
    }
    // Every unchanged common fingerprint retains its exact row multiplicity,
    // and each removed fingerprint must have had at least one row.
    let previous_minimum = latest.removed.len()
        + changes
            .iter()
            .map(|change| change.before.len())
            .sum::<usize>()
        + current
            .iter()
            .filter(|entry| {
                !latest.added.contains(&entry.fingerprint)
                    && !changes
                        .iter()
                        .any(|change| change.fingerprint == entry.fingerprint)
            })
            .map(|entry| entry.lists.len())
            .sum::<usize>();
    previous_minimum <= 128
        && changes.iter().all(|change| {
            valid_lists(&change.before)
                && valid_lists(&change.after)
                && change.before != change.after
                && !latest.added.contains(&change.fingerprint)
                && current.iter().any(|entry| {
                    entry.fingerprint == change.fingerprint && entry.lists == change.after
                })
        })
}

pub(super) fn valid_snapshot_shape(shape: &serde_json::Value) -> bool {
    let objects = |value: &serde_json::Value| {
        value.is_null()
            || value
                .as_array()
                .is_some_and(|entries| entries.iter().all(serde_json::Value::is_object))
    };
    objects(&shape["option_base"]) && objects(&shape["latest"]["option_changes"])
}
