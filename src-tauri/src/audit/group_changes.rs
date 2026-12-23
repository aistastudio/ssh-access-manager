//! Сравнение двух соседних успешных проверок одной цели.
use super::{safe_name, valid_checked_ms, AuditResult, Report};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct GroupChanges {
    previous_ms: u64,
    previous_uid: u32,
    previous_complete: bool,
    previous_gid_zero: bool,
    added: Vec<String>,
    removed: Vec<String>,
}

impl GroupChanges {
    pub(super) fn uid_changed(&self, report: &Report) -> bool {
        self.previous_uid != report.uid
    }

    pub(super) fn compare(previous: &AuditResult, report: &Report) -> Option<Self> {
        let before = previous.report.session_groups.as_ref()?;
        let after = report.session_groups.as_ref()?;
        let mut changes = Self {
            previous_ms: previous.checked_ms,
            previous_uid: previous.report.uid,
            previous_complete: before.complete,
            previous_gid_zero: before.gid_zero,
            added: Vec::new(),
            removed: Vec::new(),
        };
        if !changes.uid_changed(report) && before.complete && after.complete {
            let before: BTreeSet<_> = previous.report.groups.iter().cloned().collect();
            let after: BTreeSet<_> = report.groups.iter().cloned().collect();
            changes.added = after.difference(&before).cloned().collect();
            changes.removed = before.difference(&after).cloned().collect();
        }
        Some(changes)
    }

    pub(super) fn valid(&self, report: &Report) -> bool {
        let Some(current) = &report.session_groups else {
            return false;
        };
        if !valid_checked_ms(self.previous_ms) {
            return false;
        }
        if self.uid_changed(report) || !self.previous_complete || !current.complete {
            return self.added.is_empty() && self.removed.is_empty();
        }
        // The reconstructed prior set must also have been a valid, complete
        // list. A wall clock adjustment can make previous_ms equal or later.
        let valid_names = |names: &[String]| {
            names.len() <= 64
                && names.iter().all(|name| safe_name(name))
                && names.windows(2).all(|pair| pair[0] < pair[1])
        };
        valid_names(&self.added)
            && valid_names(&self.removed)
            && self.added.iter().all(|name| report.groups.contains(name))
            && self
                .removed
                .iter()
                .all(|name| !report.groups.contains(name))
            && (1..=64).contains(&(report.groups.len() - self.added.len() + self.removed.len()))
    }

    pub(super) fn summary(&self, report: &Report) -> Option<GroupChangesSummary> {
        let current = report.session_groups.as_ref()?;
        let uid_changed = self.uid_changed(report);
        Some(GroupChangesSummary {
            previous_ms: self.previous_ms,
            uid_changed,
            previous_complete: self.previous_complete,
            gid_zero_changed: !uid_changed && self.previous_gid_zero != current.gid_zero,
            added_count: self.added.len(),
            removed_count: self.removed.len(),
        })
    }
}

#[derive(Serialize)]
pub(super) struct GroupChangesSummary {
    previous_ms: u64,
    uid_changed: bool,
    previous_complete: bool,
    gid_zero_changed: bool,
    added_count: usize,
    removed_count: usize,
}
