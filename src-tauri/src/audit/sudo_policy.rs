use super::{PolicySource, Report};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum SudoPolicy {
    Ok,
    Manual,
    ManualUnavailable,
    NotNeeded,
    UidZero,
    InvalidContext,
    Skipped,
    Unsafe,
    Missing,
    PasswordRequired,
    Denied,
    Timeout,
    Limit,
    InvalidOutput,
    Dns,
    Failed,
}

impl SudoPolicy {
    pub(super) fn valid(self, report: &Report) -> bool {
        let policy = report.policy.as_ref();
        let details = policy.and_then(|p| p.details.as_ref());
        let gap = report.policy_gap.as_ref();
        let contextual = details.is_some_and(|d| {
            matches!(d.source, PolicySource::SshdT | PolicySource::SshdG)
                && d.restrictions
                    .as_ref()
                    .is_some_and(|r| r.context_id.is_some())
        });
        let global_or_absent = policy.is_none()
            || details.is_some_and(|d| matches!(d.source, PolicySource::SshdGlobal));
        match self {
            Self::Ok | Self::Manual => {
                report.uid != 0
                    && contextual
                    && details.is_some_and(|d| matches!(d.source, PolicySource::SshdT))
                    && policy.is_some_and(|p| {
                        p.password.is_some()
                            && p.keyboard.is_some()
                            && p.pubkey.is_some()
                            && p.root.is_some()
                    })
                    && gap.is_none()
            }
            Self::NotNeeded => report.uid != 0 && contextual && gap.is_none(),
            Self::UidZero => {
                report.uid == 0 && policy.is_none() && gap.map_or(true, |g| g.uid_zero())
            }
            Self::InvalidContext => {
                report.uid != 0 && policy.is_none() && gap.map_or(true, |g| g.invalid_context())
            }
            Self::Skipped => {
                report.uid != 0 && global_or_absent && gap.map_or(true, |g| g.stops_sudo())
            }
            _ => report.uid != 0 && global_or_absent && gap.map_or(true, |g| g.allows_sudo()),
        }
    }
}
