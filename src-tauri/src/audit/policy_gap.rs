//! Диагностика покрытия политики. Закрытая схема, независимая от политики.
use super::{required, PolicySource, Report, RootLogin, Switch};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    UidZero,
    InvalidContext,
    Probe,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Probe {
    NoHostKeys,
    Unsupported,
    Denied,
    Missing,
    Timeout,
    Limit,
    Failed,
    InvalidOutput,
    Dns,
    Ok,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum FileEvidence {
    Unreadable,
    Unsafe,
    TooLarge,
    Invalid,
    Read {
        include: bool,
        match_block: bool,
        #[serde(deserialize_with = "required")]
        password: Option<Switch>,
        #[serde(deserialize_with = "required")]
        keyboard: Option<Switch>,
        #[serde(deserialize_with = "required")]
        pubkey: Option<Switch>,
        #[serde(deserialize_with = "required")]
        root: Option<RootLogin>,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PolicyGap {
    reason: Reason,
    #[serde(deserialize_with = "required")]
    test: Option<Probe>,
    #[serde(deserialize_with = "required")]
    contextual: Option<Probe>,
    #[serde(deserialize_with = "required")]
    global: Option<Probe>,
    #[serde(deserialize_with = "required")]
    file: Option<FileEvidence>,
}

impl PolicyGap {
    pub(super) fn uid_zero(&self) -> bool {
        matches!(self.reason, Reason::UidZero)
    }

    pub(super) fn invalid_context(&self) -> bool {
        matches!(self.reason, Reason::InvalidContext)
    }

    pub(super) fn stops_sudo(&self) -> bool {
        matches!(self.reason, Reason::Probe)
            && (self.test == Some(Probe::Unsupported)
                || [self.test, self.contextual, self.global]
                    .iter()
                    .any(|probe| {
                        matches!(
                            probe,
                            Some(
                                Probe::Missing
                                    | Probe::Timeout
                                    | Probe::InvalidOutput
                                    | Probe::Dns
                                    | Probe::Limit
                            )
                        )
                    }))
    }

    pub(super) fn allows_sudo(&self) -> bool {
        matches!(self.reason, Reason::Probe)
            && matches!(
                self.test,
                Some(Probe::NoHostKeys | Probe::Denied | Probe::Failed)
            )
            && !self.stops_sudo()
    }

    pub(super) fn valid(&self, report: &Report) -> bool {
        let no_attempt = self.test.is_none()
            && self.contextual.is_none()
            && self.global.is_none()
            && self.file.is_none();
        match self.reason {
            Reason::UidZero => report.uid == 0 && report.policy.is_none() && no_attempt,
            Reason::InvalidContext => report.uid != 0 && report.policy.is_none() && no_attempt,
            Reason::Probe => {
                let global_policy = report
                    .policy
                    .as_ref()
                    .and_then(|p| p.details.as_ref())
                    .is_some_and(|d| matches!(d.source, PolicySource::SshdGlobal));
                report.uid != 0
                    && (report.policy.is_none() || global_policy)
                    && global_policy == (self.global == Some(Probe::Ok))
                    && self.file.is_some()
                    && self.test.is_some()
                    && valid_transition(self.test, self.contextual)
                    && valid_transition(self.contextual, self.global)
            }
        }
    }
}

fn valid_transition(current: Option<Probe>, next: Option<Probe>) -> bool {
    match current {
        None | Some(Probe::Limit | Probe::InvalidOutput | Probe::Dns) => next.is_none(),
        Some(Probe::Missing) => true,
        Some(Probe::Ok) => false,
        Some(_) => next.is_some(),
    }
}

pub(super) fn valid_shape(report: &Value) -> bool {
    let Some(gap) = report.get("policy_gap") else {
        return true;
    };
    gap.as_object().is_some_and(|fields| fields.len() == 5)
        && gap["reason"].is_string()
        && ["test", "contextual", "global"]
            .iter()
            .all(|name| gap[*name].is_string() || gap[*name].is_null())
        && (gap["file"].is_null()
            || gap["file"].as_object().is_some_and(|fields| {
                let status = fields.get("status").and_then(Value::as_str);
                match status {
                    Some("read") => {
                        fields.len() == 7
                            && gap["file"]["include"].is_boolean()
                            && gap["file"]["match_block"].is_boolean()
                            && ["password", "keyboard", "pubkey", "root"]
                                .iter()
                                .all(|name| {
                                    let value = &gap["file"][*name];
                                    value.is_null() || value.is_string()
                                })
                    }
                    Some("unreadable" | "unsafe" | "too_large" | "invalid") => fields.len() == 1,
                    _ => false,
                }
            }))
}
