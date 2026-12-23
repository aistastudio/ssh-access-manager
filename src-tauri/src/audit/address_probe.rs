use super::{context_id, valid_policy, valid_policy_shape, Policy, PolicySource, Report};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) enum Address {
    #[serde(rename = "192.0.2.1")]
    Ipv4,
    #[serde(rename = "2001:db8::1")]
    Ipv6,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum AddressProbe {
    Ok {
        address: Address,
        policy: Box<Policy>,
    },
    NoContext,
    Unavailable,
    Limit,
    Dns,
    InvalidOutput,
    Timeout,
    Unsafe,
}

fn contextual(policy: &Policy) -> Option<(&PolicySource, &str)> {
    let details = policy.details.as_ref()?;
    let id = details.restrictions.as_ref()?.context_id.as_deref()?;
    (matches!(details.source, PolicySource::SshdT | PolicySource::SshdG) && context_id(id))
        .then_some((&details.source, id))
}

impl AddressProbe {
    pub(super) fn requires_context(&self) -> bool {
        !matches!(self, Self::NoContext | Self::Limit)
    }

    pub(super) fn valid(&self, report: &Report) -> bool {
        // The real addresses are not included in the report. An otherwise
        // contextual policy may have no eligible synthetic context.
        // Limit can also represent a compact output-budget fallback.
        if !self.requires_context() {
            return true;
        }
        if report.uid == 0 || report.policy_gap.is_some() {
            return false;
        }
        let Some((source, id)) = report.policy.as_ref().and_then(contextual) else {
            return false;
        };
        match self {
            Self::Ok { policy, .. } => {
                valid_policy(policy, report.uid, report.groups_for_policy())
                    && contextual(policy).is_some_and(|(other_source, other_id)| {
                        source == other_source && id != other_id
                    })
            }
            _ => true,
        }
    }
}

pub(super) fn valid_shape(report: &Value) -> bool {
    let Some(probe) = report.get("address_probe") else {
        return true;
    };
    probe
        .as_object()
        .is_some_and(|fields| match probe["status"].as_str() {
            Some("ok") => {
                fields.len() == 3
                    && probe["address"].is_string()
                    && probe["policy"].is_object()
                    && valid_policy_shape(&probe["policy"])
            }
            Some(
                "no_context" | "unavailable" | "limit" | "dns" | "invalid_output" | "timeout"
                | "unsafe",
            ) => fields.len() == 1,
            _ => false,
        })
}
