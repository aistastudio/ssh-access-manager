use super::{fingerprint, required};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::IpAddr;

const MAX_EVENTS: usize = 32;

pub(super) fn valid_hours(hours: u32) -> bool {
    matches!(hours, 1 | 24 | 168)
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Read,
    Partial,
    Limited,
    Unavailable,
    Timeout,
    Unsafe,
    Invalid,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Accepted,
    Failed,
    Partial,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Method {
    Publickey,
    Password,
    KeyboardInteractive,
    #[serde(rename = "keyboard-interactive:pam")]
    KeyboardInteractivePam,
    Hostbased,
    GssapiWithMic,
    None,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Event {
    time_us: u64,
    outcome: Outcome,
    method: Method,
    source: String,
    port: u16,
    #[serde(deserialize_with = "required")]
    fingerprint: Option<String>,
}

fn valid_source(source: &str) -> bool {
    let Ok(ip) = source.parse::<IpAddr>() else {
        return false;
    };
    if ip.is_unspecified() {
        return false;
    }
    // Python ipaddress compresses IPv4-mapped IPv6 addresses in hex notation.
    let canonical = match ip {
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => {
            let segments = v6.segments();
            format!("::ffff:{:x}:{:x}", segments[6], segments[7])
        }
        _ => ip.to_string(),
    };
    source == canonical
}

impl Event {
    fn valid(&self, start_us: u64, end_us: u64) -> bool {
        (start_us..end_us).contains(&self.time_us)
            && self.port != 0
            && valid_source(&self.source)
            && self.fingerprint.as_deref().map_or(true, |fp| {
                matches!(self.method, Method::Publickey) && fingerprint(fp)
            })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Journal {
    pub(super) hours: u32,
    #[serde(deserialize_with = "required")]
    end_s: Option<u64>,
    status: Status,
    events: Vec<Event>,
}

impl Journal {
    pub(super) fn valid(&self) -> bool {
        if !valid_hours(self.hours) || self.events.len() > MAX_EVENTS {
            return false;
        }
        let Some(end_s) = self.end_s else {
            return matches!(self.status, Status::Invalid) && self.events.is_empty();
        };
        if !(946_684_800..=4_102_444_800).contains(&end_s) {
            return false;
        }
        if !matches!(
            self.status,
            Status::Read | Status::Partial | Status::Limited
        ) {
            return self.events.is_empty();
        }
        let start_us = (end_s - u64::from(self.hours) * 3600) * 1_000_000;
        let end_us = end_s * 1_000_000;
        self.events
            .iter()
            .all(|event| event.valid(start_us, end_us))
            && self
                .events
                .windows(2)
                .all(|pair| pair[0].time_us >= pair[1].time_us)
    }
}

pub(super) fn valid_shape(report: &Value) -> bool {
    report.get("ssh_journal").map_or(true, |journal| {
        journal.is_object()
            && journal["status"].is_string()
            && journal["events"].as_array().is_some_and(|events| {
                events.iter().all(|event| {
                    event.is_object() && event["outcome"].is_string() && event["method"].is_string()
                })
            })
    })
}

#[derive(Serialize)]
pub(super) struct JournalSummary {
    hours: u32,
    status: Status,
    accepted: usize,
    failed: usize,
    partial: usize,
}

impl From<&Journal> for JournalSummary {
    fn from(journal: &Journal) -> Self {
        let mut summary = Self {
            hours: journal.hours,
            status: journal.status,
            accepted: 0,
            failed: 0,
            partial: 0,
        };
        for event in &journal.events {
            match event.outcome {
                Outcome::Accepted => summary.accepted += 1,
                Outcome::Failed => summary.failed += 1,
                Outcome::Partial => summary.partial += 1,
            }
        }
        summary
    }
}
