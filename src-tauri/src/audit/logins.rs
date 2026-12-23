//! Evidence from the two account-scoped terminal databases.
use super::{required, timestamp, Report, Session};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Quality {
    Read,
    Limited,
    Partial,
    Unavailable,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LoginQuality {
    who: Quality,
    last: Quality,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Ended,
    StillLoggedIn,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct History {
    utc_offset: String,
    status: Status,
    #[serde(deserialize_with = "required")]
    end_time: Option<String>,
    #[serde(deserialize_with = "required")]
    end_utc_offset: Option<String>,
}

fn offset_minutes(offset: &str) -> Option<i64> {
    let b = offset.as_bytes();
    if b.len() != 6
        || !matches!(b[0], b'+' | b'-')
        || b[3] != b':'
        || ![b[1], b[2], b[4], b[5]].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let hours = i64::from((b[1] - b'0') * 10 + b[2] - b'0');
    let minutes = i64::from((b[4] - b'0') * 10 + b[5] - b'0');
    if hours > 14 || minutes >= 60 || (hours == 14 && minutes != 0) {
        return None;
    }
    let sign = if b[0] == b'-' { -1 } else { 1 };
    Some(sign * (hours * 60 + minutes))
}

// Both timestamps are validated as Gregorian calendar dates first. Compute
// seconds on a common UTC axis so offset changes and midnight are handled.
fn instant(time: &str, offset: &str) -> Option<i64> {
    if time.len() != 19 || !timestamp(time) {
        return None;
    }
    let number = |from: usize, to: usize| time[from..to].parse::<i64>().unwrap();
    let year = number(0, 4);
    let month = number(5, 7);
    let day = number(8, 10);
    let previous_year = year - 1;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let preceding_month_days = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let days = previous_year * 365 + previous_year / 4 - previous_year / 100
        + previous_year / 400
        + preceding_month_days[(month - 1) as usize]
        + i64::from(leap && month > 2)
        + day;
    Some(
        days * 86400 + number(11, 13) * 3600 + number(14, 16) * 60 + number(17, 19)
            - offset_minutes(offset)? * 60,
    )
}

fn valid_history(history: &History, time: &str, quality: Quality) -> bool {
    let Some(start) = instant(time, &history.utc_offset) else {
        return false;
    };
    match history.status {
        Status::Ended => history
            .end_time
            .as_deref()
            .zip(history.end_utc_offset.as_deref())
            .and_then(|(end, offset)| instant(end, offset))
            .is_some_and(|end| end >= start),
        Status::StillLoggedIn | Status::Unknown => {
            history.end_time.is_none()
                && history.end_utc_offset.is_none()
                && (history.status != Status::Unknown || quality == Quality::Partial)
        }
    }
}

fn valid_quality(quality: Quality, rows: &Option<Vec<Session>>) -> bool {
    match (quality, rows) {
        (Quality::Unavailable, None) => true,
        (Quality::Read, Some(rows)) => rows.len() <= 10,
        (Quality::Limited, Some(rows)) => rows.len() == 10,
        (Quality::Partial, Some(rows)) => (1..=10).contains(&rows.len()),
        _ => false,
    }
}

pub(super) fn valid(report: &Report) -> bool {
    if report
        .sessions
        .iter()
        .flatten()
        .any(|row| row.history.is_some())
    {
        return false;
    }
    let Some(quality) = &report.login_quality else {
        return report
            .recent
            .iter()
            .flatten()
            .all(|row| row.history.is_none());
    };
    valid_quality(quality.who, &report.sessions)
        && valid_quality(quality.last, &report.recent)
        && report.recent.iter().flatten().all(|row| {
            row.history
                .as_ref()
                .is_some_and(|history| valid_history(history, &row.time, quality.last))
        })
}

pub(super) fn valid_shape(report: &Value) -> bool {
    let quality = &report["login_quality"];
    (quality.is_null()
        || (quality.is_object() && quality["who"].is_string() && quality["last"].is_string()))
        && ["sessions", "recent"].iter().all(|name| {
            report[*name].as_array().map_or(true, |rows| {
                rows.iter().all(|row| {
                    row.get("history").map_or(true, |history| {
                        history.is_object() && history["status"].is_string()
                    })
                })
            })
        })
}

#[derive(Serialize)]
pub(super) struct LoginSummary {
    who: SourceSummary,
    last: SourceSummary,
}

#[derive(Serialize)]
struct SourceSummary {
    count: Option<usize>,
    quality: &'static str,
}

impl SourceSummary {
    fn new(rows: &Option<Vec<Session>>, quality: Option<Quality>) -> Self {
        Self {
            count: rows.as_ref().map(Vec::len),
            quality: match quality {
                Some(Quality::Read) => "read",
                Some(Quality::Limited) => "limited",
                Some(Quality::Partial) => "partial",
                Some(Quality::Unavailable) => "unavailable",
                None if rows.is_none() => "unavailable",
                None => "legacy",
            },
        }
    }
}

impl From<&Report> for LoginSummary {
    fn from(report: &Report) -> Self {
        Self {
            who: SourceSummary::new(
                &report.sessions,
                report.login_quality.as_ref().map(|q| q.who),
            ),
            last: SourceSummary::new(
                &report.recent,
                report.login_quality.as_ref().map(|q| q.last),
            ),
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::audit::{parse_report, tests::wire};
    use serde_json::json;

    pub(crate) fn extended_wire() -> Value {
        let mut report = wire();
        report["login_quality"] = json!({"who":"read", "last":"read"});
        report["recent"] = json!([{
            "tty":"pts/42", "source":"192.0.2.7", "time":"2024-02-29 23:59:59",
            "history":{
                "utc_offset":"-01:00", "status":"ended",
                "end_time":"2024-03-01 02:00:00", "end_utc_offset":"+01:00"
            }
        }]);
        report
    }

    fn accepts(value: &Value) -> bool {
        parse_report(&serde_json::to_vec(value).unwrap(), "tester").is_ok()
    }

    #[test]
    fn report_quality_matches_nullable_arrays_and_visible_counts() {
        let legacy = wire();
        assert!(accepts(&legacy));
        let valid = extended_wire();
        assert!(accepts(&valid));
        let mut duplicates = valid.clone();
        duplicates["recent"] = json!(vec![valid["recent"][0].clone(); 10]);
        duplicates["login_quality"]["last"] = json!("limited");
        assert!(accepts(&duplicates));
        for (quality, count, accepted) in [
            ("read", None, false),
            ("read", Some(0), true),
            ("read", Some(10), true),
            ("limited", Some(9), false),
            ("limited", Some(10), true),
            ("partial", None, false),
            ("partial", Some(0), false),
            ("partial", Some(1), true),
            ("partial", Some(10), true),
            ("unavailable", None, true),
            ("unavailable", Some(0), false),
        ] {
            for (name, quality_name) in [("sessions", "who"), ("recent", "last")] {
                let mut value = valid.clone();
                value["login_quality"][quality_name] = json!(quality);
                value[name] = count.map_or(Value::Null, |count| {
                    json!(vec![valid[name][0].clone(); count])
                });
                assert_eq!(accepts(&value), accepted, "{name}/{quality}/{count:?}");
            }
        }
        let mut value = valid.clone();
        value["login_quality"] = Value::Null;
        assert!(!accepts(&value));
        value["recent"] = Value::Null;
        assert!(accepts(&value));
    }

    #[test]
    fn history_validates_offsets_chronology_and_status() {
        let valid = extended_wire();
        assert!(accepts(&valid));
        for (field, invalid) in [
            ("utc_offset", json!("Z")),
            ("utc_offset", json!("+0100")),
            ("utc_offset", json!("+00:60")),
            ("utc_offset", json!("-14:01")),
            ("end_utc_offset", json!("+15:00")),
            ("end_time", json!("2024-03-01 01:59:58")),
            ("end_time", json!("2024-02-30 04:00:00")),
            ("end_time", json!("2024-03-01 02:00")),
            ("end_time", Value::Null),
            ("end_utc_offset", Value::Null),
            ("status", json!("still_logged_in")),
            ("status", json!("crash")),
        ] {
            let mut value = valid.clone();
            value["recent"][0]["history"][field] = invalid;
            assert!(!accepts(&value), "{value}");
        }
        let mut value = valid.clone();
        value["recent"][0]["history"] = json!({
            "utc_offset":"+14:00", "status":"still_logged_in",
            "end_time":null,"end_utc_offset":null
        });
        assert!(accepts(&value));
        value["recent"][0]["history"]["status"] = json!("unknown");
        assert!(!accepts(&value));
        value["login_quality"]["last"] = json!("partial");
        assert!(accepts(&value));
        value["recent"][0]["time"] = json!("2024-02-29 23:59");
        assert!(!accepts(&value));
    }

    #[test]
    fn nested_wire_shapes_and_required_history_are_strict() {
        let valid = extended_wire();
        for quality in [
            json!(["read", "read"]),
            json!({"who":"read"}),
            json!({"who":"read","last":"read","raw":"secret"}),
            json!({"who":{"read":null},"last":"read"}),
        ] {
            let mut value = valid.clone();
            value["login_quality"] = quality;
            assert!(!accepts(&value));
        }
        for history in [
            Value::Null,
            json!(["-01:00", "ended", "2024-03-01 02:00:00", "+01:00"]),
            json!({"utc_offset":"+00:00","status":"still_logged_in","end_time":null}),
            json!({"utc_offset":"+00:00","status":"still_logged_in","end_time":null,"end_utc_offset":null,"raw":"secret"}),
        ] {
            let mut value = valid.clone();
            value["recent"][0]["history"] = history;
            assert!(!accepts(&value));
        }
        let mut value = valid.clone();
        value["recent"][0]
            .as_object_mut()
            .unwrap()
            .remove("history");
        assert!(!accepts(&value));
        value = valid.clone();
        value["sessions"][0]["history"] = valid["recent"][0]["history"].clone();
        assert!(!accepts(&value));
    }
}
