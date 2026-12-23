//! Additional authorized-key files from the contextual policy of this account.
use super::{valid_keys, AuthorizedFile, Key, KeysState, PolicySource, Report};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExtraKeys {
    files: Vec<File>,
    skipped: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct File {
    path: String,
    state: KeysState,
    keys: Vec<Key>,
}

fn permitted_name(name: &str) -> bool {
    !matches!(
        name,
        "." | ".." | "config" | "known_hosts" | "environment" | "rc"
    ) && (!name.starts_with("id_") || name.ends_with(".pub"))
}

fn ssh_segment(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.@%+-".contains(&b))
        && permitted_name(name)
}

fn valid_path(path: &str, user: &str, uid: u32) -> bool {
    if path.len() > 192 || !path.is_ascii() {
        return false;
    }
    if let Some(relative) = path.strip_prefix("~/.ssh/") {
        return relative != "authorized_keys"
            && relative.split('/').count() <= 4
            && relative.split('/').all(ssh_segment);
    }
    let Some(name) = path
        .strip_prefix("/etc/ssh/authorized_keys/")
        .or_else(|| path.strip_prefix("/etc/ssh/authorized_keys.d/"))
    else {
        return false;
    };
    let uid = uid.to_string();
    let account = |name: &str| name == user || name == uid;
    ssh_segment(name) && (account(name) || name.strip_suffix(".pub").is_some_and(account))
}

impl ExtraKeys {
    pub(super) fn valid(&self, report: &Report) -> bool {
        let Some(policy) = &report.policy else {
            return false;
        };
        let Some(details) = &policy.details else {
            return false;
        };
        let mut paths = BTreeSet::new();
        report.uid != 0
            && matches!(policy.authorized_file, Some(AuthorizedFile::Other))
            && matches!(details.source, PolicySource::SshdT | PolicySource::SshdG)
            && details
                .restrictions
                .as_ref()
                .is_some_and(|r| r.context_id.is_some())
            && (self.skipped || !self.files.is_empty())
            && self.files.len() <= 4
            && self.files.iter().all(|file| {
                valid_path(&file.path, &report.user, report.uid)
                    && paths.insert(&file.path)
                    && valid_keys(&file.state, &file.keys)
            })
            && self.files.iter().map(|file| file.keys.len()).sum::<usize>() <= 128
    }
}

pub(super) fn valid_shape(shape: &Value) -> bool {
    shape.get("extra_keys").map_or(true, |extra| {
        extra.is_object()
            && extra["files"].as_array().is_some_and(|files| {
                files.iter().all(|file| {
                    file.is_object()
                        && file["state"].is_string()
                        && file["keys"]
                            .as_array()
                            .is_some_and(|keys| keys.iter().all(Value::is_object))
                })
            })
    })
}
