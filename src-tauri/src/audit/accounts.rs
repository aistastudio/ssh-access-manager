//! Bounded local account records from the two account files.
use super::{required, safe_name};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Status {
    Read,
    Partial,
    Unavailable,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Accounts {
    pub(super) status: Status,
    pub(super) groups_status: Status,
    pub(super) users: Vec<Account>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Account {
    pub(super) name: String,
    pub(super) uid: u32,
    pub(super) gid: u32,
    #[serde(deserialize_with = "required")]
    primary_group: Option<String>,
    groups: Vec<String>,
    #[serde(deserialize_with = "required")]
    home: Option<String>,
    #[serde(deserialize_with = "required")]
    shell: Option<String>,
}

fn valid_account_name(name: &str) -> bool {
    safe_name(name) && !name.starts_with('-')
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 256
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./+@-".contains(&b))
        && !path.contains("//")
        && path
            .split('/')
            .all(|segment| !matches!(segment, "." | ".."))
}

impl Account {
    fn valid(&self, status: Status, groups_status: Status) -> bool {
        valid_account_name(&self.name)
            && self.uid < u32::MAX
            && self.gid < u32::MAX
            && [&self.home, &self.shell].into_iter().all(|path| {
                path.as_deref()
                    .map_or(status == Status::Partial, valid_path)
            })
            && match groups_status {
                Status::Unavailable => self.primary_group.is_none() && self.groups.is_empty(),
                Status::Read => self.primary_group.is_some(),
                Status::Partial => true,
            }
            && self
                .primary_group
                .as_deref()
                .map_or(true, valid_account_name)
            && self.groups.len() <= 32
            && self.groups.iter().all(|group| {
                valid_account_name(group) && Some(group) != self.primary_group.as_ref()
            })
            && self.groups.windows(2).all(|pair| pair[0] < pair[1])
    }
}

impl Accounts {
    pub(super) fn valid(&self) -> bool {
        match self.status {
            Status::Unavailable => {
                return self.users.is_empty() && self.groups_status == Status::Unavailable;
            }
            Status::Read if self.users.is_empty() => return false,
            _ => {}
        }
        let mut names = BTreeSet::new();
        self.users.len() <= 128
            && self
                .users
                .iter()
                .all(|user| names.insert(&user.name) && user.valid(self.status, self.groups_status))
    }
}

pub(super) fn valid_shape(shape: &Value) -> bool {
    shape.get("accounts").map_or(true, |accounts| {
        accounts.is_object()
            && accounts["status"].is_string()
            && accounts["groups_status"].is_string()
            && accounts["users"]
                .as_array()
                .is_some_and(|users| users.iter().all(Value::is_object))
    })
}
