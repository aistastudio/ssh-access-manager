//! Явная проверка собственного доступа через закреплённый ключ хоста.
//! За границу Rust выходят только поля проверенной схемы, никогда вывод SSH.
mod accounts;
mod address_probe;
pub(crate) mod archive;
mod comparison;
mod extra_keys;
mod group_changes;
mod key_options;
mod logins;
mod policy_gap;
mod receipt_auth;
pub(crate) use receipt_auth::authenticate_preview_backup;
pub(crate) mod receipt_check;
pub(crate) use receipt_check::selection::inspect as inspect_backup_key;
#[cfg(test)]
mod receipt_fixture;
pub(crate) mod receipt_history;
#[cfg(test)]
pub(crate) mod receipt_loopback;
pub(crate) mod receipt_marker;
#[cfg(test)]
mod receipt_sample;
#[cfg(test)]
mod typed_fixture;
// Receipt history and explicit SSH checks are read-only. Recovery and
// maintenance remain internal to the acceptance harness.
#[allow(dead_code)]
mod receipts;
#[allow(dead_code)]
pub(crate) mod recovery;
mod snapshots;
mod ssh_journal;
mod sudo_policy;
pub(crate) mod vault;

use crate::{
    connect,
    history::{Attempt, Kind, Status},
    plans::stale,
};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use comparison::{Baselines, Comparison};
use flate2::{write::ZlibEncoder, Compression};
use serde::{Deserialize, Deserializer, Serialize};
use snapshots::{Cache, Matrix, MatrixRow, WatchedUpdate};
use ssh_access_core::{
    guard, hostkey, keygen::now_ms, profile::read_optional, profiles::ServerProfile,
    sshkeygen::sh_quote, CoreError, ErrorCode, Result,
};
use std::{
    collections::{BTreeSet, HashMap},
    io::{Read, Write},
    net::IpAddr,
    ops::{Deref, DerefMut},
    process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

const MAX_OUTPUT: usize = 64 * 1024;
// The collector reads at most 1 MiB from each authorized-key file.
const MAX_KEY_LINE: u32 = 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RUNNING: usize = 4;
const TICKET_TTL: Duration = Duration::from_secs(15);

// Option в serde по умолчанию разрешает отсутствующее поле. Здесь поле
// обязательно, даже когда его значение неизвестно (null).
fn required<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum KeysState {
    Ok,
    Missing,
    Unavailable,
    Partial,
}

impl KeysState {
    fn complete(&self) -> bool {
        matches!(self, Self::Ok | Self::Missing)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Key {
    fingerprint: String,
    algorithm: String,
    line: u32,
    restricted: bool,
    #[serde(default)]
    options: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Switch {
    Yes,
    No,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum RootLogin {
    Yes,
    No,
    ProhibitPassword,
    ForcedCommandsOnly,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum RootPolicySource {
    SshdT,
    SshdG,
    Unavailable,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RootPolicy {
    source: RootPolicySource,
    #[serde(deserialize_with = "required")]
    permit_root_login: Option<RootLogin>,
}
impl RootPolicy {
    fn unavailable() -> Self {
        Self {
            source: RootPolicySource::Unavailable,
            permit_root_login: None,
        }
    }
    fn valid(&self, uid: u32) -> bool {
        match self.source {
            RootPolicySource::Unavailable => self.permit_root_login.is_none(),
            _ => uid != 0 && self.permit_root_login.is_some(),
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Methods {
    Any,
    Configured,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum AuthorizedFile {
    Standard,
    Other,
    None,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum PolicySource {
    SshdT,
    SshdG,
    SshdGlobal,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Method {
    Publickey,
    Password,
    KeyboardInteractive,
    #[serde(rename = "keyboard-interactive:pam")]
    KeyboardInteractivePam,
    #[serde(rename = "keyboard-interactive:bsdauth")]
    KeyboardInteractiveBsdauth,
    Hostbased,
    GssapiWithMic,
    None,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum CommandUser {
    Root,
    Specified,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Forwarding {
    Yes,
    No,
    Local,
    Remote,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum GatewayPorts {
    Yes,
    No,
    Clientspecified,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum ForceCommand {
    InternalSftp,
    Other,
    None,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Restrictions {
    #[serde(deserialize_with = "required")]
    context_id: Option<String>,
    #[serde(deserialize_with = "required")]
    keys_command_user: Option<CommandUser>,
    #[serde(deserialize_with = "required")]
    principals_command_user: Option<CommandUser>,
    #[serde(deserialize_with = "required")]
    disable_forwarding: Option<Switch>,
    #[serde(deserialize_with = "required")]
    agent_forwarding: Option<Switch>,
    #[serde(deserialize_with = "required")]
    x11_forwarding: Option<Switch>,
    #[serde(deserialize_with = "required")]
    permit_tty: Option<Switch>,
    #[serde(deserialize_with = "required")]
    user_rc: Option<Switch>,
    #[serde(deserialize_with = "required")]
    tcp_forwarding: Option<Forwarding>,
    #[serde(deserialize_with = "required")]
    streamlocal_forwarding: Option<Forwarding>,
    #[serde(deserialize_with = "required")]
    gateway_ports: Option<GatewayPorts>,
    #[serde(deserialize_with = "required")]
    force_command: Option<ForceCommand>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum LoginRule {
    Absent,
    Match,
    NoMatch,
    Unknown,
    Configured,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LoginRules {
    allow_users: LoginRule,
    deny_users: LoginRule,
    allow_groups: LoginRule,
    deny_groups: LoginRule,
}
impl LoginRules {
    fn valid(&self, source: &PolicySource, groups: &[String]) -> bool {
        let all = [
            &self.allow_users,
            &self.deny_users,
            &self.allow_groups,
            &self.deny_groups,
        ];
        match source {
            PolicySource::SshdGlobal => all.iter().all(|rule| {
                matches!(
                    rule,
                    LoginRule::Absent | LoginRule::Configured | LoginRule::Unknown
                )
            }),
            _ => {
                all.iter()
                    .all(|rule| !matches!(rule, LoginRule::Configured))
                    && (!groups.is_empty()
                        || [&self.allow_groups, &self.deny_groups]
                            .iter()
                            .all(|rule| matches!(rule, LoginRule::Absent | LoginRule::Unknown)))
            }
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PolicyDetails {
    source: PolicySource,
    #[serde(deserialize_with = "required")]
    use_pam: Option<Switch>,
    #[serde(deserialize_with = "required")]
    empty_passwords: Option<Switch>,
    #[serde(deserialize_with = "required")]
    strict_modes: Option<Switch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hostbased: Option<Switch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gssapi: Option<Switch>,
    #[serde(deserialize_with = "required")]
    principals_file: Option<bool>,
    #[serde(deserialize_with = "required")]
    principals_command: Option<bool>,
    #[serde(deserialize_with = "required")]
    revoked_keys: Option<bool>,
    #[serde(deserialize_with = "required")]
    standard_keys: Option<bool>,
    #[serde(deserialize_with = "required")]
    chains: Option<Vec<Vec<Method>>>,
    #[serde(default)]
    restrictions: Option<Restrictions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    login_rules: Option<LoginRules>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    #[serde(deserialize_with = "required")]
    password: Option<Switch>,
    #[serde(deserialize_with = "required")]
    keyboard: Option<Switch>,
    #[serde(deserialize_with = "required")]
    root: Option<RootLogin>,
    #[serde(deserialize_with = "required")]
    pubkey: Option<Switch>,
    #[serde(deserialize_with = "required")]
    methods: Option<Methods>,
    #[serde(deserialize_with = "required")]
    authorized_file: Option<AuthorizedFile>,
    #[serde(deserialize_with = "required")]
    keys_command: Option<bool>,
    #[serde(deserialize_with = "required")]
    ca: Option<bool>,
    // В снимках версии 1 до расширения отчёта это поле отсутствовало.
    #[serde(default)]
    details: Option<PolicyDetails>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Session {
    tty: String,
    #[serde(deserialize_with = "required")]
    source: Option<String>,
    time: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    history: Option<logins::History>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SessionGroups {
    complete: bool,
    gid_zero: bool,
    count: u32,
}
impl SessionGroups {
    fn valid(&self, groups: &[String]) -> bool {
        (1..=65_537).contains(&self.count)
            && self.count as usize >= groups.len()
            && (!self.complete || self.count as usize == groups.len())
            && groups.windows(2).all(|pair| pair[0] < pair[1])
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Report {
    user: String,
    uid: u32,
    groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_groups: Option<SessionGroups>,
    keys_state: KeysState,
    keys: Vec<Key>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    extra_keys: Option<extra_keys::ExtraKeys>,
    #[serde(deserialize_with = "required")]
    file_mode: Option<String>,
    #[serde(deserialize_with = "required")]
    dir_mode: Option<String>,
    #[serde(deserialize_with = "required")]
    file_owner_ok: Option<bool>,
    #[serde(deserialize_with = "required")]
    dir_owner_ok: Option<bool>,
    #[serde(default)]
    home_mode: Option<String>,
    #[serde(default)]
    home_owner_ok: Option<bool>,
    #[serde(deserialize_with = "required")]
    policy: Option<Policy>,
    #[serde(deserialize_with = "required")]
    sessions: Option<Vec<Session>>,
    #[serde(deserialize_with = "required")]
    recent: Option<Vec<Session>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    login_quality: Option<logins::LoginQuality>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_policy: Option<RootPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy_gap: Option<policy_gap::PolicyGap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sudo_policy: Option<sudo_policy::SudoPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accounts: Option<accounts::Accounts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address_probe: Option<address_probe::AddressProbe>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ssh_journal: Option<ssh_journal::Journal>,
}
impl Report {
    fn groups_for_policy(&self) -> &[String] {
        // The names are still useful as indicators when the collector could
        // not establish all memberships, but cannot resolve login rules.
        if self.session_groups.as_ref().is_some_and(|g| !g.complete) {
            &[]
        } else {
            &self.groups
        }
    }
}

fn invalid_report() -> CoreError {
    CoreError::new(
        ErrorCode::PartialCoverage,
        "Сервер вернул неполный или некорректный отчёт проверки.",
    )
}
fn unavailable() -> CoreError {
    CoreError::retryable(ErrorCode::PartialCoverage, "Не удалось получить отчёт по SSH. Проверьте доступность хоста, вход по ключу и наличие Python 3.")
}
fn cancelled() -> CoreError {
    CoreError::invalid("Проверка отменена.")
}
fn storage_error() -> CoreError {
    CoreError::io("Ошибка состояния проверки доступа.")
}
fn pin_changed() -> CoreError {
    CoreError::new(
        ErrorCode::HostKeyChanged,
        "Ключ хоста не подтверждён, изменился или отозван. Сверьте его независимо.",
    )
}

fn safe_name(value: &str) -> bool {
    let name = value.strip_suffix('$').unwrap_or(value);
    !name.is_empty()
        && value.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
pub(super) fn fingerprint(value: &str) -> bool {
    value.strip_prefix("SHA256:").is_some_and(|s| {
        s.len() == 43
            && STANDARD_NO_PAD
                .decode(s)
                .is_ok_and(|bytes| bytes.len() == 32 && STANDARD_NO_PAD.encode(&bytes) == s)
    })
}
fn algorithm(value: &str) -> bool {
    ssh_access_core::keys::fingerprint::KNOWN_KEY_TYPES.contains(&value)
        || matches!(
            value,
            "ssh-dss-cert-v01@openssh.com"
                | "sk-ssh-ed25519-cert-v01@openssh.com"
                | "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
        )
}
fn mode(value: &str) -> bool {
    value.len() == 4 && value.bytes().all(|b| (b'0'..=b'7').contains(&b))
}
fn context_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_checked_ms(value: u64) -> bool {
    // JavaScript Date's supported millisecond range.
    value <= 8_640_000_000_000_000
}
fn timestamp(value: &str) -> bool {
    // Серверное локальное время, без предположений о часовом поясе.
    let s = value.as_bytes();
    if !(s.len() == 16 || s.len() == 19)
        || s[4] != b'-'
        || s[7] != b'-'
        || s[10] != b' '
        || s[13] != b':'
        || (s.len() == 19 && s[16] != b':')
    {
        return false;
    }
    let number = |from: usize, to: usize| {
        let part = &s[from..to];
        if part.iter().all(u8::is_ascii_digit) {
            part.iter().fold(0, |n, b| n * 10 + u32::from(b - b'0'))
        } else {
            u32::MAX
        }
    };
    let year = number(0, 4);
    let month = number(5, 7);
    let day = number(8, 10);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    };
    (1..=9999).contains(&year)
        && (1..=days).contains(&day)
        && number(11, 13) < 24
        && number(14, 16) < 60
        && (s.len() == 16 || number(17, 19) < 60)
}
fn sessions(items: &[Session]) -> bool {
    items.len() <= 10
        && items.iter().all(|entry| {
            !entry.tty.is_empty()
                && entry.tty.len() <= 32
                && entry
                    .tty
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
                && entry
                    .source
                    .as_ref()
                    .map_or(true, |s| s.parse::<IpAddr>().is_ok())
                && timestamp(&entry.time)
        })
}
fn valid_key_metadata(r: &Report) -> bool {
    let pair = |value: &Option<String>, owner: Option<bool>| {
        value.is_some() == owner.is_some() && value.as_deref().map_or(true, mode)
    };
    if !pair(&r.file_mode, r.file_owner_ok)
        || !pair(&r.dir_mode, r.dir_owner_ok)
        || !pair(&r.home_mode, r.home_owner_ok)
        || (r.file_mode.is_some() && r.dir_owner_ok != Some(true))
        || (r.home_owner_ok == Some(false)
            && (r.dir_mode.is_some() || !matches!(r.keys_state, KeysState::Unavailable)))
    {
        return false;
    }
    match r.keys_state {
        KeysState::Ok | KeysState::Partial => {
            r.file_owner_ok == Some(true) && r.dir_owner_ok == Some(true)
        }
        KeysState::Missing => r.file_mode.is_none() && r.dir_owner_ok != Some(false),
        KeysState::Unavailable => true,
    }
}
fn valid_policy(policy: &Policy, uid: u32, groups: &[String]) -> bool {
    let Some(details) = &policy.details else {
        return true;
    };
    let standard_keys = match policy.authorized_file {
        Some(AuthorizedFile::Standard) => details.standard_keys == Some(true),
        Some(AuthorizedFile::None) => details.standard_keys == Some(false),
        None => details.standard_keys.is_none(),
        Some(AuthorizedFile::Other) => true,
    };
    // Сборщик не запрашивает политику для учётной записи с UID 0.
    uid != 0
        && standard_keys
        && details.chains.as_ref().map_or(true, |chains| {
            matches!(policy.methods, Some(Methods::Configured))
                && (1..=8).contains(&chains.len())
                && chains.iter().all(|chain| (1..=8).contains(&chain.len()))
        })
        && details.restrictions.as_ref().map_or(true, |r| {
            let context_ok = match details.source {
                PolicySource::SshdGlobal => r.context_id.is_none(),
                _ => r.context_id.as_deref().is_some_and(context_id),
            };
            context_ok
                && (r.keys_command_user.is_none() || policy.keys_command == Some(true))
                && (r.principals_command_user.is_none() || details.principals_command == Some(true))
        })
        && details.login_rules.as_ref().map_or(true, |rules| {
            details.restrictions.is_some() && rules.valid(&details.source, groups)
        })
}
fn parse_report(raw: &[u8], expected_user: &str) -> Result<Report> {
    if raw.len() > MAX_OUTPUT {
        return Err(invalid_report());
    }
    let r: Report = serde_json::from_slice(raw).map_err(|_| invalid_report())?;
    // Serde также умеет читать структуры из позиционных массивов. В wire
    // format разрешены только именованные поля, в том числе у вложенных объектов.
    let shape: serde_json::Value = serde_json::from_slice(raw).map_err(|_| invalid_report())?;
    if !valid_report_shape(&shape) {
        return Err(invalid_report());
    }
    validate_report(&r, expected_user)?;
    Ok(r)
}
fn parse_fresh_report(raw: &[u8], expected_user: &str) -> Result<Report> {
    let report = parse_report(raw, expected_user)?;
    if report.session_groups.is_none() {
        return Err(invalid_report());
    }
    Ok(report)
}
fn valid_policy_shape(policy: &serde_json::Value) -> bool {
    let details = &policy["details"];
    let restrictions = &details["restrictions"];
    (policy.is_object() || policy.is_null())
        && [
            "password",
            "keyboard",
            "root",
            "pubkey",
            "methods",
            "authorized_file",
        ]
        .iter()
        .all(|name| policy[*name].is_null() || policy[*name].is_string())
        && (details.is_null()
            || (details.is_object()
                && details["source"].is_string()
                && details.get("login_rules").map_or(true, |rules| {
                    rules
                        .as_object()
                        .is_some_and(|fields| fields.values().all(serde_json::Value::is_string))
                })
                && [
                    "use_pam",
                    "empty_passwords",
                    "strict_modes",
                    "hostbased",
                    "gssapi",
                ]
                .iter()
                .all(|name| details[*name].is_null() || details[*name].is_string())
                && details["chains"]
                    .as_array()
                    .map_or(details["chains"].is_null(), |chains| {
                        chains.iter().all(|chain| {
                            chain.as_array().is_some_and(|methods| {
                                methods.iter().all(serde_json::Value::is_string)
                            })
                        })
                    })
                && (restrictions.is_null()
                    || (restrictions.is_object()
                        && restrictions
                            .as_object()
                            .unwrap()
                            .values()
                            .all(|value| value.is_null() || value.is_string())))))
}
fn valid_report_shape(shape: &serde_json::Value) -> bool {
    let objects = |name: &str| {
        shape[name]
            .as_array()
            .map_or(shape[name].is_null(), |list| {
                list.iter().all(serde_json::Value::is_object)
            })
    };
    shape.is_object()
        && shape["keys_state"].is_string()
        && shape
            .get("session_groups")
            .map_or(true, serde_json::Value::is_object)
        && shape.get("root_policy").map_or(true, |root| {
            root.is_object()
                && root["source"].is_string()
                && (root["permit_root_login"].is_null() || root["permit_root_login"].is_string())
        })
        && valid_policy_shape(&shape["policy"])
        && address_probe::valid_shape(shape)
        && ssh_journal::valid_shape(shape)
        && objects("keys")
        && extra_keys::valid_shape(shape)
        && accounts::valid_shape(shape)
        && objects("sessions")
        && objects("recent")
        && logins::valid_shape(shape)
        && policy_gap::valid_shape(shape)
        && shape
            .get("sudo_policy")
            .map_or(true, serde_json::Value::is_string)
}
fn valid_keys(state: &KeysState, keys: &[Key]) -> bool {
    let mut lines = BTreeSet::new();
    keys.len() <= 128
        && (!matches!(state, KeysState::Missing | KeysState::Unavailable) || keys.is_empty())
        && keys.iter().all(|k| {
            (1..=MAX_KEY_LINE).contains(&k.line)
                && lines.insert(k.line)
                && fingerprint(&k.fingerprint)
                && algorithm(&k.algorithm)
                && key_options::valid_key(k)
        })
}
fn validate_report(r: &Report, expected_user: &str) -> Result<()> {
    if r.user != expected_user
        || !safe_name(&r.user)
        || r.groups.len() > 64
        || !r.groups.iter().all(|s| safe_name(s))
        || !r
            .session_groups
            .as_ref()
            .map_or(true, |g| g.valid(&r.groups))
        || !valid_keys(&r.keys_state, &r.keys)
        || !valid_key_metadata(r)
        || !r.policy.as_ref().map_or(true, |policy| {
            valid_policy(policy, r.uid, r.groups_for_policy())
        })
        || !r.sessions.as_deref().map_or(true, sessions)
        || !r.recent.as_deref().map_or(true, sessions)
        || !r
            .root_policy
            .as_ref()
            .map_or(true, |root| root.valid(r.uid))
        || !logins::valid(r)
        || !r.policy_gap.as_ref().map_or(true, |gap| gap.valid(r))
        || !r.sudo_policy.map_or(true, |status| status.valid(r))
        || !r.extra_keys.as_ref().map_or(true, |extra| extra.valid(r))
        || !r.accounts.as_ref().map_or(true, accounts::Accounts::valid)
        || !r
            .address_probe
            .as_ref()
            .map_or(true, |probe| probe.valid(r))
        || !r
            .ssh_journal
            .as_ref()
            .map_or(true, ssh_journal::Journal::valid)
    {
        return Err(invalid_report());
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditResult {
    report: Report,
    checked_ms: u64,
    #[serde(deserialize_with = "required")]
    previous_ms: Option<u64>,
    added: Vec<String>,
    removed: Vec<String>,
    coverage_lost: bool,
    comparable: bool,
    stored: bool,
    #[serde(default)]
    comparison: Option<Comparison>,
    #[serde(default)]
    option_changes: Option<Vec<key_options::Change>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group_changes: Option<group_changes::GroupChanges>,
}

// Keep local identity separate from untrusted remote fields.
#[derive(Serialize)]
pub struct AuditView {
    #[serde(flatten)]
    audit: AuditResult,
    profile_key_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    history: Vec<archive::Summary>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    #[serde(deserialize_with = "required")]
    latest: Option<AuditResult>,
    #[serde(deserialize_with = "required")]
    complete: Option<(u64, BTreeSet<String>)>,
    #[serde(default)]
    baselines: Option<Baselines>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    option_base: Option<key_options::Baseline>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    history: Vec<archive::Entry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scan_key: Option<String>,
}
impl Snapshot {
    fn record(&mut self, report: Report, checked_ms: u64) -> AuditResult {
        // Старый снимок с неполным последним отчётом не связывал базу
        // ключей с UID. Без этой связи её нельзя использовать для сравнения.
        if self.baselines.is_none()
            && self
                .latest
                .as_ref()
                .is_some_and(|latest| !latest.report.keys_state.complete())
        {
            self.complete = None;
            self.option_base = None;
        }
        let baselines = self.baselines.get_or_insert_with(|| {
            self.latest.as_ref().map_or_else(
                || Baselines::new(report.uid),
                |latest| Baselines::seed(&latest.report, latest.checked_ms),
            )
        });
        if baselines.uid != report.uid {
            *baselines = Baselines::new(report.uid);
            self.complete = None;
            self.option_base = None;
        }
        if let Some(latest) = &self.latest {
            baselines.seed_deferred_login_rules(&latest.report, latest.checked_ms, &report);
        }
        let comparison = baselines.record(&report, checked_ms);
        let group_changes = self
            .latest
            .as_ref()
            .and_then(|previous| group_changes::GroupChanges::compare(previous, &report));
        let current_options = key_options::collect(&report);
        let previous_options = self.option_base.take().or_else(|| {
            self.complete.as_ref()?;
            key_options::collect(&self.latest.as_ref()?.report)
        });
        let option_changes = previous_options
            .as_ref()
            .zip(current_options.as_ref())
            .map(|(before, after)| key_options::compare(before, after));
        self.option_base = if report.keys_state.complete() {
            current_options
        } else {
            previous_options
        };
        let complete = report.keys_state.complete();
        let keys: BTreeSet<String> = report.keys.iter().map(|k| k.fingerprint.clone()).collect();
        let mut out = AuditResult {
            report,
            checked_ms,
            previous_ms: self.complete.as_ref().map(|(ms, _)| *ms),
            added: Vec::new(),
            removed: Vec::new(),
            coverage_lost: !complete && self.complete.is_some(),
            comparable: complete && self.complete.is_some(),
            stored: false,
            comparison: Some(comparison),
            option_changes,
            group_changes,
        };
        if complete {
            if let Some((_, previous)) = &self.complete {
                out.added = keys.difference(previous).cloned().collect();
                out.removed = previous.difference(&keys).cloned().collect();
            }
            self.complete = Some((checked_ms, keys));
        }
        self.latest = Some(out.clone());
        out
    }
}
fn host_identity(host: &str) -> String {
    host.parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| host.to_ascii_lowercase())
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
struct Target {
    id: String,
    created_at_ms: u64,
    host: String,
    port: u16,
    user: String,
    pin: String,
}
impl Target {
    fn for_profile(p: &ServerProfile) -> Result<Self> {
        Ok(Self {
            id: p.id.clone(),
            created_at_ms: p.created_at_ms,
            host: host_identity(&p.host),
            port: p.port,
            user: p.user.clone(),
            pin: p.host_key_fingerprint.clone().ok_or_else(pin_changed)?,
        })
    }
}
#[derive(Clone)]
struct PreviewWindow {
    wall: std::ops::Range<u64>,
    monotonic: std::ops::Range<Instant>,
}

impl PreviewWindow {
    fn check(&self) -> Result<()> {
        if self.wall.contains(&now_ms()) && self.monotonic.contains(&Instant::now()) {
            Ok(())
        } else {
            Err(stale())
        }
    }
}

#[derive(Clone)]
struct ScanSession {
    gate: crate::app_lock::AppLock,
    revision: u64,
    preview: bool,
}

impl ScanSession {
    fn check(&self) -> Result<()> {
        if self.preview {
            self.gate.check_preview_revision(self.revision)
        } else {
            crate::app_lock::managed_plan::ensure_revision(&self.gate, self.revision)
        }
    }
}

// Управляем дочерним процессом независимо от потока IPC. При отмене
// сначала запрещаем его запуск, затем немедленно останавливаем уже запущенный.
#[derive(Default)]
pub(crate) struct ScanControl {
    stop: Arc<AtomicBool>,
    child: Mutex<Option<Child>>,
    preview_window: Option<PreviewWindow>,
    session: Option<ScanSession>,
}
impl ScanControl {
    fn for_receipt(gate: &crate::app_lock::AppLock, revision: u64) -> Self {
        Self {
            stop: Arc::default(),
            child: Mutex::default(),
            preview_window: None,
            session: Some(ScanSession {
                gate: gate.clone(),
                revision,
                preview: false,
            }),
        }
    }

    pub(crate) fn for_preview(
        wall: std::ops::Range<u64>,
        monotonic: std::ops::Range<Instant>,
    ) -> Self {
        Self {
            stop: Arc::default(),
            child: Mutex::default(),
            preview_window: Some(PreviewWindow { wall, monotonic }),
            session: None,
        }
    }

    pub(crate) fn for_preview_backup(
        wall: std::ops::Range<u64>,
        monotonic: std::ops::Range<Instant>,
        gate: &crate::app_lock::AppLock,
        revision: u64,
    ) -> Self {
        let mut control = Self::for_preview(wall, monotonic);
        control.session = Some(ScanSession {
            gate: gate.clone(),
            revision,
            preview: true,
        });
        control
    }

    pub(crate) fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
    pub(crate) fn cancel(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(child) = self
            .child
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            let _ = child.kill();
        }
    }
    fn check_remote_session(&self) -> Result<()> {
        if self.stopped() {
            return Err(cancelled());
        }
        let session = self.session.as_ref().ok_or_else(stale)?;
        if let Err(error) = session.check() {
            self.cancel();
            return Err(error);
        }
        if self.stopped() {
            return Err(cancelled());
        }
        if let Some(window) = &self.preview_window {
            window.check()?;
        }
        Ok(())
    }

    fn spawn(&self, cmd: &mut Command, piped: bool) -> Result<(ChildStdout, Option<ChildStdin>)> {
        // Refresh after all local I/O. Expiry can call cancel(), so do this
        // before taking the child mutex and recheck the stop flag inside it.
        if self.session.is_some() {
            self.check_remote_session()?;
        }
        let mut slot = self.child.lock().map_err(|_| storage_error())?;
        if self.stopped() {
            return Err(cancelled());
        }
        // History, local key checks and known_hosts preparation can outlast
        // the approval. Check both clocks at the process boundary as well.
        if let Some(window) = &self.preview_window {
            window.check()?;
        }
        let mut child = cmd
            .stdin(if piped { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| unavailable())?;
        let pipe = child.stdout.take().expect("piped stdout");
        let stdin = child.stdin.take();
        *slot = Some(child);
        Ok((pipe, stdin))
    }
    fn poll(&self) -> Result<Option<ExitStatus>> {
        self.child
            .lock()
            .map_err(|_| storage_error())?
            .as_mut()
            .ok_or_else(storage_error)?
            .try_wait()
            .map_err(|_| unavailable())
    }
    fn finish(&self, kill: bool) {
        let mut slot = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if kill {
            if let Some(child) = slot.as_mut() {
                let _ = child.kill();
            }
        }
        if let Some(mut child) = slot.take() {
            drop(slot);
            let _ = child.wait();
        }
    }
}
#[test]
fn expired_preview_cannot_spawn_after_local_setup() {
    let instant = Instant::now();
    let later = instant + Duration::from_secs(60);
    for control in [
        ScanControl::for_preview(0..1, instant..later),
        ScanControl::for_preview(0..u64::MAX, instant..instant),
        ScanControl::for_preview(u64::MAX - 1..u64::MAX, instant..later),
    ] {
        let mut command = Command::new("nonexistent-preview-fixture");
        assert_eq!(
            control.spawn(&mut command, true).unwrap_err().code,
            ErrorCode::PlanStale
        );
    }
}
#[test]
fn receipt_rechecks_the_protected_session_at_spawn() {
    use crate::app_lock::managed_plan::{fixture_gate, fixture_relock, session_revision};
    let temp = tempfile::tempdir().unwrap();
    let gate = fixture_gate(temp.path()).unwrap();
    let control = ScanControl::for_receipt(&gate, session_revision(&gate).unwrap());
    fixture_relock(&gate).unwrap();
    assert!(!control.stopped());
    let mut command = Command::new("nonexistent-receipt-fixture");
    assert_eq!(
        control.spawn(&mut command, true).unwrap_err().code,
        ErrorCode::PlanStale
    );
    assert!(control.stopped());
}

impl Drop for ScanControl {
    fn drop(&mut self) {
        self.finish(true);
    }
}
#[derive(Clone, Copy, Default)]
struct ScanOptions {
    check_root: bool,
    check_sudo: bool,
    manual_policy: Option<u128>,
    check_accounts: bool,
    compare_address: bool,
    compare_address_sudo: bool,
    journal_hours: Option<u32>,
}
impl ScanOptions {
    fn validate(self) -> Result<()> {
        if self
            .journal_hours
            .is_some_and(|hours| !ssh_journal::valid_hours(hours))
        {
            return Err(CoreError::invalid(
                "Недопустимый период чтения журнала SSH.",
            ));
        }
        if self.manual_policy.is_some() && (self.check_sudo || self.compare_address) {
            return Err(CoreError::invalid(
                "Для разовой передачи отключите запрос sudo и сравнение адресов.",
            ));
        }
        if self.compare_address_sudo && !(self.compare_address && self.check_sudo) {
            return Err(CoreError::invalid(
                "Для сравнения правил IP через sudo требуются оба разрешения.",
            ));
        }
        Ok(())
    }
}

struct Running {
    generation: u64,
    profile: ServerProfile,
    ticket: String,
    expires: Instant,
    active: bool,
    options: ScanOptions,
    control: Arc<ScanControl>,
}
impl Running {
    fn live(&self) -> bool {
        self.active || Instant::now() < self.expires
    }
}
#[derive(Default)]
struct Store {
    running: HashMap<String, Running>,
}
#[derive(Default, Clone)]
pub struct Audits {
    state: Arc<Mutex<Store>>,
    checks: Arc<Mutex<()>>,
    // Используется только рабочими потоками IPC. Отмена и выдача
    // номера проверки не ждут расшифрования и записи снимков.
    cache: Arc<Mutex<CacheSlot>>,
    generation: Arc<AtomicU64>,
}
#[derive(Default)]
struct CacheSlot {
    cache: Cache,
    generation: u64,
}
impl CacheSlot {
    fn sync(&mut self, generation: u64) {
        if self.generation != generation {
            self.cache.end_session();
            self.generation = generation;
        }
    }
}
struct CacheLease<'a> {
    audits: &'a Audits,
    guard: Option<MutexGuard<'a, CacheSlot>>,
    generation: u64,
}
impl CacheLease<'_> {
    fn current(&self) -> bool {
        self.audits.generation.load(Ordering::Acquire) == self.generation
    }
    fn check(&self) -> Result<()> {
        self.current().then_some(()).ok_or_else(cancelled)
    }
}
impl Deref for CacheLease<'_> {
    type Target = Cache;
    fn deref(&self) -> &Cache {
        &self.guard.as_ref().unwrap().cache
    }
}
impl DerefMut for CacheLease<'_> {
    fn deref_mut(&mut self) -> &mut Cache {
        &mut self.guard.as_mut().unwrap().cache
    }
}
impl Drop for CacheLease<'_> {
    fn drop(&mut self) {
        if let Some(mut slot) = self.guard.take() {
            slot.sync(self.audits.generation.load(Ordering::Acquire));
        }
        // Если shutdown сменил поколение между sync и снятием блокировки,
        // он мог не получить try_lock. Следующий владелец также делает sync.
        if !self.current() {
            self.audits.reset_idle_cache();
        }
    }
}
struct Reservation {
    generation: u64,
    store: Audits,
    host: String,
    options: ScanOptions,
    control: Arc<ScanControl>,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if let Ok(mut store) = self.store.state.lock() {
            if store
                .running
                .get(&self.host)
                .is_some_and(|r| Arc::ptr_eq(&r.control, &self.control))
            {
                store.running.remove(&self.host);
            }
        }
    }
}
impl Audits {
    // Сначала выдаём номер проверки синхронно, без чтения файлов и сети. Пока
    // клиент не получил номер, он может отменить действие, не запуская SSH.
    fn prepare(&self, p: &ServerProfile, options: ScanOptions) -> Result<String> {
        self.prepare_with_control(p, options, Arc::default())
    }

    fn prepare_with_control(
        &self,
        p: &ServerProfile,
        options: ScanOptions,
        control: Arc<ScanControl>,
    ) -> Result<String> {
        options.validate()?;
        ssh_access_core::sshconfig::validate::validate_host_name(&p.host)?;
        let host = host_identity(&p.host);
        let mut store = self.state.lock().map_err(|_| storage_error())?;
        store.running.retain(|_, run| run.live());
        if store.running.contains_key(&host) || store.running.len() >= MAX_RUNNING {
            return Err(CoreError::invalid("Проверка уже выполняется для этого хоста или достигнут лимит одновременных проверок."));
        }
        let ticket = crate::plans::id();
        store.running.insert(
            host,
            Running {
                generation: self.generation.load(Ordering::Acquire),
                profile: p.clone(),
                ticket: ticket.clone(),
                expires: Instant::now() + TICKET_TTL,
                active: false,
                options,
                control,
            },
        );
        Ok(ticket)
    }

    pub(crate) fn reserve_preview_backup(
        &self,
        profile: &ServerProfile,
        control: Arc<ScanControl>,
    ) -> Result<impl Drop> {
        let ticket = self.prepare_with_control(profile, ScanOptions::default(), control)?;
        self.claim(profile, &ticket)
    }

    fn claim(&self, p: &ServerProfile, ticket: &str) -> Result<Reservation> {
        let host = host_identity(&p.host);
        let mut store = self.state.lock().map_err(|_| storage_error())?;
        store.running.retain(|_, run| run.live());
        let run = store
            .running
            .get_mut(&host)
            .filter(|r| r.ticket == ticket && &r.profile == p)
            .ok_or_else(cancelled)?;
        if run.active {
            return Err(CoreError::invalid("Проверка уже выполняется."));
        }
        run.active = true;
        Ok(Reservation {
            generation: run.generation,
            store: self.clone(),
            host,
            options: run.options,
            control: run.control.clone(),
        })
    }
    fn cancel(&self, shown: &ServerProfile, ticket: &str) -> Result<()> {
        let mut store = self.state.lock().map_err(|_| storage_error())?;
        let host = host_identity(&shown.host);
        if let Some(run) = store
            .running
            .get(&host)
            .filter(|r| r.ticket == ticket && &r.profile == shown)
        {
            if run.active {
                run.control.cancel();
            } else {
                store.running.remove(&host);
            }
        }
        Ok(())
    }
    pub fn shutdown(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.cancel_running();
        self.reset_idle_cache();
    }
    fn reset_idle_cache(&self) {
        while let Ok(mut slot) = self.cache.try_lock() {
            let generation = self.generation.load(Ordering::Acquire);
            slot.sync(generation);
            drop(slot);
            if self.generation.load(Ordering::Acquire) == generation {
                break;
            }
        }
    }
    fn cache_for(&self, generation: u64) -> Result<CacheLease<'_>> {
        if self.generation.load(Ordering::Acquire) != generation {
            return Err(cancelled());
        }
        let mut slot = self.cache.lock().map_err(|_| storage_error())?;
        slot.sync(self.generation.load(Ordering::Acquire));
        let lease = CacheLease {
            audits: self,
            guard: Some(slot),
            generation,
        };
        lease.check()?;
        Ok(lease)
    }
    fn cancel_running(&self) {
        if let Ok(mut store) = self.state.lock() {
            store.running.retain(|_, run| {
                if run.active {
                    run.control.cancel();
                }
                run.active
            });
        }
    }
    #[cfg(test)]
    fn latest(&self, shown: &ServerProfile) -> Result<Option<AuditResult>> {
        self.latest_at(shown, self.generation.load(Ordering::Acquire))
    }
    fn latest_at(&self, shown: &ServerProfile, generation: u64) -> Result<Option<AuditResult>> {
        let mut cache = self.cache_for(generation)?;
        let dir = crate::commands::app_paths().data_dir;
        cache.check()?;
        cache.refresh(&dir);
        cache.check()?;
        let p = self.check(shown)?;
        let target = Target::for_profile(&p)?;
        cache.check()?;
        Ok(cache.latest(&target).cloned())
    }
    fn latest_view(&self, shown: &ServerProfile, generation: u64) -> Result<Option<AuditView>> {
        if self.latest_at(shown, generation)?.is_none() {
            return Ok(None);
        }
        // A saved snapshot can predate a key rotation. Compare with the current
        // approved identity, without holding the cache lock while running ssh-keygen.
        let profile_key_fingerprint = shown
            .identity_path
            .as_deref()
            .and_then(|path| crate::keygen::inspect_identity(std::path::Path::new(path)).ok())
            .map(|identity| identity.fingerprint);
        let cache = self.cache_for(generation)?;
        let p = self.check(shown)?;
        let target = Target::for_profile(&p)?;
        cache.check()?;
        Ok(cache
            .snapshot(&target)
            .and_then(|s| s.view(profile_key_fingerprint)))
    }
    #[cfg(test)]
    fn matrix(&self) -> Result<Matrix> {
        self.matrix_at(self.generation.load(Ordering::Acquire))
    }
    fn matrix_at(&self, generation: u64) -> Result<Matrix> {
        let mut cache = self.cache_for(generation)?;
        let dir = crate::commands::app_paths().data_dir;
        cache.check()?;
        cache.refresh(&dir);
        cache.check()?;
        let _checks = self.checks.lock().map_err(|_| storage_error())?;
        let rows = crate::changes::list_profiles()?
            .into_iter()
            .map(|p| MatrixRow::for_profile(p, &cache))
            .collect();
        cache.check()?;
        Ok(cache.matrix(rows))
    }
    #[cfg(test)]
    fn clear(&self, revision: &str) -> Result<()> {
        self.clear_at(revision, self.generation.load(Ordering::Acquire))
    }
    fn clear_at(&self, revision: &str, generation: u64) -> Result<()> {
        let mut cache = self.cache_for(generation)?;
        let dir = crate::commands::app_paths().data_dir;
        cache.check()?;
        cache.refresh(&dir);
        cache.check()?;
        cache.clear(&dir, revision)?;
        cache.check()?;
        // Инвалидируем и ещё не получившие claim заявки, и уже запущенные
        // проверки. Пока cache заблокирован, старый отчёт не опубликуется.
        self.cancel_running();
        drop(cache);
        Ok(())
    }
    fn update_watched_at(
        &self,
        revision: &str,
        fingerprint: &str,
        add: bool,
        generation: u64,
    ) -> Result<WatchedUpdate> {
        let mut cache = self.cache_for(generation)?;
        let dir = crate::commands::app_paths().data_dir;
        cache.check()?;
        cache.refresh(&dir);
        cache.check()?;
        let updated = cache.update_watched(&dir, revision, fingerprint, add, now_ms())?;
        cache.check()?;
        Ok(updated)
    }
    fn check(&self, shown: &ServerProfile) -> Result<ServerProfile> {
        // Параллельные аудиты не конкурируют за блокировку profiles.json.
        // Блокировку RAM не держим во время файловых операций.
        let _checks = self.checks.lock().map_err(|_| storage_error())?;
        current_profile(shown)
    }
    #[cfg(test)]
    fn scan(
        &self,
        shown: &ServerProfile,
        run: Reservation,
        remote: impl FnOnce(&ServerProfile, &ScanControl) -> Result<Report>,
    ) -> Result<AuditResult> {
        self.scan_with_persistence(shown, run, remote, Cache::persist)
    }
    #[cfg(test)]
    fn scan_with_persistence(
        &self,
        shown: &ServerProfile,
        run: Reservation,
        remote: impl FnOnce(&ServerProfile, &ScanControl) -> Result<Report>,
        persist: impl FnOnce(&mut Cache, &std::path::Path),
    ) -> Result<AuditResult> {
        self.scan_identified(
            shown,
            run,
            |p, stop| remote(p, stop).map(|r| (r, None)),
            persist,
        )
        .map(|view| view.audit)
    }
    fn scan_identified(
        &self,
        shown: &ServerProfile,
        run: Reservation,
        remote: impl FnOnce(&ServerProfile, &ScanControl) -> Result<(Report, Option<String>)>,
        persist: impl FnOnce(&mut Cache, &std::path::Path),
    ) -> Result<AuditView> {
        let p = self.check(shown)?;
        let target = Target::for_profile(&p)?;
        let kind = if run.options.manual_policy.is_some() {
            Kind::AuditManual
        } else if run.options.check_sudo {
            Kind::AuditExtended
        } else {
            Kind::Audit
        };
        let attempt = Attempt::profile(kind, &p)?;
        let dir = crate::commands::app_paths().data_dir;
        let clear_epoch = {
            let mut cache = match self.cache_for(run.generation) {
                Ok(cache) => cache,
                Err(error) => {
                    if self.generation.load(Ordering::Acquire) != run.generation {
                        attempt.complete(Ok(()), Status::Stopped)?;
                        return Err(cancelled());
                    }
                    return attempt.complete(Err(error), Status::Done);
                }
            };
            if cache.current() && !run.control.stopped() {
                cache.refresh(&dir);
            }
            if !cache.current() {
                attempt.complete(Ok(()), Status::Stopped)?;
                return Err(cancelled());
            }
            cache.clear_epoch()
        };
        let report = if run.control.stopped() {
            Err(cancelled())
        } else {
            remote(&p, &run.control).and_then(|(mut r, key)| {
                self.check(&p)?;
                if run.options.check_root {
                    r.root_policy.get_or_insert_with(RootPolicy::unavailable);
                } else if r.root_policy.is_some() {
                    return Err(invalid_report());
                }
                if r.session_groups.is_none()
                    || (run.options.check_sudo || run.options.manual_policy.is_some())
                        != r.sudo_policy.is_some()
                    || match r.sudo_policy {
                        Some(
                            sudo_policy::SudoPolicy::Manual
                            | sudo_policy::SudoPolicy::ManualUnavailable,
                        ) => run.options.manual_policy.is_none(),
                        Some(
                            sudo_policy::SudoPolicy::Ok
                            | sudo_policy::SudoPolicy::PasswordRequired
                            | sudo_policy::SudoPolicy::Denied,
                        ) => !run.options.check_sudo,
                        _ => false,
                    }
                    || run.options.check_accounts != r.accounts.is_some()
                    || run.options.compare_address != r.address_probe.is_some()
                    || run.options.journal_hours
                        != r.ssh_journal.as_ref().map(|journal| journal.hours)
                    || (!run.options.compare_address_sudo
                        && r.sudo_policy == Some(sudo_policy::SudoPolicy::Ok)
                        && r.address_probe
                            .as_ref()
                            .is_some_and(address_probe::AddressProbe::requires_context))
                {
                    return Err(invalid_report());
                }
                validate_report(&r, &p.user)?;
                Ok((r, key))
            })
        };
        // Записи параллельных сканов последовательно обновляют один кэш.
        let mut cache = match self.cache_for(run.generation) {
            Ok(cache) => cache,
            Err(error) => {
                if self.generation.load(Ordering::Acquire) != run.generation {
                    attempt.complete(Ok(()), Status::Stopped)?;
                    return Err(cancelled());
                }
                return attempt.complete(Err(error), Status::Done);
            }
        };
        if cache.current()
            && report.is_ok()
            && !run.control.stopped()
            && clear_epoch == cache.clear_epoch()
        {
            cache.refresh(&dir);
        }
        let report = report.and_then(|r| {
            self.check(&p)?;
            Ok(r)
        });
        // Отмена и публикация снимка синхронизированы одной блокировкой.
        let mut store = self.state.lock().map_err(|_| storage_error())?;
        let stopped =
            !cache.current() || run.control.stopped() || clear_epoch != cache.clear_epoch();
        let result = if stopped {
            Err(cancelled())
        } else {
            report.map(|(r, key)| cache.record_scan(target.clone(), r, now_ms(), key))
        };
        store.running.remove(&run.host);
        drop(store);
        let result = result.and_then(|_| {
            cache.check()?;
            persist(&mut cache, &dir);
            cache.check()?;
            // Системное хранилище может ждать разрешения пользователя.
            // За это время профиль или доверенный ключ мог измениться.
            self.check(&p)?;
            cache
                .snapshot(&target)
                .and_then(|s| s.view(s.scan_key.clone()))
                .ok_or_else(stale)
        });
        let stopped = stopped || !cache.current();
        drop(cache);
        if stopped {
            attempt.complete(Ok(()), Status::Stopped)?;
            return Err(cancelled());
        }
        attempt.complete(result, Status::Done)
    }
}

fn supported(p: &ServerProfile) -> bool {
    p.method == "key" && p.identity_path.is_some() && safe_name(&p.user)
}
fn trusted(p: &ServerProfile) -> bool {
    matches!(
        connect::host_trust(p.clone()).status,
        hostkey::TrustStatus::Verified
    )
}
fn current_profile(shown: &ServerProfile) -> Result<ServerProfile> {
    let p = connect::profile_by_alias(&shown.alias).map_err(|_| stale())?;
    if &p != shown {
        return Err(stale());
    }
    validate_profile(p)
}

fn validate_profile(p: ServerProfile) -> Result<ServerProfile> {
    if !supported(&p) {
        return Err(CoreError::invalid(
            "Для проверки доступа выберите сохранённый профиль со входом по ключу SSH.",
        ));
    }
    if !trusted(&p) {
        return Err(pin_changed());
    }
    Ok(p)
}

// Снимок закреплённого публичного ключа в приватном временном каталоге.
// Даже если постоянный файл заменят во время запуска, SSH увидит один
// независимо сверенный ключ, а не произвольное новое содержимое.
fn pin_snapshot(p: &ServerProfile) -> Result<String> {
    let pin = read_optional(&connect::pin_path(p))
        .map_err(|_| pin_changed())?
        .ok_or_else(pin_changed)?;
    let records = hostkey::parse_known_hosts(&pin);
    let host = if p.port == 22 {
        p.host.to_lowercase()
    } else {
        format!("[{}]:{}", p.host.to_lowercase(), p.port)
    };
    if records.len() != 1
        || records[0].marker.is_some()
        || records[0].patterns != [host.clone()]
        || p.host_key_fingerprint.as_deref() != Some(&records[0].fingerprint_sha256())
        || pin
            != format!(
                "{} {} {}\n",
                host,
                records[0].key_type,
                STANDARD.encode(&records[0].blob)
            )
    {
        return Err(pin_changed());
    }
    Ok(pin)
}

// Keep stdin closed even when a server substitutes a forced command. Compress
// only the embedded, fixed collector so its command fits Windows' argv limit.
fn collector_source() -> String {
    include_str!("audit.py")
        .split_inclusive('\n')
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect()
}

fn collector_command(options: ScanOptions) -> Result<String> {
    options.validate()?;
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(collector_source().as_bytes())
        .map_err(|_| unavailable())?;
    let payload = STANDARD.encode(encoder.finish().map_err(|_| unavailable())?);
    let code = format!("import base64,zlib;exec(zlib.decompress(base64.b64decode(\"{payload}\")))");
    let mut command = format!("exec /usr/bin/python3 -I -B -c {}", sh_quote(&code));
    if options.check_root {
        command.push_str(" --root-policy");
    }
    if options.check_sudo {
        command.push_str(" --sudo-policy");
    }
    if options.check_accounts {
        command.push_str(" --accounts");
    }
    if options.compare_address_sudo {
        command.push_str(" --compare-address-sudo");
    } else if options.compare_address {
        command.push_str(" --compare-address");
    }
    if let Some(hours) = options.journal_hours {
        command.push_str(&format!(" --journal-{hours}h"));
    }
    if let Some(token) = options.manual_policy {
        command.push_str(&format!(" --manual-{token:032x}"));
    }
    if command.len() >= 24 * 1024 {
        return Err(unavailable());
    }
    Ok(command)
}

fn scan_remote(
    p: &ServerProfile,
    control: &ScanControl,
    audits: &Audits,
    options: ScanOptions,
) -> Result<(Report, Option<String>)> {
    let (output, fingerprint) = pinned_read(p, control, collector_command(options)?, None, |_| {
        audits.check(p).map(|_| ())
    })?;
    Ok((parse_fresh_report(&output, &p.user)?, fingerprint))
}

pub(crate) struct PreviewRequest {
    pub nonce: u128,
    pub bytes: Vec<u8>,
}

/// Keep the public key out of command lines and do not forward local stdin.
pub(crate) fn preview_read(
    p: &ServerProfile,
    login_fingerprint: &str,
    request: PreviewRequest,
    control: &ScanControl,
) -> Result<Vec<u8>> {
    fixed_read(
        p,
        login_fingerprint,
        request,
        control,
        crate::preview_probe::SCRIPT,
    )
}

fn marker_read(
    p: &ServerProfile,
    login_fingerprint: &str,
    request: PreviewRequest,
    control: &ScanControl,
) -> Result<Vec<u8>> {
    fixed_read(
        p,
        login_fingerprint,
        request,
        control,
        include_str!("receipt_marker.py"),
    )
}

fn fixed_read(
    p: &ServerProfile,
    login_fingerprint: &str,
    request: PreviewRequest,
    control: &ScanControl,
    script: &'static str,
) -> Result<Vec<u8>> {
    // A preview must not repair or remove an interrupted profile journal.
    let check_profile = || {
        let profile =
            crate::changes::read_profile_snapshot(&crate::commands::app_paths().data_dir, p)
                .map_err(|_| stale())?;
        validate_profile(profile).map(drop)
    };
    check_profile()?;
    let command = format!(
        "exec /usr/bin/python3 -I -B -c {} {:032x}",
        sh_quote(script),
        request.nonce
    );
    let (output, _) = pinned_read(p, control, command, Some(request), |actual| {
        if actual != Some(login_fingerprint) {
            return Err(stale());
        }
        check_profile()
    })?;
    check_profile()?;
    Ok(output)
}

fn pinned_read(
    p: &ServerProfile,
    control: &ScanControl,
    command: String,
    input: Option<PreviewRequest>,
    check: impl FnOnce(Option<&str>) -> Result<()>,
) -> Result<(Vec<u8>, Option<String>)> {
    let pin = pin_snapshot(p)?;
    let (mut args, fingerprint) = connect::ssh_args_with_identity(p, None).map_err(|e| {
        if e.code == ErrorCode::HostKeyChanged {
            pin_changed()
        } else {
            CoreError::new(
                e.code,
                "Не удалось подготовить профиль со входом по ключу SSH.",
            )
        }
    })?;
    let dir = tempfile::tempdir().map_err(|_| storage_error())?;
    guard::set_mode(dir.path(), 0o700).map_err(|_| storage_error())?;
    let path = dir.path().join("known_hosts");
    guard::write_private_file(&path, &pin).map_err(|_| storage_error())?;
    let path = path.to_string_lossy();
    #[cfg(windows)]
    let path = path.replace('\\', "/");
    ssh_access_core::sshconfig::validate::validate_identity_path(&path)
        .map_err(|_| storage_error())?;
    let known_hosts = args
        .iter_mut()
        .find(|arg| arg.starts_with("UserKnownHostsFile="))
        .ok_or_else(storage_error)?;
    *known_hosts = format!("UserKnownHostsFile=\"{path}\"");
    args.push(command);
    #[cfg(windows)]
    let mut cmd = ssh_access_core::sshkeygen::background_command(
        &ssh_access_core::sshkeygen::windows_openssh("ssh.exe")?,
    );
    #[cfg(not(windows))]
    let mut cmd = Command::new("/usr/bin/ssh");
    cmd.env_clear();
    for key in [
        "HOME",
        "USER",
        "SSH_AUTH_SOCK",
        "SystemRoot",
        "USERPROFILE",
        "TEMP",
        "TMP",
        "LOCALAPPDATA",
        "APPDATA",
    ] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd.env("LC_ALL", "C");
    if input.is_none() {
        cmd.arg("-n");
    }
    cmd.args([
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "LogLevel=ERROR",
    ]);
    cmd.args(args);
    // Повторная сверка непосредственно перед запуском. Ответ из старого
    // профиля также не публикуется, если профиль изменился во время проверки.
    check(fingerprint.as_deref())?;
    if pin != pin_snapshot(p)? {
        return Err(pin_changed());
    }
    let output = bounded_output_with_input(&mut cmd, control, TIMEOUT, input)?;
    Ok((output, fingerprint))
}

#[cfg(all(test, unix))]
fn bounded_output(cmd: &mut Command, control: &ScanControl, timeout: Duration) -> Result<Vec<u8>> {
    bounded_output_with_input(cmd, control, timeout, None)
}

fn bounded_output_with_input(
    cmd: &mut Command,
    control: &ScanControl,
    timeout: Duration,
    input: Option<PreviewRequest>,
) -> Result<Vec<u8>> {
    let (mut pipe, stdin) = control.spawn(cmd, input.is_some())?;
    let (sender, receiver) = mpsc::sync_channel(1);
    let reader = std::thread::Builder::new().spawn(move || {
        let result = (|| -> std::io::Result<Vec<u8>> {
            if let Some(request) = input {
                // A forced command may consume stdin instead of running the probe.
                // Wait for this invocation's greeting before writing anything.
                let mut greeting = [0; 39];
                pipe.read_exact(&mut greeting)?;
                if greeting != format!("READY {:032x}\n", request.nonce).as_bytes() {
                    return Err(std::io::ErrorKind::InvalidData.into());
                }
                let mut stdin = stdin.ok_or(std::io::ErrorKind::BrokenPipe)?;
                stdin.write_all(&request.bytes)?;
            }
            let mut output = Vec::new();
            pipe.take((MAX_OUTPUT + 1) as u64)
                .read_to_end(&mut output)?;
            Ok(output)
        })();
        let _ = sender.send(result);
    });
    if reader.is_err() {
        control.finish(true);
        return Err(unavailable());
    }
    let deadline = Instant::now() + timeout;
    let result = (|| {
        let mut output = None;
        loop {
            if control.stopped() {
                return Err(cancelled());
            }
            if Instant::now() >= deadline {
                return Err(unavailable());
            }
            if output.is_none() {
                match receiver.recv_timeout(Duration::from_millis(25)) {
                    Ok(Ok(bytes)) if bytes.len() <= MAX_OUTPUT => output = Some(bytes),
                    Ok(_) => return Err(invalid_report()),
                    Err(mpsc::RecvTimeoutError::Disconnected) => return Err(unavailable()),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
            } else {
                std::thread::sleep(Duration::from_millis(25));
            }
            if let Some(status) = control.poll()? {
                if !status.success() {
                    return Err(unavailable());
                }
                if let Some(bytes) = output {
                    return Ok(bytes);
                }
            }
        }
    })();
    control.finish(result.is_err());
    if control.stopped() {
        Err(cancelled())
    } else {
        result
    }
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn prepare_access_audit(
    shown: ServerProfile,
    check_root: Option<bool>,
    check_sudo: Option<bool>,
    manual_policy: Option<String>,
    check_accounts: Option<bool>,
    compare_address: Option<bool>,
    compare_address_sudo: Option<bool>,
    journal_hours: Option<u32>,
    audits: tauri::State<'_, Audits>,
) -> Result<String> {
    audits.prepare(
        &shown,
        ScanOptions {
            check_root: check_root.unwrap_or_default(),
            check_sudo: check_sudo.unwrap_or_default(),
            manual_policy: manual_policy
                .map(|value| {
                    if value.len() != 32 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(invalid_report());
                    }
                    u128::from_str_radix(&value, 16).map_err(|_| invalid_report())
                })
                .transpose()?,
            check_accounts: check_accounts.unwrap_or_default(),
            compare_address: compare_address.unwrap_or_default(),
            compare_address_sudo: compare_address_sudo.unwrap_or_default(),
            journal_hours,
        },
    )
}
#[tauri::command]
pub async fn audit_access(
    shown: ServerProfile,
    ticket: String,
    audits: tauri::State<'_, Audits>,
) -> Result<AuditView> {
    let audits = audits.inner().clone();
    let run = audits.claim(&shown, &ticket)?;
    let options = run.options;
    crate::blocking(move || {
        audits.scan_identified(
            &shown,
            run,
            |p, stop| scan_remote(p, stop, &audits, options),
            Cache::persist,
        )
    })
    .await
}
#[tauri::command]
pub async fn last_access_audit(
    shown: ServerProfile,
    audits: tauri::State<'_, Audits>,
) -> Result<Option<AuditView>> {
    let audits = audits.inner().clone();
    let generation = audits.generation.load(Ordering::Acquire);
    crate::blocking(move || audits.latest_view(&shown, generation)).await
}
#[tauri::command]
pub async fn access_matrix(audits: tauri::State<'_, Audits>) -> Result<Matrix> {
    let audits = audits.inner().clone();
    let generation = audits.generation.load(Ordering::Acquire);
    crate::blocking(move || audits.matrix_at(generation)).await
}
#[tauri::command]
pub async fn clear_access_audits(revision: String, audits: tauri::State<'_, Audits>) -> Result<()> {
    let audits = audits.inner().clone();
    let generation = audits.generation.load(Ordering::Acquire);
    crate::blocking(move || audits.clear_at(&revision, generation)).await
}
#[tauri::command]
pub async fn update_watched_fingerprint(
    revision: String,
    fingerprint: String,
    add: bool,
    audits: tauri::State<'_, Audits>,
) -> Result<WatchedUpdate> {
    let audits = audits.inner().clone();
    let generation = audits.generation.load(Ordering::Acquire);
    crate::blocking(move || audits.update_watched_at(&revision, &fingerprint, add, generation))
        .await
}
#[tauri::command]
pub fn cancel_access_audit(
    shown: ServerProfile,
    ticket: String,
    audits: tauri::State<'_, Audits>,
) -> Result<()> {
    audits.cancel(&shown, &ticket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use ssh_access_core::{
        connect::{ConnectDraft, LoginMethod, Target as DraftTarget},
        keys::fingerprint::fingerprint_of_blob,
        profiles,
    };

    pub(super) fn wire() -> Value {
        json!({
            "user": "tester", "uid": 1000, "groups": ["tester", "wheel"],
            "keys_state": "ok", "keys": [{
                "fingerprint": fingerprint_of_blob(b"key-a"), "algorithm": "ssh-ed25519", "line": 1, "restricted": false, "options": null
            }], "file_mode": "0600", "dir_mode": "0700",
            "file_owner_ok": true, "dir_owner_ok": true,
            "home_mode": "0755", "home_owner_ok": true,
            "policy": {
                "password":"no", "keyboard":null, "root":"prohibit-password", "pubkey":"yes",
                "methods":"configured", "authorized_file":"standard", "keys_command":false, "ca":null,
                "details": {
                    "source":"sshd_t", "use_pam":"yes", "empty_passwords":"no",
                    "strict_modes":null, "principals_file":false, "principals_command":null,
                    "revoked_keys":true, "standard_keys":true,
                    "chains":[["publickey","publickey"],["publickey","keyboard-interactive:pam"]],
                    "restrictions":null
                }
            },
            "sessions": [{"tty":"pts/0", "source":"2001:db8::1", "time":"2024-02-29 12:34"}], "recent": null
        })
    }
    pub(super) fn restricted_wire(context: Option<&str>) -> Value {
        let mut v = wire();
        v["policy"]["keys_command"] = json!(true);
        v["policy"]["details"]["principals_command"] = json!(true);
        v["policy"]["details"]["source"] = json!(if context.is_some() {
            "sshd_t"
        } else {
            "sshd_global"
        });
        v["policy"]["details"]["restrictions"] = json!({
            "context_id": context,
            "keys_command_user": "root",
            "principals_command_user": "specified",
            "disable_forwarding": "no",
            "agent_forwarding": "yes",
            "x11_forwarding": "no",
            "permit_tty": "yes",
            "user_rc": null,
            "tcp_forwarding": "local",
            "streamlocal_forwarding": "remote",
            "gateway_ports": "clientspecified",
            "force_command": "internal-sftp",
        });
        v
    }

    pub(super) fn login_rules_wire(context: Option<&str>) -> Value {
        let mut v = restricted_wire(context);
        v["policy"]["details"]["login_rules"] = json!({
            "allow_users": if context.is_some() { "match" } else { "configured" },
            "deny_users": "absent",
            "allow_groups": if context.is_some() { "no_match" } else { "configured" },
            "deny_groups": "unknown"
        });
        v
    }

    pub(super) fn address_wire() -> Value {
        let mut v = login_rules_wire(Some(&"a".repeat(64)));
        v["policy"]["password"] = json!("yes");
        v["policy"]["keyboard"] = json!("no");
        let mut synthetic = v["policy"].clone();
        synthetic["password"] = json!("no");
        synthetic["details"]["restrictions"]["context_id"] = json!("b".repeat(64));
        synthetic["details"]["login_rules"]["allow_users"] = json!("no_match");
        v["address_probe"] = json!({
            "status":"ok", "address":"192.0.2.1", "policy":synthetic
        });
        v
    }

    pub(super) fn extra_keys_wire() -> Value {
        let mut v = restricted_wire(Some(&"a".repeat(64)));
        v["policy"]["authorized_file"] = json!("other");
        v["extra_keys"] = json!({
            "files": [{
                "path": "~/.ssh/authorized_keys2",
                "state": "ok",
                "keys": [{
                    "fingerprint": fingerprint_of_blob(b"extra-key"),
                    "algorithm": "ssh-ed25519", "line": 1, "restricted": false, "options": []
                }]
            }],
            "skipped": false
        });
        v
    }

    #[test]
    fn key_line_numbers_are_bounded_by_collector_file_limit() {
        let valid = extra_keys_wire();
        for pointer in ["/keys/0/line", "/extra_keys/files/0/keys/0/line"] {
            let mut v = valid.clone();
            *v.pointer_mut(pointer).unwrap() = json!(MAX_KEY_LINE);
            assert!(decode(&v).is_ok(), "{pointer}");
            for line in [MAX_KEY_LINE + 1, u32::MAX] {
                *v.pointer_mut(pointer).unwrap() = json!(line);
                assert!(decode(&v).is_err(), "{pointer}: {line}");
            }
        }
    }

    #[test]
    fn extra_keys_wire_guards() {
        let valid = extra_keys_wire();
        assert!(decode(&valid).is_ok());
        assert!(decode(&wire()).unwrap().extra_keys.is_none());
        let mut v = valid.clone();
        v["policy"]["details"]["source"] = json!("sshd_g");
        assert!(decode(&v).is_ok());
        for path in [
            "~/.ssh/authorized_keys2",
            "~/.ssh/keys-1",
            "~/.ssh/extra/keys_1/guest@work%a+1/id_ecdsa.pub",
            "/etc/ssh/authorized_keys/tester",
            "/etc/ssh/authorized_keys/tester.pub",
            "/etc/ssh/authorized_keys.d/1000",
            "/etc/ssh/authorized_keys.d/1000.pub",
        ] {
            let mut v = valid.clone();
            v["extra_keys"]["files"][0]["path"] = json!(path);
            assert!(decode(&v).is_ok(), "{path}");
        }
        for path in [
            "/home/tester/.ssh/authorized_keys2",
            "~/.ssh/authorized_keys",
            "~/.ssh/../authorized_keys2",
            "~/.ssh/./keys",
            "~/.ssh/.extra",
            "~/.ssh//keys",
            "~/.ssh/keys/",
            "~/.ssh/key*",
            "~/.ssh/key\\a",
            "~/.ssh/keys/rc",
            "~/.ssh/config",
            "~/.ssh/known_hosts/keys",
            "~/.ssh/environment",
            "~/.ssh/id_ed25519",
            "~/.ssh/id_ed25519/keys",
            "~/.ssh/a/b/c/d/e",
            "~/.ssh/é",
            "/etc/ssh/authorized_keys.d/root",
            "/etc/ssh/authorized_keys/01000",
            "/etc/ssh/authorized_keys/../tester",
            "/etc/ssh/authorized_keys/tester/keys",
            "/etc/ssh/authorized_keys.d/tester.pub.pub",
            "/other/tester",
        ] {
            let mut v = valid.clone();
            v["extra_keys"]["files"][0]["path"] = json!(path);
            assert!(decode(&v).is_err(), "{path}");
        }
        for path in [
            format!("~/.ssh/{}", "a".repeat(65)),
            format!(
                "~/.ssh/{}/{}/{}",
                "a".repeat(64),
                "b".repeat(64),
                "c".repeat(56)
            ),
        ] {
            let mut v = valid.clone();
            v["extra_keys"]["files"][0]["path"] = json!(path);
            assert!(decode(&v).is_err());
        }
        let mut v = valid.clone();
        v["extra_keys"]["files"][0]["path"] = json!(format!(
            "~/.ssh/{}/{}/{}",
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(55)
        ));
        assert!(decode(&v).is_ok());
        for (path, bad) in [
            ("/extra_keys", Value::Null),
            ("/extra_keys", json!([[], true])),
            ("/extra_keys/skipped", json!("true")),
            ("/extra_keys/files", Value::Null),
            ("/extra_keys/files", json!([])),
            ("/extra_keys/files/0", json!(["~/.ssh/keys", "ok", []])),
            ("/extra_keys/files/0/state", json!({"ok":null})),
            ("/extra_keys/files/0/state", json!("missing")),
            ("/extra_keys/files/0/state", json!("unavailable")),
            ("/extra_keys/files/0/keys/0/fingerprint", json!("secret")),
            ("/extra_keys/files/0/keys/0/algorithm", json!("unknown")),
            ("/extra_keys/files/0/keys/0/line", json!(0)),
            (
                "/extra_keys/files/0/keys/0/options",
                json!(["command=secret"]),
            ),
            (
                "/extra_keys/files/0/keys/0",
                json!(["SHA256:foo", "ssh-ed25519", 1, false, []]),
            ),
            ("/uid", json!(0)),
            ("/policy", Value::Null),
            ("/policy/authorized_file", json!("standard")),
            ("/policy/details", Value::Null),
            ("/policy/details/restrictions", Value::Null),
            ("/policy/details/restrictions/context_id", Value::Null),
        ] {
            let mut v = valid.clone();
            *v.pointer_mut(path).unwrap() = bad;
            assert!(decode(&v).is_err(), "{path}");
        }
        let mut global = valid.clone();
        global["policy"]["details"]["source"] = json!("sshd_global");
        global["policy"]["details"]["restrictions"]["context_id"] = Value::Null;
        assert!(decode(&global).is_err());
        for pointer in [
            "/extra_keys",
            "/extra_keys/files/0",
            "/extra_keys/files/0/keys/0",
        ] {
            let mut v = valid.clone();
            v.pointer_mut(pointer).unwrap()["comment"] = json!("secret");
            assert!(decode(&v).is_err());
        }
        for pointer in ["/extra_keys", "/extra_keys/files/0"] {
            for name in valid.pointer(pointer).unwrap().as_object().unwrap().keys() {
                let mut v = valid.clone();
                v.pointer_mut(pointer)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove(name);
                assert!(decode(&v).is_err(), "{name}");
            }
        }
        let mut skipped = valid.clone();
        skipped["extra_keys"] = json!({"files": [], "skipped":true});
        assert!(decode(&skipped).is_ok());
        for state in ["missing", "unavailable", "partial", "ok"] {
            let mut v = valid.clone();
            v["extra_keys"]["files"][0]["state"] = json!(state);
            v["extra_keys"]["files"][0]["keys"] = json!([]);
            assert!(decode(&v).is_ok(), "{state}");
        }

        for user in ["config", ".tester", "tester$"] {
            let mut v = valid.clone();
            v["user"] = json!(user);
            v["extra_keys"]["files"][0]["path"] = json!(format!("/etc/ssh/authorized_keys/{user}"));
            assert!(parse_report(&serde_json::to_vec(&v).unwrap(), user).is_err());
        }
        let user = "a".repeat(64);
        let mut v = valid.clone();
        v["user"] = json!(user);
        v["extra_keys"]["files"][0]["path"] = json!(format!("/etc/ssh/authorized_keys/{user}"));
        assert!(parse_report(&serde_json::to_vec(&v).unwrap(), &user).is_ok());
        v["extra_keys"]["files"][0]["path"] = json!(format!("/etc/ssh/authorized_keys/{user}.pub"));
        assert!(parse_report(&serde_json::to_vec(&v).unwrap(), &user).is_err());
    }

    #[test]
    fn extra_keys_limits_and_per_file_line_numbers() {
        let mut v = extra_keys_wire();
        let file = v["extra_keys"]["files"][0].clone();
        let key = file["keys"][0].clone();
        v["extra_keys"]["files"] = json!([file.clone(), file.clone()]);
        assert!(decode(&v).is_err());
        v["extra_keys"]["files"][1]["path"] = json!("/etc/ssh/authorized_keys/tester");
        assert!(decode(&v).is_ok());
        v["extra_keys"]["files"][0]["keys"] = json!([key.clone(), key.clone()]);
        assert!(decode(&v).is_err());
        v["extra_keys"]["files"][0]["keys"] = json!((1..=127)
            .map(|line| {
                let mut k = key.clone();
                k["line"] = json!(line);
                k
            })
            .collect::<Vec<_>>());
        let standard_key = v["keys"][0].clone();
        v["keys"] = json!((1..=128)
            .map(|line| {
                let mut k = standard_key.clone();
                k["line"] = json!(line);
                k
            })
            .collect::<Vec<_>>());
        assert!(serde_json::to_vec(&v).unwrap().len() < MAX_OUTPUT);
        assert!(decode(&v).is_ok());
        for line in [2, 3] {
            let mut k = key.clone();
            k["line"] = json!(line);
            v["extra_keys"]["files"][1]["keys"]
                .as_array_mut()
                .unwrap()
                .push(k);
            assert!(decode(&v).is_err());
        }
        v["extra_keys"]["files"] = json!((0..4)
            .map(|n| {
                let mut f = file.clone();
                f["path"] = json!(format!("~/.ssh/extra-{n}"));
                f
            })
            .collect::<Vec<_>>());
        assert!(decode(&v).is_ok());
        v["extra_keys"]["files"].as_array_mut().unwrap().push(file);
        assert!(decode(&v).is_err());
    }

    pub(super) fn gap_wire() -> Value {
        let mut v = wire();
        v["policy"] = Value::Null;
        v["policy_gap"] = json!({
            "reason":"probe", "test":"no_host_keys", "contextual":"unsupported",
            "global":"denied", "file":{
                "status":"read", "include":true, "match_block":false,
                "password":"yes", "keyboard":null, "pubkey":"no", "root":"prohibit-password"
            }
        });
        v
    }

    #[test]
    fn policy_gap_wire_shape_and_consistency() {
        let valid = gap_wire();
        assert_eq!(
            serde_json::to_value(decode(&valid).unwrap()).unwrap(),
            valid
        );
        for field in valid["policy_gap"].as_object().unwrap().keys() {
            let mut v = valid.clone();
            v["policy_gap"].as_object_mut().unwrap().remove(field);
            assert!(decode(&v).is_err(), "{field}");
        }
        for field in valid["policy_gap"]["file"].as_object().unwrap().keys() {
            let mut v = valid.clone();
            v["policy_gap"]["file"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(decode(&v).is_err(), "{field}");
        }
        for (path, value) in [
            ("/uid", json!(0)),
            ("/policy_gap", Value::Null),
            ("/policy_gap", json!([])),
            ("/policy_gap/reason", json!({"probe":null})),
            ("/policy_gap/reason", json!("uid_zero")),
            ("/policy_gap/test", Value::Null),
            ("/policy_gap/test", json!("ok")),
            ("/policy_gap/test", json!("invalid_output")),
            ("/policy_gap/contextual", json!("ok")),
            ("/policy_gap/contextual", Value::Null),
            ("/policy_gap/contextual", json!("limit")),
            ("/policy_gap/global", json!("ok")),
            ("/policy_gap/global", Value::Null),
            ("/policy_gap/global", json!({"denied":null})),
            ("/policy_gap/file", Value::Null),
            (
                "/policy_gap/file",
                json!({"status":"unsafe","path":"/SECRET"}),
            ),
            ("/policy_gap/file", json!(["unsafe"])),
            ("/policy_gap/file/password", json!({"yes":null})),
            ("/policy_gap/file/root", json!("without-password")),
            ("/policy_gap/file/include", json!(1)),
        ] {
            let mut v = valid.clone();
            *v.pointer_mut(path).unwrap() = value;
            assert!(decode(&v).is_err(), "{path}");
        }
        let mut v = valid.clone();
        v["policy_gap"]["extra"] = json!(false);
        assert!(decode(&v).is_err());
        let mut v = valid.clone();
        v["policy_gap"]["file"]["extra"] = json!("redacted");
        assert!(decode(&v).is_err());
        for status in ["unreadable", "unsafe", "too_large", "invalid"] {
            let mut v = valid.clone();
            v["policy_gap"]["file"] = json!({"status":status});
            assert!(decode(&v).is_ok());
        }
        for stop in ["invalid_output", "limit", "dns", "missing"] {
            let mut v = valid.clone();
            v["policy_gap"]["test"] = json!(stop);
            v["policy_gap"]["contextual"] = Value::Null;
            v["policy_gap"]["global"] = Value::Null;
            assert!(decode(&v).is_ok());
            v["policy_gap"]["test"] = json!("denied");
            v["policy_gap"]["contextual"] = json!(stop);
            assert!(decode(&v).is_ok());
        }
        for (uid, reason) in [(0, "uid_zero"), (1000, "invalid_context")] {
            let mut v = valid.clone();
            v["uid"] = json!(uid);
            v["policy_gap"] = json!({
                "reason":reason, "test":null, "contextual":null, "global":null, "file":null
            });
            assert!(decode(&v).is_ok());
            v["policy_gap"]["file"] = json!({"status":"unsafe"});
            assert!(decode(&v).is_err());
        }
        let mut v = restricted_wire(None);
        v["policy_gap"] = valid["policy_gap"].clone();
        assert!(decode(&v).is_err());
        v["policy_gap"]["global"] = json!("ok");
        assert!(decode(&v).is_ok());
        v["policy"] = restricted_wire(Some(&"a".repeat(64)))["policy"].clone();
        assert!(decode(&v).is_err());
        let mut bytes = serde_json::to_vec(&valid).unwrap();
        bytes.resize(MAX_OUTPUT, b' ');
        assert!(parse_report(&bytes, "tester").is_ok());
        bytes.push(b' ');
        assert!(parse_report(&bytes, "tester").is_err());
    }

    #[test]
    fn login_rules_validate_scope_shape_and_group_evidence() {
        let valid = login_rules_wire(Some(&"a".repeat(64)));
        assert_eq!(
            serde_json::to_value(decode(&valid).unwrap()).unwrap(),
            valid
        );
        let mut v = valid.clone();
        v["policy"]["details"]["source"] = json!("sshd_g");
        assert!(decode(&v).is_ok());
        let rules = &valid["policy"]["details"]["login_rules"];
        for field in rules.as_object().unwrap().keys() {
            let mut v = valid.clone();
            v["policy"]["details"]["login_rules"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(decode(&v).is_err());
            for bad in [
                json!("configured"),
                json!("SECRET-group"),
                json!({"match":null}),
                Value::Null,
            ] {
                let mut v = valid.clone();
                v["policy"]["details"]["login_rules"][field] = bad;
                let err = decode(&v).unwrap_err();
                assert_eq!(err.code, ErrorCode::PartialCoverage);
                assert!(!err.message.contains("SECRET"));
            }
        }
        for bad in [
            Value::Null,
            json!(["match", "absent", "no_match", "unknown"]),
            json!({"allow_users":"match","deny_users":"absent","allow_groups":"no_match","deny_groups":"unknown","name":"SECRET"}),
        ] {
            let mut v = valid.clone();
            v["policy"]["details"]["login_rules"] = bad;
            assert!(decode(&v).is_err());
        }
        let mut v = valid.clone();
        v["policy"]["details"]["restrictions"] = Value::Null;
        assert!(decode(&v).is_err());
        v["policy"]["details"]
            .as_object_mut()
            .unwrap()
            .remove("restrictions");
        assert!(decode(&v).is_err());
        let mut v = valid.clone();
        v["uid"] = json!(0);
        assert!(decode(&v).is_err());
        let mut v = valid;
        v["groups"] = json!([]);
        assert!(decode(&v).is_err());
        v["policy"]["details"]["login_rules"]["allow_groups"] = json!("match");
        assert!(decode(&v).is_err());
        v["policy"]["details"]["login_rules"]["allow_groups"] = json!("unknown");
        assert!(decode(&v).is_ok());
        v["policy"]["details"]["login_rules"]["allow_groups"] = json!("absent");
        assert!(decode(&v).is_ok());

        let mut global = login_rules_wire(None);
        global["groups"] = json!([]);
        assert_eq!(
            serde_json::to_value(decode(&global).unwrap()).unwrap(),
            global
        );
        for field in ["allow_users", "deny_users", "allow_groups", "deny_groups"] {
            for bad in ["match", "no_match"] {
                let mut v = global.clone();
                v["policy"]["details"]["login_rules"][field] = json!(bad);
                assert!(decode(&v).is_err());
            }
        }
        let mut empty_global = global.clone();
        for rule in empty_global["policy"]["details"]["login_rules"]
            .as_object_mut()
            .unwrap()
            .values_mut()
        {
            *rule = json!("absent");
        }
        assert_eq!(
            serde_json::to_value(decode(&empty_global).unwrap()).unwrap(),
            empty_global
        );
        global["policy"]["details"]["restrictions"] = Value::Null;
        assert!(decode(&global).is_err());
        assert!(
            serde_json::to_value(decode(&wire()).unwrap()).unwrap()["policy"]["details"]
                .get("login_rules")
                .is_none()
        );
    }

    #[test]
    fn restrictions_accept_only_bounded_scope_consistent_evidence() {
        let valid = restricted_wire(Some(&"a".repeat(64)));
        assert_eq!(
            serde_json::to_value(decode(&valid).unwrap()).unwrap(),
            valid
        );
        assert!(decode(&restricted_wire(None)).is_ok());
        let mut v = valid.clone();
        v["policy"]["details"]["source"] = json!("sshd_g");
        assert!(decode(&v).is_ok());
        let fields = valid["policy"]["details"]["restrictions"]
            .as_object()
            .unwrap();
        for field in fields.keys() {
            let mut v = valid.clone();
            v["policy"]["details"]["restrictions"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(decode(&v).is_err(), "missing {field}");
        }
        for (field, value) in [
            ("context_id", json!(null)),
            ("context_id", json!("A".repeat(64))),
            ("context_id", json!("a".repeat(63))),
            ("keys_command_user", json!("actual-user")),
            ("principals_command_user", json!("root extra")),
            ("disable_forwarding", json!({"yes": null})),
            ("agent_forwarding", json!("local")),
            ("x11_forwarding", json!(true)),
            ("permit_tty", json!("")),
            ("user_rc", json!("unknown")),
            ("tcp_forwarding", json!("all")),
            ("streamlocal_forwarding", json!("maybe")),
            ("gateway_ports", json!("client")),
            ("force_command", json!("internal-sftp -d /SECRET")),
            ("path", json!("/SECRET")),
        ] {
            let mut v = valid.clone();
            v["policy"]["details"]["restrictions"][field] = value;
            let err = decode(&v).unwrap_err();
            assert_eq!(err.code, ErrorCode::PartialCoverage);
            assert!(!err.message.contains("SECRET"));
        }
        let mut v = valid.clone();
        v["policy"]["details"]["restrictions"] = json!([
            "a".repeat(64),
            "root",
            "specified",
            "no",
            "yes",
            "no",
            "yes",
            null,
            "local",
            "remote",
            "clientspecified",
            "internal-sftp"
        ]);
        assert!(decode(&v).is_err());
        let mut v = valid.clone();
        v["policy"]["details"]["source"] = json!("sshd_global");
        assert!(decode(&v).is_err());
        let mut v = valid.clone();
        v["policy"]["keys_command"] = json!(false);
        assert!(decode(&v).is_err());
        let mut v = valid.clone();
        v["policy"]["details"]["principals_command"] = Value::Null;
        assert!(decode(&v).is_err());
        let mut v = valid;
        v["policy"]["details"]["restrictions"]
            .as_object_mut()
            .unwrap()
            .clear();
        assert!(decode(&v).is_err());
        v["policy"]["details"]["restrictions"] = Value::Null;
        assert!(decode(&v).is_ok());
        v["policy"]["details"]
            .as_object_mut()
            .unwrap()
            .remove("restrictions");
        assert!(decode(&v).is_ok());
    }
    fn decode(value: &Value) -> Result<Report> {
        parse_report(&serde_json::to_vec(value).unwrap(), "tester")
    }
    fn fresh_decode(value: &Value) -> Result<Report> {
        let mut fresh = value.clone();
        fresh["session_groups"] = json!({
            "complete": true,
            "gid_zero": false,
            "count": value["groups"].as_array().unwrap().len(),
        });
        parse_fresh_report(&serde_json::to_vec(&fresh).unwrap(), "tester")
    }
    fn report() -> Report {
        fresh_decode(&wire()).unwrap()
    }

    #[test]
    fn fresh_session_groups_required_and_validated() {
        let mut value = wire();
        let fresh = |v: &Value| parse_fresh_report(&serde_json::to_vec(v).unwrap(), "tester");
        assert!(decode(&value).unwrap().session_groups.is_none());
        assert!(fresh(&value).is_err());
        value["session_groups"] = json!({"complete":true,"gid_zero":false,"count":2});
        assert_eq!(serde_json::to_value(fresh(&value).unwrap()).unwrap(), value);
        for bad in [
            Value::Null,
            json!([true, false, 2]),
            json!({"complete":true,"gid_zero":false}),
            json!({"complete":true,"gid_zero":false,"count":2,"extra":"secret"}),
            json!({"complete":1,"gid_zero":false,"count":2}),
            json!({"complete":true,"gid_zero":"false","count":2}),
            json!({"complete":true,"gid_zero":null,"count":2}),
            json!({"complete":true,"gid_zero":false,"count":2.0}),
            json!({"complete":false,"gid_zero":false,"count":0}),
            json!({"complete":false,"gid_zero":false,"count":-1}),
            json!({"complete":false,"gid_zero":false,"count":1}),
            json!({"complete":true,"gid_zero":false,"count":3}),
            json!({"complete":false,"gid_zero":true,"count":65_538}),
        ] {
            let mut invalid = value.clone();
            invalid["session_groups"] = bad;
            assert!(fresh(&invalid).is_err(), "{invalid}");
            assert!(decode(&invalid).is_err());
        }
        let raw = serde_json::to_string(&value)
            .unwrap()
            .replace("\"gid_zero\":false", "\"gid_zero\":false,\"gid_zero\":true");
        assert!(parse_fresh_report(raw.as_bytes(), "tester").is_err());

        for bad_groups in [json!(["wheel", "tester"]), json!(["tester", "tester"])] {
            for complete in [true, false] {
                let mut invalid = value.clone();
                invalid["groups"] = bad_groups.clone();
                invalid["session_groups"]["complete"] = json!(complete);
                assert!(fresh(&invalid).is_err());
            }
        }
        value["session_groups"] = json!({"complete":false,"gid_zero":true,"count":65_537});
        value["groups"] = json!([]);
        assert!(fresh(&value).is_ok());
        value["groups"] = json!((0..64).map(|i| format!("group{i:02}")).collect::<Vec<_>>());
        value["session_groups"]["count"] = json!(65);
        assert!(fresh(&value).is_ok());
        value["session_groups"]["count"] = json!(64);
        assert!(fresh(&value).is_ok()); // account primary group may have changed
        value["groups"] = json!(["root"]);
        value["session_groups"] = json!({"complete":true,"gid_zero":false,"count":1});
        assert!(fresh(&value).is_ok()); // group name and numeric GID are independent
    }

    #[test]
    fn incomplete_session_groups_cannot_resolve_scoped_group_rules() {
        let mut value = address_wire();
        value["session_groups"] = json!({"complete":false,"gid_zero":true,"count":3});
        let fresh = |v: &Value| parse_fresh_report(&serde_json::to_vec(v).unwrap(), "tester");
        assert!(fresh(&value).is_err());
        value["policy"]["details"]["login_rules"]["allow_groups"] = json!("unknown");
        assert!(fresh(&value).is_err());
        value["address_probe"]["policy"]["details"]["login_rules"]["allow_groups"] =
            json!("absent");
        assert!(fresh(&value).is_ok());
        value["address_probe"]["policy"]["details"]["login_rules"]["deny_groups"] = json!("match");
        assert!(fresh(&value).is_err());

        let mut global = login_rules_wire(None);
        global["session_groups"] = value["session_groups"].clone();
        assert!(fresh(&global).is_ok());
    }

    #[test]
    fn fresh_scan_does_not_store_legacy_report() {
        let fixture = Fixture::new();
        let p = profile("127.0.0.1");
        fixture.save_profiles(std::slice::from_ref(&p));
        let audits = Audits::default();
        let ticket = audits.prepare(&p, ScanOptions::default()).unwrap();
        let run = audits.claim(&p, &ticket).unwrap();
        let error = audits.scan(&p, run, |_, _| decode(&wire())).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialCoverage);
        assert!(audits.latest(&p).unwrap().is_none());
        let first = scan_fixture(&audits, &p, report());
        assert!(first.stored);
        assert_eq!(first.report.session_groups.unwrap().count, 2);
    }

    pub(super) fn journal_wire() -> Value {
        let mut v = wire();
        v["ssh_journal"] = json!({
            "hours":24,"end_s":1_700_000_000u64,"status":"read",
            "events":[
                {"time_us":1_699_999_999_123_456u64,"outcome":"accepted","method":"publickey",
                    "source":"192.0.2.33","port":4242,"fingerprint":fingerprint_of_blob(b"journal-key")},
                {"time_us":1_699_999_999_123_456u64,"outcome":"failed","method":"password",
                    "source":"2001:db8::33","port":65535,"fingerprint":null},
                {"time_us":1_699_999_000_654_321u64,"outcome":"partial","method":"keyboard-interactive:pam",
                    "source":"::ffff:c000:201","port":1,"fingerprint":null}
            ]
        });
        v
    }

    #[test]
    fn ssh_journal_wire_validation() {
        let original = journal_wire();
        let r = decode(&original).unwrap();
        assert_eq!(
            serde_json::to_value(r.ssh_journal).unwrap(),
            original["ssh_journal"]
        );
        let mut duplicates = original.clone();
        let events = duplicates["ssh_journal"]["events"].as_array_mut().unwrap();
        events.insert(1, events[0].clone());
        assert!(decode(&duplicates).is_ok());
        for (path, bad) in [
            ("/ssh_journal", Value::Null),
            ("/ssh_journal", json!([24, 1_700_000_000u64, "read", []])),
            ("/ssh_journal/hours", json!(12)),
            ("/ssh_journal/hours", json!(24.0)),
            ("/ssh_journal/end_s", json!(null)),
            ("/ssh_journal/end_s", json!(946_684_799u64)),
            ("/ssh_journal/end_s", json!(4_102_444_801u64)),
            ("/ssh_journal/status", json!("ok")),
            ("/ssh_journal/status", json!({"read":null})),
            ("/ssh_journal/status", json!("timeout")),
            ("/ssh_journal/events", json!(null)),
            (
                "/ssh_journal/events/0",
                json!([1, "failed", "none", "192.0.2.1", 1, null]),
            ),
            (
                "/ssh_journal/events/0/time_us",
                json!(1_700_000_000_000_000u64),
            ),
            (
                "/ssh_journal/events/2/time_us",
                json!((1_700_000_000u64 - 86_400) * 1_000_000 - 1),
            ),
            (
                "/ssh_journal/events/1/time_us",
                json!(1_699_999_999_999_999u64),
            ),
            ("/ssh_journal/events/0/outcome", json!("session")),
            ("/ssh_journal/events/0/outcome", json!({"accepted":null})),
            ("/ssh_journal/events/0/method", json!({"publickey":null})),
            ("/ssh_journal/events/0/method", json!("password")),
            ("/ssh_journal/events/1/method", json!("unknown")),
            ("/ssh_journal/events/0/source", json!("0.0.0.0")),
            ("/ssh_journal/events/0/source", json!("::")),
            ("/ssh_journal/events/0/source", json!("fe80::1%eth0")),
            ("/ssh_journal/events/0/source", json!("2001:0DB8::33")),
            ("/ssh_journal/events/0/source", json!("192.000.2.33")),
            ("/ssh_journal/events/0/source", json!("host.example")),
            ("/ssh_journal/events/0/source", json!("::ffff:192.0.2.1")),
            ("/ssh_journal/events/0/port", json!(0)),
            ("/ssh_journal/events/0/port", json!(65536)),
            ("/ssh_journal/events/0/fingerprint", json!("SHA256:garbage")),
            (
                "/ssh_journal/events/1/fingerprint",
                original["ssh_journal"]["events"][0]["fingerprint"].clone(),
            ),
        ] {
            let mut v = original.clone();
            *v.pointer_mut(path).unwrap() = bad;
            assert!(decode(&v).is_err(), "{path}");
        }
        for field in ["hours", "end_s", "status", "events"] {
            let mut v = original.clone();
            v["ssh_journal"].as_object_mut().unwrap().remove(field);
            assert!(decode(&v).is_err(), "{field}");
        }
        for field in [
            "time_us",
            "outcome",
            "method",
            "source",
            "port",
            "fingerprint",
        ] {
            let mut v = original.clone();
            v["ssh_journal"]["events"][1]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(decode(&v).is_err(), "{field}");
        }
        let mut v = original.clone();
        v["ssh_journal"]["events"][0]["raw_message"] = json!("sensitive");
        assert!(decode(&v).is_err());
        let mut v = original.clone();
        v["ssh_journal"]["diagnostic"] = json!("sensitive");
        assert!(decode(&v).is_err());
        let mut v = original.clone();
        v["ssh_journal"]["events"] = json!(vec![original["ssh_journal"]["events"][0].clone(); 32]);
        assert!(decode(&v).is_ok());
        v["ssh_journal"]["events"]
            .as_array_mut()
            .unwrap()
            .push(original["ssh_journal"]["events"][0].clone());
        assert!(decode(&v).is_err());
        for status in [
            "read",
            "partial",
            "limited",
            "unavailable",
            "timeout",
            "unsafe",
            "invalid",
        ] {
            for hours in [1, 24, 168] {
                let mut v = wire();
                v["ssh_journal"] =
                    json!({"hours":hours,"end_s":1_700_000_000u64,"status":status,"events":[]});
                assert!(decode(&v).is_ok());
                v["ssh_journal"]["end_s"] = Value::Null;
                assert_eq!(decode(&v).is_ok(), status == "invalid");
            }
        }
        let mut v = original;
        v["ssh_journal"]["events"][2]["time_us"] = json!((1_700_000_000u64 - 86_400) * 1_000_000);
        assert!(decode(&v).is_ok());
    }

    #[test]
    fn ssh_journal_ticket_consent_and_snapshot_lifecycle() {
        let fixture = Fixture::new();
        let p = profile("127.0.0.1");
        fixture.save_profiles(std::slice::from_ref(&p));
        let audits = Audits::default();
        let value = journal_wire();
        let known = fresh_decode(&value).unwrap();
        let opted_in = ScanOptions {
            journal_hours: Some(24),
            ..Default::default()
        };
        let normal = ScanOptions::default();
        let stale_ticket = audits.prepare(&p, opted_in).unwrap();
        audits.cancel(&p, &stale_ticket).unwrap();
        let ticket = audits.prepare(&p, normal).unwrap();
        assert!(audits.claim(&p, &stale_ticket).is_err());
        let run = audits.claim(&p, &ticket).unwrap();
        assert_eq!(run.options.journal_hours, None);
        assert!(audits.scan(&p, run, |_, _| Ok(known.clone())).is_err());
        assert!(audits.latest(&p).unwrap().is_none());
        let run = |options, report: Report| {
            let ticket = audits.prepare(&p, options)?;
            let claimed = audits.claim(&p, &ticket)?;
            assert_eq!(claimed.options.journal_hours, options.journal_hours);
            assert!(audits.claim(&p, &ticket).is_err());
            let result = audits.scan(&p, claimed, |_, _| Ok(report));
            assert!(audits.claim(&p, &ticket).is_err());
            result
        };
        assert!(run(opted_in, report()).is_err());
        for hours in [1, 168] {
            assert!(run(
                ScanOptions {
                    journal_hours: Some(hours),
                    ..normal
                },
                known.clone()
            )
            .is_err());
        }
        for hours in [0, 2, 25, 167, 169, u32::MAX] {
            let invalid = ScanOptions {
                journal_hours: Some(hours),
                ..normal
            };
            assert!(audits.prepare(&p, invalid).is_err());
            assert!(collector_command(invalid).is_err());
        }
        assert!(run(opted_in, known).unwrap().stored);
        let restarted = Audits::default();
        let restored = restarted.latest(&p).unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(restored.report.ssh_journal).unwrap(),
            value["ssh_journal"]
        );
        let result = scan_fixture(&restarted, &p, report());
        assert!(result.report.ssh_journal.is_none());
        assert!(result.comparable && result.added.is_empty() && result.removed.is_empty());
        assert_eq!(
            serde_json::to_value(result.comparison).unwrap()["changes"],
            json!([])
        );
        assert!(Audits::default()
            .latest(&p)
            .unwrap()
            .unwrap()
            .report
            .ssh_journal
            .is_none());
    }

    #[test]
    fn option_names_are_bounded_and_consistent() {
        let mut v = wire();
        v["keys"][0].as_object_mut().unwrap().remove("options");
        assert!(decode(&v).is_ok());
        v["keys"][0]["options"] = json!([]);
        assert!(decode(&v).is_ok());
        v["keys"][0]["restricted"] = json!(true);
        assert!(decode(&v).is_err());
        for names in [
            json!(["restrict", "pty", "pty", "cert-authority"]),
            json!(vec!["from"; 32]),
            Value::Null,
        ] {
            v["keys"][0]["options"] = names;
            assert!(decode(&v).is_ok());
        }
        for names in [
            json!(["Restrict"]),
            json!(["command=secret"]),
            json!(["unknown"]),
            json!([1]),
            json!(vec!["from"; 33]),
            json!({"command":null}),
        ] {
            v["keys"][0]["options"] = names;
            assert!(decode(&v).is_err());
        }
        v["keys"][0]["restricted"] = json!(false);
        v["keys"][0]["options"] = json!(["command"]);
        assert!(decode(&v).is_err());
    }

    #[test]
    fn schema_rejects_unexpected_and_unsafe_content() {
        assert!(decode(&wire()).is_ok());
        let mut malformed = vec![];
        let mut v = wire();
        v["unexpected"] = json!("SECRET private text");
        malformed.push(v);
        let mut v = wire();
        v["user"] = json!("other");
        malformed.push(v);
        let mut v = wire();
        v["policy"].as_object_mut().unwrap().remove("ca");
        malformed.push(v);
        let mut v = wire();
        v.as_object_mut().unwrap().remove("recent");
        malformed.push(v);
        let mut v = wire();
        v["keys"][0]["comment"] = json!("SECRET");
        malformed.push(v);
        let mut v = wire();
        v["keys"][0]["algorithm"] = json!("ssh-SECRET");
        malformed.push(v);
        let mut v = wire();
        v["keys"][0]["fingerprint"] = json!("SHA256:SECRET");
        malformed.push(v);
        let mut v = wire();
        v["keys"][0]["line"] = json!(0);
        malformed.push(v);
        let mut v = wire();
        v["keys_state"] = json!("missing");
        malformed.push(v);
        let mut v = wire();
        v["keys_state"] = json!("unavailable");
        malformed.push(v);
        let mut v = wire();
        v["groups"] = json!(["SECRET\nnew line"]);
        malformed.push(v);
        let mut v = wire();
        v["groups"] = json!(vec!["tester"; 65]);
        malformed.push(v);
        let mut v = wire();
        v["keys"] = json!((1..=129).map(|i| json!({"fingerprint": fingerprint_of_blob(b"same"), "algorithm":"ssh-ed25519", "line":i,"restricted":false})).collect::<Vec<_>>());
        malformed.push(v);
        let mut v = wire();
        v["file_mode"] = json!("0799");
        malformed.push(v);
        let mut v = wire();
        v["policy"]["root"] = json!("some-user");
        malformed.push(v);
        let mut v = wire();
        v["sessions"][0]["source"] = json!("other.example");
        malformed.push(v);
        let mut v = wire();
        v["sessions"][0]["tty"] = json!("a\nSECRET");
        malformed.push(v);
        let mut v = wire();
        v["sessions"][0]["time"] = json!("2023-02-29 12:34:12");
        malformed.push(v);
        let mut v = wire();
        v["sessions"][0] = json!(["pts/0", null, "2024-01-02 12:34"]);
        malformed.push(v);
        let mut v = wire();
        v["sessions"] = json!(vec![v["sessions"][0].clone(); 11]);
        malformed.push(v);
        for v in malformed {
            let error = decode(&v).unwrap_err();
            assert_eq!(error.code, ErrorCode::PartialCoverage);
            assert!(!error.message.contains("SECRET"));
        }
        let valid = serde_json::to_string(&wire()).unwrap();
        let duplicate = format!("{{\"user\":\"tester\",{}", &valid[1..]);
        assert!(parse_report(duplicate.as_bytes(), "tester").is_err());
        assert!(parse_report(format!("{valid}\nSECRET").as_bytes(), "tester").is_err());
        assert!(parse_report(&[0xff], "tester").is_err());
        assert!(parse_report(&vec![b' '; MAX_OUTPUT + 1], "tester").is_err());
    }

    #[test]
    fn report_metadata_and_enum_shapes_are_consistent() {
        let mut missing = wire();
        missing["keys"] = json!([]);
        missing["keys_state"] = json!("missing");
        assert!(decode(&missing).is_err());
        missing["file_owner_ok"] = Value::Null;
        assert!(decode(&missing).is_err());
        missing["file_mode"] = Value::Null;
        assert!(decode(&missing).is_ok());
        for (dir_mode, dir_owned) in [
            (Value::Null, json!(true)),
            (json!("0700"), Value::Null),
            (json!("0700"), json!(false)),
        ] {
            let mut v = missing.clone();
            v["dir_mode"] = dir_mode;
            v["dir_owner_ok"] = dir_owned;
            assert!(decode(&v).is_err());
        }
        missing["dir_mode"] = Value::Null;
        missing["dir_owner_ok"] = Value::Null;
        assert!(decode(&missing).is_ok());
        for state in ["ok", "partial"] {
            let mut v = wire();
            v["keys_state"] = json!(state);
            v["file_mode"] = Value::Null;
            v["file_owner_ok"] = Value::Null;
            assert!(decode(&v).is_err());
            let mut v = wire();
            v["keys_state"] = json!(state);
            v["file_owner_ok"] = json!(false);
            assert!(decode(&v).is_err());
        }
        let mut unavailable = wire();
        unavailable["keys_state"] = json!("unavailable");
        unavailable["keys"] = json!([]);
        unavailable["file_owner_ok"] = json!(false);
        assert!(decode(&unavailable).is_ok());
        unavailable["dir_owner_ok"] = json!(false);
        assert!(decode(&unavailable).is_err());
        unavailable["dir_owner_ok"] = Value::Null;
        unavailable["dir_mode"] = Value::Null;
        assert!(decode(&unavailable).is_err());
        unavailable["file_mode"] = Value::Null;
        unavailable["file_owner_ok"] = Value::Null;
        assert!(decode(&unavailable).is_ok());
        let mut v = wire();
        v["keys_state"] = json!({"ok": null});
        assert!(decode(&v).is_err());
        for (field, variant) in [
            ("password", "no"),
            ("keyboard", "yes"),
            ("root", "prohibit-password"),
            ("pubkey", "yes"),
            ("methods", "configured"),
            ("authorized_file", "standard"),
        ] {
            let mut v = wire();
            v["policy"][field] = json!({(variant):null});
            assert!(decode(&v).is_err());
        }
    }

    #[test]
    fn home_metadata_is_paired_and_blocks_untrusted_descendants() {
        for value in [
            json!("755"),
            json!("0788"),
            json!("SECRET"),
            json!(755),
            Value::Null,
        ] {
            let mut v = wire();
            v["home_mode"] = value;
            assert!(decode(&v).is_err());
        }
        let mut v = wire();
        v["home_owner_ok"] = Value::Null;
        assert!(decode(&v).is_err());
        v["home_mode"] = Value::Null;
        assert!(decode(&v).is_ok());

        let mut v = wire();
        v["home_owner_ok"] = json!(false);
        assert!(decode(&v).is_err());
        v["keys"] = json!([]);
        v["keys_state"] = json!("unavailable");
        assert!(decode(&v).is_err());
        for field in ["file_mode", "dir_mode", "file_owner_ok", "dir_owner_ok"] {
            v[field] = Value::Null;
        }
        assert!(decode(&v).is_ok());
        v["keys_state"] = json!("missing");
        assert!(decode(&v).is_err());
    }

    #[test]
    fn policy_details_accept_bounded_ordered_methods_and_unknowns() {
        let mut v = wire();
        let chains = json!([
            ["publickey", "publickey", "password", "keyboard-interactive"],
            [
                "keyboard-interactive:pam",
                "keyboard-interactive:bsdauth",
                "hostbased",
                "gssapi-with-mic",
                "none"
            ]
        ]);
        v["policy"]["details"]["chains"] = chains.clone();
        v["policy"]["details"]["source"] = json!("sshd_g");
        v["policy"]["details"]["use_pam"] = Value::Null;
        v["policy"]["details"]["strict_modes"] = json!("yes");
        assert_eq!(serde_json::to_value(decode(&v).unwrap()).unwrap(), v);
        v["policy"]["details"]["source"] = json!("sshd_global");
        assert_eq!(serde_json::to_value(decode(&v).unwrap()).unwrap(), v);
        v["policy"]["details"]["chains"] = json!(vec![vec!["publickey"; 8]; 8]);
        assert!(decode(&v).is_ok());
        v["policy"]["details"]["chains"] = Value::Null;
        for method in [json!("any"), json!("configured"), Value::Null] {
            v["policy"]["methods"] = method;
            assert!(decode(&v).is_ok());
        }
        v["policy"]["authorized_file"] = json!("other");
        for standard in [json!(true), json!(false), Value::Null] {
            v["policy"]["details"]["standard_keys"] = standard;
            assert!(decode(&v).is_ok());
        }
        v["policy"]["authorized_file"] = json!("none");
        v["policy"]["details"]["standard_keys"] = json!(false);
        assert!(decode(&v).is_ok());
        v["policy"]["authorized_file"] = Value::Null;
        v["policy"]["details"]["standard_keys"] = Value::Null;
        assert!(decode(&v).is_ok());
        v["policy"]["details"] = Value::Null;
        assert!(decode(&v).is_ok());
        v["policy"] = Value::Null;
        assert!(decode(&v).is_ok());
    }

    #[test]
    fn policy_details_reject_invalid_fields_and_inconsistent_metadata() {
        let valid = wire();
        let details = valid["policy"]["details"].as_object().unwrap();
        for field in details.keys() {
            if field == "restrictions" {
                continue;
            }
            let mut v = valid.clone();
            v["policy"]["details"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(decode(&v).is_err(), "missing {field}");
        }
        let mut malformed = vec![];
        for (field, value) in [
            ("source", json!("SECRET")),
            ("source", json!({"sshd_t":null})),
            ("use_pam", json!({"yes":null})),
            ("empty_passwords", json!("maybe")),
            ("strict_modes", json!(true)),
            ("hostbased", json!("invalid")),
            ("gssapi", json!(true)),
            ("principals_file", json!("SECRET")),
            ("principals_command", json!("/SECRET")),
            ("revoked_keys", json!("yes")),
            ("standard_keys", json!(false)),
            ("standard_keys", Value::Null),
            ("chains", json!("publickey,password")),
            ("chains", json!([])),
            ("chains", json!([[]])),
            ("chains", json!(["publickey"])),
            ("chains", json!([["SECRET"]])),
            ("chains", json!([["keyboard-interactive:SECRET"]])),
            ("chains", json!([[{"publickey":null}]])),
            ("chains", json!(vec![vec!["publickey"]; 9])),
            ("chains", json!([vec!["publickey"; 9]])),
            ("raw", json!("SECRET")),
        ] {
            let mut v = valid.clone();
            v["policy"]["details"][field] = value;
            malformed.push(v);
        }
        let mut v = valid.clone();
        v["policy"]["details"] = json!([
            "sshd_t",
            "yes",
            "no",
            null,
            false,
            null,
            true,
            true,
            [["publickey"]]
        ]);
        malformed.push(v);
        for method in [json!("any"), Value::Null] {
            let mut v = valid.clone();
            v["policy"]["methods"] = method;
            malformed.push(v);
        }
        for authorized in [json!("none"), Value::Null] {
            let mut v = valid.clone();
            v["policy"]["authorized_file"] = authorized;
            malformed.push(v);
        }
        for v in malformed {
            let error = decode(&v).unwrap_err();
            assert_eq!(error.code, ErrorCode::PartialCoverage);
            assert!(!error.message.contains("SECRET"));
        }
    }

    #[test]
    fn uid_zero_rejects_extended_policy_but_accepts_legacy_or_unknown_policy() {
        let mut v = wire();
        v["uid"] = json!(0);
        for source in ["sshd_t", "sshd_g", "sshd_global"] {
            v["policy"]["details"]["source"] = json!(source);
            assert_eq!(decode(&v).unwrap_err().code, ErrorCode::PartialCoverage);
        }
        v["policy"]["details"] = Value::Null;
        assert!(decode(&v).is_ok());
        v["policy"].as_object_mut().unwrap().remove("details");
        assert!(decode(&v).is_ok());
        v["policy"] = Value::Null;
        assert!(decode(&v).is_ok());
    }

    #[test]
    fn sudo_policy_wire_guards() {
        let mut v = restricted_wire(Some(&"a".repeat(64)));
        v["sudo_policy"] = json!("not_needed");
        assert!(decode(&v).is_ok());
        v["sudo_policy"] = json!("ok");
        assert!(decode(&v).is_err());
        v["policy"]["keyboard"] = json!("no");
        assert!(decode(&v).is_ok());
        v["policy"]["details"]["source"] = json!("sshd_g");
        assert!(decode(&v).is_err());
        v["sudo_policy"] = json!("not_needed");
        assert!(decode(&v).is_ok());
        v["sudo_policy"] = json!("failed");
        assert!(decode(&v).is_err());

        let mut v = gap_wire();
        for status in [
            "unsafe",
            "missing",
            "password_required",
            "denied",
            "timeout",
            "limit",
            "invalid_output",
            "dns",
            "failed",
        ] {
            v["sudo_policy"] = json!(status);
            assert!(decode(&v).is_ok(), "{status}");
            let mut compact = v.clone();
            compact.as_object_mut().unwrap().remove("policy_gap");
            assert!(decode(&compact).is_ok(), "{status}");
        }
        v["sudo_policy"] = json!("skipped");
        assert!(decode(&v).is_err());
        v["policy_gap"]["global"] = json!("timeout");
        assert!(decode(&v).is_ok());
        v["sudo_policy"] = json!("denied");
        assert!(decode(&v).is_err());

        for bad in [
            Value::Null,
            json!({"ok":null}),
            json!(["ok"]),
            json!("secret"),
        ] {
            v["sudo_policy"] = bad;
            assert!(decode(&v).is_err());
        }
        v["policy_gap"] = json!({
            "reason":"invalid_context", "test":null, "contextual":null, "global":null, "file":null
        });
        v["sudo_policy"] = json!("invalid_context");
        assert!(decode(&v).is_ok());
        v["sudo_policy"] = json!("uid_zero");
        assert!(decode(&v).is_err());
        v["uid"] = json!(0);
        v["policy_gap"]["reason"] = json!("uid_zero");
        assert!(decode(&v).is_ok());
        v["sudo_policy"] = json!("skipped");
        assert!(decode(&v).is_err());
    }

    #[test]
    fn address_probe_wire_guards() {
        assert!(decode(&wire()).unwrap().address_probe.is_none());
        let original = address_wire();
        for source in ["sshd_t", "sshd_g"] {
            for address in ["192.0.2.1", "2001:db8::1"] {
                let mut v = original.clone();
                v["address_probe"]["address"] = json!(address);
                v["address_probe"]["policy"]["details"]["source"] = json!(source);
                v["policy"]["details"]["source"] = json!(source);
                assert!(decode(&v).is_ok());
                v["sudo_policy"] = json!("not_needed");
                assert!(decode(&v).is_ok());
            }
        }
        for status in [
            "no_context",
            "unavailable",
            "limit",
            "dns",
            "invalid_output",
            "timeout",
            "unsafe",
        ] {
            let mut v = original.clone();
            v["address_probe"] = json!({"status":status});
            assert!(decode(&v).is_ok(), "{status}");
            v["sudo_policy"] = json!("ok");
            assert!(decode(&v).is_ok(), "{status}");
            v.as_object_mut().unwrap().remove("sudo_policy");
            v["policy"] = Value::Null;
            assert_eq!(decode(&v).is_ok(), matches!(status, "no_context" | "limit"));
        }
        let policy = original["address_probe"]["policy"].clone();
        for invalid in [
            Value::Null,
            json!("no_context"),
            json!({"status":"ok"}),
            json!({"status":"unknown"}),
            json!({"status":{"no_context":null}}),
            json!({"status":"no_context","address":"192.0.2.1"}),
            json!({"status":"timeout","policy":null}),
            json!({"status":"unsafe","error":"secret"}),
            json!({"status":"ok","address":"198.51.100.1","policy":policy}),
            json!({"status":"ok","address":{"192.0.2.1":null},"policy":policy}),
            json!({"status":"ok","address":"192.0.2.1","policy":null}),
            json!({"status":"ok","address":"192.0.2.1","policy":[]}),
            json!({"status":"ok","address":"192.0.2.1","policy":policy,"command":"secret"}),
        ] {
            let mut v = original.clone();
            v["address_probe"] = invalid;
            assert!(decode(&v).is_err(), "{}", v["address_probe"]);
        }
        for (path, invalid) in [
            ("/policy", Value::Null),
            ("/policy/details", Value::Null),
            ("/policy/details/restrictions", Value::Null),
            ("/policy/details/restrictions/context_id", json!("bad")),
            ("/policy/details/source", json!("sshd_g")),
            ("/uid", json!(0)),
            ("/groups", json!([])),
            ("/address_probe/policy/password", json!({"yes":null})),
            ("/address_probe/policy/methods", json!("any")),
            ("/address_probe/policy/details/chains", json!([[]])),
            (
                "/address_probe/policy/details/restrictions/context_id",
                json!("a".repeat(64)),
            ),
            (
                "/address_probe/policy/details/restrictions/context_id",
                Value::Null,
            ),
            (
                "/address_probe/policy/details/restrictions/context_id",
                json!("A".repeat(64)),
            ),
            ("/address_probe/policy/details/restrictions", Value::Null),
            (
                "/address_probe/policy/details/restrictions/keys_command_user",
                json!({"root":null}),
            ),
            (
                "/address_probe/policy/details/login_rules",
                json!(["match", "absent", "no_match", "unknown"]),
            ),
            (
                "/address_probe/policy/details/login_rules/allow_users",
                json!("configured"),
            ),
            ("/address_probe/policy/details/standard_keys", json!(false)),
        ] {
            let mut v = original.clone();
            *v.pointer_mut(path).unwrap() = invalid;
            assert!(decode(&v).is_err(), "{path}");
        }
        let mut v = original.clone();
        v["policy"]["details"]["source"] = json!("sshd_global");
        v["policy"]["details"]["restrictions"]["context_id"] = Value::Null;
        v["policy"]["details"]
            .as_object_mut()
            .unwrap()
            .remove("login_rules");
        assert!(decode(&v).is_err());
        v["address_probe"] = json!({"status":"no_context"});
        assert!(decode(&v).is_ok());

        let mut v = original;
        v["sudo_policy"] = json!("ok");
        assert!(decode(&v).is_ok()); // Persisted consent is enforced at live receipt.
        let mut gap = gap_wire();
        gap["address_probe"] = json!({"status":"no_context"});
        assert!(decode(&gap).is_ok());
        gap["address_probe"] = v["address_probe"].clone();
        assert!(decode(&gap).is_err());
    }

    #[test]
    fn address_probe_ticket_consent_and_snapshot_lifecycle() {
        use crate::history::assert_logged;
        let fixture = Fixture::new();
        let p = profile("127.0.0.1");
        fixture.save_profiles(std::slice::from_ref(&p));
        let audits = Audits::default();
        let value = address_wire();
        let known = fresh_decode(&value).unwrap();
        let opted_in = ScanOptions {
            compare_address: true,
            ..Default::default()
        };
        let normal = ScanOptions::default();
        let stale_ticket = audits.prepare(&p, opted_in).unwrap();
        audits.cancel(&p, &stale_ticket).unwrap();
        let ticket = audits.prepare(&p, normal).unwrap();
        assert!(audits.claim(&p, &stale_ticket).is_err());
        let run = audits.claim(&p, &ticket).unwrap();
        assert!(!run.options.compare_address);
        assert!(audits.scan(&p, run, |_, _| Ok(known.clone())).is_err());
        assert!(audits.latest(&p).unwrap().is_none());
        let run = |options, report: Report| {
            let ticket = audits.prepare(&p, options)?;
            let claimed = audits.claim(&p, &ticket)?;
            assert!(audits.claim(&p, &ticket).is_err());
            let result = audits.scan(&p, claimed, |_, _| Ok(report));
            assert!(audits.claim(&p, &ticket).is_err());
            result
        };
        assert!(run(opted_in, report()).is_err());
        assert!(run(opted_in, known.clone()).unwrap().stored);
        assert_logged(Kind::Audit, Status::Done, 1);
        let with_sudo = ScanOptions {
            check_sudo: true,
            ..opted_in
        };
        let explicit = ScanOptions {
            compare_address_sudo: true,
            ..with_sudo
        };
        for invalid in [
            ScanOptions {
                compare_address: false,
                ..explicit
            },
            ScanOptions {
                check_sudo: false,
                ..explicit
            },
        ] {
            assert!(audits.prepare(&p, invalid).is_err());
            assert!(collector_command(invalid).is_err());
        }
        let mut elevated = value.clone();
        elevated["sudo_policy"] = json!("ok");
        let elevated_report = fresh_decode(&elevated).unwrap();
        assert!(run(with_sudo, elevated_report.clone()).is_err());
        assert_logged(Kind::AuditExtended, Status::Failed, 1);
        for status in ["no_context", "limit"] {
            let mut v = elevated.clone();
            v["address_probe"] = json!({"status":status});
            assert!(run(with_sudo, fresh_decode(&v).unwrap()).unwrap().stored);
        }
        assert!(run(explicit, elevated_report).unwrap().stored);
        assert_logged(Kind::AuditExtended, Status::Done, 3);
        let restarted = Audits::default();
        let restored = restarted.latest(&p).unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(restored.report.address_probe).unwrap(),
            value["address_probe"],
        );
        assert_eq!(
            matrix_json(&restarted)["rows"][0]["snapshot"]["report"]["address_probe"],
            value["address_probe"]
        );
        let mut primary = value;
        primary.as_object_mut().unwrap().remove("address_probe");
        let result = scan_fixture(&restarted, &p, fresh_decode(&primary).unwrap());
        assert!(result.report.address_probe.is_none());
        assert!(result.comparable && result.added.is_empty() && result.removed.is_empty());
        assert_eq!(
            serde_json::to_value(result.comparison).unwrap()["changes"],
            json!([])
        );
        assert!(
            matrix_json(&Audits::default())["rows"][0]["snapshot"]["report"]
                .get("address_probe")
                .is_none()
        );
    }

    #[test]
    fn manual_transfer_is_bound_to_the_ticket_and_retains_source() {
        use crate::history::assert_logged;
        let fixture = Fixture::new();
        let p = profile("127.0.0.1");
        fixture.save_profiles(std::slice::from_ref(&p));
        let audits = Audits::default();
        let mut v = restricted_wire(Some(&"a".repeat(64)));
        v["policy"]["keyboard"] = json!("no");
        v["sudo_policy"] = json!("manual");
        let known = fresh_decode(&v).unwrap();
        let manual = ScanOptions {
            manual_policy: Some(123),
            ..Default::default()
        };
        let request = |options, report: Report| {
            let ticket = audits.prepare(&p, options)?;
            let run = audits.claim(&p, &ticket)?;
            assert!(audits.claim(&p, &ticket).is_err());
            audits.scan(&p, run, |_, _| Ok(report))
        };
        assert!(request(ScanOptions::default(), known.clone()).is_err());
        assert!(request(
            ScanOptions {
                check_sudo: true,
                ..Default::default()
            },
            known.clone()
        )
        .is_err());
        v["sudo_policy"] = json!("ok");
        assert!(request(manual, fresh_decode(&v).unwrap()).is_err());
        assert!(request(manual, known).unwrap().stored);
        assert_logged(Kind::AuditManual, Status::Done, 1);
        assert_eq!(
            Audits::default()
                .latest(&p)
                .unwrap()
                .unwrap()
                .report
                .sudo_policy,
            Some(sudo_policy::SudoPolicy::Manual)
        );
        let mut gap = gap_wire();
        gap["sudo_policy"] = json!("manual_unavailable");
        assert!(request(manual, fresh_decode(&gap).unwrap()).unwrap().stored);
    }

    #[test]
    fn sudo_policy_single_use_and_log() {
        use crate::history::assert_logged;
        let fixture = Fixture::new();
        let p = profile("127.0.0.1");
        fixture.save_profiles(std::slice::from_ref(&p));
        let audits = Audits::default();
        let mut v = gap_wire();
        v["sudo_policy"] = json!("password_required");
        let known = fresh_decode(&v).unwrap();

        let stale_ticket = audits
            .prepare(
                &p,
                ScanOptions {
                    check_sudo: true,
                    ..Default::default()
                },
            )
            .unwrap();
        audits.cancel(&p, &stale_ticket).unwrap();
        let ticket = audits
            .prepare(
                &p,
                ScanOptions {
                    check_sudo: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(audits.claim(&p, &stale_ticket).is_err());
        assert!(audits.claim(&p, "forged").is_err());
        let run = audits.claim(&p, &ticket).unwrap();
        assert!(run.options.check_sudo && !run.options.check_root);
        assert!(audits.claim(&p, &ticket).is_err());
        let result = audits
            .scan(&p, run, |_, _| {
                assert_logged(Kind::AuditExtended, Status::Running, 1);
                Ok(known.clone())
            })
            .unwrap();
        assert_logged(Kind::AuditExtended, Status::Done, 1);
        assert!(result.report.root_policy.is_none());
        assert!(audits.claim(&p, &ticket).is_err());
        let restarted = Audits::default();
        assert_eq!(
            restarted.latest(&p).unwrap().unwrap().report.sudo_policy,
            known.sudo_policy
        );
        assert_eq!(
            matrix_json(&restarted)["rows"][0]["snapshot"]["report"]["sudo_policy"],
            "password_required"
        );

        let ticket = audits
            .prepare(
                &p,
                ScanOptions {
                    check_root: true,
                    check_sudo: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let both = audits.claim(&p, &ticket).unwrap();
        assert!(both.options.check_root && both.options.check_sudo);
        assert!(audits.scan(&p, both, |_, _| Ok(report())).is_err());
        assert_logged(Kind::AuditExtended, Status::Failed, 1);
        let ticket = audits.prepare(&p, ScanOptions::default()).unwrap();
        assert!(audits
            .scan(&p, audits.claim(&p, &ticket).unwrap(), |_, _| Ok(known))
            .is_err());
        assert_logged(Kind::Audit, Status::Failed, 1);
        let ticket = audits.prepare(&p, ScanOptions::default()).unwrap();
        let normal = audits
            .scan(&p, audits.claim(&p, &ticket).unwrap(), |_, _| Ok(report()))
            .unwrap();
        assert!(normal.report.sudo_policy.is_none());
        assert!(
            matrix_json(&Audits::default())["rows"][0]["snapshot"]["report"]
                .get("sudo_policy")
                .is_none()
        );
    }

    pub(super) fn accounts_wire() -> Value {
        let mut v = wire();
        v["accounts"] = json!({
            "status":"read", "groups_status":"read", "users":[{
                "name":"root", "uid":0, "gid":0, "primary_group":"root",
                "groups":[], "home":"/root", "shell":"/bin/bash"
            }, {
                "name":"tester", "uid":1000, "gid":1000, "primary_group":"tester",
                "groups":["users", "wheel"], "home":"/home/tester", "shell":"/bin/bash"
            }]
        });
        v
    }

    #[test]
    fn accounts_wire_guards() {
        let original = accounts_wire();
        assert!(decode(&wire()).unwrap().accounts.is_none());
        assert!(decode(&original).is_ok());
        let mut alias = original.clone();
        alias["accounts"]["users"][1]["uid"] = json!(0);
        assert!(decode(&alias).is_ok());
        alias["accounts"]["users"][1]["name"] = json!("domain-user$");
        alias["accounts"]["users"][1]["primary_group"] = json!("domain-group");
        alias["accounts"]["users"][1]["groups"] = json!(["extra-group"]);
        assert!(decode(&alias).is_ok());
        for bad in [
            Value::Null,
            json!(["read", "read", []]),
            json!({"status":"read","groups_status":"read","users":[]}),
            json!({"status":"unavailable","groups_status":"read","users":[]}),
            json!({"status":{"partial":null},"groups_status":"unavailable","users":[]}),
            json!({"status":"partial","groups_status":"partial","users":[],"secret":true}),
            json!({"status":"partial","groups_status":"read","users":[[]]}),
        ] {
            let mut v = original.clone();
            v["accounts"] = bad;
            assert!(decode(&v).is_err(), "{}", v["accounts"]);
        }
        for status in ["partial", "unavailable"] {
            let mut v = original.clone();
            v["accounts"] = json!({"status":status,"groups_status":"unavailable","users":[]});
            assert!(decode(&v).is_ok());
        }
        for (field, invalid) in [
            ("name", json!("tester")), // Duplicate login; duplicate UID is allowed.
            ("name", json!("bad/login")),
            ("name", json!("ñ")),
            ("name", json!("-name")),
            ("uid", json!(-1)),
            ("uid", json!(4294967295u64)),
            ("gid", json!(4294967295u64)),
            ("gid", json!("1000")),
            ("groups", json!(["x", "x"])),
            ("groups", json!(["z", "a"])),
            ("groups", json!(["root"])),
            ("groups", json!(["a/b"])),
            ("groups", json!(["-group"])),
            ("primary_group", Value::Null),
            ("primary_group", json!("root:secret")),
            ("primary_group", json!("-group")),
            ("home", Value::Null),
            ("shell", Value::Null),
        ] {
            let mut v = original.clone();
            v["accounts"]["users"][0][field] = invalid;
            assert!(decode(&v).is_err(), "{}", v["accounts"]["users"][0]);
        }
        for field in [
            "name",
            "uid",
            "gid",
            "primary_group",
            "groups",
            "home",
            "shell",
        ] {
            let mut v = original.clone();
            v["accounts"]["users"][0]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(decode(&v).is_err(), "missing {field}");
        }
        for path in [
            "etc/shadow",
            "//root",
            "/home//tester",
            "/home/../root",
            "/./root",
            "/home/тест",
            "/home/bad name",
            "/bin/bash\n",
            &format!("/{}", "a".repeat(256)),
        ] {
            for field in ["home", "shell"] {
                let mut v = original.clone();
                v["accounts"]["users"][0][field] = json!(path);
                assert!(decode(&v).is_err(), "{field}: {path}");
            }
        }
        let mut v = original.clone();
        v["accounts"]["users"][0]["home"] = json!("/");
        v["accounts"]["users"][0]["shell"] = json!("/bin/valid_+@-.sh");
        v["accounts"]["users"][0]["uid"] = json!(4294967294u64);
        v["accounts"]["users"][0]["gid"] = json!(4294967294u64);
        assert!(decode(&v).is_ok());
        v["accounts"]["users"][0]["gecos"] = json!("sensitive");
        assert!(decode(&v).is_err());

        let mut v = original.clone();
        v["accounts"]["users"][0]["shell"] = Value::Null;
        v["accounts"]["users"][0]["primary_group"] = Value::Null;
        v["accounts"]["status"] = json!("partial");
        v["accounts"]["groups_status"] = json!("partial");
        assert!(decode(&v).is_ok());
        v["accounts"]["status"] = json!("unavailable");
        assert!(decode(&v).is_err());
        v["accounts"]["status"] = json!("partial");
        v["accounts"]["groups_status"] = json!("unavailable");
        assert!(decode(&v).is_err());
        v["accounts"]["users"][1]["primary_group"] = Value::Null;
        assert!(decode(&v).is_err());
        v["accounts"]["users"][1]["groups"] = json!([]);
        assert!(decode(&v).is_ok());

        let mut v = original.clone();
        let mut users = Vec::new();
        for index in 0..129 {
            let mut user = original["accounts"]["users"][0].clone();
            user["name"] = json!(format!("user{index}"));
            users.push(user);
        }
        v["accounts"]["users"] = json!(&users[..128]);
        assert!(decode(&v).is_ok());
        v["accounts"]["users"] = json!(users);
        assert!(decode(&v).is_err());
        let mut v = original;
        let groups: Vec<_> = (0..33).map(|i| format!("group{i:02}")).collect();
        v["accounts"]["users"][0]["groups"] = json!(&groups[..32]);
        assert!(decode(&v).is_ok());
        v["accounts"]["users"][0]["groups"] = json!(groups);
        assert!(decode(&v).is_err());
    }

    #[test]
    fn accounts_ticket_and_snapshot_lifecycle() {
        let fixture = Fixture::new();
        let p = profile("127.0.0.1");
        fixture.save_profiles(std::slice::from_ref(&p));
        let audits = Audits::default();
        let value = accounts_wire();
        let known = fresh_decode(&value).unwrap();
        let cancelled = audits
            .prepare(
                &p,
                ScanOptions {
                    check_accounts: true,
                    ..Default::default()
                },
            )
            .unwrap();
        audits.cancel(&p, &cancelled).unwrap();
        let ticket = audits.prepare(&p, ScanOptions::default()).unwrap();
        assert!(audits.claim(&p, &cancelled).is_err());
        let run = audits.claim(&p, &ticket).unwrap();
        assert!(!run.options.check_accounts);
        assert!(audits.scan(&p, run, |_, _| Ok(known.clone())).is_err());
        assert!(audits.latest(&p).unwrap().is_none());

        let ticket = audits
            .prepare(
                &p,
                ScanOptions {
                    check_accounts: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let run = audits.claim(&p, &ticket).unwrap();
        assert!(run.options.check_accounts && !run.options.check_sudo && !run.options.check_root);
        assert!(audits.claim(&p, &ticket).is_err());
        assert!(audits.scan(&p, run, |_, _| Ok(report())).is_err());
        let ticket = audits
            .prepare(
                &p,
                ScanOptions {
                    check_accounts: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let run = audits.claim(&p, &ticket).unwrap();
        let result = audits.scan(&p, run, |_, _| Ok(known)).unwrap();
        assert!(result.stored);
        assert_eq!(
            serde_json::to_value(&result.report.accounts).unwrap(),
            value["accounts"]
        );
        assert!(audits.claim(&p, &ticket).is_err());
        let restarted = Audits::default();
        let restored = restarted.latest(&p).unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(restored.report.accounts).unwrap(),
            value["accounts"]
        );
        assert_eq!(
            matrix_json(&restarted)["rows"][0]["snapshot"]["report"]["accounts"],
            value["accounts"]
        );
        let result = scan_fixture(&restarted, &p, report());
        assert!(result.report.accounts.is_none());
        assert!(result.comparable && result.added.is_empty() && result.removed.is_empty());
        assert!(
            matrix_json(&Audits::default())["rows"][0]["snapshot"]["report"]
                .get("accounts")
                .is_none()
        );
    }

    #[test]
    fn root_policy_wire_shape_and_values() {
        let mut v = wire();
        assert!(decode(&v).unwrap().root_policy.is_none());
        for source in ["sshd_t", "sshd_g"] {
            for setting in ["yes", "no", "prohibit-password", "forced-commands-only"] {
                v["root_policy"] = json!({"source": source, "permit_root_login": setting});
                assert!(decode(&v).is_ok());
            }
        }
        for bad in [
            Value::Null,
            json!(["sshd_t", "yes"]),
            json!({"source":"sshd_global", "permit_root_login":"yes"}),
            json!({"source":"sshd_t", "permit_root_login":null}),
            json!({"source":"sshd_t"}),
            json!({"source":"unavailable", "permit_root_login":"no"}),
            json!({"source":"sshd_t", "permit_root_login":{"yes":null}}),
            json!({"source":{"sshd_t":null}, "permit_root_login":"yes"}),
            json!({"source":"sshd_t", "permit_root_login":"without-password"}),
            json!({"source":"sshd_t", "permit_root_login":"yes", "user":"root"}),
        ] {
            v["root_policy"] = bad;
            assert!(decode(&v).is_err(), "{}", v["root_policy"]);
        }
        v["policy"] = Value::Null;
        v["uid"] = json!(0);
        v["root_policy"] = json!({"source":"sshd_t", "permit_root_login":"no"});
        assert!(decode(&v).is_err());
        v["root_policy"] = json!({"source":"unavailable", "permit_root_login":null});
        assert!(decode(&v).is_ok());
    }

    #[test]
    fn root_policy_ticket_and_snapshot_lifecycle() {
        let fixture = Fixture::new();
        let p = profile("127.0.0.1");
        fixture.save_profiles(std::slice::from_ref(&p));
        let audits = Audits::default();
        let test_run = |check_root, result: Report| {
            let ticket = audits
                .prepare(
                    &p,
                    ScanOptions {
                        check_root,
                        ..Default::default()
                    },
                )
                .unwrap();
            let reservation = audits.claim(&p, &ticket).unwrap();
            assert_eq!(reservation.options.check_root, check_root);
            audits.scan(&p, reservation, |_, _| Ok(result))
        };
        let mut v = wire();
        let policy = json!({"source":"sshd_g", "permit_root_login":"no"});
        v["root_policy"] = policy.clone();
        let known = fresh_decode(&v).unwrap();
        assert!(test_run(false, known.clone()).is_err());
        assert!(audits.latest(&p).unwrap().is_none());
        let missing = test_run(true, report()).unwrap();
        assert_eq!(
            serde_json::to_value(missing.report.root_policy).unwrap(),
            json!({"source":"unavailable", "permit_root_login":null})
        );
        let result = test_run(true, known).unwrap();
        assert_eq!(
            serde_json::to_value(result.comparison).unwrap()["changes"],
            json!([])
        );
        assert_eq!(
            matrix_json(&Audits::default())["rows"][0]["snapshot"]["report"]["root_policy"],
            policy
        );
        let result = test_run(false, report()).unwrap();
        assert!(result.report.root_policy.is_none());
        assert!(
            matrix_json(&Audits::default())["rows"][0]["snapshot"]["report"]
                .get("root_policy")
                .is_none()
        );
    }

    #[test]
    fn complete_baseline_survives_partial_read() {
        let mut snapshot = Snapshot::default();
        let mut first = report();
        let mut duplicate = first.keys[0].clone();
        duplicate.line = 2;
        first.keys.push(duplicate);
        let first = snapshot.record(first, 1);
        assert!(!first.comparable && !first.coverage_lost);
        assert!(first.previous_ms.is_none());
        let mut partial = report();
        partial.keys_state = KeysState::Partial;
        partial.keys.clear();
        let partial = snapshot.record(partial, 2);
        assert!(partial.coverage_lost && !partial.comparable);
        assert_eq!(partial.previous_ms, Some(1));
        assert!(partial.removed.is_empty());
        let mut missing = report();
        missing.keys_state = KeysState::Missing;
        missing.keys.clear();
        missing.file_mode = None;
        missing.file_owner_ok = None;
        let missing = snapshot.record(missing, 3);
        assert!(missing.comparable && !missing.coverage_lost);
        assert_eq!(missing.previous_ms, Some(1));
        assert_eq!(missing.removed, [fingerprint_of_blob(b"key-a")]);
        let last = snapshot.record(report(), 4);
        assert_eq!(last.previous_ms, Some(3));
        assert_eq!(last.added, [fingerprint_of_blob(b"key-a")]);
        assert!(last.removed.is_empty());
    }

    pub(super) fn profile(host: &str) -> ServerProfile {
        let mut p = ServerProfile::from_draft(
            &ConnectDraft {
                target: DraftTarget {
                    host: host.into(),
                    port: 2222,
                    user: Some("tester".into()),
                },
                name: "Fixture".into(),
                method: LoginMethod::ExistingKey {
                    identity_path: "/fixture/private".into(),
                },
            },
            "test-id".into(),
            "fixture".into(),
        );
        p.host_key_verified = true;
        p.host_key_fingerprint = Some(fingerprint_of_blob(b"abc"));
        p
    }
    #[test]
    fn concurrent_limit_cancellation_and_target_identity() {
        let store = Audits::default();
        let p = profile("2001:db8::1");
        let ticket = store.prepare(&p, ScanOptions::default()).unwrap();
        let a = store.claim(&p, &ticket).unwrap();
        assert!(store.claim(&p, &ticket).is_err());
        let mut other = p.clone();
        other.host = "2001:0db8:0:0:0:0:0:1".into();
        other.port = 2223;
        assert!(store.prepare(&other, ScanOptions::default()).is_err());
        store.cancel(&other, &ticket).unwrap();
        assert!(!a.control.stopped());
        let b = profile("Example.TEST");
        let b_ticket = store.prepare(&b, ScanOptions::default()).unwrap();
        let b = store.claim(&b, &b_ticket).unwrap();
        assert!(store
            .prepare(&profile("example.test"), ScanOptions::default())
            .is_err());
        let c = profile("192.0.2.1");
        let c_ticket = store.prepare(&c, ScanOptions::default()).unwrap();
        let c = store.claim(&c, &c_ticket).unwrap();
        let d = profile("192.0.2.2");
        let d_ticket = store.prepare(&d, ScanOptions::default()).unwrap();
        let d = store.claim(&d, &d_ticket).unwrap();
        assert!(store
            .prepare(&profile("192.0.2.3"), ScanOptions::default())
            .is_err());
        store.cancel(&p, &ticket).unwrap();
        assert!(a.control.stopped());
        assert!(!b.control.stopped());
        drop((a, b, c, d));
        assert!(store.state.lock().unwrap().running.is_empty());
        assert_ne!(
            Target::for_profile(&p).unwrap(),
            Target::for_profile(&other).unwrap()
        );
        let mut other = p.clone();
        other.user = "another".into();
        assert_ne!(
            Target::for_profile(&p).unwrap(),
            Target::for_profile(&other).unwrap()
        );
        other = p.clone();
        other.host_key_fingerprint = Some(fingerprint_of_blob(b"new host"));
        assert_ne!(
            Target::for_profile(&p).unwrap(),
            Target::for_profile(&other).unwrap()
        );
        other = p.clone();
        other.id = "another profile".into();
        assert_ne!(
            Target::for_profile(&p).unwrap(),
            Target::for_profile(&other).unwrap()
        );
    }

    #[test]
    fn tickets_cancel_before_claim_expire_and_do_not_affect_later_scans() {
        let audits = Audits::default();
        let p = profile("127.0.0.1");
        let ticket = audits.prepare(&p, ScanOptions::default()).unwrap();
        audits.cancel(&p, &ticket).unwrap();
        assert_eq!(
            audits.claim(&p, &ticket).err().unwrap().message,
            cancelled().message
        );
        let newer = audits.prepare(&p, ScanOptions::default()).unwrap();
        audits.cancel(&p, &ticket).unwrap();
        let run = audits.claim(&p, &newer).unwrap();
        assert!(!run.control.stopped());
        drop(run);
        let expired = audits.prepare(&p, ScanOptions::default()).unwrap();
        audits
            .state
            .lock()
            .unwrap()
            .running
            .get_mut(&p.host)
            .unwrap()
            .expires = Instant::now();
        let newer = audits.prepare(&p, ScanOptions::default()).unwrap();
        assert!(audits.claim(&p, &expired).is_err());
        let run = audits.claim(&p, &newer).unwrap();
        let other = profile("other.test");
        let other_ticket = audits.prepare(&other, ScanOptions::default()).unwrap();
        audits.shutdown();
        assert!(run.control.stopped());
        assert!(audits.claim(&other, &other_ticket).is_err());
        assert!(audits.prepare(&p, ScanOptions::default()).is_err());
        drop(run);
        assert!(audits.state.lock().unwrap().running.is_empty());
    }

    #[test]
    fn only_current_trusted_profile_and_mandatory_log() {
        use crate::{commands::app_paths, history::assert_logged};
        use std::fs;
        let fixture = Fixture::new();
        let paths = app_paths();
        let p = profile("127.0.0.1");
        fixture.save_profiles(std::slice::from_ref(&p));
        let line = "[127.0.0.1]:2222 ssh-ed25519 YWJj\n";
        fs::write(connect::pin_path(&p), line).unwrap();
        fs::create_dir_all(&paths.ssh_dir).unwrap();
        let audits = Audits::default();
        let run = |shown| {
            audits
                .claim(
                    shown,
                    &audits.prepare(shown, ScanOptions::default()).unwrap(),
                )
                .unwrap()
        };
        assert!(audits.latest(&p).unwrap().is_none());
        let mut stale_profile = p.clone();
        stale_profile.port = 2223;
        assert!(audits
            .scan(&stale_profile, run(&stale_profile), |_, _| panic!(
                "unexpected network"
            ))
            .is_err());
        fs::write(
            connect::pin_path(&p),
            format!("{line}# hostile alteration\n"),
        )
        .unwrap();
        assert!(audits
            .scan(&p, run(&p), |_, _| panic!("unexpected network"))
            .is_err());
        fs::write(connect::pin_path(&p), line).unwrap();
        fs::write(&paths.known_hosts, format!("@revoked {line}")).unwrap();
        assert!(audits
            .scan(&p, run(&p), |_, _| panic!("unexpected network"))
            .is_err());
        fs::remove_file(&paths.known_hosts).unwrap();
        fs::write(paths.data_dir.join("connection-log"), "blocked").unwrap();
        assert!(audits
            .scan(&p, run(&p), |_, _| panic!("unexpected network"))
            .is_err());
        fs::remove_file(paths.data_dir.join("connection-log")).unwrap();
        let first = audits
            .scan(&p, run(&p), |_, _| {
                assert_logged(Kind::Audit, Status::Running, 1);
                Ok(report())
            })
            .unwrap();
        assert_logged(Kind::Audit, Status::Done, 1);
        let ticket = audits.prepare(&p, ScanOptions::default()).unwrap();
        assert!(audits
            .scan(&p, audits.claim(&p, &ticket).unwrap(), |_, _| {
                audits.cancel(&p, &ticket).unwrap();
                Ok(report())
            })
            .is_err());
        assert_logged(Kind::Audit, Status::Stopped, 1);
        assert_eq!(
            audits.latest(&p).unwrap().unwrap().checked_ms,
            first.checked_ms
        );
        assert!(audits
            .scan(&p, run(&p), |_, _| {
                profiles::save(&paths.data_dir, std::slice::from_ref(&stale_profile))?;
                Ok(report())
            })
            .is_err());
        assert_logged(Kind::Audit, Status::Failed, 1);
        assert!(audits.latest(&p).is_err());
        profiles::save(&paths.data_dir, std::slice::from_ref(&p)).unwrap();
        assert_eq!(
            audits.latest(&p).unwrap().unwrap().checked_ms,
            first.checked_ms
        );
        assert!(audits
            .scan(&p, run(&p), |_, _| {
                let mut malformed = wire();
                malformed["keys_state"] = json!("missing");
                malformed["keys"] = json!([]);
                fresh_decode(&malformed)
            })
            .is_err());
        assert_logged(Kind::Audit, Status::Failed, 2);
        let latest = audits.latest(&p).unwrap().unwrap();
        assert_eq!(latest.checked_ms, first.checked_ms);
        assert_eq!(latest.report.keys_state, KeysState::Ok);
        assert!(latest.group_changes.is_none());
        let next = audits.scan(&p, run(&p), |_, _| Ok(report())).unwrap();
        assert_eq!(next.previous_ms, Some(first.checked_ms));
        assert!(next.comparable && next.added.is_empty());
        assert_eq!(
            serde_json::to_value(&next.group_changes).unwrap(),
            json!({"previous_ms":first.checked_ms,"previous_uid":first.report.uid,
                "previous_complete":true,"previous_gid_zero":false,"added":[],"removed":[]})
        );
        for f in fs::read_dir(paths.data_dir.join("connection-log")).unwrap() {
            let log = fs::read_to_string(f.unwrap().path()).unwrap();
            assert!(!log.contains(&fingerprint_of_blob(b"key-a")));
            assert!(!log.contains("/fixture/private"));
        }
    }

    struct Fixture {
        _env: crate::test_support::IsolatedEnv,
        _root: Option<tempfile::TempDir>,
        data: std::path::PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let home = root.path().to_path_buf();
            Self::for_home(&home, Some(root))
        }
        fn for_home(home: &std::path::Path, root: Option<tempfile::TempDir>) -> Self {
            let lock = crate::test_support::ENV_LOCK.blocking_lock();
            let data = home.join("data");
            Self {
                _env: crate::test_support::IsolatedEnv::new(lock, home, &data),
                _root: root,
                data,
            }
        }
        fn save_profiles(&self, profiles: &[ServerProfile]) {
            use std::fs;
            profiles::save(&self.data, profiles).unwrap();
            for p in profiles {
                if p.host_key_verified {
                    fs::write(
                        connect::pin_path(p),
                        format!("[{}]:{} ssh-ed25519 YWJj\n", p.host, p.port),
                    )
                    .unwrap();
                }
            }
        }
        fn vault_file(&self) -> std::path::PathBuf {
            self.data.join("access-audits.vault")
        }
    }
    fn scan_fixture(audits: &Audits, p: &ServerProfile, r: Report) -> AuditResult {
        let run = audits
            .claim(p, &audits.prepare(p, ScanOptions::default()).unwrap())
            .unwrap();
        audits.scan(p, run, |_, _| Ok(r)).unwrap()
    }
    fn matrix_json(audits: &Audits) -> Value {
        serde_json::to_value(audits.matrix().unwrap()).unwrap()
    }

    #[test]
    fn audit_identity_is_local_verified_and_recomputed_for_saved_reports() {
        let fixture = Fixture::new();
        let mut p = profile("127.0.0.1");
        let ssh = crate::commands::app_paths().ssh_dir;
        std::fs::create_dir_all(&ssh).unwrap();
        let key = ssh.join("test.profile");
        let public = ssh.join("test.profile.pub");
        p.identity_path = Some(key.display().to_string());
        fixture.save_profiles(std::slice::from_ref(&p));
        let audits = Audits::default();
        let generation = audits.generation.load(Ordering::Acquire);
        let cached = || audits.latest_view(&p, generation).unwrap().unwrap();
        assert!(audits.latest_view(&p, generation).unwrap().is_none());
        let original = scan_fixture(&audits, &p, report());
        assert!(cached().profile_key_fingerprint.is_none());
        let generate = |path: &std::path::Path| {
            assert!(
                Command::new(ssh_access_core::sshkeygen::locate_keygen().unwrap())
                    .args(["-q", "-t", "ed25519", "-N", "fixture-only", "-f"])
                    .arg(path)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        generate(&key);
        let (_, expected) = connect::ssh_args_with_identity(&p, None).unwrap();
        let expected = expected.unwrap();
        assert_ne!(p.host_key_fingerprint.as_ref(), Some(&expected));
        let mut wire = serde_json::to_value(cached()).unwrap();
        assert_eq!(
            wire.as_object_mut()
                .unwrap()
                .remove("profile_key_fingerprint")
                .unwrap(),
            expected
        );
        assert_eq!(wire, serde_json::to_value(&original).unwrap());
        assert!(!matrix_json(&audits).to_string().contains(&expected));
        std::fs::remove_file(&public).unwrap();
        assert_eq!(cached().profile_key_fingerprint.as_ref(), Some(&expected));
        generate(&ssh.join("other"));
        std::fs::copy(ssh.join("other.pub"), &public).unwrap();
        assert!(cached().profile_key_fingerprint.is_none());
        assert!(connect::ssh_args_with_identity(&p, None).is_err());
        std::fs::copy(ssh.join("other"), &key).unwrap();
        assert_ne!(cached().profile_key_fingerprint.unwrap(), expected);
        assert_eq!(cached().audit.checked_ms, original.checked_ms);
    }

    #[test]
    fn shutdown_invalidates_busy_cache_and_queued_old_requests_without_waiting() {
        let fixture = Fixture::new();
        let p = profile("127.0.0.1");
        fixture.save_profiles(std::slice::from_ref(&p));
        let audits = Audits::default();
        assert!(scan_fixture(&audits, &p, report()).stored);
        assert_eq!(vault::test_read_count(&fixture.data), 1);
        let generation = audits.generation.load(Ordering::Acquire);
        let run = audits
            .claim(&p, &audits.prepare(&p, ScanOptions::default()).unwrap())
            .unwrap();

        // Задержка IPC внутри mutex моделирует ожидание системного диалога.
        let lease = audits.cache_for(generation).unwrap();
        let (sent, received) = mpsc::channel();
        let shutting_down = audits.clone();
        let worker = std::thread::spawn(move || {
            shutting_down.shutdown();
            sent.send(()).unwrap();
        });
        received.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(lease.check().is_err());
        assert!(run.control.stopped());
        drop(lease);
        worker.join().unwrap();

        // Эти команды уже были поставлены в очередь до перезагрузки интерфейса.
        assert!(audits.latest_at(&p, generation).is_err());
        assert!(audits.matrix_at(generation).is_err());
        assert!(audits.clear_at("old revision", generation).is_err());
        assert!(audits
            .update_watched_at(
                "old revision",
                &fingerprint_of_blob(b"watch"),
                true,
                generation
            )
            .is_err());
        assert_eq!(
            audits
                .scan(&p, run, |_, _| panic!("cancelled scan must not run"))
                .unwrap_err()
                .message,
            cancelled().message
        );
        assert_eq!(vault::test_read_count(&fixture.data), 1);
        assert!(audits.latest(&p).unwrap().unwrap().stored);
        assert_eq!(vault::test_read_count(&fixture.data), 2);
    }

    #[test]
    fn shutdown_during_persistence_drops_old_session_and_suppresses_report() {
        let fixture = Fixture::new();
        let p = profile("127.0.0.1");
        fixture.save_profiles(std::slice::from_ref(&p));
        let audits = Audits::default();
        let run = audits
            .claim(&p, &audits.prepare(&p, ScanOptions::default()).unwrap())
            .unwrap();
        let error = audits
            .scan_with_persistence(
                &p,
                run,
                |_, _| Ok(report()),
                |cache, dir| {
                    cache.persist(dir);
                    audits.shutdown();
                },
            )
            .unwrap_err();
        assert_eq!(error.message, cancelled().message);
        assert_eq!(vault::test_read_count(&fixture.data), 1);
        assert!(audits.latest(&p).unwrap().unwrap().stored);
        assert_eq!(vault::test_read_count(&fixture.data), 2);
    }

    #[test]
    fn revocation_during_persistence_prevents_delivery_of_report() {
        use crate::history::assert_logged;
        use std::fs;
        let fixture = Fixture::new();
        let p = profile("127.0.0.1");
        fixture.save_profiles(std::slice::from_ref(&p));
        let audits = Audits::default();
        let run = audits
            .claim(&p, &audits.prepare(&p, ScanOptions::default()).unwrap())
            .unwrap();
        let error = audits
            .scan_with_persistence(
                &p,
                run,
                |_, _| Ok(report()),
                |cache, dir| {
                    cache.persist(dir);
                    fs::write(connect::pin_path(&p), b"revoked during write").unwrap();
                },
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::HostKeyChanged);
        assert_logged(Kind::Audit, Status::Failed, 1);
        assert!(audits.latest(&p).is_err());
        let matrix = matrix_json(&audits);
        assert_eq!(matrix["rows"][0]["state"], "untrusted");
        assert!(matrix["rows"][0]["snapshot"].is_null());
        assert!(fixture.vault_file().exists());
    }

    #[test]
    fn saved_snapshot_survives_restart_and_partial_report() {
        use std::fs;
        let fixture = Fixture::new();
        let p = profile("127.0.0.1");
        let mut duplicate_target = p.clone();
        duplicate_target.id = "second-id".into();
        duplicate_target.alias = "second".into();
        fixture.save_profiles(&[p.clone(), duplicate_target.clone()]);
        let audits = Audits::default();
        let empty = matrix_json(&audits);
        assert_eq!(empty["storage"], "empty");
        assert_eq!(empty["rows"][0]["state"], "unchecked");
        let first = scan_fixture(&audits, &p, report());
        assert!(first.stored);
        assert!(!first.comparable);
        assert!(first.group_changes.is_none());
        drop(audits);

        let audits = Audits::default();
        let restored = audits.latest(&p).unwrap().unwrap();
        assert_eq!(restored.checked_ms, first.checked_ms);
        assert!(restored.stored);
        assert!(restored.report.sessions.is_some());
        assert!(audits.latest(&duplicate_target).unwrap().is_none());
        let restored_matrix = matrix_json(&audits);
        assert_eq!(restored_matrix["storage"], "protected");
        assert_eq!(restored_matrix["rows"][0]["state"], "available");
        assert_eq!(restored_matrix["rows"][1]["state"], "unchecked");
        let summary = &restored_matrix["rows"][0]["snapshot"]["report"];
        assert_eq!(summary["home_mode"], "0755");
        assert_eq!(summary["home_owner_ok"], true);
        assert_eq!(summary["policy"], wire()["policy"]);
        assert!(summary.get("groups").is_none());
        assert!(summary.get("sessions").is_none());
        assert!(summary.get("recent").is_none());

        let mut partial = report();
        partial.keys_state = KeysState::Partial;
        partial.keys.clear();
        let partial = scan_fixture(&audits, &p, partial);
        assert!(partial.stored && partial.coverage_lost);
        assert!(!partial.comparable && partial.removed.is_empty());
        let group_changes = partial.group_changes.clone();
        assert!(group_changes.is_some());
        let bytes = vault::load(&fixture.data).unwrap().unwrap().0;
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["version"],
            10
        );
        drop(audits);

        let audits = Audits::default();
        let partial = audits.latest(&p).unwrap().unwrap();
        assert!(partial.stored && partial.coverage_lost);
        assert_eq!(partial.previous_ms, Some(first.checked_ms));
        assert_eq!(partial.group_changes, group_changes);
        let mut missing = report();
        missing.keys_state = KeysState::Missing;
        missing.keys.clear();
        missing.file_mode = None;
        missing.file_owner_ok = None;
        let latest = scan_fixture(&audits, &p, missing);
        assert!(latest.stored && latest.comparable && !latest.coverage_lost);
        assert_eq!(latest.previous_ms, Some(first.checked_ms));
        assert_eq!(latest.removed, [fingerprint_of_blob(b"key-a")]);
        assert_eq!(
            serde_json::to_value(&latest.group_changes).unwrap()["previous_ms"],
            partial.checked_ms
        );

        let mut changed = p.clone();
        changed.created_at_ms += 1;
        fixture.save_profiles(&[changed.clone(), duplicate_target.clone()]);
        assert!(audits.latest(&changed).unwrap().is_none());
        assert_eq!(matrix_json(&audits)["rows"][0]["state"], "unchecked");
        drop(audits);
        let audits = Audits::default();
        assert!(audits.latest(&changed).unwrap().is_none());
        // An update for another target must retain the hidden v9 snapshot.
        let other = scan_fixture(&audits, &duplicate_target, report());
        assert!(other.stored && other.group_changes.is_none());
        fixture.save_profiles(&[p.clone(), duplicate_target]);
        let audits = Audits::default();
        assert_eq!(
            audits.latest(&p).unwrap().unwrap().group_changes,
            latest.group_changes
        );
        let pin = connect::pin_path(&p);
        let pin_bytes = fs::read(&pin).unwrap();
        fs::write(&pin, b"tampered").unwrap();
        assert!(audits.latest(&p).is_err());
        let revoked = matrix_json(&audits);
        assert_eq!(revoked["rows"][0]["state"], "untrusted");
        assert!(revoked["rows"][0]["snapshot"].is_null());
        fs::write(&pin, &pin_bytes).unwrap();

        let stale_matrix = matrix_json(&audits);
        scan_fixture(&audits, &p, report());
        assert!(audits
            .clear(stale_matrix["revision"].as_str().unwrap())
            .is_err());
        let current = matrix_json(&audits);
        fs::write(fixture.data.join("unrelated"), b"keep").unwrap();
        let profiles_bytes = fs::read(profiles::profiles_path(&fixture.data)).unwrap();
        audits.clear(current["revision"].as_str().unwrap()).unwrap();
        assert!(audits.latest(&p).unwrap().is_none());
        assert!(!fixture.vault_file().exists());
        assert_eq!(fs::read(&pin).unwrap(), pin_bytes);
        assert_eq!(
            fs::read(profiles::profiles_path(&fixture.data)).unwrap(),
            profiles_bytes
        );
        assert_eq!(fs::read(fixture.data.join("unrelated")).unwrap(), b"keep");
        assert!(fixture.data.join("connection-log").is_dir());
        let restarted = Audits::default();
        assert_eq!(matrix_json(&restarted)["storage"], "empty");
        assert!(restarted.latest(&p).unwrap().is_none());
        let first_again = scan_fixture(&restarted, &p, report());
        assert!(first_again.stored && !first_again.comparable);
    }

    #[test]
    fn saved_policy_comparison_survives_restart_and_matrix_preserves_scope() {
        let fixture = Fixture::new();
        let p = profile("127.0.0.1");
        fixture.save_profiles(std::slice::from_ref(&p));
        let audits = Audits::default();
        let mut policy = restricted_wire(None);
        let first = scan_fixture(&audits, &p, fresh_decode(&policy).unwrap());
        let mut unavailable = policy.clone();
        unavailable["policy"] = Value::Null;
        let missed = scan_fixture(&audits, &p, fresh_decode(&unavailable).unwrap());
        assert!(missed.stored);
        let expected = serde_json::to_value(missed.comparison).unwrap();
        assert_eq!(expected["policy_lost"], true);
        drop(audits);

        let restarted = Audits::default();
        assert_eq!(
            matrix_json(&restarted)["rows"][0]["snapshot"]["comparison"],
            expected
        );
        policy["policy"]["details"]["restrictions"]["permit_tty"] = json!("no");
        let next = scan_fixture(&restarted, &p, fresh_decode(&policy).unwrap());
        let expected = serde_json::to_value(next.comparison).unwrap();
        assert!(next.stored);
        assert_eq!(
            expected,
            json!({
                "policy_scope":"global","policy_status":"compared","policy_lost":false,
                "changes":[{"field":"permit_tty","before":"yes","after":"no","previous_ms":first.checked_ms}]
            })
        );
        drop(restarted);
        assert_eq!(
            matrix_json(&Audits::default())["rows"][0]["snapshot"]["comparison"],
            expected
        );
    }

    #[test]
    fn concurrent_scans_save_distinct_targets_and_clear_invalidates_inflight_report() {
        let fixture = Fixture::new();
        let p = profile("192.0.2.1");
        let mut other = profile("192.0.2.2");
        other.id = "other-id".into();
        other.alias = "other".into();
        fixture.save_profiles(&[p.clone(), other.clone()]);
        let audits = Audits::default();
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for profile in [&p, &other] {
                let audits = &audits;
                let barrier = &barrier;
                scope.spawn(move || {
                    let run = audits
                        .claim(
                            profile,
                            &audits.prepare(profile, ScanOptions::default()).unwrap(),
                        )
                        .unwrap();
                    let result = audits
                        .scan(profile, run, |_, _| {
                            barrier.wait();
                            Ok(report())
                        })
                        .unwrap();
                    assert!(result.stored);
                });
            }
        });
        let restarted = Audits::default();
        assert!(restarted.latest(&p).unwrap().unwrap().stored);
        assert!(restarted.latest(&other).unwrap().unwrap().stored);
        let matrix = matrix_json(&restarted);
        let run = restarted
            .claim(&p, &restarted.prepare(&p, ScanOptions::default()).unwrap())
            .unwrap();
        let cancelled = restarted.scan(&p, run, |_, _| {
            restarted.clear(matrix["revision"].as_str().unwrap())?;
            Ok(report())
        });
        assert!(cancelled.is_err());
        assert_eq!(matrix_json(&restarted)["storage"], "empty");
        assert!(restarted.latest(&p).unwrap().is_none());
        assert!(!fixture.vault_file().exists());
    }

    #[test]
    fn clear_invalidates_pending_tickets_and_claimed_reservations() {
        let fixture = Fixture::new();
        let p = profile("192.0.2.1");
        let mut other = profile("192.0.2.2");
        other.id = "other-id".into();
        other.alias = "other".into();
        fixture.save_profiles(&[p.clone(), other.clone()]);
        let audits = Audits::default();
        scan_fixture(&audits, &p, report());
        let pending = audits.prepare(&other, ScanOptions::default()).unwrap();
        let claimed = audits
            .claim(&p, &audits.prepare(&p, ScanOptions::default()).unwrap())
            .unwrap();
        assert!(audits.clear("stale revision").is_err());
        assert!(!claimed.control.stopped());
        let matrix = matrix_json(&audits);
        audits.clear(matrix["revision"].as_str().unwrap()).unwrap();
        assert!(claimed.control.stopped());
        assert!(audits.claim(&other, &pending).is_err());
        assert_eq!(
            audits
                .scan(&p, claimed, |_, _| panic!("unexpected network"))
                .unwrap_err()
                .message,
            cancelled().message
        );
        assert!(audits.latest(&p).unwrap().is_none());
        assert!(!fixture.vault_file().exists());
        let next = scan_fixture(&audits, &p, report());
        assert!(next.stored && !next.comparable);
    }

    #[test]
    fn stale_vault_revision_never_overwrites_or_clears_another_instance() {
        let fixture = Fixture::new();
        let p = profile("127.0.0.1");
        fixture.save_profiles(std::slice::from_ref(&p));
        let target = Target::for_profile(&p).unwrap();
        let mut stale_cache = Cache::default();
        stale_cache.refresh(&fixture.data);
        let mut fresh_cache = Cache::default();
        fresh_cache.refresh(&fixture.data);
        let mut other_instance = Audits::default();
        let stale_matrix = matrix_json(&other_instance);
        fresh_cache.record(target.clone(), report(), 10);
        fresh_cache.persist(&fixture.data);
        let sealed = std::fs::read(fixture.vault_file()).unwrap();

        let mut different = report();
        different.keys.clear();
        stale_cache.record(target.clone(), different, 20);
        stale_cache.persist(&fixture.data);
        let ram = stale_cache.latest(&target).unwrap();
        assert!(!ram.stored && ram.checked_ms == 20);
        let stale_matrix_cache = serde_json::to_value(stale_cache.matrix(vec![])).unwrap();
        assert_eq!(stale_matrix_cache["storage"], "conflict");
        assert!(other_instance
            .clear(stale_matrix["revision"].as_str().unwrap())
            .is_err());
        assert_eq!(matrix_json(&other_instance)["storage"], "conflict");
        assert_eq!(std::fs::read(fixture.vault_file()).unwrap(), sealed);
        other_instance = Audits::default();
        let saved = other_instance.latest(&p).unwrap().unwrap();
        assert!(saved.stored && saved.checked_ms == 10);
        let revision = matrix_json(&other_instance);
        other_instance
            .clear(revision["revision"].as_str().unwrap())
            .unwrap();
        fresh_cache.refresh(&fixture.data);
        assert!(fresh_cache.latest(&target).is_none());
    }

    #[test]
    fn unreadable_and_invalid_encrypted_storage_preserves_session_results_without_writes() {
        use std::fs;
        let fixture = Fixture::new();
        let p = profile("127.0.0.1");
        fixture.save_profiles(std::slice::from_ref(&p));

        let path = fixture.vault_file();
        let revision =
            vault::save(&fixture.data, None, br#"{"version":999,"entries":[]}"#).unwrap();
        let sealed = fs::read(&path).unwrap();
        let audits = Audits::default();
        let before = matrix_json(&audits);
        assert_eq!(before["storage"], "unavailable");
        let result = scan_fixture(&audits, &p, report());
        assert!(!result.stored);
        let after = matrix_json(&audits);
        assert_ne!(before["revision"], after["revision"]);
        assert_eq!(after["rows"][0]["snapshot"]["stored"], false);
        assert_eq!(after["storage"], "unavailable");
        assert!(audits.clear(after["revision"].as_str().unwrap()).is_err());
        assert_eq!(fs::read(&path).unwrap(), sealed);

        // В новом процессе повреждённый шифротекст также нельзя перезаписать.
        vault::clear(&fixture.data, Some(&revision)).unwrap();
        vault::save(&fixture.data, None, b"bad").unwrap();
        let mut corrupt = fs::read(&path).unwrap();
        let last = corrupt.last_mut().unwrap();
        *last ^= 1;
        fs::write(&path, &corrupt).unwrap();
        let audits = Audits::default();
        assert_eq!(matrix_json(&audits)["storage"], "unavailable");
        assert!(!scan_fixture(&audits, &p, report()).stored);
        assert_eq!(fs::read(path).unwrap(), corrupt);
    }

    #[cfg(unix)]
    #[test]
    fn preview_writes_only_after_matching_greeting() {
        let exchange = |nonce, control: &ScanControl| {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", "printf 'READY %032x\\n' 42; exec cat"]);
            bounded_output_with_input(
                &mut cmd,
                control,
                Duration::from_secs(2),
                Some(PreviewRequest {
                    nonce,
                    bytes: b"test".to_vec(),
                }),
            )
        };
        let control = ScanControl::default();
        assert_eq!(exchange(42, &control).unwrap(), b"test");
        assert!(exchange(43, &control).is_err());
        control.cancel();
        assert_eq!(
            exchange(42, &control).unwrap_err().message,
            cancelled().message
        );
    }

    #[cfg(unix)]
    #[test]
    fn subprocess_limits_output_timeout_and_cancel() {
        let control = ScanControl::default();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "printf 'report'; printf 'SECRET' >&2"]);
        assert_eq!(
            bounded_output(&mut cmd, &control, Duration::from_secs(2)).unwrap(),
            b"report"
        );
        let mut cmd = Command::new("/usr/bin/head");
        cmd.args(["-c", "65537", "/dev/zero"]);
        assert_eq!(
            bounded_output(&mut cmd, &control, Duration::from_secs(2))
                .unwrap_err()
                .code,
            ErrorCode::PartialCoverage
        );
        let mut cmd = Command::new("/bin/sleep");
        cmd.arg("10");
        let start = Instant::now();
        assert!(bounded_output(&mut cmd, &control, Duration::from_millis(100)).is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(100));
                control.cancel();
            });
            let start = Instant::now();
            let error = bounded_output(&mut cmd, &control, Duration::from_secs(5)).unwrap_err();
            assert_eq!(error.message, cancelled().message);
            assert!(start.elapsed() < Duration::from_secs(2));
        });
    }

    #[test]
    fn fixed_collector_command_roundtrips_with_optional_argument() {
        let manual = ScanOptions {
            manual_policy: Some(123),
            check_root: true,
            check_accounts: true,
            journal_hours: Some(168),
            ..Default::default()
        };
        assert!(collector_command(manual)
            .unwrap()
            .ends_with(" --manual-0000000000000000000000000000007b"));
        assert!(collector_command(ScanOptions {
            check_sudo: true,
            ..manual
        })
        .is_err());
        assert!(collector_command(ScanOptions {
            compare_address: true,
            ..manual
        })
        .is_err());
        let normal = collector_command(ScanOptions::default()).unwrap();
        // Reserve at least 8 KiB for other SSH arguments and Windows quoting.
        // Check every legal subset and the additional sudo consent flag.
        for mask in 0..16 {
            let options = ScanOptions {
                check_root: mask & 1 != 0,
                check_sudo: mask & 2 != 0,
                check_accounts: mask & 4 != 0,
                compare_address: mask & 8 != 0,
                ..Default::default()
            };
            let mut expected = normal.clone();
            for (enabled, arg) in [
                (options.check_root, " --root-policy"),
                (options.check_sudo, " --sudo-policy"),
                (options.check_accounts, " --accounts"),
                (options.compare_address, " --compare-address"),
            ] {
                if enabled {
                    expected.push_str(arg);
                }
            }
            for journal_hours in [None, Some(1), Some(24), Some(168)] {
                let options = ScanOptions {
                    journal_hours,
                    ..options
                };
                let suffix = journal_hours
                    .map(|hours| format!(" --journal-{hours}h"))
                    .unwrap_or_default();
                let command = collector_command(options).unwrap();
                assert_eq!(command, format!("{expected}{suffix}"));
                assert!(command.encode_utf16().count() < 24 * 1024);
                if options.check_sudo && options.compare_address {
                    let command = collector_command(ScanOptions {
                        compare_address_sudo: true,
                        ..options
                    })
                    .unwrap();
                    assert_eq!(command, format!("{expected}-sudo{suffix}"));
                    assert!(command.encode_utf16().count() < 24 * 1024);
                }
            }
        }
        let encoded = normal
            .strip_prefix("exec /usr/bin/python3 -I -B -c 'import base64,zlib;exec(zlib.decompress(base64.b64decode(\"")
            .unwrap()
            .strip_suffix("\")))'")
            .unwrap();
        let compressed = STANDARD.decode(encoded).unwrap();
        let mut decoded = Vec::new();
        flate2::read::ZlibDecoder::new(compressed.as_slice())
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, collector_source().as_bytes());
    }

    #[cfg(unix)]
    #[test]
    fn subprocess_stdin_is_closed() {
        let control = ScanControl::default();
        let mut cmd = Command::new("/bin/cat");
        assert!(bounded_output(&mut cmd, &control, Duration::from_secs(2))
            .unwrap()
            .is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn shutdown_kills_the_running_child_immediately() {
        let audits = Audits::default();
        let p = profile("127.0.0.1");
        let ticket = audits.prepare(&p, ScanOptions::default()).unwrap();
        let run = audits.claim(&p, &ticket).unwrap();
        let mut cmd = Command::new("/bin/sleep");
        cmd.arg("10");
        let _pipe = run.control.spawn(&mut cmd, false).unwrap();
        audits.shutdown();
        let start = Instant::now();
        let status = loop {
            if let Some(status) = run.control.poll().unwrap() {
                break status;
            }
            assert!(start.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(!status.success());
        run.control.finish(false);
        assert_eq!(
            run.control.spawn(&mut cmd, false).unwrap_err().message,
            cancelled().message
        );
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "requires a temporary Linux fixture with imported Terminal.Test loopback profile"]
    fn loopback_access_audit() {
        let home = std::path::PathBuf::from(std::env::var_os("FIXTURE_HOME").unwrap())
            .canonicalize()
            .unwrap();
        let tmp = std::env::temp_dir().canonicalize().unwrap();
        assert!(home.starts_with(&tmp) && home != tmp);
        let _fixture = Fixture::for_home(&home, None);
        let p = connect::profile_by_alias("Terminal.Test").unwrap();
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.user, "tester");
        let key = std::path::Path::new(p.identity_path.as_ref().unwrap())
            .canonicalize()
            .unwrap();
        assert!(key.starts_with(&home));
        let expected = crate::keygen::inspect_identity(&key).unwrap().fingerprint;
        let audits = Audits::default();
        let check_accounts = matches!(std::env::var("FIXTURE_ACCOUNTS").as_deref(), Ok("1"));
        let compare_address = matches!(std::env::var("FIXTURE_ADDRESS").as_deref(), Ok("1"));
        let journal_hours =
            matches!(std::env::var("FIXTURE_JOURNAL").as_deref(), Ok("1")).then_some(24);
        let scan = |audits: &Audits, options: ScanOptions| {
            let ticket = audits.prepare(&p, options).unwrap();
            audits.scan(&p, audits.claim(&p, &ticket).unwrap(), |p, stop| {
                let (report, fingerprint) = scan_remote(p, stop, audits, options)?;
                assert_eq!(fingerprint.as_ref(), Some(&expected));
                Ok(report)
            })
        };
        assert!(audits.latest(&p).unwrap().is_none());
        let first = scan(
            &audits,
            ScanOptions {
                check_root: true,
                check_accounts,
                compare_address,
                journal_hours,
                ..Default::default()
            },
        )
        .unwrap();
        let first_accounts = serde_json::to_value(&first.report.accounts).unwrap();
        let first_probe = serde_json::to_value(&first.report.address_probe).unwrap();
        let first_journal = serde_json::to_value(&first.report.ssh_journal).unwrap();
        let first_groups = first.report.session_groups.as_ref().unwrap();
        assert!(first_groups.valid(&first.report.groups));
        assert_eq!(
            first
                .report
                .ssh_journal
                .as_ref()
                .map(|journal| journal.hours),
            journal_hours
        );
        if compare_address {
            assert_eq!(first_probe["status"], "ok");
            assert_eq!(first_probe["address"], "192.0.2.1");
            assert_eq!(first_probe["policy"]["password"], "no");
            assert_eq!(
                serde_json::to_value(&first.report.policy).unwrap()["password"],
                "yes"
            );
        } else {
            assert!(first.report.address_probe.is_none());
        }
        if check_accounts {
            let accounts = first.report.accounts.as_ref().unwrap();
            assert!(accounts.valid());
            assert!(accounts
                .users
                .iter()
                .any(|u| u.name == "root" && u.uid == 0));
            assert!(accounts
                .users
                .iter()
                .any(|u| u.name == first.report.user && u.uid == first.report.uid));
        } else {
            assert!(first.report.accounts.is_none());
        }
        assert!(first.report.root_policy.is_some());
        assert_eq!(first.report.user, "tester");
        assert!(first.report.login_quality.is_some());
        assert!(logins::valid(&first.report));
        assert_eq!(first.report.keys_state, KeysState::Ok);
        assert!(first.report.keys.iter().any(|k| k.fingerprint == expected));
        assert!(first.stored && !first.comparable);
        assert!(first.option_changes.is_none());
        assert!(first.group_changes.is_none());
        let first_keys = serde_json::to_value(&first.report.keys).unwrap();
        let expected_extra = std::env::var("FIXTURE_EXTRA_FP").ok();
        let first_extra = serde_json::to_value(&first.report.extra_keys).unwrap();
        if let Some(fp) = &expected_extra {
            assert!(fingerprint(fp));
            let file = first_extra["files"]
                .as_array()
                .unwrap()
                .iter()
                .find(|file| file["path"] == "~/.ssh/authorized_keys2")
                .unwrap();
            assert_eq!(file["state"], "ok");
            let key = file["keys"]
                .as_array()
                .unwrap()
                .iter()
                .find(|key| key["fingerprint"] == *fp)
                .unwrap();
            assert_eq!(key["line"], 1);
            assert_eq!(key["restricted"], false);
            assert_eq!(key["options"], json!([]));
            assert!(!first.report.keys.iter().any(|key| key.fingerprint == *fp));
        }
        let matrix = matrix_json(&audits);
        let updated = audits
            .update_watched_at(
                matrix["revision"].as_str().unwrap(),
                &expected,
                true,
                audits.generation.load(Ordering::Acquire),
            )
            .unwrap();
        let updated = serde_json::to_value(updated).unwrap();
        let watched = updated["watched"].clone();
        assert_eq!(watched[0]["fingerprint"], expected);
        assert_eq!(updated["has_snapshots"], true);
        drop(audits);
        let restarted = Audits::default();
        let restored = restarted.latest(&p).unwrap().unwrap();
        assert!(restored.stored);
        assert_eq!(restored.checked_ms, first.checked_ms);
        assert_eq!(
            serde_json::to_value(&restored.report.accounts).unwrap(),
            first_accounts
        );
        assert_eq!(
            serde_json::to_value(&restored.report.address_probe).unwrap(),
            first_probe
        );
        assert_eq!(
            serde_json::to_value(&restored.report.ssh_journal).unwrap(),
            first_journal
        );
        assert_eq!(restored.report.session_groups, first.report.session_groups);
        assert_eq!(restored.report.groups, first.report.groups);
        assert!(restored
            .report
            .keys
            .iter()
            .any(|k| k.fingerprint == expected));
        assert_eq!(
            serde_json::to_value(&restored.report.keys).unwrap(),
            first_keys
        );
        assert!(restored.option_changes.is_none());
        assert!(restored.group_changes.is_none());
        if expected_extra.is_some() {
            assert_eq!(
                serde_json::to_value(&restored.report.extra_keys).unwrap(),
                first_extra
            );
        }
        let matrix = matrix_json(&restarted);
        assert_eq!(matrix["storage"], "protected");
        assert_eq!(matrix["watched"], watched);
        let row = matrix["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"].as_str() == Some(p.id.as_str()))
            .unwrap();
        assert_eq!(row["state"], "available");
        assert_eq!(row["snapshot"]["stored"], true);
        assert_eq!(row["snapshot"]["checked_ms"], first.checked_ms);
        assert_eq!(row["snapshot"]["report"]["keys"], first_keys);
        if expected_extra.is_some() {
            assert_eq!(row["snapshot"]["report"]["extra_keys"], first_extra);
        }
        assert_eq!(
            row["snapshot"]["report"]["root_policy"],
            serde_json::to_value(&first.report.root_policy).unwrap()
        );
        assert_eq!(row["snapshot"]["option_changes"], Value::Null);
        assert!(row["snapshot"].get("group_changes").is_none());
        if check_accounts {
            assert_eq!(row["snapshot"]["report"]["accounts"], first_accounts);
        } else {
            assert!(row["snapshot"]["report"].get("accounts").is_none());
        }
        if compare_address {
            assert_eq!(row["snapshot"]["report"]["address_probe"], first_probe);
        } else {
            assert!(row["snapshot"]["report"].get("address_probe").is_none());
        }
        assert!(row["snapshot"]["report"].get("ssh_journal").is_none());
        assert!(row["snapshot"]["report"].get("groups").is_none());
        assert!(row["snapshot"]["report"].get("session_groups").is_none());
        assert_eq!(
            row["snapshot"]["privilege_summary"]["complete"],
            first_groups.complete
        );
        assert_eq!(
            row["snapshot"]["privilege_summary"]["gid_zero"],
            first_groups.gid_zero
        );
        if let Some(journal) = &first.report.ssh_journal {
            assert_eq!(
                row["snapshot"]["journal_summary"],
                serde_json::to_value(ssh_journal::JournalSummary::from(journal)).unwrap()
            );
        } else {
            assert!(row["snapshot"].get("journal_summary").is_none());
        }
        let second = scan(&restarted, ScanOptions::default()).unwrap();
        assert!(second
            .report
            .session_groups
            .as_ref()
            .is_some_and(|g| g.valid(&second.report.groups)));
        assert!(second.report.ssh_journal.is_none());
        assert!(second.report.address_probe.is_none());
        assert!(second.report.accounts.is_none());
        assert!(second.report.root_policy.is_none());
        assert_eq!(
            serde_json::to_value(&second.report.keys).unwrap(),
            first_keys
        );
        if expected_extra.is_some() {
            assert_eq!(
                serde_json::to_value(&second.report.extra_keys).unwrap(),
                first_extra
            );
        }
        if key_options::collect(&first.report).is_some() {
            assert!(second
                .option_changes
                .as_ref()
                .is_some_and(|changes| changes.is_empty()));
        } else {
            assert!(second.option_changes.is_none());
        }
        assert!(second.stored && second.comparable && !second.coverage_lost);
        assert_eq!(second.previous_ms, Some(first.checked_ms));
        assert!(second.added.is_empty() && second.removed.is_empty());
        let second_groups = second.report.session_groups.as_ref().unwrap();
        assert_eq!(second.report.uid, first.report.uid);
        assert_eq!(second_groups, first_groups);
        assert_eq!(second.report.groups, first.report.groups);
        let group_changes = json!({
            "previous_ms":first.checked_ms,
            "previous_uid":first.report.uid,
            "previous_complete":first_groups.complete,
            "previous_gid_zero":first_groups.gid_zero,
            "added":[],
            "removed":[]
        });
        assert_eq!(
            serde_json::to_value(&second.group_changes).unwrap(),
            group_changes
        );
        let restored = Audits::default().latest(&p).unwrap().unwrap();
        assert_eq!(restored.group_changes, second.group_changes);
        let first_comparison = serde_json::to_value(&first.comparison).unwrap();
        let second_comparison = serde_json::to_value(&second.comparison).unwrap();
        assert_eq!(
            first_comparison["policy_scope"],
            second_comparison["policy_scope"]
        );
        match first_comparison["policy_scope"].as_str().unwrap() {
            "global" | "context" => {
                assert_eq!(first_comparison["policy_status"], "initial");
                assert_eq!(second_comparison["policy_status"], "compared");
            }
            "unavailable" => {
                assert_eq!(first_comparison["policy_status"], "unavailable");
                assert_eq!(second_comparison["policy_status"], "unavailable");
            }
            scope => panic!("unexpected policy scope {scope}"),
        }
        assert_eq!(second_comparison["policy_lost"], false);
        assert_eq!(second_comparison["changes"], json!([]));
        let matrix = matrix_json(&Audits::default());
        assert_eq!(matrix["watched"], watched);
        assert_eq!(matrix["has_snapshots"], true);
        let row = matrix["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"].as_str() == Some(p.id.as_str()))
            .unwrap();
        assert_eq!(row["snapshot"]["comparison"], second_comparison);
        assert_eq!(row["snapshot"]["report"]["keys"], first_keys);
        if expected_extra.is_some() {
            assert_eq!(row["snapshot"]["report"]["extra_keys"], first_extra);
        }
        assert!(row["snapshot"]["report"].get("root_policy").is_none());
        assert!(row["snapshot"]["report"].get("accounts").is_none());
        assert!(row["snapshot"]["report"].get("address_probe").is_none());
        assert!(row["snapshot"]["report"].get("ssh_journal").is_none());
        assert!(row["snapshot"].get("journal_summary").is_none());
        assert_eq!(
            row["snapshot"]["option_changes"],
            serde_json::to_value(&second.option_changes).unwrap()
        );
        assert_eq!(
            row["snapshot"]["group_changes"],
            json!({
                "previous_ms":first.checked_ms,
                "uid_changed":false,
                "previous_complete":first_groups.complete,
                "gid_zero_changed":false,
                "added_count":0,
                "removed_count":0
            })
        );
        assert_eq!(
            restarted.latest(&p).unwrap().unwrap().checked_ms,
            second.checked_ms
        );
        if let Ok(expected) = std::env::var("FIXTURE_SUDO_EXPECTED") {
            let ticket = restarted
                .prepare(
                    &p,
                    ScanOptions {
                        check_sudo: true,
                        ..Default::default()
                    },
                )
                .unwrap();
            let result = restarted
                .scan(&p, restarted.claim(&p, &ticket).unwrap(), |p, stop| {
                    scan_remote(
                        p,
                        stop,
                        &restarted,
                        ScanOptions {
                            check_sudo: true,
                            ..Default::default()
                        },
                    )
                    .map(|(report, _)| report)
                })
                .unwrap();
            assert!(result.stored);
            assert!(result.report.root_policy.is_none());
            assert_eq!(
                serde_json::to_value(result.report.sudo_policy).unwrap(),
                expected
            );
            let restored = Audits::default();
            assert_eq!(
                restored.latest(&p).unwrap().unwrap().report.sudo_policy,
                result.report.sudo_policy
            );
            let matrix = matrix_json(&restored);
            let row = matrix["rows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"].as_str() == Some(p.id.as_str()))
                .unwrap();
            assert_eq!(row["snapshot"]["report"]["sudo_policy"], expected);
            assert_eq!(row["snapshot"]["report"]["keys"], first_keys);
        }
    }
}
