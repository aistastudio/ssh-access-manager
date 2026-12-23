//! Last-known policy observations are independent of authorized_keys snapshots.
use super::{
    context_id, mode, required, valid_checked_ms, LoginRule, Methods, Policy, PolicySource, Report,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Field {
    HomeMode,
    DirMode,
    FileMode,
    HomeOwnerOk,
    DirOwnerOk,
    FileOwnerOk,
    Password,
    Keyboard,
    Root,
    Pubkey,
    Methods,
    AuthorizedFile,
    KeysCommand,
    Ca,
    UsePam,
    EmptyPasswords,
    StrictModes,
    Hostbased,
    Gssapi,
    PrincipalsFile,
    PrincipalsCommand,
    RevokedKeys,
    StandardKeys,
    KeysCommandUser,
    PrincipalsCommandUser,
    DisableForwarding,
    AgentForwarding,
    X11Forwarding,
    PermitTty,
    UserRc,
    TcpForwarding,
    StreamlocalForwarding,
    GatewayPorts,
    ForceCommand,
    AllowUsers,
    DenyUsers,
    AllowGroups,
    DenyGroups,
}
impl Field {
    fn permission(self) -> bool {
        matches!(
            self,
            Self::HomeMode
                | Self::DirMode
                | Self::FileMode
                | Self::HomeOwnerOk
                | Self::DirOwnerOk
                | Self::FileOwnerOk
        )
    }
    fn login_rule(self) -> bool {
        matches!(
            self,
            Self::AllowUsers | Self::DenyUsers | Self::AllowGroups | Self::DenyGroups
        )
    }
    fn valid(self, value: &str, scope: PolicyScope) -> bool {
        use Field::*;
        match self {
            HomeMode | DirMode | FileMode => mode(value),
            HomeOwnerOk | DirOwnerOk | FileOwnerOk | KeysCommand | Ca | PrincipalsFile
            | PrincipalsCommand | RevokedKeys | StandardKeys => matches!(value, "true" | "false"),
            Password | Keyboard | Pubkey | UsePam | EmptyPasswords | StrictModes | Hostbased
            | Gssapi | DisableForwarding | AgentForwarding | X11Forwarding | PermitTty | UserRc => {
                matches!(value, "yes" | "no")
            }
            Root => matches!(
                value,
                "yes" | "no" | "prohibit-password" | "forced-commands-only"
            ),
            AuthorizedFile => matches!(value, "standard" | "other" | "none"),
            KeysCommandUser | PrincipalsCommandUser => matches!(value, "root" | "specified"),
            TcpForwarding | StreamlocalForwarding => {
                matches!(value, "yes" | "no" | "local" | "remote")
            }
            GatewayPorts => matches!(value, "yes" | "no" | "clientspecified"),
            ForceCommand => matches!(value, "internal-sftp" | "other" | "none"),
            Methods => valid_methods(value),
            AllowUsers | DenyUsers | AllowGroups | DenyGroups => match scope {
                PolicyScope::Context => matches!(value, "absent" | "match" | "no_match"),
                PolicyScope::Global => matches!(value, "absent" | "configured"),
                _ => false,
            },
        }
    }
}
fn valid_methods(value: &str) -> bool {
    if value == "any" {
        return true;
    }
    if value.len() > 8 * 8 * "keyboard-interactive:bsdauth,".len() {
        return false;
    }
    let chains: Vec<_> = value.split(' ').collect();
    chains.len() <= 8
        && chains.windows(2).all(|pair| pair[0] < pair[1])
        && chains.iter().all(|chain| {
            let methods: Vec<_> = chain.split(',').collect();
            methods.len() <= 8
                && methods.iter().all(|method| {
                    matches!(
                        *method,
                        "publickey"
                            | "password"
                            | "keyboard-interactive"
                            | "keyboard-interactive:pam"
                            | "keyboard-interactive:bsdauth"
                            | "hostbased"
                            | "gssapi-with-mic"
                            | "none"
                    )
                })
        })
}

type Values = BTreeMap<Field, String>;

fn applicable(field: Field, current: &Values) -> bool {
    let command = match field {
        Field::KeysCommandUser => Field::KeysCommand,
        Field::PrincipalsCommandUser => Field::PrincipalsCommand,
        _ => return true,
    };
    current.get(&command).map(String::as_str) != Some("false")
}

fn scalar<T: Serialize>(value: &Option<T>) -> Option<String> {
    // All compared scalar options are bounded enums, booleans or octal modes.
    match serde_json::to_value(value).expect("report scalar serializes") {
        Value::String(value) => Some(value),
        Value::Bool(value) => Some(value.to_string()),
        Value::Null => None,
        _ => unreachable!("non-scalar report field"),
    }
}
fn known(fields: impl IntoIterator<Item = (Field, Option<String>)>) -> Values {
    fields
        .into_iter()
        .filter_map(|(field, value)| Some((field, value?)))
        .collect()
}
fn permissions(report: &Report) -> Values {
    use Field::*;
    known([
        (HomeMode, scalar(&report.home_mode)),
        (DirMode, scalar(&report.dir_mode)),
        (FileMode, scalar(&report.file_mode)),
        (HomeOwnerOk, scalar(&report.home_owner_ok)),
        (DirOwnerOk, scalar(&report.dir_owner_ok)),
        (FileOwnerOk, scalar(&report.file_owner_ok)),
    ])
}
fn methods(policy: &Policy) -> Option<String> {
    match policy.methods.as_ref()? {
        Methods::Any => Some("any".into()),
        Methods::Configured => {
            let chains = policy.details.as_ref()?.chains.as_ref()?;
            let mut alternatives: Vec<_> = chains
                .iter()
                .map(|chain| {
                    chain
                        .iter()
                        .map(|method| scalar(&Some(method)).expect("method name"))
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .collect();
            alternatives.sort();
            alternatives.dedup();
            Some(alternatives.join(" "))
        }
    }
}
fn rule_value(rule: &LoginRule) -> Option<String> {
    match rule {
        LoginRule::Unknown => None,
        _ => scalar(&Some(rule)),
    }
}
fn policy_values(policy: &Policy, include_rules: bool) -> Values {
    use Field::*;
    let mut values = known([
        (Password, scalar(&policy.password)),
        (Keyboard, scalar(&policy.keyboard)),
        (Root, scalar(&policy.root)),
        (Pubkey, scalar(&policy.pubkey)),
        (Methods, methods(policy)),
        (AuthorizedFile, scalar(&policy.authorized_file)),
        (KeysCommand, scalar(&policy.keys_command)),
        (Ca, scalar(&policy.ca)),
    ]);
    if let Some(details) = &policy.details {
        values.extend(known([
            (UsePam, scalar(&details.use_pam)),
            (EmptyPasswords, scalar(&details.empty_passwords)),
            (StrictModes, scalar(&details.strict_modes)),
            (Hostbased, scalar(&details.hostbased)),
            (Gssapi, scalar(&details.gssapi)),
            (PrincipalsFile, scalar(&details.principals_file)),
            (PrincipalsCommand, scalar(&details.principals_command)),
            (RevokedKeys, scalar(&details.revoked_keys)),
            (StandardKeys, scalar(&details.standard_keys)),
        ]));
        if let Some(rules) = details.login_rules.as_ref().filter(|_| include_rules) {
            values.extend(known([
                (AllowUsers, rule_value(&rules.allow_users)),
                (DenyUsers, rule_value(&rules.deny_users)),
                (AllowGroups, rule_value(&rules.allow_groups)),
                (DenyGroups, rule_value(&rules.deny_groups)),
            ]));
        }
        if let Some(r) = &details.restrictions {
            values.extend(known([
                (KeysCommandUser, scalar(&r.keys_command_user)),
                (PrincipalsCommandUser, scalar(&r.principals_command_user)),
                (DisableForwarding, scalar(&r.disable_forwarding)),
                (AgentForwarding, scalar(&r.agent_forwarding)),
                (X11Forwarding, scalar(&r.x11_forwarding)),
                (PermitTty, scalar(&r.permit_tty)),
                (UserRc, scalar(&r.user_rc)),
                (TcpForwarding, scalar(&r.tcp_forwarding)),
                (StreamlocalForwarding, scalar(&r.streamlocal_forwarding)),
                (GatewayPorts, scalar(&r.gateway_ports)),
                (ForceCommand, scalar(&r.force_command)),
            ]));
        }
    }
    values
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum PolicyScope {
    Context,
    Global,
    Unavailable,
    Legacy,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum PolicyStatus {
    Initial,
    Compared,
    DifferentContext,
    Unavailable,
    Legacy,
}
enum Scope<'a> {
    Context(&'a str, &'a Policy),
    Global(&'a Policy),
    Unavailable,
    Legacy,
}
impl<'a> Scope<'a> {
    fn from_report(report: &'a Report, include_rules: bool) -> Self {
        let Some(policy) = &report.policy else {
            return Self::Unavailable;
        };
        if policy_values(policy, include_rules).is_empty() {
            return Self::Unavailable;
        }
        let Some(details) = &policy.details else {
            return Self::Legacy;
        };
        if matches!(details.source, PolicySource::SshdGlobal) {
            Self::Global(policy)
        } else if let Some(context) = details
            .restrictions
            .as_ref()
            .and_then(|r| r.context_id.as_deref())
        {
            Self::Context(context, policy)
        } else {
            Self::Legacy
        }
    }
    fn label(&self) -> PolicyScope {
        match self {
            Self::Context(..) => PolicyScope::Context,
            Self::Global(_) => PolicyScope::Global,
            Self::Unavailable => PolicyScope::Unavailable,
            Self::Legacy => PolicyScope::Legacy,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Change {
    field: Field,
    before: String,
    #[serde(deserialize_with = "required")]
    after: Option<String>,
    previous_ms: u64,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Comparison {
    policy_scope: PolicyScope,
    policy_status: PolicyStatus,
    #[serde(default)]
    policy_lost: bool,
    changes: Vec<Change>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Observation {
    field: Field,
    value: String,
    checked_ms: u64,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Context {
    id: String,
    fields: Vec<Observation>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Baselines {
    pub(super) uid: u32,
    permissions: Vec<Observation>,
    #[serde(deserialize_with = "required")]
    global: Option<Vec<Observation>>,
    #[serde(deserialize_with = "required")]
    context: Option<Context>,
    // A v1 report could contain list evidence and still have unavailable policy.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    legacy_rules_only: bool,
}
fn record_fields(
    previous: &mut Vec<Observation>,
    current: Values,
    now: u64,
    changes: &mut Vec<Change>,
) {
    for observation in previous.iter() {
        let after = current.get(&observation.field);
        if after != Some(&observation.value) && applicable(observation.field, &current) {
            changes.push(Change {
                field: observation.field,
                before: observation.value.clone(),
                after: after.cloned(),
                previous_ms: observation.checked_ms,
            });
        }
    }
    previous.retain(|entry| !current.contains_key(&entry.field));
    previous.extend(current.into_iter().map(|(field, value)| Observation {
        field,
        value,
        checked_ms: now,
    }));
    previous.sort_by_key(|entry| entry.field);
}
impl Baselines {
    pub(super) fn new(uid: u32) -> Self {
        Self {
            uid,
            permissions: Vec::new(),
            global: None,
            context: None,
            legacy_rules_only: false,
        }
    }
    pub(super) fn seed(report: &Report, now: u64) -> Self {
        let mut baselines = Self::new(report.uid);
        baselines.record(report, now);
        baselines
    }
    pub(super) fn record(&mut self, report: &Report, now: u64) -> Comparison {
        self.legacy_rules_only = false;
        let mut changes = Vec::new();
        record_fields(
            &mut self.permissions,
            permissions(report),
            now,
            &mut changes,
        );
        let scope = Scope::from_report(report, true);
        let policy_scope = scope.label();
        let has_policy_baseline = self.global.is_some() || self.context.is_some();
        let new_scope_status = if has_policy_baseline {
            PolicyStatus::DifferentContext
        } else {
            PolicyStatus::Initial
        };
        let policy_status = match scope {
            Scope::Global(policy) => {
                let status = if self.global.is_some() {
                    PolicyStatus::Compared
                } else {
                    new_scope_status
                };
                record_fields(
                    self.global.get_or_insert_with(Vec::new),
                    policy_values(policy, true),
                    now,
                    &mut changes,
                );
                status
            }
            Scope::Context(id, policy) => {
                let status = if self
                    .context
                    .as_ref()
                    .is_some_and(|context| context.id == id)
                {
                    PolicyStatus::Compared
                } else {
                    self.context = Some(Context {
                        id: id.into(),
                        fields: Vec::new(),
                    });
                    new_scope_status
                };
                let context = self.context.as_mut().expect("context baseline");
                record_fields(
                    &mut context.fields,
                    policy_values(policy, true),
                    now,
                    &mut changes,
                );
                status
            }
            Scope::Unavailable => PolicyStatus::Unavailable,
            Scope::Legacy => PolicyStatus::Legacy,
        };
        Comparison {
            policy_scope,
            policy_status,
            policy_lost: policy_scope == PolicyScope::Unavailable && has_policy_baseline,
            changes,
        }
    }

    pub(super) fn migrate_login_rules(
        &mut self,
        comparison: &Comparison,
        report: &Report,
        checked_ms: u64,
    ) {
        let scope = Scope::from_report(report, true);
        if comparison.policy_scope != scope.label() {
            // Preserve the historical comparison and all previous observations.
            // In particular, a newly recognized context must not evict an older one
            // merely because the application loaded a previously unavailable report.
            self.legacy_rules_only = true;
            return;
        }
        let (fields, policy) = match scope {
            Scope::Global(policy) => (self.global.as_mut().expect("validated global"), policy),
            Scope::Context(_, policy) => (
                &mut self.context.as_mut().expect("validated context").fields,
                policy,
            ),
            _ => return,
        };
        extend_login_rules(fields, policy, checked_ms);
    }

    pub(super) fn seed_deferred_login_rules(
        &mut self,
        previous: &Report,
        previous_ms: u64,
        current: &Report,
    ) {
        if !self.legacy_rules_only || self.uid != current.uid || self.uid != previous.uid {
            return;
        }
        // Preserve the deferred values across reports that cannot replace
        // their scope. A different known context supersedes this context.
        let (fields, policy) = match (
            Scope::from_report(previous, true),
            Scope::from_report(current, true),
        ) {
            (Scope::Global(policy), _) => (self.global.get_or_insert_with(Vec::new), policy),
            (Scope::Context(id, policy), current_scope) if !matches!(current_scope, Scope::Context(current_id, _) if current_id != id) =>
            {
                if !self
                    .context
                    .as_ref()
                    .is_some_and(|context| context.id == id)
                {
                    self.context = Some(Context {
                        id: id.into(),
                        fields: Vec::new(),
                    });
                }
                (
                    &mut self.context.as_mut().expect("context baseline").fields,
                    policy,
                )
            }
            _ => return,
        };
        extend_login_rules(fields, policy, previous_ms);
    }

    pub(super) fn valid(
        &self,
        comparison: &Comparison,
        report: &Report,
        checked_ms: u64,
        include_rules: bool,
    ) -> bool {
        // This exception is limited to already migrated v1 reports whose only
        // known policy fields are login rules. Apply the full old validation
        // (including the absence of all list observations) in that case.
        if self.legacy_rules_only
            && (!include_rules
                || !matches!(Scope::from_report(report, false), Scope::Unavailable)
                || !matches!(
                    Scope::from_report(report, true),
                    Scope::Context(..) | Scope::Global(_)
                ))
        {
            return false;
        }
        let include_rules = include_rules && !self.legacy_rules_only;
        let scope = Scope::from_report(report, include_rules);
        if self.uid != report.uid
            || comparison.policy_scope != scope.label()
            || comparison.policy_lost
                != (matches!(scope, Scope::Unavailable)
                    && (self.global.is_some() || self.context.is_some()))
            || !valid_fields(
                &self.permissions,
                true,
                PolicyScope::Unavailable,
                include_rules,
            )
            || self.global.as_ref().is_some_and(|fields| {
                !valid_fields(fields, false, PolicyScope::Global, include_rules)
            })
            || self.context.as_ref().is_some_and(|context| {
                !context_id(&context.id)
                    || !valid_fields(&context.fields, false, PolicyScope::Context, include_rules)
            })
            || (self.uid == 0 && (self.global.is_some() || self.context.is_some()))
            || comparison.changes.len() > if include_rules { 38 } else { 34 }
            || (!include_rules
                && comparison
                    .changes
                    .iter()
                    .any(|change| change.field.login_rule()))
            || !comparison
                .changes
                .windows(2)
                .all(|pair| pair[0].field < pair[1].field)
        {
            return false;
        }
        let (permissions_changes, policy_changes) = comparison.changes.split_at(
            comparison
                .changes
                .iter()
                .take_while(|change| change.field.permission())
                .count(),
        );
        if !valid_current(
            &self.permissions,
            &permissions(report),
            checked_ms,
            permissions_changes,
            true,
            PolicyScope::Unavailable,
        ) {
            return false;
        }
        let (fields, policy, other_scope) = match scope {
            Scope::Unavailable => {
                return comparison.policy_status == PolicyStatus::Unavailable
                    && policy_changes.is_empty()
            }
            Scope::Legacy => {
                return comparison.policy_status == PolicyStatus::Legacy
                    && policy_changes.is_empty()
            }
            Scope::Global(policy) => (self.global.as_deref(), policy, self.context.is_some()),
            Scope::Context(id, policy) => (
                self.context
                    .as_ref()
                    .filter(|c| c.id == id)
                    .map(|c| c.fields.as_slice()),
                policy,
                self.global.is_some(),
            ),
        };
        let Some(fields) = fields else {
            return false;
        };
        let current = policy_values(policy, include_rules);
        match comparison.policy_status {
            PolicyStatus::Compared => valid_current(
                fields,
                &current,
                checked_ms,
                policy_changes,
                true,
                scope.label(),
            ),
            PolicyStatus::Initial => {
                !other_scope
                    && valid_current(
                        fields,
                        &current,
                        checked_ms,
                        policy_changes,
                        false,
                        scope.label(),
                    )
            }
            // A different context replaces the single stored context, so the former id is not retained.
            PolicyStatus::DifferentContext => {
                (other_scope || comparison.policy_scope == PolicyScope::Context)
                    && valid_current(
                        fields,
                        &current,
                        checked_ms,
                        policy_changes,
                        false,
                        scope.label(),
                    )
            }
            _ => false,
        }
    }
}

// These fields were not observed in the old comparison schema.
fn extend_login_rules(fields: &mut Vec<Observation>, policy: &Policy, checked_ms: u64) {
    fields.extend(
        policy_values(policy, true)
            .into_iter()
            .filter(|(field, _)| field.login_rule())
            .map(|(field, value)| Observation {
                field,
                value,
                checked_ms,
            }),
    );
}

fn valid_fields(
    fields: &[Observation],
    permission: bool,
    scope: PolicyScope,
    include_rules: bool,
) -> bool {
    (permission || !fields.is_empty())
        && fields.len()
            <= (if permission {
                6
            } else if include_rules {
                32
            } else {
                28
            })
        && fields.windows(2).all(|pair| pair[0].field < pair[1].field)
        && fields.iter().all(|o| {
            o.field.permission() == permission
                && (include_rules || !o.field.login_rule())
                && o.field.valid(&o.value, scope)
                && valid_checked_ms(o.checked_ms)
        })
}
fn valid_current(
    fields: &[Observation],
    current: &Values,
    checked_ms: u64,
    changes: &[Change],
    compared: bool,
    scope: PolicyScope,
) -> bool {
    if !compared && (fields.len() != current.len() || !changes.is_empty()) {
        return false;
    }
    if !current.iter().all(|(field, value)| {
        fields
            .iter()
            .any(|o| o.field == *field && o.value == *value && o.checked_ms == checked_ms)
    }) {
        return false;
    }
    // Unknown current values in a known scope retain their observations and emit a loss event.
    fields
        .iter()
        .filter(|o| !current.contains_key(&o.field) && applicable(o.field, current))
        .all(|o| {
            changes
                .iter()
                .any(|c| c.field == o.field && c.after.is_none())
        })
        && changes.iter().all(|change| {
            valid_checked_ms(change.previous_ms)
                && change.field.valid(&change.before, scope)
                && match &change.after {
                    Some(after) => {
                        current.get(&change.field) == Some(after) && *after != change.before
                    }
                    None => {
                        !current.contains_key(&change.field)
                            && applicable(change.field, current)
                            && fields.iter().any(|o| {
                                o.field == change.field
                                    && o.value == change.before
                                    && o.checked_ms == change.previous_ms
                            })
                    }
                }
        })
}

// serde also accepts struct fields by array position. Persisted observations use named objects.
pub(super) fn valid_snapshot_shape(snapshot: &Value) -> bool {
    let comparison = &snapshot["latest"]["comparison"];
    let baselines = &snapshot["baselines"];
    let fields = |value: &Value| {
        value.as_array().is_some_and(|entries| {
            entries.iter().all(|entry| {
                entry.is_object() && entry["field"].is_string() && entry["value"].is_string()
            })
        })
    };
    if comparison.is_null() && baselines.is_null() {
        return true;
    }
    comparison.is_object()
        && comparison["policy_scope"].is_string()
        && comparison["policy_status"].is_string()
        && comparison["changes"].as_array().is_some_and(|entries| {
            entries.iter().all(|entry| {
                entry.is_object()
                    && entry["field"].is_string()
                    && entry["before"].is_string()
                    && (entry["after"].is_null() || entry["after"].is_string())
            })
        })
        && baselines.is_object()
        && fields(&baselines["permissions"])
        && (baselines["global"].is_null() || fields(&baselines["global"]))
        && (baselines["context"].is_null()
            || (baselines["context"].is_object() && fields(&baselines["context"]["fields"])))
}
