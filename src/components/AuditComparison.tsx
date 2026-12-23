import { ChevronDown, CircleAlert } from "lucide-react";
import { formatLocalTime, t } from "../i18n";
import type { AccessField, AccessSnapshot, LoginRuleEvidence } from "../lib/audit";
import { isLoginRuleField, loginRuleChangeKind, visibleComparisonChanges } from "../lib/loginRuleChanges";

export const fieldLabels: Record<AccessField, string> = {
  get home_mode() { return t("audit.diff.homeMode"); },
  get dir_mode() { return t("audit.diff.dirMode"); },
  get file_mode() { return t("audit.diff.fileMode"); },
  get home_owner_ok() { return t("audit.diff.homeOwner"); },
  get dir_owner_ok() { return t("audit.diff.dirOwner"); },
  get file_owner_ok() { return t("audit.diff.fileOwner"); },
  password: "PasswordAuthentication",
  keyboard: "KbdInteractiveAuthentication",
  root: "PermitRootLogin",
  pubkey: "PubkeyAuthentication",
  methods: "AuthenticationMethods",
  authorized_file: "AuthorizedKeysFile",
  keys_command: "AuthorizedKeysCommand",
  ca: "TrustedUserCAKeys",
  use_pam: "UsePAM",
  empty_passwords: "PermitEmptyPasswords",
  strict_modes: "StrictModes",
  hostbased: "HostbasedAuthentication",
  gssapi: "GSSAPIAuthentication",
  principals_file: "AuthorizedPrincipalsFile",
  principals_command: "AuthorizedPrincipalsCommand",
  revoked_keys: "RevokedKeys",
  get standard_keys() { return t("audit.standardIncluded"); },
  keys_command_user: "AuthorizedKeysCommandUser",
  principals_command_user: "AuthorizedPrincipalsCommandUser",
  disable_forwarding: "DisableForwarding",
  agent_forwarding: "AllowAgentForwarding",
  x11_forwarding: "X11Forwarding",
  permit_tty: "PermitTTY",
  user_rc: "PermitUserRC",
  tcp_forwarding: "AllowTcpForwarding",
  streamlocal_forwarding: "AllowStreamLocalForwarding",
  gateway_ports: "GatewayPorts",
  force_command: "ForceCommand",
  allow_users: "AllowUsers",
  deny_users: "DenyUsers",
  allow_groups: "AllowGroups",
  deny_groups: "DenyGroups",
};

/** Render the finite collected values in both evidence and differences. */
export function fieldValue(field: AccessField, value: string | null | undefined) {
  if (value == null) return t("audit.unknown");
  if (isLoginRuleField(field)) return t(`loginRules.state.${value as LoginRuleEvidence}`);
  if (field.endsWith("_mode")) return value;
  if (field.endsWith("_owner_ok")) return t(value === "true" ? "audit.ownerOk" : "audit.ownerOther");
  if (field === "methods") {
    return value === "any" ? t("audit.methods.any") :
      value.split(" ").map((chain) => chain.split(",").join(" → ")).join(" / ");
  }
  if (field === "authorized_file") {
    return t(`audit.authorizedFile.${value as "standard" | "other" | "none"}`);
  }
  if (field === "root") {
    return t(`audit.root.${value as "yes" | "no" | "prohibit-password" | "forced-commands-only"}`);
  }
  if (field === "standard_keys") return t(value === "true" ? "audit.standardYes" : "audit.standardNo");
  if (field.endsWith("_command_user")) return t(value === "root" ? "audit.restrictions.userRoot" : "audit.restrictions.userSpecified");
  if (field === "force_command") {
    return t(`audit.restrictions.command.${value as "internal-sftp" | "other" | "none"}`);
  }
  if (value === "local" || value === "remote" || value === "clientspecified") return t(`audit.restrictions.${value}`);
  if (value === "true" || value === "false") return t(value === "true" ? "audit.configured" : "audit.notConfigured");
  return t(value === "yes" ? "audit.on" : "audit.off");
}

export function AuditComparison({ snapshot }: { snapshot: Pick<AccessSnapshot, "report" | "comparison" | "checked_ms"> }) {
  const comparison = snapshot.comparison;
  // The source is still useful for a legacy snapshot even without comparison metadata.
  const scope = comparison?.policy_scope ??
    (snapshot.report.policy === null ? "unavailable" :
      snapshot.report.policy.details?.source === "sshd_global" ? "global" : "legacy");
  const status = comparison?.policy_status ?? "legacy";
  const changes = visibleComparisonChanges(comparison);
  const hasRuleChanges = changes.some(change => isLoginRuleField(change.field));
  const lost = changes.filter(({ after }) => after === null).length;
  const changed = changes.length - lost;
  return (
    <div className="audit-comparison">
      <h3>{t("audit.diff.title")}</h3>
      <p className="audit-diff-scope">{t(`audit.diff.scope.${scope}`)}</p>
      <p className="audit-source">{t(`audit.diff.status.${status}`)}</p>
      {comparison?.policy_lost && <p className="audit-diff-policy-lost warning">{t("audit.diff.policyLost")}</p>}
      {changes.length ? (
        <details className="audit-diff-details">
          <summary>
            <span className="audit-diff-counts">
              <span>{t("audit.diff.changed")} · {changed}</span>
              {lost > 0 && <span className="warning"><CircleAlert size={13} /><span>{t("audit.diff.lost")} · {lost}</span></span>}
            </span>
            <ChevronDown size={15} />
          </summary>
          <ul className="audit-diff-list">
            {changes.map(change => {
              const { field, before, after, previous_ms } = change;
              const kind = comparison && loginRuleChangeKind(comparison, change);
              return (
                <li key={field} className={after === null ? "audit-diff-lost" : ""}>
                  <b>{fieldLabels[field]}</b>
                  <dl>
                    <div>
                      <dt>{t("audit.diff.before")}</dt>
                      <dd>{fieldValue(field, before)}</dd>
                      <time dateTime={new Date(previous_ms).toISOString()}>{formatLocalTime(new Date(previous_ms).toISOString())}</time>
                    </div>
                    <div>
                      <dt>{t("audit.diff.after")}</dt>
                      <dd className={after === null ? "warning" : ""}>{after === null ? t("audit.diff.valueLost") : fieldValue(field, after)}</dd>
                      <time dateTime={new Date(snapshot.checked_ms).toISOString()}>{formatLocalTime(new Date(snapshot.checked_ms).toISOString())}</time>
                    </div>
                  </dl>
                  {kind && (
                    <p className={`audit-rule-change ${kind === "restricted" || kind === "lost" ? "warning" : ""}`} data-rule-change={kind}>
                      {t(`loginChanges.kind.${kind}`)}
                    </p>
                  )}
                </li>
              );
            })}
          </ul>
          {hasRuleChanges && <p className="audit-source">{t(scope === "global" ? "loginChanges.globalHelp" : "loginChanges.contextHelp")}</p>}
          <p className="audit-source">{t("audit.diff.help")}</p>
        </details>
      ) : status === "compared" && <p className="audit-source">{t("audit.diff.noChanges")}</p>}
    </div>
  );
}
