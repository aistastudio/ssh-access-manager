//! Мастер подключения: разбор адреса, выбор способа входа, план подключения.
//!
//! ТЗ, раздел 2.1: пользователь вводит адрес или `alex@home.example`,
//! меняет имя пользователя, видит и правит порт 22, задаёт понятное имя.
//! Предлагаются три способа входа: «У меня уже есть ключ», «Создать новый»
//! и «Пока вхожу по паролю».

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::sshconfig::validate;

/// Разобранный адрес назначения.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub host: String,
    pub port: u16,
    /// Имя пользователя, если оно указано явно.
    pub user: Option<String>,
}

/// Способ входа на сервер.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LoginMethod {
    /// Используется существующий ключ с устройства.
    ExistingKey {
        /// Путь к приватному ключу.
        identity_path: String,
    },
    /// Ключ нужно создать: сам по себе он доступа не даёт.
    NewKey,
    /// Первый вход по паролю.
    Password,
}

/// Черновик подключения.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectDraft {
    /// Понятное имя сервера, например «Домашний компьютер».
    pub name: String,
    pub target: Target,
    pub method: LoginMethod,
}

/// Разбирает строку адреса вида `user@host`, `host`, `[ipv6]:port`.
///
/// Имя пользователя можно изменить отдельно, поэтому оно необязательно.
pub fn parse_target(input: &str, default_port: u16) -> Result<Target> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CoreError::invalid("пустой адрес сервера"));
    }

    let (user, host_part) = match trimmed.split_once('@') {
        Some((user, host)) => (Some(user.to_string()), host),
        None => (None, trimmed),
    };

    // IPv6 в квадратных скобках и порт после него.
    let (host, port) = if let Some(rest) = host_part.strip_prefix('[') {
        match rest.split_once(']') {
            Some((host, after)) => {
                let port = match after.strip_prefix(':') {
                    Some(value) => value.parse::<u16>().ok(),
                    None if after.is_empty() => Some(default_port),
                    None => return Err(CoreError::invalid("неверный адрес после ]")),
                };
                (host.to_string(), port)
            }
            None => return Err(CoreError::invalid("незакрытая скобка в адресе IPv6")),
        }
    } else if host_part.parse::<std::net::Ipv6Addr>().is_ok() {
        (host_part.to_owned(), Some(default_port))
    } else {
        match host_part.rsplit_once(':') {
            Some((host, port_text)) if port_text.chars().all(|c| c.is_ascii_digit()) => {
                (host.to_string(), port_text.parse::<u16>().ok())
            }
            _ if looks_like_bare_ipv6(host_part) => (host_part.to_string(), Some(default_port)),
            _ if host_part.contains(':') => {
                return Err(CoreError::invalid(
                    "неоднозначный адрес: IPv6 указывается в квадратных скобках, порт — после них",
                ));
            }
            _ => (host_part.to_string(), Some(default_port)),
        }
    };

    if let Some(user) = &user {
        validate::validate_user(user)?;
    }
    validate::validate_host_name(&host)?;

    let port = port.ok_or_else(|| CoreError::invalid("порт должен быть числом от 1 до 65535"))?;
    validate::validate_port(port)?;

    Ok(Target { host, port, user })
}

/// Похоже ли значение на IPv6-адрес без квадратных скобок.
fn looks_like_bare_ipv6(value: &str) -> bool {
    value.matches(':').count() >= 2
        && value
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
}

/// Проверяет черновик подключения.
pub fn validate_draft(draft: &ConnectDraft) -> Result<()> {
    if draft.name.trim().is_empty() {
        return Err(CoreError::invalid("задайте понятное имя сервера"));
    }
    if draft.name.chars().any(|c| c.is_control()) {
        return Err(CoreError::invalid(
            "имя сервера не может содержать управляющие символы",
        ));
    }
    validate::validate_host_name(&draft.target.host)?;
    validate::validate_port(draft.target.port)?;
    if let Some(user) = &draft.target.user {
        validate::validate_user(user)?;
    }
    if let LoginMethod::ExistingKey { identity_path } = &draft.method {
        validate::validate_identity_path(identity_path)?;
    }
    Ok(())
}

/// Псевдоним профиля из понятного имени.
///
/// Псевдоним используется в `ssh <alias>` и не должен содержать пробелов,
/// управляющих символов и начинаться с дефиса.
pub fn alias_from_name(name: &str) -> String {
    let mut alias: String = name
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    while alias.contains("--") {
        alias = alias.replace("--", "-");
    }
    let alias = alias.trim_matches('-').to_string();
    if alias.is_empty() {
        "server".to_string()
    } else {
        alias
    }
}

/// Аргументы команды `ssh` для профиля.
pub fn ssh_args(host: &str, port: u16, user: &str, identity_path: Option<&str>) -> Vec<String> {
    let mut parts = vec!["ssh".to_string()];
    if let Some(identity) = identity_path {
        parts.push("-i".to_string());
        parts.push(identity.to_string());
        parts.push("-o".to_string());
        parts.push("IdentitiesOnly=yes".to_string());
    }
    if port != 22 {
        parts.push("-p".to_string());
        parts.push(port.to_string());
    }
    if !user.is_empty() {
        parts.push(format!("{user}@{host}"));
    } else {
        parts.push(host.to_string());
    }
    parts
}

/// Команда `ssh` для профиля.
pub fn ssh_command(
    _alias: &str,
    host: &str,
    port: u16,
    user: &str,
    identity_path: Option<&str>,
) -> String {
    ssh_args(host, port, user, identity_path)
        .iter()
        .map(|arg| {
            if arg.contains(' ') {
                crate::sshkeygen::sh_quote(arg)
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Команда `ssh` с коротким именем профиля из управляемого конфига.
pub fn ssh_command_by_alias(alias: &str) -> String {
    format!("ssh {alias}")
}

/// Инструкция владельцу сервера: публичная часть и отпечаток.
///
/// Текст формируется локально; отправка остаётся за пользователем.
pub fn access_request(
    draft: &ConnectDraft,
    public_key: &str,
    host_fingerprint: Option<&str>,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "Здравствуйте! Нужен доступ к серверу {}.",
        draft.target.host
    ));
    lines.push(String::new());
    lines.push("Добавьте, пожалуйста, мой открытый ключ в файл authorized_keys:".to_string());
    lines.push(String::new());
    lines.push(public_key.trim().to_string());
    lines.push(String::new());
    lines.push("Отпечаток моего ключа (SHA256):".to_string());
    let fingerprint = crate::keys::fingerprint::parse_public_key_line(public_key)
        .map(|key| key.fingerprint_sha256())
        .ok();
    lines.push(
        fingerprint.unwrap_or_else(|| "не удалось вычислить, сверьте открытую часть".to_string()),
    );
    if let Some(fingerprint) = host_fingerprint {
        lines.push(format!("Ожидаемый отпечаток ключа сервера: {fingerprint}"));
    }
    lines.push(String::new());
    lines.push("Закрытый ключ остаётся на моём устройстве и не передаётся.".to_string());
    lines.join("\n")
}

/// План подключения: что именно произойдёт.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionPlan {
    /// Понятное имя сервера.
    pub name: String,
    /// Псевдоним для `ssh <alias>`.
    pub alias: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    /// Команда, которую можно скопировать.
    pub command: String,
    /// Требуется ли создать ключ до подключения.
    pub needs_new_key: bool,
    /// Используется ли парольный вход.
    pub uses_password: bool,
    /// Что показываем пользователю как следующий шаг.
    pub next_step: String,
}

/// Строит план подключения по черновику.
pub fn connection_plan(draft: &ConnectDraft) -> Result<ConnectionPlan> {
    validate_draft(draft)?;

    let user = draft.target.user.clone().unwrap_or_default();
    let identity = match &draft.method {
        LoginMethod::ExistingKey { identity_path } => Some(identity_path.clone()),
        _ => None,
    };
    let alias = alias_from_name(&draft.name);

    let (needs_new_key, uses_password, next_step) = match &draft.method {
        LoginMethod::ExistingKey { .. } => (
            false,
            false,
            "Откройте терминал и подтвердите вход: проверка ключа сервера выполняется при первом подключении.".to_string(),
        ),
        LoginMethod::NewKey => (
            true,
            false,
            "Создайте ключ и добавьте его открытую часть на сервер: сам по себе ключ доступа не даёт.".to_string(),
        ),
        LoginMethod::Password => (
            false,
            true,
            "Проверьте отпечаток ключа сервера и войдите по паролю. Парольный вход отключается только отдельным планом.".to_string(),
        ),
    };

    Ok(ConnectionPlan {
        name: draft.name.clone(),
        alias,
        command: ssh_command(
            &draft.name,
            &draft.target.host,
            draft.target.port,
            &user,
            identity.as_deref(),
        ),
        host: draft.target.host.clone(),
        port: draft.target.port,
        user,
        needs_new_key,
        uses_password,
        next_step,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft(method: LoginMethod) -> ConnectDraft {
        ConnectDraft {
            name: "Домашний компьютер".into(),
            target: Target {
                host: "192.0.2.10".into(),
                port: 22,
                user: Some("alex".into()),
            },
            method,
        }
    }

    #[test]
    fn разбирает_адрес_с_пользователем() {
        let target = parse_target("alex@home.example", 22).expect("адрес разобран");
        assert_eq!(target.host, "home.example");
        assert_eq!(target.port, 22);
        assert_eq!(target.user.as_deref(), Some("alex"));
    }

    #[test]
    fn разбирает_адрес_без_пользователя_и_с_портом() {
        let target = parse_target("home.example:2222", 22).expect("адрес разобран");
        assert_eq!(target.host, "home.example");
        assert_eq!(target.port, 2222);
        assert!(target.user.is_none());
    }

    #[test]
    fn разбирает_ipv6_в_скобках() {
        let target = parse_target("[2001:db8::1]:2222", 22).expect("адрес разобран");
        assert_eq!(target.host, "2001:db8::1");
        assert_eq!(target.port, 2222);
    }

    #[test]
    fn отклоняет_опасные_адреса() {
        assert!(parse_target("", 22).is_err());
        assert!(parse_target("host`id`", 22).is_err());
        assert!(parse_target("host:abc", 22).is_err());
        assert!(parse_target("[2001:db8::1", 22).is_err());
    }

    #[test]
    fn псевдоним_из_имени_без_пробелов() {
        assert_eq!(alias_from_name("Домашний компьютер"), "домашний-компьютер");
        assert_eq!(alias_from_name("  vps  "), "vps");
        assert_eq!(alias_from_name("---"), "server");
    }

    #[test]
    fn команда_учитывает_порт_и_ключ() {
        let command = ssh_command(
            "home",
            "192.0.2.10",
            2222,
            "alex",
            Some("~/.ssh/id_ed25519"),
        );
        assert!(command.contains("-p 2222"));
        assert!(command.contains("-i ~/.ssh/id_ed25519"));
        assert!(command.contains("IdentitiesOnly=yes"));
        assert!(command.ends_with("alex@192.0.2.10"));
    }

    #[test]
    fn план_указывает_следующий_шаг_для_каждого_способа() {
        let plan = connection_plan(&draft(LoginMethod::NewKey)).expect("план");
        assert!(plan.needs_new_key);
        assert!(!plan.uses_password);
        assert!(plan.next_step.contains("не даёт"));

        let plan = connection_plan(&draft(LoginMethod::Password)).expect("план");
        assert!(plan.uses_password);

        let plan = connection_plan(&draft(LoginMethod::ExistingKey {
            identity_path: "~/.ssh/id_ed25519".into(),
        }))
        .expect("план");
        assert!(!plan.needs_new_key);
        assert!(plan.command.contains("-i ~/.ssh/id_ed25519"));
    }

    #[test]
    fn пустое_имя_сервера_отклоняется() {
        let mut draft = draft(LoginMethod::NewKey);
        draft.name = "  ".into();
        assert!(connection_plan(&draft).is_err());
    }

    #[test]
    fn инструкция_владельцу_содержит_открытую_часть() {
        let text = access_request(
            &draft(LoginMethod::Password),
            "ssh-ed25519 AAAA… alex@laptop",
            Some("SHA256:abc"),
        );
        assert!(text.contains("authorized_keys"));
        assert!(text.contains("ssh-ed25519 AAAA… alex@laptop"));
        assert!(text.contains("SHA256:abc"));
        assert!(text.contains("Закрытый ключ остаётся"));
    }
}
