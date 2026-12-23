//! Разбор опций строки `authorized_keys`.
//!
//! ТЗ, G02: учитываются `from=`, `restrict`, конкретные повторные разрешения,
//! `command=`, запреты PTY, forwarding, `permitopen=`, `permitlisten=`,
//! `expiry-time=`, `cert-authority`, `principals=`. Нераспознанная строка
//! не исправляется автоматически.

use serde::{Deserialize, Serialize};

/// Разобранные опции одной строки `authorized_keys`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyOptions {
    /// Исходные фрагменты опций как они были в строке.
    pub raw: Vec<String>,
    /// `from="..."` — ограничение по источнику.
    pub from: Option<String>,
    /// `restrict` — включает запреты по умолчанию.
    pub restrict: bool,
    /// `command="..."` — принудительная команда.
    pub command: Option<String>,
    /// `principals="..."` — список принципалов сертификата.
    pub principals: Option<String>,
    /// `cert-authority` — строка выдаёт права как доверенный центр.
    pub cert_authority: bool,
    /// `expiry-time="..."` — срок действия строки.
    pub expiry_time: Option<String>,
    /// `permitopen="..."` — разрешённые назначения проброса.
    pub permit_open: Vec<String>,
    /// `permitlisten="..."` — разрешённые локальные порты.
    pub permit_listen: Vec<String>,
    /// `environment="..."` — разрешённые переменные окружения.
    pub environment: Vec<String>,
    /// `tunnel="..."`.
    pub tunnel: Option<String>,
    /// `to-user="..."`.
    pub to_user: Option<String>,
    pub no_pty: bool,
    pub no_agent_forwarding: bool,
    pub no_port_forwarding: bool,
    pub no_x11_forwarding: bool,
    pub no_user_rc: bool,
    pub permit_tty: bool,
}

impl KeyOptions {
    /// Разбирает поле опций строки `authorized_keys`.
    pub fn parse(raw_field: &str) -> Result<Self, String> {
        let mut options = KeyOptions::default();
        if raw_field.trim().is_empty() {
            return Ok(options);
        }
        for part in split_commas(raw_field) {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            options.raw.push(part.to_string());
            match part {
                "restrict" => options.restrict = true,
                "cert-authority" => options.cert_authority = true,
                "no-pty" => options.no_pty = true,
                "no-agent-forwarding" => options.no_agent_forwarding = true,
                "no-port-forwarding" => options.no_port_forwarding = true,
                "no-x11-forwarding" => options.no_x11_forwarding = true,
                "no-user-rc" => options.no_user_rc = true,
                "permit-pty" => options.permit_tty = true,
                _ => {
                    let Some((name, value)) = part.split_once('=') else {
                        // Неизвестный флаг без значения: сохраняем как есть, не додумываем.
                        continue;
                    };
                    let value = unquote(value);
                    match name {
                        "from" => options.from = Some(value),
                        "command" => options.command = Some(value),
                        "principals" => options.principals = Some(value),
                        "expiry-time" => options.expiry_time = Some(value),
                        "permitopen" => options.permit_open.push(value),
                        "permitlisten" => options.permit_listen.push(value),
                        "environment" => options.environment.push(value),
                        "tunnel" => options.tunnel = Some(value),
                        "to-user" => options.to_user = Some(value),
                        _ => {}
                    }
                }
            }
        }
        Ok(options)
    }

    /// Ограничивает ли строка возможности пользователя.
    pub fn is_restrictive(&self) -> bool {
        self.restrict
            || self.from.is_some()
            || self.command.is_some()
            || self.expiry_time.is_some()
            || self.no_pty
            || self.no_agent_forwarding
            || self.no_port_forwarding
            || self.no_x11_forwarding
            || self.no_user_rc
            || !self.permit_open.is_empty()
            || !self.permit_listen.is_empty()
    }
}

/// Делит поле опций по запятым, не разрывая значения в кавычках.
fn split_commas(field: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in field.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                current.push(ch);
                escaped = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            ',' if !in_quotes => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    parts.push(current);
    parts
}

/// Снимает внешние кавычки и раскрывает простые escape-последовательности.
fn unquote(value: &str) -> String {
    let trimmed = value.trim();
    let unquoted = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    unquoted.replace("\\\"", "\"").replace("\\\\", "\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn разбирает_опции_одной_строки() {
        let options = KeyOptions::parse(
            "restrict,from=\"10.0.0.0/8\",command=\"/usr/bin/true\",no-pty,expiry-time=\"20270101\"",
        )
        .expect("опции разобраны");
        assert!(options.restrict);
        assert_eq!(options.from.as_deref(), Some("10.0.0.0/8"));
        assert_eq!(options.command.as_deref(), Some("/usr/bin/true"));
        assert!(options.no_pty);
        assert_eq!(options.expiry_time.as_deref(), Some("20270101"));
        assert!(options.is_restrictive());
    }

    #[test]
    fn не_разрывает_запятую_внутри_команды() {
        let options = KeyOptions::parse("command=\"echo one, two\"").expect("разобрано");
        assert_eq!(options.command.as_deref(), Some("echo one, two"));
    }

    #[test]
    fn пустое_поле_опций_допустимо() {
        let options = KeyOptions::parse("").expect("разобрано");
        assert!(options.raw.is_empty());
        assert!(!options.is_restrictive());
    }
}
