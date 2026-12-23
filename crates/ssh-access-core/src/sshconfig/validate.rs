//! Проверка пользовательского ввода перед записью в конфигурацию.
//!
//! ТЗ, C01: имя хоста, алиас, имя пользователя и пути валидируются отдельно.
//! Запрещены управляющие символы, перевод строки, ведущие флаги, неожиданные
//! шаблоны и подстановка команд.

use crate::error::{CoreError, Result};

/// Проверяет псевдоним хоста.
pub fn validate_alias(alias: &str) -> Result<()> {
    if alias.trim().is_empty() {
        return Err(CoreError::invalid("пустой псевдоним хоста"));
    }
    if alias.len() > 255 {
        return Err(CoreError::invalid("слишком длинный псевдоним хоста"));
    }
    if alias.starts_with('-') {
        return Err(CoreError::invalid("псевдоним не может начинаться с дефиса"));
    }
    if alias.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CoreError::invalid(
            "псевдоним не может содержать пробелы и управляющие символы",
        ));
    }
    if alias.contains('*') || alias.contains('?') || alias.contains('!') {
        return Err(CoreError::invalid("псевдоним не может содержать шаблоны"));
    }
    Ok(())
}

/// Символы, которые нельзя допускать в значениях, попадающих в командную строку.
const SHELL_METACHARACTERS: &[char] = &[
    ' ', '\t', '@', ';', '&', '|', '<', '>', '"', '\'', '`', '$', '(', ')', '\\', '*', '?',
];

/// Проверяет имя или адрес узла.
pub fn validate_host_name(host: &str) -> Result<()> {
    if host.trim().is_empty() {
        return Err(CoreError::invalid("пустой адрес узла"));
    }
    if host.len() > 255 {
        return Err(CoreError::invalid("слишком длинный адрес узла"));
    }
    if host.starts_with('-') {
        return Err(CoreError::invalid("адрес не может начинаться с дефиса"));
    }
    if host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CoreError::invalid(
            "адрес не может содержать пробелы и управляющие символы",
        ));
    }
    if host.contains('`') || host.contains('$') || host.contains('(') || host.contains(')') {
        return Err(CoreError::invalid(
            "адрес не может содержать подстановку команд",
        ));
    }
    if host.chars().any(|c| SHELL_METACHARACTERS.contains(&c)) {
        return Err(CoreError::invalid(
            "адрес не может содержать пробелы и метасимволы командной строки",
        ));
    }
    if !(host.parse::<std::net::IpAddr>().is_ok()
        || host
            .chars()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, '.' | '-' | '_')))
    {
        return Err(CoreError::invalid("нужен один IP-адрес или имя сервера"));
    }
    Ok(())
}

/// Проверяет имя пользователя.
pub fn validate_user(user: &str) -> Result<()> {
    if user.is_empty() {
        return Err(CoreError::invalid("пустое имя пользователя"));
    }
    if user.len() > 64 {
        return Err(CoreError::invalid("слишком длинное имя пользователя"));
    }
    if user.starts_with('-') {
        return Err(CoreError::invalid(
            "имя пользователя не может начинаться с дефиса",
        ));
    }
    if user.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CoreError::invalid(
            "имя пользователя не может содержать пробелы и управляющие символы",
        ));
    }
    if user.contains(':') || user.contains(',') {
        return Err(CoreError::invalid(
            "имя пользователя не может содержать разделители списков",
        ));
    }
    if user.chars().any(|c| SHELL_METACHARACTERS.contains(&c)) {
        return Err(CoreError::invalid(
            "имя пользователя не может содержать пробелы и метасимволы командной строки",
        ));
    }
    Ok(())
}

/// Проверяет путь к файлу ключа.
pub fn validate_identity_path(path: &str) -> Result<()> {
    #[cfg(windows)]
    let normalized = path.replace('\\', "/");
    #[cfg(windows)]
    let path = normalized.as_str();
    if path.trim().is_empty() {
        return Err(CoreError::invalid("пустой путь к файлу ключа"));
    }
    if path.chars().any(|c| c.is_control()) {
        return Err(CoreError::invalid(
            "путь не может содержать управляющие символы",
        ));
    }
    if path.contains('`') || path.contains('$') || path.contains(';') {
        return Err(CoreError::invalid(
            "путь не может содержать подстановку команд",
        ));
    }
    if path.contains(" -")
        || path
            .chars()
            .any(|c| c == '%' || (c != ' ' && SHELL_METACHARACTERS.contains(&c)))
    {
        return Err(CoreError::invalid(
            "путь не может содержать метасимволы командной строки",
        ));
    }
    if path.starts_with('-') {
        return Err(CoreError::invalid(
            "путь не может начинаться с дефиса: иначе он будет разобран как опция",
        ));
    }
    let drive_path = cfg!(windows)
        && path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && path.get(1..3) == Some(":/");
    if !drive_path && !path.starts_with('~') && !path.starts_with('/') {
        return Err(CoreError::invalid(
            "путь должен быть абсолютным или начинаться с ~",
        ));
    }
    Ok(())
}

/// Проверяет номер порта.
pub fn validate_port(port: u16) -> Result<()> {
    if port == 0 {
        return Err(CoreError::invalid("порт не может быть нулевым"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn принимает_корректные_значения() {
        assert!(validate_alias("home-pc").is_ok());
        assert!(validate_host_name("192.0.2.10").is_ok());
        assert!(validate_host_name("2001:db8::1").is_ok());
        assert!(validate_user("alex").is_ok());
        assert!(validate_identity_path("~/.ssh/id_ed25519_alex").is_ok());
        assert!(validate_port(22).is_ok());
    }

    #[test]
    fn отклоняет_пробелы_и_метасимволы() {
        assert!(validate_host_name("host;id").is_err());
        assert!(validate_host_name("host id").is_err());
        assert!(validate_host_name("user@host").is_err());
        assert!(validate_user("al;id").is_err());
        assert!(validate_identity_path("~/.ssh/key -oProxyCommand=id").is_err());
        assert!(validate_identity_path("~/.ssh/key;id").is_err());
        assert!(validate_identity_path("-oProxyCommand=id").is_err());
        // IPv6 и обычные адреса остаются допустимыми.
        assert!(validate_host_name("2001:db8::1").is_ok());
        assert!(validate_host_name("home.example").is_ok());
    }

    #[test]
    fn отклоняет_опасные_значения() {
        assert!(validate_alias("-oProxyCommand=id").is_err());
        assert!(validate_alias("home pc").is_err());
        assert!(validate_alias("home\npc").is_err());
        assert!(validate_alias("*").is_err());
        assert!(validate_host_name("host`id`").is_err());
        assert!(validate_host_name("$(id)").is_err());
        assert!(validate_user("al ex").is_err());
        assert!(validate_user("al:ex").is_err());
        assert!(validate_identity_path("relative/path").is_err());
        assert!(validate_identity_path("~/.ssh/key; id").is_err());
        assert!(validate_port(0).is_err());
    }
}
