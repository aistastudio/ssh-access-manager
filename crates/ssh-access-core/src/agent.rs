//! Состояние агента ключей.
//!
//! ТЗ, K03: пустой агент и ошибка доступа — разные состояния. Показывается
//! фактически используемый агент и различие с терминалом. Срок действия ключа
//! показывается только если он известен приложению: срок сторонней загрузки
//! не выдумывается.

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, ErrorCode, Result};

/// Доступность агента.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentAvailability {
    /// Агент не проверен.
    Unknown,
    /// Не удалось подключиться к агенту.
    Unavailable,
    /// Агент доступен, но ключей нет.
    Empty,
    /// Агент доступен и содержит ключи.
    Available,
}

/// Идентичность, загруженная в агент.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentIdentity {
    /// Полный SHA-256-отпечаток.
    pub fingerprint: String,
    /// Тип ключа, если распознан.
    pub key_type: Option<String>,
    /// Комментарий или путь к файлу.
    pub comment: Option<String>,
    /// Размер ключа в битах, если указан.
    pub bits: Option<u32>,
    /// Известный приложению срок действия в секундах.
    /// `None` — срок неизвестен (загрузка выполнена вне приложения).
    pub known_ttl_seconds: Option<u64>,
}

/// Состояние агента.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentState {
    pub availability: AgentAvailability,
    pub identities: Vec<AgentIdentity>,
    /// Путь к сокету агента, если он определён.
    pub socket: Option<String>,
}

impl AgentState {
    /// Пустой агент: доступен, но ключей нет.
    pub fn empty(socket: Option<String>) -> Self {
        Self {
            availability: AgentAvailability::Empty,
            identities: Vec::new(),
            socket,
        }
    }

    /// Агент недоступен.
    pub fn unavailable(socket: Option<String>) -> Self {
        Self {
            availability: AgentAvailability::Unavailable,
            identities: Vec::new(),
            socket,
        }
    }

    /// Ищет идентичность по полному отпечатку.
    pub fn find(&self, fingerprint: &str) -> Option<&AgentIdentity> {
        self.identities
            .iter()
            .find(|identity| identity.fingerprint == fingerprint)
    }
}

/// Разбирает вывод `ssh-add -l`.
///
/// Формат строки: `256 SHA256:отпечаток /путь/к/ключу (ED25519)`.
pub fn parse_listing(stdout: &str) -> Result<AgentState> {
    let mut identities = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let Some(bits) = line.split_whitespace().next() else {
            continue;
        };
        let bits = bits.parse::<u32>().ok();
        let mut tokens = line.split_whitespace();
        let _bits = tokens.next();
        let Some(fingerprint) = tokens.next() else {
            continue;
        };
        if !fingerprint.starts_with("SHA256:") {
            continue;
        }
        let rest = tokens.collect::<Vec<_>>().join(" ");
        let (comment, key_type) = split_comment_and_type(&rest);
        identities.push(AgentIdentity {
            fingerprint: fingerprint.to_string(),
            key_type,
            comment,
            bits,
            known_ttl_seconds: None,
        });
    }

    let availability = if identities.is_empty() {
        AgentAvailability::Empty
    } else {
        AgentAvailability::Available
    };
    Ok(AgentState {
        availability,
        identities,
        socket: None,
    })
}

/// Определяет состояние агента по коду завершения `ssh-add -l`.
///
/// Код 0 — ключи есть, 1 — агент доступен, но пуст, 2 — подключиться нельзя.
pub fn state_from_exit(code: i32, stdout: &str, socket: Option<String>) -> AgentState {
    match code {
        0 => parse_listing(stdout)
            .map(|mut state| {
                state.socket = socket.clone();
                state
            })
            .unwrap_or_else(|_| AgentState::unavailable(socket)),
        1 => AgentState::empty(socket),
        _ => AgentState::unavailable(socket),
    }
}

/// Разделяет остаток строки на комментарий и тип ключа.
fn split_comment_and_type(rest: &str) -> (Option<String>, Option<String>) {
    if let Some(start) = rest.rfind('(') {
        if rest.ends_with(')') {
            let key_type = rest[start + 1..rest.len() - 1].to_string();
            let comment = rest[..start].trim();
            return (
                if comment.is_empty() {
                    None
                } else {
                    Some(comment.to_string())
                },
                Some(key_type),
            );
        }
    }
    if rest.is_empty() {
        (None, None)
    } else {
        (Some(rest.to_string()), None)
    }
}

/// Известный приложению срок действия ключа в агенте.
///
/// Срок сторонней загрузки не выдумывается: в списке только те ключи, которые
/// загрузило приложение.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownLifetime {
    pub fingerprint: String,
    /// Время окончания действия в миллисекундах Unix.
    pub expires_at_ms: u64,
}

/// Варианты срока загрузки ключа в агент.
pub const TTL_OPTIONS_SECONDS: &[u64] = &[300, 900, 3600];

/// Срок по умолчанию: 15 минут.
pub const DEFAULT_TTL_SECONDS: u64 = 900;

/// Аргументы `ssh-add` для загрузки ключа со сроком.
pub fn add_args(identity_path: &str, ttl_seconds: Option<u64>) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(ttl) = ttl_seconds {
        args.push("-t".to_string());
        args.push(ttl.to_string());
    }
    args.push(identity_path.to_string());
    args
}

/// Аргументы `ssh-add` для выгрузки одного ключа.
///
/// Выгрузка по умолчанию требует подтверждения: `ssh-add -d` удаляет ключ из
/// агента, ключ при этом остаётся на диске.
pub fn delete_args(identity_path: &str) -> Vec<String> {
    vec!["-d".to_string(), identity_path.to_string()]
}

/// Путь к файлу известных сроков.
pub fn lifetimes_path(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("agent-lifetimes.json")
}

/// Читает известные сроки.
pub fn load_lifetimes(data_dir: &std::path::Path) -> Vec<KnownLifetime> {
    let Ok(content) = std::fs::read_to_string(lifetimes_path(data_dir)) else {
        return Vec::new();
    };
    serde_json::from_str(&content).unwrap_or_default()
}

/// Сохраняет известные сроки.
pub fn save_lifetimes(data_dir: &std::path::Path, lifetimes: &[KnownLifetime]) -> Result<()> {
    crate::guard::ensure_private_dir(data_dir)?;
    let content = serde_json::to_string_pretty(lifetimes)
        .map_err(|err| CoreError::io(format!("не удалить сроки: {err}")))?;
    let path = lifetimes_path(data_dir);
    std::fs::write(&path, content).map_err(|e| CoreError::io(e.to_string()))?;
    crate::guard::set_mode(&path, 0o600)?;
    Ok(())
}

/// Дополняет состояние агента известными сроками.
///
/// Ключ, загруженный вне приложения, остаётся без срока: срок сторонней
/// загрузки неизвестен.
pub fn apply_lifetimes(state: &mut AgentState, lifetimes: &[KnownLifetime], now_ms: u64) {
    for identity in state.identities.iter_mut() {
        identity.known_ttl_seconds = lifetimes
            .iter()
            .find(|lifetime| lifetime.fingerprint == identity.fingerprint)
            .filter(|lifetime| !is_expired(lifetime, now_ms))
            .map(|lifetime| lifetime.expires_at_ms.saturating_sub(now_ms) / 1000);
    }
}

/// Признак, что срок истёк.
pub fn is_expired(lifetime: &KnownLifetime, now_ms: u64) -> bool {
    lifetime.expires_at_ms <= now_ms
}

/// Сообщение об ошибке доступа к агенту.
pub fn unavailable_error(detail: &str) -> CoreError {
    CoreError::new(
        ErrorCode::AgentUnavailable,
        format!("агент ключей недоступен: {detail}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "256 SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk /Users/alex/.ssh/id_ed25519_alex (ED25519)\n";

    #[test]
    fn разбирает_список_идентичностей() {
        let state = parse_listing(LISTING).expect("список разобран");
        assert_eq!(state.availability, AgentAvailability::Available);
        assert_eq!(state.identities.len(), 1);
        assert_eq!(state.identities[0].bits, Some(256));
        assert_eq!(
            state.identities[0].fingerprint,
            "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk"
        );
        assert_eq!(state.identities[0].key_type.as_deref(), Some("ED25519"));
    }

    #[test]
    fn пустой_агент_и_недоступный_агент_различаются() {
        let empty = state_from_exit(1, "", Some("/tmp/agent.sock".into()));
        assert_eq!(empty.availability, AgentAvailability::Empty);
        let unavailable = state_from_exit(2, "", Some("/tmp/agent.sock".into()));
        assert_eq!(unavailable.availability, AgentAvailability::Unavailable);
    }

    #[test]
    fn аргументы_загрузки_учитывают_срок() {
        let args = add_args("~/.ssh/id_ed25519", Some(900));
        assert_eq!(args, vec!["-t", "900", "~/.ssh/id_ed25519"]);
        let without = add_args("~/.ssh/id_ed25519", None);
        assert_eq!(without, vec!["~/.ssh/id_ed25519"]);
    }

    #[test]
    fn срок_известен_только_для_загрузок_приложения() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let lifetime = KnownLifetime {
            fingerprint: "SHA256:abc".into(),
            expires_at_ms: 10_000,
        };
        save_lifetimes(dir.path(), std::slice::from_ref(&lifetime)).expect("сохранение");

        let mut state = parse_listing(LISTING).expect("список разобран");
        apply_lifetimes(&mut state, &load_lifetimes(dir.path()), 0);
        // Ключ из списка не совпадает с известным сроком: срок остаётся неизвестным.
        assert_eq!(state.identities[0].known_ttl_seconds, None);

        let mut other = state.clone();
        other.identities[0].fingerprint = "SHA256:abc".into();
        apply_lifetimes(&mut other, &load_lifetimes(dir.path()), 0);
        assert_eq!(other.identities[0].known_ttl_seconds, Some(10));
        assert!(is_expired(&lifetime, 20_000));
    }

    #[test]
    fn срок_сторонней_загрузки_не_выдумывается() {
        let state = parse_listing(LISTING).expect("список разобран");
        assert_eq!(state.identities[0].known_ttl_seconds, None);
    }
}
