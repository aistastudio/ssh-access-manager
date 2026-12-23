//! Профили серверов: локальное хранилище подключений.
//!
//! ТЗ, раздел 2: серверы описаны псевдонимом, группой, средой, адресами,
//! портом, пользователем, путём, доверием к хосту и последней полной проверкой.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::connect::{ConnectDraft, LoginMethod};
use crate::error::{CoreError, Result};

/// Сохранённый профиль сервера.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerProfile {
    /// Уникальный идентификатор профиля.
    pub id: String,
    /// Псевдоним для `ssh <alias>`.
    pub alias: String,
    /// Файл с исходным Host. Такие профили живут только в локальной базе.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_source: Option<PathBuf>,
    /// Понятное имя, например «Домашний компьютер».
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    /// Способ входа: `key`, `new-key` или `password`.
    pub method: String,
    /// Путь к приватному ключу, если вход по ключу.
    pub identity_path: Option<String>,
    /// Наблюдённый отпечаток ключа сервера.
    pub host_key_fingerprint: Option<String>,
    /// Ключ сервера подтверждён независимо (сверка с консолью провайдера).
    pub host_key_verified: bool,
    /// Время создания профиля в миллисекундах Unix.
    pub created_at_ms: u64,
    /// Время последней проверки входа.
    pub last_checked_ms: Option<u64>,
}

impl ServerProfile {
    /// Строит профиль из черновика мастера подключения.
    pub fn from_draft(draft: &ConnectDraft, id: String, alias: String) -> Self {
        let (method, identity_path) = match &draft.method {
            LoginMethod::ExistingKey { identity_path } => ("key", Some(identity_path.clone())),
            LoginMethod::NewKey => ("new-key", None),
            LoginMethod::Password => ("password", None),
        };
        Self {
            id,
            alias,
            config_source: None,
            name: draft.name.clone(),
            host: draft.target.host.clone(),
            port: draft.target.port,
            user: draft.target.user.clone().unwrap_or_default(),
            method: method.to_string(),
            identity_path,
            host_key_fingerprint: None,
            host_key_verified: false,
            created_at_ms: crate::keygen::now_ms(),
            last_checked_ms: None,
        }
    }
}

/// Путь к файлу профилей.
pub fn profiles_path(data_dir: &Path) -> PathBuf {
    data_dir.join("profiles.json")
}

/// Читает профили.
pub fn load(data_dir: &Path) -> Result<Vec<ServerProfile>> {
    match crate::profile::read_optional(&profiles_path(data_dir))? {
        None => Ok(Vec::new()),
        Some(s) => serde_json::from_str(&s).map_err(|_| {
            CoreError::io("повреждён profiles.json, восстановите копию перед записью".to_string())
        }),
    }
}

/// Сохраняет профили.
pub fn save(data_dir: &Path, profiles: &[ServerProfile]) -> Result<()> {
    crate::guard::ensure_private_dir(data_dir)?;
    let content = serde_json::to_string_pretty(profiles)
        .map_err(|err| CoreError::io(format!("не удалось сериализовать профили: {err}")))?;
    let path = profiles_path(data_dir);
    crate::profile::atomic_write(&path, &content)?;
    Ok(())
}

/// Находит профиль по псевдониму.
pub fn find_by_alias<'a>(profiles: &'a [ServerProfile], alias: &str) -> Option<&'a ServerProfile> {
    profiles.iter().find(|profile| profile.alias == alias)
}

/// Готовит уникальный псевдоним: к заданному добавляется номер, если он занят.
pub fn unique_alias(profiles: &[ServerProfile], alias: &str) -> String {
    if find_by_alias(profiles, alias).is_none() {
        return alias.to_string();
    }
    for index in 2..100 {
        let candidate = format!("{alias}-{index}");
        if find_by_alias(profiles, &candidate).is_none() {
            return candidate;
        }
    }
    format!("{alias}-{}", crate::keygen::now_ms())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::Target;

    fn draft(name: &str) -> ConnectDraft {
        ConnectDraft {
            name: name.into(),
            target: Target {
                host: "192.0.2.10".into(),
                port: 22,
                user: Some("alex".into()),
            },
            method: LoginMethod::Password,
        }
    }

    #[test]
    fn профили_сохраняются_и_читаются() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let profile =
            ServerProfile::from_draft(&draft("Домашний компьютер"), "id-1".into(), "home".into());
        save(dir.path(), std::slice::from_ref(&profile)).expect("сохранение");
        let loaded = load(dir.path()).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].alias, "home");
        assert_eq!(loaded[0].method, "password");
        assert!(!loaded[0].host_key_verified);
    }

    #[test]
    fn псевдоним_не_повторяется() {
        let profiles = vec![ServerProfile::from_draft(
            &draft("Домашний"),
            "id-1".into(),
            "home".into(),
        )];
        assert_eq!(unique_alias(&profiles, "home"), "home-2");
        assert_eq!(unique_alias(&profiles, "vps"), "vps");
    }
}
