//! Настройки приложения: папки с ключами и выбранный терминал.
//!
//! ТЗ, K01/K02: сканирование выполняется только по одобренным папкам. Список
//! хранится рядом с журналом операций и не содержит секретов.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

/// Оформление встроенного терминала. Числа задаются в пикселях,
/// процентах высоты строки и количестве строк прокрутки.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalAppearance {
    pub font: String,
    pub size: u8,
    pub line_height: u16,
    pub scheme: String,
    pub cursor: String,
    pub blink: bool,
    pub scrollback: u32,
}

/// В настройках хранится имя семейства, без пути к файлу или CSS-выражения.
pub fn valid_font_family(name: &str) -> bool {
    !name.is_empty()
        && name.trim() == name
        && name.len() <= 512
        && !name.starts_with(['.', '@'])
        && !name
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '"' | '\\' | ';' | '{' | '}' | '<' | '>'))
}

impl TerminalAppearance {
    pub fn valid(&self) -> bool {
        (self
            .font
            .strip_prefix("local:")
            .is_some_and(valid_font_family)
            || matches!(
                self.font.as_str(),
                "system" | "jetbrains" | "fira" | "monaco" | "courier" | "cascadia"
            ))
            && (10..=30).contains(&self.size)
            && matches!(self.line_height, 100 | 116 | 130 | 150)
            && matches!(
                self.scheme.as_str(),
                "ocean" | "graphite" | "paper" | "nord"
            )
            && matches!(self.cursor.as_str(), "block" | "bar" | "underline")
            && matches!(self.scrollback, 500 | 1000 | 3000 | 5000 | 10000 | 20000)
    }
}

// Некорректное оформление не должно блокировать доступ к папкам ключей.
fn read_appearance<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<TerminalAppearance>, D::Error> {
    let value = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value(value)
        .ok()
        .filter(TerminalAppearance::valid))
}

/// Настройки приложения.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    /// Папки, которые пользователь одобрил для сканирования ключей.
    #[serde(default)]
    pub key_directories: Vec<String>,
    /// Идентификатор из каталога платформы. Пути и команды не сохраняются.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<String>,
    #[serde(
        default,
        deserialize_with = "read_appearance",
        skip_serializing_if = "Option::is_none"
    )]
    pub terminal_appearance: Option<TerminalAppearance>,
}

impl AppSettings {
    /// Настройки по умолчанию: папка `~/.ssh` текущего пользователя.
    pub fn default_for(home: &Path) -> Self {
        Self {
            key_directories: vec![home.join(".ssh").display().to_string()],
            ..Self::default()
        }
    }

    /// Нормализованный список папок без пустых значений.
    pub fn directories(&self) -> Vec<PathBuf> {
        self.key_directories
            .iter()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .collect()
    }
}

/// Путь к файлу настроек.
pub fn settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join("settings.json")
}

/// Читает настройки; при отсутствии файла возвращает пустые настройки.
pub fn load(data_dir: &Path) -> AppSettings {
    try_load(data_dir).unwrap_or_default()
}

pub fn try_load(data_dir: &Path) -> Result<AppSettings> {
    match fs::read_to_string(settings_path(data_dir)) {
        Ok(content) => serde_json::from_str(&content)
            .map_err(|_| CoreError::invalid("Не удалось прочитать settings.json")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(AppSettings::default()),
        Err(e) => Err(CoreError::io(e.to_string())),
    }
}

/// Изменение одной настройки не должно стирать другие настройки.
pub fn update(data_dir: &Path, change: impl FnOnce(&mut AppSettings)) -> Result<()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().map_err(|_| CoreError::io("настройки заняты"))?;
    let mut settings = try_load(data_dir)?;
    change(&mut settings);
    save(data_dir, &settings)
}

/// Сохраняет настройки.
pub fn save(data_dir: &Path, settings: &AppSettings) -> Result<()> {
    crate::guard::ensure_private_dir(data_dir)?;
    let path = settings_path(data_dir);
    let content = serde_json::to_string_pretty(settings)
        .map_err(|err| CoreError::io(format!("не удалось сериализовать настройки: {err}")))?;
    crate::profile::atomic_write(&path, &content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_keeps_existing_directories_and_survives_folder_changes() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        fs::write(settings_path(dir), r#"{"key_directories":["/keys"]}"#).unwrap();
        assert_eq!(try_load(dir).unwrap().terminal, None);
        update(dir, |s| s.terminal = Some("iterm2".into())).unwrap();
        assert_eq!(load(dir).key_directories, ["/keys"]);
        update(dir, |s| s.key_directories.clear()).unwrap();
        assert_eq!(load(dir).terminal.as_deref(), Some("iterm2"));
        fs::write(settings_path(dir), "{").unwrap();
        assert!(update(dir, |s| s.terminal = None).is_err());
        assert_eq!(fs::read_to_string(settings_path(dir)).unwrap(), "{");
    }

    #[test]
    fn appearance_is_optional_and_independent_from_key_settings() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        fs::write(settings_path(dir), r#"{"key_directories":["/keys"],"terminal":"iterm2","terminal_appearance":{"size":-1}}"#).unwrap();
        let old = try_load(dir).unwrap();
        assert_eq!(old.terminal_appearance, None);
        let mut style = TerminalAppearance {
            font: "jetbrains".into(),
            size: 18,
            line_height: 130,
            scheme: "paper".into(),
            cursor: "bar".into(),
            blink: false,
            scrollback: 10000,
        };
        assert!(style.valid());
        update(dir, |s| s.terminal_appearance = Some(style.clone())).unwrap();
        let saved = try_load(dir).unwrap();
        assert_eq!(saved.key_directories, ["/keys"]);
        assert_eq!(saved.terminal, old.terminal);
        update(dir, |s| s.key_directories.clear()).unwrap();
        assert_eq!(
            try_load(dir).unwrap().terminal_appearance.as_ref(),
            Some(&style)
        );
        style.scrollback = u32::MAX;
        assert!(!style.valid());
        style.scrollback = 5000;
        style.font = "url(remote)".into();
        assert!(!style.valid());
    }

    #[test]
    fn installed_family_roundtrips_and_rejects_malformed_names() {
        let d = tempfile::tempdir().unwrap();
        let mut style = TerminalAppearance {
            font: "local:0xProto Nerd Font Mono".into(),
            size: 15,
            line_height: 116,
            scheme: "ocean".into(),
            cursor: "block".into(),
            blink: true,
            scrollback: 3000,
        };
        update(d.path(), |s| s.terminal_appearance = Some(style.clone())).unwrap();
        assert_eq!(
            try_load(d.path()).unwrap().terminal_appearance.as_ref(),
            Some(&style)
        );
        for id in [
            "local:",
            "local:Bad\nName",
            "local:Bad\"; color:red",
            "local:  ",
            "local:.Hidden",
        ] {
            style.font = id.into();
            assert!(!style.valid());
        }
        style.font = "local:Мой шрифт (Mono)".into();
        assert!(style.valid());
    }

    #[test]
    fn настройки_сохраняются_и_читаются() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let settings = AppSettings {
            key_directories: vec!["/keys".to_string(), "  ".to_string()],
            ..AppSettings::default()
        };
        save(dir.path(), &settings).expect("сохранение");
        let loaded = load(dir.path());
        assert_eq!(loaded.key_directories.len(), 2);
        assert_eq!(
            loaded.directories().len(),
            1,
            "пустые значения отбрасываются"
        );
    }

    #[test]
    fn при_отсутствии_файла_настройки_пустые() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let loaded = load(dir.path());
        assert!(loaded.key_directories.is_empty());
    }

    #[test]
    fn путь_к_настройкам_внутри_каталога_данных() {
        assert!(settings_path(Path::new("/data")).ends_with("settings.json"));
    }
}
