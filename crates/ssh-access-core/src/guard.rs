//! Защитные проверки путей и прав файлов.
//!
//! ТЗ, 11.2: пути и аргументы не должны приходить из интерфейса непроверенными.
//! Интерфейс работает с одобренными папками; всё, что выходит за их пределы,
//! отклоняется на стороне Rust.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

/// Раскрывает ведущий `~` в домашний каталог.
pub fn expand_home(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if text == "~" {
        return home_dir();
    }
    if let Some(rest) = text.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    path.to_path_buf()
}

/// Домашний каталог текущего пользователя.
pub fn home_dir() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Папки, в которых приложение разрешает работать с файлами.
///
/// Это одобренные пользователем папки с ключами и папка `~/.ssh`.
pub fn approved_directories(directories: &[String]) -> Vec<PathBuf> {
    let mut result: Vec<PathBuf> = Vec::new();
    for directory in directories {
        let trimmed = directory.trim();
        if trimmed.is_empty() {
            continue;
        }
        let expanded = expand_home(Path::new(trimmed));
        if !result.contains(&expanded) {
            result.push(expanded);
        }
    }
    let ssh_dir = home_dir().join(".ssh");
    if !result.contains(&ssh_dir) {
        result.push(ssh_dir);
    }
    result
}

/// Проверяет, что путь находится внутри одной из одобренных папок.
///
/// Симлинки не обходятся: путь приводится к каноническому виду, и каноническая
/// папка тоже должна быть одобренной.
pub fn ensure_within_approved(path: &Path, approved: &[PathBuf]) -> Result<PathBuf> {
    let expanded = expand_home(path);
    if !expanded.is_absolute()
        || expanded
            .components()
            .any(|v| matches!(v, std::path::Component::ParentDir))
    {
        return Err(CoreError::invalid("нужен абсолютный путь без .."));
    }
    // Для новых каталогов разрешаем только отсутствующий хвост после
    // последнего существующего предка. Оборванная ссылка не считается отсутствием.
    fn resolve(p: &Path) -> Result<PathBuf> {
        match fs::symlink_metadata(p) {
            Ok(_) => p.canonicalize().map_err(|e| CoreError::io(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let parent = p
                    .parent()
                    .ok_or_else(|| CoreError::invalid("неизвестный каталог"))?;
                Ok(resolve(parent)?.join(
                    p.file_name()
                        .ok_or_else(|| CoreError::invalid("нет имени"))?,
                ))
            }
            Err(e) => Err(CoreError::io(e.to_string())),
        }
    }
    let canonical = resolve(&expanded)?;
    for root in approved {
        if fs::symlink_metadata(root).is_ok_and(|m| m.is_symlink()) {
            continue;
        }
        if canonical.starts_with(resolve(root)?) {
            return Ok(canonical);
        }
    }
    Err(CoreError::invalid(format!(
        "путь вне одобренных папок: {}",
        path.display()
    )))
}

/// Проверяет путь к файлу ключа: абсолютный, существующий, без ведущего дефиса.
pub fn ensure_existing_key_file(path: &Path) -> Result<PathBuf> {
    let expanded = expand_home(path);
    let text = expanded.to_string_lossy().to_string();
    if text.starts_with('-') {
        return Err(CoreError::invalid(
            "путь не может начинаться с дефиса: иначе он будет разобран как опция",
        ));
    }
    if !expanded.is_absolute() {
        return Err(CoreError::invalid("путь к ключу должен быть абсолютным"));
    }
    if expanded
        .file_name()
        .map(|name| name.is_empty())
        .unwrap_or(true)
    {
        return Err(CoreError::invalid("путь к ключу не указывает на файл"));
    }
    if !expanded.is_file() {
        return Err(CoreError::invalid(format!(
            "файл ключа не найден: {}",
            expanded.display()
        )));
    }
    Ok(expanded)
}

/// Создаёт каталог с правами 0700 и возвращает его.
pub fn ensure_private_dir(path: &Path) -> Result<PathBuf> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()) {
        return Err(CoreError::invalid("каталог является ссылкой"));
    }
    fs::create_dir_all(path).map_err(|e| CoreError::io(e.to_string()))?;
    set_mode(path, 0o700)?;
    Ok(path.to_path_buf())
}

/// Пишет файл с правами 0600, не перезаписывая существующий.
pub fn write_private_file(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                CoreError::invalid(format!(
                    "файл уже существует и не был перезаписан: {}",
                    path.display()
                ))
            } else {
                CoreError::io(format!("не удалось создать {}: {err}", path.display()))
            }
        })?;
    file.write_all(content.as_bytes())
        .map_err(|e| CoreError::io(e.to_string()))?;
    set_mode(path, 0o600)?;
    Ok(())
}

/// Права файла в битах.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMode(pub u32);

impl FileMode {
    /// Читаемый ли всеми.
    pub fn is_world_readable(self) -> bool {
        self.0 & 0o004 != 0
    }

    /// Записываемый ли группой или остальными.
    pub fn is_group_or_world_writable(self) -> bool {
        self.0 & 0o022 != 0
    }
}

/// Права файла.
pub fn file_mode(path: &Path) -> Result<FileMode> {
    let meta = fs::metadata(path).map_err(|e| CoreError::io(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(FileMode(meta.permissions().mode() & 0o7777))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Ok(FileMode(0))
    }
}

/// Устанавливает права файла.
pub fn set_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)
            .map_err(|e| CoreError::io(e.to_string()))?
            .permissions();
        perms.set_mode(mode);
        fs::set_permissions(path, perms).map_err(|e| CoreError::io(e.to_string()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn раскрывает_домашний_каталог() {
        let expanded = expand_home(Path::new("~/.ssh/id_ed25519"));
        assert!(expanded.is_absolute());
        assert!(expanded.ends_with("id_ed25519"));
        assert!(!expanded.to_string_lossy().contains("~"));
    }

    #[test]
    fn отклоняет_путь_с_ведущим_дефисом() {
        let error = ensure_existing_key_file(Path::new("-D")).expect_err("дефис запрещён");
        assert!(error.message.contains("дефис"));
    }

    #[test]
    fn отклоняет_несуществующий_файл() {
        let error = ensure_existing_key_file(Path::new("/tmp/не-существует-ключ"))
            .expect_err("файл должен отсутствовать");
        assert!(error.message.contains("не найден"));
    }

    #[test]
    fn путь_вне_одобренных_папок_отклоняется() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let approved = vec![dir.path().to_path_buf()];
        let file = dir.path().join("key");
        std::fs::write(&file, "x").expect("запись");
        assert!(ensure_within_approved(&file, &approved).is_ok());

        let other = tempfile::tempdir().expect("временный каталог");
        let foreign = other.path().join("key");
        std::fs::write(&foreign, "x").expect("запись");
        assert!(ensure_within_approved(&foreign, &approved).is_err());
    }

    #[test]
    fn файл_пишется_с_правами_0600_и_не_перезаписывается() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let path = dir.path().join("state.json");
        write_private_file(&path, "{}").expect("запись");
        assert_eq!(file_mode(&path).expect("права").0, 0o600);
        assert!(
            write_private_file(&path, "{}").is_err(),
            "повторная запись запрещена"
        );
    }
}
