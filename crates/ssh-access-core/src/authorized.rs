//! Добавление своего открытого ключа в файл `authorized_keys`.
//!
//! ТЗ, G03 и T05: добавляется одна строка, чужие записи не удаляются,
//! парольный вход не отключается без отдельного плана, права файла проверяются
//! до записи.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::keys::fingerprint::parse_public_key_line;

/// Проверка файла перед изменением.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileCheck {
    /// Владелец — текущий пользователь.
    OwnerOk,
    /// Файл доступен на запись группе или остальным: риск подмены.
    WritableByOthers,
    /// Файл является симлинком.
    Symlink,
    /// Файл принадлежит другому пользователю.
    ForeignOwner,
    /// Файл не существует.
    Missing,
}

/// План добавления ключа в `authorized_keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedKeysPlan {
    pub path: PathBuf,
    /// Содержимое до изменения.
    pub before: Option<String>,
    /// Содержимое после изменения.
    pub after: String,
    /// Ключ уже был в файле: изменения не требуются.
    pub already_present: bool,
    /// Различие в построчном виде.
    pub diff: String,
    /// Проверки файла.
    pub checks: Vec<FileCheck>,
    /// Права файла в битах.
    pub mode: Option<u32>,
}

impl AuthorizedKeysPlan {
    /// Есть ли изменения.
    pub fn changed(&self) -> bool {
        !self.already_present && self.before.as_deref() != Some(self.after.as_str())
    }
}

/// Строит план добавления открытого ключа в `authorized_keys`.
///
/// Ключ должен быть открытой частью: приватная часть на сервер не передаётся.
pub fn plan_append(path: &Path, public_line: &str) -> Result<AuthorizedKeysPlan> {
    let trimmed = public_line.trim();
    if trimmed.is_empty()
        || trimmed.contains(['\n', '\r'])
        || crate::keys::looks_like_private_material(trimmed)
    {
        return Err(CoreError::invalid("нужна одна открытая строка ключа"));
    }
    let key = parse_public_key_line(trimmed)?;
    if !key.options.is_empty() {
        return Err(CoreError::invalid(
            "в строке есть опции доступа: выберите политику явно",
        ));
    }

    let mut checks = Vec::new();
    #[cfg(unix)]
    let mut mode = None;
    #[cfg(not(unix))]
    let mode = None;
    let before = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Ok(AuthorizedKeysPlan {
                    path: path.to_owned(),
                    before: None,
                    after: String::new(),
                    already_present: false,
                    diff: String::new(),
                    checks: vec![FileCheck::Symlink],
                    mode: None,
                });
            }
            if !meta.is_file() {
                return Err(CoreError::invalid("ожидается обычный файл"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                if meta.nlink() != 1 {
                    return Err(CoreError::invalid("несколько ссылок на файл"));
                }
                let bits = meta.permissions().mode() & 0o7777;
                mode = Some(bits);
                if bits & 0o022 != 0 {
                    checks.push(FileCheck::WritableByOthers);
                }
                // Владелец сверяется с владельцем домашнего каталога.
                let owner = meta.uid();
                let expected = crate::guard::home_dir()
                    .metadata()
                    .map(|home| home.uid())
                    .unwrap_or(owner);
                if owner == expected {
                    checks.push(FileCheck::OwnerOk);
                } else {
                    checks.push(FileCheck::ForeignOwner);
                }
            }
            #[cfg(not(unix))]
            checks.push(FileCheck::OwnerOk);
            // Нечитаемый файл не превращается в пустое содержимое: чужие записи
            // не должны исчезнуть из-за ошибки декодирования.
            match fs::read(path) {
                Ok(bytes) => match String::from_utf8(bytes) {
                    Ok(text) => Some(text),
                    Err(_) => {
                        return Err(CoreError::invalid(
                            "файл не является текстом UTF-8: изменение не выполняется",
                        ))
                    }
                },
                Err(err) => {
                    return Err(CoreError::io(format!(
                        "не удалось прочитать {}: {err}",
                        path.display()
                    )))
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            checks.push(FileCheck::Missing);
            None
        }
        Err(err) => return Err(CoreError::io(err.to_string())),
    };

    let existing = before.clone().unwrap_or_default();
    let already_present = existing
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            parse_public_key_line(trimmed).ok()
        })
        .any(|existing_key| existing_key.blob == key.blob);

    let mut after = existing.clone();
    if !already_present {
        if !after.is_empty() && !after.ends_with('\n') {
            after.push('\n');
        }
        after.push_str(&key.to_authorized_line());
        after.push('\n');
    }

    Ok(AuthorizedKeysPlan {
        path: path.to_path_buf(),
        before: before.clone(),
        after: after.clone(),
        already_present,
        diff: crate::profile::diff_text(&existing, &after),
        checks,
        mode,
    })
}

/// Применяет план: строка добавляется, чужие записи сохраняются.
pub fn apply(plan: &AuthorizedKeysPlan) -> Result<()> {
    if plan.checks.contains(&FileCheck::Symlink) {
        return Err(CoreError::invalid("файл является симлинком"));
    }
    if plan.checks.contains(&FileCheck::ForeignOwner) {
        return Err(CoreError::invalid(
            "файл принадлежит другому пользователю: изменение не выполняется",
        ));
    }
    if plan.checks.contains(&FileCheck::WritableByOthers) {
        return Err(CoreError::invalid(
            "файл доступен на запись группе или остальным: изменение не выполняется",
        ));
    }

    // Права чужой правки после показа плана не затираются.
    let current_text = crate::profile::read_optional(&plan.path)?;
    #[cfg(unix)]
    if let Some(expected) = plan.mode {
        use std::os::unix::fs::MetadataExt;
        if !fs::symlink_metadata(&plan.path).is_ok_and(|m| {
            m.nlink() == 1
                && m.mode() & 0o7777 == expected
                && crate::guard::home_dir()
                    .metadata()
                    .is_ok_and(|h| h.uid() == m.uid())
        }) {
            return Err(CoreError::new(
                crate::error::ErrorCode::PlanStale,
                "изменились права, ссылки или владелец файла",
            ));
        }
    }
    if current_text.as_deref() != plan.before.as_deref() {
        return Err(CoreError::new(
            crate::error::ErrorCode::PlanStale,
            "файл изменился после подготовки плана, запись прекращена",
        ));
    }

    if !plan.changed() {
        return Ok(());
    }
    crate::profile::write_managed_file_guarded(
        &plan.path,
        &plan.after,
        None,
        plan.before
            .as_deref()
            .map(crate::profile::content_hash)
            .as_deref(),
        plan.before.as_deref(),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUB: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2 alex@laptop";
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINka9Eg6PCnGKnaKFfyN0n6SmOGrQtZi4Ay+K5twe6Ir коллега@work";

    #[test]
    fn добавляет_одну_строку_и_сохраняет_чужие() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let path = dir.path().join("authorized_keys");
        fs::write(&path, format!("{OTHER}\n")).expect("запись");

        let plan = plan_append(&path, PUB).expect("план");
        assert!(plan.changed());
        assert!(plan.after.contains("коллега@work"));
        assert!(plan.after.contains("alex@laptop"));
        assert_eq!(plan.after.lines().count(), 2, "добавлена ровно одна строка");

        apply(&plan).expect("запись");
        let content = fs::read_to_string(&path).expect("чтение");
        assert!(content.contains("коллега@work"), "чужая запись сохранена");
        assert!(content.contains("alex@laptop"));
    }

    #[test]
    fn повторное_добавление_не_меняет_файл() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let path = dir.path().join("authorized_keys");
        let plan = plan_append(&path, PUB).expect("план");
        apply(&plan).expect("запись");

        let second = plan_append(&path, PUB).expect("план");
        assert!(second.already_present);
        assert!(!second.changed());
        assert_eq!(second.diff, "");
    }

    #[test]
    fn симлинк_блокирует_запись() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let real = dir.path().join("real");
        fs::write(&real, "").expect("запись");
        let link = dir.path().join("authorized_keys");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).expect("симлинк");

        let plan = plan_append(&link, PUB).expect("план");
        assert!(plan.checks.contains(&FileCheck::Symlink));
        assert!(apply(&plan).is_err());
    }

    #[test]
    fn changed_permissions_cancel_local_write() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("authorized_keys");
        fs::write(&file, OTHER).unwrap();
        let plan = plan_append(&file, PUB).unwrap();
        crate::guard::set_mode(&file, 0o666).unwrap();
        assert!(apply(&plan).is_err());
        assert_eq!(fs::read_to_string(file).unwrap(), OTHER);
    }

    #[test]
    fn приватный_материал_не_принимается() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let path = dir.path().join("authorized_keys");
        assert!(plan_append(&path, "-----BEGIN OPENSSH PRIVATE KEY-----").is_err());
    }
}
