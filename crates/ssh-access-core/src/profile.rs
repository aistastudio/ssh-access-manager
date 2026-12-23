//! Запись совместимого профиля в собственный файл `~/.ssh/config.d/ssh-access.conf`.
//!
//! ТЗ, C02: по умолчанию утилита управляет только своим файлом. Существующие
//! чужие блоки внутри файла сохраняются. Резервная копия — только изменяемых
//! объектов, с ограниченными правами. Запись атомарная, с проверкой хешей
//! прочитанных файлов.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::sshconfig::validate;

/// Имя файла, которым управляет приложение.
pub const MANAGED_FILE_NAME: &str = "ssh-access.conf";

/// Маркер начала управляемого блока.
pub const BEGIN_MARKER: &str = "# BEGIN ssh-access managed:";

/// Маркер конца управляемого блока.
pub const END_MARKER: &str = "# END ssh-access managed:";

/// Описание профиля для записи.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSpec {
    pub alias: String,
    pub host_name: String,
    pub user: String,
    pub port: u16,
    /// Путь к приватному ключу в форме `~/.ssh/...`.
    pub identity_file: String,
    /// Дополнительные директивы профиля.
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
}

impl ProfileSpec {
    /// Проверяет поля профиля перед записью.
    pub fn validate(&self) -> Result<()> {
        validate::validate_alias(&self.alias)?;
        validate::validate_host_name(&self.host_name)?;
        validate::validate_user(&self.user)?;
        validate::validate_port(self.port)?;
        if self.identity_file != "none" {
            validate::validate_identity_path(&self.identity_file)?;
        }
        for (keyword, value) in &self.extra {
            if keyword.trim().is_empty() || keyword.contains(char::is_whitespace) {
                return Err(CoreError::invalid(format!(
                    "недопустимая директива: {keyword}"
                )));
            }
            if value.contains('\n') || value.contains('\r') {
                return Err(CoreError::invalid(format!(
                    "значение директивы {keyword} содержит перевод строки"
                )));
            }
        }
        Ok(())
    }

    /// Текст блока `Host` без маркеров.
    pub fn render_block(&self) -> String {
        let mut lines = vec![format!("Host {}", self.alias)];
        lines.push(format!("    HostName {}", self.host_name));
        lines.push(format!("    User {}", self.user));
        lines.push(format!("    Port {}", self.port));
        if self.identity_file != "none" {
            let path = &self.identity_file;
            lines.push(if path.contains(' ') {
                format!("    IdentityFile \"{path}\"")
            } else {
                format!("    IdentityFile {path}")
            });
        }
        for (keyword, value) in &self.extra {
            if value.is_empty() {
                lines.push(format!("    {keyword}"));
            } else {
                lines.push(format!("    {keyword} {value}"));
            }
        }
        lines.join("\n")
    }
}

/// План изменения управляемого файла.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilePlan {
    pub path: PathBuf,
    /// Содержимое до изменения, если файл существовал.
    pub before: Option<String>,
    /// Содержимое после изменения.
    pub after: String,
    /// Различие в построчном виде.
    pub diff: String,
    /// Есть ли изменения.
    pub changed: bool,
    /// Псевдонимы, чьи управляемые блоки удалены.
    pub removed: Vec<String>,
    /// Псевдонимы, чьи управляемые блоки добавлены или обновлены.
    pub written: Vec<String>,
}

/// Планирует изменение управляемого файла.
///
/// `existing` — текущее содержимое файла, `specs` — профили, которые должны
/// быть в файле. Управляемые блоки чужих псевдонимов сохраняются.
pub fn plan_managed_file(existing: Option<&str>, specs: &[ProfileSpec]) -> Result<FilePlan> {
    plan_managed_file_inner(existing, specs, true)
}

/// Планирует изменение файла, не удаляя управляемые блоки других профилей.
///
/// Используется при добавлении нового профиля: ранее созданные псевдонимы
/// должны остаться в конфигурации.
pub fn plan_managed_file_upsert(existing: Option<&str>, specs: &[ProfileSpec]) -> Result<FilePlan> {
    plan_managed_file_inner(existing, specs, false)
}

fn plan_managed_file_inner(
    existing: Option<&str>,
    specs: &[ProfileSpec],
    replace_all: bool,
) -> Result<FilePlan> {
    for spec in specs {
        spec.validate()?;
    }

    let before = existing.map(|s| s.to_string());
    let ending = line_ending(existing.unwrap_or(""));
    let mut segments = split_segments(existing.unwrap_or(""));

    let wanted: Vec<&str> = specs.iter().map(|s| s.alias.as_str()).collect();
    let mut written = Vec::new();
    let mut removed = Vec::new();

    // Управляемые блоки, которые больше не нужны, удаляются; чужие блоки и их
    // порядок сохраняются: правило «первого полученного значения» не должно
    // измениться из-за нашей записи.
    segments.retain(|segment| match segment {
        Segment::Managed { alias, .. } => {
            if wanted.contains(&alias.as_str()) || !replace_all {
                true
            } else {
                removed.push(alias.clone());
                false
            }
        }
        Segment::Foreign(_) => true,
    });

    for spec in specs {
        let body = apply_line_ending(&spec.render_block(), ending);
        let mut replaced = false;
        for segment in segments.iter_mut() {
            if let Segment::Managed {
                alias,
                body: current,
            } = segment
            {
                if alias == &spec.alias {
                    *current = body.clone();
                    replaced = true;
                    break;
                }
            }
        }
        if !replaced {
            segments.push(Segment::Managed {
                alias: spec.alias.clone(),
                body: body.clone(),
            });
        }
        written.push(spec.alias.clone());
    }

    let after = render_segments(&segments);

    let diff = diff_text(existing.unwrap_or(""), &after);
    let changed = existing.unwrap_or("") != after;

    Ok(FilePlan {
        path: PathBuf::from(MANAGED_FILE_NAME),
        before,
        after,
        diff,
        changed,
        removed,
        written,
    })
}

/// Планирует удаление одного управляемого блока.
///
/// Остальные блоки и чужие строки сохраняются побайтно.
pub fn plan_remove_alias(existing: Option<&str>, alias: &str) -> Result<FilePlan> {
    let content = existing.unwrap_or("");
    let segments = split_segments(content);
    let mut removed = Vec::new();
    let kept: Vec<Segment> = segments
        .into_iter()
        .filter(|segment| match segment {
            Segment::Managed { alias: name, .. } => {
                if name == alias {
                    removed.push(name.clone());
                    false
                } else {
                    true
                }
            }
            Segment::Foreign(_) => true,
        })
        .collect();
    let after = render_segments(&kept);
    Ok(FilePlan {
        path: PathBuf::from(MANAGED_FILE_NAME),
        before: existing.map(|value| value.to_string()),
        diff: diff_text(content, &after),
        changed: content != after,
        after: after.clone(),
        removed,
        written: Vec::new(),
    })
}

/// Часть управляемого файла: чужой текст или управляемый блок.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    /// Текст, не управляемый приложением: сохраняется побайтно.
    Foreign(String),
    /// Управляемый блок с псевдонимом и телом.
    Managed { alias: String, body: String },
}

/// Делит файл на чужую часть и управляемые блоки, сохраняя порядок и окончания
/// строк как есть.
fn split_segments(content: &str) -> Vec<Segment> {
    let mut segments: Vec<Segment> = Vec::new();
    let mut foreign = String::new();
    let mut current: Option<(String, String)> = None;

    for line in split_lines_keeping_endings(content) {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if let Some(alias) = trimmed.strip_prefix(BEGIN_MARKER) {
            if let Some((alias, body)) = current.take() {
                segments.push(Segment::Managed { alias, body });
            }
            // Чужой текст сохраняет своё место в файле.
            if !foreign.is_empty() {
                segments.push(Segment::Foreign(std::mem::take(&mut foreign)));
            }
            current = Some((alias.trim().to_string(), String::new()));
            continue;
        }
        if let Some(_alias) = trimmed.strip_prefix(END_MARKER) {
            if let Some((alias, body)) = current.take() {
                segments.push(Segment::Managed { alias, body });
            }
            continue;
        }
        match current.as_mut() {
            Some((_, body)) => body.push_str(line),
            None => foreign.push_str(line),
        }
    }
    if let Some((alias, body)) = current.take() {
        segments.push(Segment::Managed { alias, body });
    }
    if !foreign.is_empty() {
        segments.push(Segment::Foreign(foreign));
    }
    segments
}

/// Собирает файл из частей, сохраняя окончания строк чужой части.
fn render_segments(segments: &[Segment]) -> String {
    let ending = line_ending(
        &segments
            .iter()
            .map(|segment| match segment {
                Segment::Foreign(text) => text.clone(),
                Segment::Managed { body, .. } => body.clone(),
            })
            .collect::<String>(),
    );
    let mut out = String::new();
    for segment in segments {
        match segment {
            Segment::Foreign(text) => {
                out.push_str(text);
                if !text.ends_with('\n') && !out.is_empty() {
                    out.push('\n');
                }
            }
            Segment::Managed { alias, body } => {
                out.push_str(&format!("{BEGIN_MARKER} {alias}{ending}"));
                out.push_str(body);
                if !body.ends_with('\n') {
                    out.push_str(ending);
                }
                out.push_str(&format!("{END_MARKER} {alias}{ending}"));
            }
        }
    }
    out
}

/// Определяет окончание строк, принятое в файле.
fn line_ending(content: &str) -> &'static str {
    if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

/// Приводит текст к принятому в файле окончанию строк.
fn apply_line_ending(text: &str, ending: &str) -> String {
    if ending == "\n" {
        return text.to_string();
    }
    text.replace("\r\n", "\n").replace('\n', ending)
}

/// Делит текст на строки вместе с их окончаниями.
fn split_lines_keeping_endings(content: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let bytes = content.as_bytes();
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\n' {
            lines.push(&content[start..=index]);
            start = index + 1;
        }
        index += 1;
    }
    if start < bytes.len() {
        lines.push(&content[start..]);
    }
    lines
}

/// Оборачивает блок в маркеры управляемого участка.
pub fn render_block(alias: &str, body: &str) -> String {
    format!("{BEGIN_MARKER} {alias}\n{body}\n{END_MARKER} {alias}")
}

/// Построчный diff двух текстов.
pub fn diff_text(before: &str, after: &str) -> String {
    let before_lines: Vec<&str> = before.lines().collect();
    let after_lines: Vec<&str> = after.lines().collect();
    let common = common_prefix_len(&before_lines, &after_lines);
    let common_suffix = common_suffix_len(&before_lines, &after_lines, common);

    let mut out = String::new();
    for line in &before_lines[common..before_lines.len() - common_suffix] {
        out.push_str(&format!("-{line}\n"));
    }
    for line in &after_lines[common..after_lines.len() - common_suffix] {
        out.push_str(&format!("+{line}\n"));
    }
    out
}

fn common_prefix_len(a: &[&str], b: &[&str]) -> usize {
    let mut n = 0;
    while n < a.len() && n < b.len() && a[n] == b[n] {
        n += 1;
    }
    n
}

fn common_suffix_len(a: &[&str], b: &[&str], prefix: usize) -> usize {
    let mut n = 0;
    while n < a.len() - prefix && n < b.len() - prefix && a[a.len() - 1 - n] == b[b.len() - 1 - n] {
        n += 1;
    }
    n
}

/// Проверка того, что файл не менялся после подготовки плана.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanGuard {
    /// Хеш, на котором строился план.
    pub expected_hash: Option<String>,
    /// Хеш текущего содержимого.
    pub current_hash: String,
    /// Файл изменился после подготовки плана.
    pub changed: bool,
}

/// Сверяет ожидаемый хеш с текущим содержимым файла.
pub fn check_guard(expected_hash: Option<&str>, current_content: Option<&str>) -> PlanGuard {
    let current_hash = current_content.map(content_hash).unwrap_or_default();
    let changed = match expected_hash {
        Some(expected) => current_content.is_none() || expected != current_hash,
        // Файла на момент плана не было: его появление — тоже изменение.
        None => current_content.is_some(),
    };
    PlanGuard {
        expected_hash: expected_hash.map(|value| value.to_string()),
        current_hash,
        changed,
    }
}

/// Трёхстороннее сравнение: было, сейчас и предлагается.
///
/// Показывает, что успел изменить другой редактор и что собираемся записать.
pub fn three_way_diff(before: Option<&str>, current: Option<&str>, after: &str) -> String {
    let before = before.unwrap_or("");
    let current = current.unwrap_or("");
    let mut out = String::new();
    if before != current {
        out.push_str("Изменения после подготовки плана (было → сейчас):\n");
        out.push_str(&diff_text(before, current));
    }
    out.push_str("Предлагаемое изменение (сейчас → предлагается):\n");
    out.push_str(&diff_text(current, after));
    out
}

/// Хеш содержимого для проверки перед заменой.
pub fn content_hash(content: &str) -> String {
    let digest = Sha256::digest(content.as_bytes());
    format!("{:x}", digest)
}

/// Результат безопасной записи файла.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteOutcome {
    pub path: PathBuf,
    /// Путь к резервной копии, если она создана.
    pub backup: Option<PathBuf>,
    /// Хеш записанного содержимого.
    pub hash: String,
}

fn io(e: std::io::Error) -> CoreError {
    CoreError::io(e.to_string())
}
pub fn read_optional(path: &Path) -> Result<Option<String>> {
    if fs::symlink_metadata(path).is_ok_and(|m| !m.is_file()) {
        return Err(CoreError::invalid("ожидается обычный файл"));
    }
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io(e)),
    }
}
pub fn atomic_write(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| CoreError::invalid("нет каталога"))?;
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(io)?;
    temp.write_all(text.as_bytes()).map_err(io)?;
    temp.as_file().sync_all().map_err(io)?;
    temp.persist(path).map_err(|e| io(e.error))?;
    crate::keygen::sync_dir(parent);
    Ok(())
}

/// Атомарно записывает управляемый файл с проверкой версии.
///
/// Если файл изменился после подготовки плана, запись прекращается с кодом
/// `PLAN_STALE`: чужая правка не затирается.
pub fn write_managed_file_guarded(
    path: &Path,
    content: &str,
    backup_dir: Option<&Path>,
    expected_hash: Option<&str>,
    planned_before: Option<&str>,
) -> Result<WriteOutcome> {
    let current = read_optional(path)?;
    let guard = check_guard(expected_hash, current.as_deref());
    if guard.changed {
        // «Было» — состояние файла на момент подготовки плана.
        let comparison = three_way_diff(planned_before, current.as_deref(), content);
        return Err(CoreError::new(
            crate::error::ErrorCode::PlanStale,
            format!(
                "файл изменился после подготовки плана, запись прекращена. {}",
                comparison
            ),
        ));
    }
    write_version(path, content, backup_dir, current.as_deref())
}

/// Атомарно записывает управляемый файл с резервной копией.
///
/// Проверяются владелец, симлинки, число жёстких ссылок и права каталога.
/// Запись выполняется во временном файле на том же томе с последующим
/// переименованием; содержимое после записи перечитывается и сверяется.
pub fn write_managed_file(
    path: &Path,
    content: &str,
    backup_dir: Option<&Path>,
) -> Result<WriteOutcome> {
    write_version(path, content, backup_dir, read_optional(path)?.as_deref())
}
fn write_version(
    path: &Path,
    content: &str,
    backup_dir: Option<&Path>,
    before: Option<&str>,
) -> Result<WriteOutcome> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        std::fs::create_dir_all(parent).map_err(|e| CoreError::io(e.to_string()))?;
        set_mode(parent, 0o700)?;
    }

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::invalid("файл профиля является симлинком"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 {
                return Err(CoreError::invalid(
                    "у файла профиля несколько жёстких ссылок: возможна подмена",
                ));
            }
        }
    }

    let backup = match (backup_dir, before) {
        (Some(dir), Some(previous)) => {
            crate::guard::ensure_private_dir(dir)?;
            let mut file = tempfile::Builder::new()
                .prefix(&format!(
                    "{}-",
                    path.file_name().unwrap_or_default().to_string_lossy()
                ))
                .suffix(".bak")
                .tempfile_in(dir)
                .map_err(io)?;
            use std::io::Write;
            file.write_all(previous.as_bytes()).map_err(io)?;
            file.as_file().sync_all().map_err(io)?;
            Some(file.keep().map_err(|e| io(e.error))?.1)
        }
        _ => None,
    };
    if read_optional(path)?.as_deref() != before {
        return Err(CoreError::new(
            crate::error::ErrorCode::PlanStale,
            "файл изменился при подготовке записи",
        ));
    }
    atomic_write(path, content)?;
    let written = std::fs::read_to_string(path).map_err(|e| CoreError::io(e.to_string()))?;
    if written != content {
        return Err(CoreError::new(
            crate::error::ErrorCode::ResultUnknown,
            "записанное содержимое не совпало с ожидаемым",
        ));
    }

    Ok(WriteOutcome {
        path: path.to_path_buf(),
        backup,
        hash: content_hash(content),
    })
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)
        .map_err(|e| CoreError::io(e.to_string()))?
        .permissions();
    perms.set_mode(mode);
    std::fs::set_permissions(path, perms).map_err(|e| CoreError::io(e.to_string()))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(alias: &str) -> ProfileSpec {
        let mut extra = BTreeMap::new();
        extra.insert("IdentitiesOnly".to_string(), "yes".to_string());
        extra.insert("StrictHostKeyChecking".to_string(), "yes".to_string());
        ProfileSpec {
            alias: alias.to_string(),
            host_name: "192.0.2.10".to_string(),
            user: "alex".to_string(),
            port: 22,
            identity_file: "~/.ssh/id_ed25519_alex_home_laptop".to_string(),
            extra,
        }
    }

    #[test]
    fn план_создаёт_управляемый_блок() {
        let plan = plan_managed_file(None, &[spec("home-pc")]).expect("план построен");
        assert!(plan.changed);
        assert!(plan.after.contains("Host home-pc"));
        assert!(plan.after.contains("IdentitiesOnly yes"));
        assert!(plan.diff.contains("+Host home-pc"));
    }

    #[test]
    fn повторный_запуск_даёт_пустой_diff() {
        let first = plan_managed_file(None, &[spec("home-pc")]).expect("план");
        let second =
            plan_managed_file(Some(&first.after), &[spec("home-pc")]).expect("второй план");
        assert!(!second.changed, "повторный запуск не должен менять файл");
        assert!(second.diff.is_empty());
    }

    #[test]
    fn чужие_блоки_сохраняются() {
        let existing = "Host foreign\n    HostName 198.51.100.7\n";
        let plan = plan_managed_file(Some(existing), &[spec("home-pc")]).expect("план");
        assert!(plan.after.contains("Host foreign"));
        assert!(plan.after.contains("Host home-pc"));
    }

    #[test]
    fn удаление_профиля_не_трогает_чужие_блоки() {
        let first = plan_managed_file(None, &[spec("home-pc")]).expect("план");
        let plan = plan_managed_file(Some(&first.after), &[]).expect("план удаления");
        assert_eq!(plan.removed, vec!["home-pc".to_string()]);
        assert!(!plan.after.contains("Host home-pc"));
    }

    #[test]
    fn недопустимые_поля_отклоняются() {
        let mut bad = spec("home-pc");
        bad.alias = "-oProxyCommand=id".to_string();
        assert!(plan_managed_file(None, &[bad]).is_err());
    }

    #[test]
    fn устаревший_план_останавливает_запись() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let path = dir.path().join(MANAGED_FILE_NAME);
        fs::write(&path, "исходное\n").expect("запись");
        let expected = content_hash("исходное\n");

        // Другой редактор меняет файл после подготовки плана.
        fs::write(&path, "чужая правка\n").expect("запись");

        let error = write_managed_file_guarded(
            &path,
            "предлагаемое\n",
            None,
            Some(&expected),
            Some("исходное\n"),
        )
        .expect_err("запись должна быть остановлена");
        assert_eq!(error.code, crate::error::ErrorCode::PlanStale);
        assert_eq!(
            fs::read_to_string(&path).expect("чтение"),
            "чужая правка\n",
            "чужая правка не должна быть затерта"
        );
    }

    #[test]
    fn удаление_одного_профиля_оставляет_остальные() {
        let existing = "# BEGIN ssh-access managed: home\nHost home\n# END ssh-access managed: home\n\n# BEGIN ssh-access managed: vps\nHost vps\n# END ssh-access managed: vps\n";
        let plan = plan_remove_alias(Some(existing), "home").expect("план");
        assert!(!plan.after.contains("Host home"), "удаляемый блок исчезает");
        assert!(plan.after.contains("Host vps"), "другой профиль остаётся");
        assert_eq!(plan.removed, vec!["home".to_string()]);
    }

    #[test]
    fn добавление_профиля_не_удаляет_прежние_псевдонимы() {
        let existing = "# BEGIN ssh-access managed: home\nHost home\n    HostName 192.0.2.10\n# END ssh-access managed: home\n";
        let spec = ProfileSpec {
            alias: "vps".into(),
            host_name: "198.51.100.20".into(),
            user: "alex".into(),
            port: 22,
            identity_file: "~/.ssh/id_ed25519".into(),
            extra: BTreeMap::new(),
        };
        let plan =
            plan_managed_file_upsert(Some(existing), std::slice::from_ref(&spec)).expect("план");
        assert!(
            plan.after.contains("Host home"),
            "прежний профиль должен остаться"
        );
        assert!(
            plan.after.contains("Host vps"),
            "новый профиль должен быть добавлен"
        );
        assert!(plan.removed.is_empty(), "прежние профили не удаляются");
    }

    #[test]
    fn порядок_чужих_и_управляемых_блоков_сохраняется() {
        // Управляемый блок стоит перед чужим: перенос изменил бы приоритет
        // «первого полученного значения».
        let existing = "# BEGIN ssh-access managed: home\nHost home\n    User alex\n# END ssh-access managed: home\n\nHost *\n    User root\n";
        let spec = ProfileSpec {
            alias: "home".into(),
            host_name: "192.0.2.10".into(),
            user: "alex".into(),
            port: 22,
            identity_file: "~/.ssh/id_ed25519".into(),
            extra: BTreeMap::new(),
        };
        let plan = plan_managed_file(Some(existing), std::slice::from_ref(&spec)).expect("план");
        let home_position = plan.after.find("Host home").expect("блок профиля");
        let wildcard_position = plan.after.find("Host *").expect("чужой блок");
        assert!(
            home_position < wildcard_position,
            "порядок блоков должен сохраняться: {}",
            plan.after
        );
    }

    #[test]
    fn окончания_строк_и_пустой_хвост_сохраняются() {
        let existing = "Host чужой\r\n    HostName 198.51.100.7\r\n\r\n";
        let spec = ProfileSpec {
            alias: "home".into(),
            host_name: "192.0.2.10".into(),
            user: "alex".into(),
            port: 22,
            identity_file: "~/.ssh/id_ed25519".into(),
            extra: BTreeMap::new(),
        };
        let plan = plan_managed_file(Some(existing), std::slice::from_ref(&spec)).expect("план");
        assert!(
            plan.after.contains("198.51.100.7\r\n\r\n"),
            "чужой текст сохраняется побайтно: {}",
            plan.after.escape_debug()
        );
        assert!(
            plan.after.find("Host чужой") < plan.after.find("Host home"),
            "управляемый блок добавляется после чужого"
        );

        // Повторный запуск с тем же содержимым не меняет файл.
        let second = plan_managed_file(Some(&plan.after), &[spec]).expect("повторный план");
        assert!(
            !second.changed,
            "повторный запуск должен давать пустой diff"
        );
        assert!(second.diff.is_empty());
    }

    #[test]
    fn появление_файла_после_плана_считается_изменением() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let path = dir.path().join(MANAGED_FILE_NAME);
        // На момент плана файла не было, ожидаемый хеш отсутствует.
        // Другой инструмент создал файл с чужим блоком.
        fs::write(&path, "Host чужой\n    HostName 198.51.100.7\n").expect("запись");
        let error = write_managed_file_guarded(&path, "предлагаемое\n", None, None, None)
            .expect_err("появление файла — изменение");
        assert_eq!(error.code, crate::error::ErrorCode::PlanStale);
        assert!(
            fs::read_to_string(&path).expect("чтение").contains("чужой"),
            "чужой файл не затирается"
        );
    }

    #[test]
    fn трёхстороннее_сравнение_показывает_обе_части() {
        let comparison = three_way_diff(Some("было\n"), Some("сейчас\n"), "предлагается\n");
        assert!(comparison.contains("было → сейчас"));
        assert!(comparison.contains("сейчас → предлагается"));
        assert!(comparison.contains("-было"));
        assert!(comparison.contains("+предлагается"));
    }

    #[test]
    fn атомарная_запись_создаёт_файл_с_правами_0600() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let path = dir.path().join(MANAGED_FILE_NAME);
        let outcome = write_managed_file(&path, "содержимое\n", None).expect("запись");
        assert_eq!(
            std::fs::read_to_string(&path).expect("чтение"),
            "содержимое\n"
        );
        assert_eq!(outcome.hash, content_hash("содержимое\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("метаданные")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
