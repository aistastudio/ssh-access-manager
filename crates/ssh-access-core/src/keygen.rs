//! Создание пары ключей: план, проверки, публикация и журнал.
//!
//! ТЗ, K01: генерация штатным `ssh-keygen`. Парольная фраза не передаётся
//! как аргумент, переменная окружения, JS-событие или строка журнала.
//! Ни один из двух путей не перезаписывается. Создание идёт во временном
//! каталоге на том же томе, публикация выполняется без замены, незавершённые
//! пары попадают в журнал.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, ErrorCode, Result};
use crate::keys::fingerprint::{parse_public_key_file, PublicKey};

/// Алгоритм ключа.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyAlgorithm {
    Ed25519,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
    Fido2,
}

impl KeyAlgorithm {
    /// Тип ключа для `ssh-keygen -t`.
    pub fn keygen_type(self) -> &'static str {
        match self {
            KeyAlgorithm::Ed25519 => "ed25519",
            KeyAlgorithm::Rsa3072 | KeyAlgorithm::Rsa4096 => "rsa",
            KeyAlgorithm::EcdsaP256 => "ecdsa",
            KeyAlgorithm::Fido2 => "ed25519-sk",
        }
    }

    /// Дополнительные аргументы алгоритма.
    pub fn extra_args(self) -> Vec<String> {
        match self {
            KeyAlgorithm::Rsa3072 => vec!["-b".into(), "3072".into()],
            KeyAlgorithm::Rsa4096 => vec!["-b".into(), "4096".into()],
            KeyAlgorithm::EcdsaP256 => vec!["-b".into(), "256".into()],
            _ => Vec::new(),
        }
    }

    /// Префикс имени файла по умолчанию.
    pub fn default_prefix(self) -> &'static str {
        match self {
            KeyAlgorithm::Ed25519 => "id_ed25519",
            KeyAlgorithm::Rsa3072 | KeyAlgorithm::Rsa4096 => "id_rsa",
            KeyAlgorithm::EcdsaP256 => "id_ecdsa",
            KeyAlgorithm::Fido2 => "id_ed25519_sk",
        }
    }

    /// Все поддерживаемые алгоритмы.
    pub fn all() -> &'static [KeyAlgorithm] {
        &[
            KeyAlgorithm::Ed25519,
            KeyAlgorithm::Rsa3072,
            KeyAlgorithm::Rsa4096,
            KeyAlgorithm::EcdsaP256,
            KeyAlgorithm::Fido2,
        ]
    }
}

/// Способ защиты приватной части.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PassphraseMode {
    /// Парольная фраза вводится пользователем в доверенном терминале.
    Prompt,
    /// Ключ без парольной фразы — только с отдельным подтверждением риска.
    WithoutPassphrase,
}

/// Запрос на создание ключа.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeygenRequest {
    pub algorithm: KeyAlgorithm,
    /// Комментарий ключа. Реальная почта не используется без согласия.
    pub comment: String,
    /// Путь к приватному файлу без расширения.
    pub target_base: PathBuf,
    pub passphrase_mode: PassphraseMode,
    /// Подтверждение риска режима без парольной фразы.
    #[serde(default)]
    pub acknowledged_no_passphrase_risk: bool,
}

impl KeygenRequest {
    /// Проверяет запрос: режим без фразы требует явного подтверждения.
    pub fn validate(&self) -> Result<()> {
        if self.passphrase_mode == PassphraseMode::WithoutPassphrase
            && !self.acknowledged_no_passphrase_risk
        {
            return Err(CoreError::invalid(
                "режим без парольной фразы требует отдельного подтверждения риска",
            ));
        }
        if self.comment.chars().any(|c| c.is_control()) {
            return Err(CoreError::invalid(
                "комментарий не может содержать управляющие символы",
            ));
        }
        if self.comment.len() > 255 {
            return Err(CoreError::invalid("слишком длинный комментарий"));
        }
        validate_base_name(&self.target_base)?;
        Ok(())
    }
}

/// Аргументы `ssh-keygen` для алгоритма и целевого пути.
///
/// Секретов в аргументах нет: парольная фраза вводится в терминале.
pub fn keygen_args(algorithm: KeyAlgorithm, comment: &str, target: &Path) -> Vec<String> {
    let mut args = vec!["-t".to_string(), algorithm.keygen_type().to_string()];
    args.extend(algorithm.extra_args());
    args.push("-f".to_string());
    args.push(target.display().to_string());
    args.push("-C".to_string());
    args.push(comment.to_string());
    args
}

/// Проверяет имя файла ключа.
pub fn validate_base_name(target_base: &Path) -> Result<()> {
    let name = target_base
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    if name.is_empty() {
        return Err(CoreError::invalid("пустое имя файла ключа"));
    }
    if name.chars().any(|c| c.is_control() || c == '/') {
        return Err(CoreError::invalid("недопустимое имя файла ключа"));
    }
    Ok(())
}

/// Тип файловой системы по расположению папки.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilesystemKind {
    Local,
    /// Сетевая файловая система: права и целостность зависят от сервера.
    Network,
    /// Синхронизируемая папка: ключ может уйти на другие устройства.
    Synced,
}

impl FilesystemKind {
    /// Требует ли папка дополнительного предупреждения.
    pub fn is_risky(self) -> bool {
        !matches!(self, FilesystemKind::Local)
    }
}

/// Код проблемы, найденной до генерации.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreflightCode {
    /// Приватный файл уже существует.
    PrivateTargetExists,
    /// Публичный файл уже существует.
    PublicTargetExists,
    /// Родительская папка отсутствует и будет создана.
    ParentWillBeCreated,
    /// Родительская папка — симлинк.
    ParentIsSymlink,
    /// Один из компонентов пути — симлинк.
    SymlinkComponent,
    /// У файла несколько жёстких ссылок.
    HardLinks,
    /// Папка находится на сетевой или синхронизируемой файловой системе.
    RiskyFilesystem,
}

/// Уровень проблемы.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IssueLevel {
    /// Операция невозможна без решения пользователя.
    Blocking,
    /// Операция возможна, но риск нужно показать.
    Warning,
}

/// Найденная проблема.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightIssue {
    pub level: IssueLevel,
    pub code: PreflightCode,
    pub message: String,
}

/// Итог проверок перед генерацией.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightReport {
    pub issues: Vec<PreflightIssue>,
    pub filesystem: FilesystemKind,
}

impl PreflightReport {
    /// Есть ли непреодолимые препятствия.
    pub fn has_blocking(&self) -> bool {
        self.issues
            .iter()
            .any(|issue| issue.level == IssueLevel::Blocking)
    }

    /// Препятствия, которые останавливают операцию.
    pub fn blocking_issues(&self) -> Vec<&PreflightIssue> {
        self.issues
            .iter()
            .filter(|issue| issue.level == IssueLevel::Blocking)
            .collect()
    }
}

/// План генерации ключа.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeygenPlan {
    pub algorithm: KeyAlgorithm,
    pub key_type: String,
    /// Комментарий ключа.
    pub comment: String,
    pub private_path: PathBuf,
    pub public_path: PathBuf,
    /// Временный каталог на том же томе, что и конечный путь.
    pub staging_dir: PathBuf,
    /// Аргументы `ssh-keygen` без секретов.
    pub args: Vec<String>,
    pub preflight: PreflightReport,
}

/// Собирает план генерации без выполнения.
pub fn plan(request: &KeygenRequest, filesystem: FilesystemKind) -> Result<KeygenPlan> {
    request.validate()?;

    // Тильда раскрывается до проверок: буквальный путь `~/.ssh` не существует
    // и приводил к ложному предупреждению о создании папки.
    let target_base = crate::guard::expand_home(&request.target_base);
    let private_path = target_base.clone();
    let public_path = crate::keys::public_path(&private_path);
    let staging_dir = private_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(
            ".ssh-access-staging-{}",
            target_base
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "key".into())
        ));

    let args = keygen_args(request.algorithm, &request.comment, &private_path);

    Ok(KeygenPlan {
        algorithm: request.algorithm,
        key_type: request.algorithm.keygen_type().to_string(),
        comment: request.comment.clone(),
        private_path,
        public_path,
        staging_dir,
        args,
        preflight: preflight(&target_base, filesystem),
    })
}

/// Проверяет путь и папку до генерации.
pub fn preflight(target_base: &Path, filesystem: FilesystemKind) -> PreflightReport {
    let mut issues = Vec::new();
    let private_path = target_base.to_path_buf();
    let public_path = crate::keys::public_path(target_base);

    if private_path.exists() {
        issues.push(PreflightIssue {
            level: IssueLevel::Blocking,
            code: PreflightCode::PrivateTargetExists,
            message: format!("файл уже существует: {}", private_path.display()),
        });
    }
    if public_path.exists() {
        issues.push(PreflightIssue {
            level: IssueLevel::Blocking,
            code: PreflightCode::PublicTargetExists,
            message: format!("файл уже существует: {}", public_path.display()),
        });
    }

    if let Some(parent) = target_base.parent() {
        if parent.as_os_str().is_empty() {
            // текущий каталог
        } else if !parent.exists() {
            issues.push(PreflightIssue {
                level: IssueLevel::Warning,
                code: PreflightCode::ParentWillBeCreated,
                message: format!("папка будет создана: {}", parent.display()),
            });
        } else if fs::symlink_metadata(parent)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            issues.push(PreflightIssue {
                level: IssueLevel::Blocking,
                code: PreflightCode::ParentIsSymlink,
                message: format!(
                    "родительская папка является симлинком: {}",
                    parent.display()
                ),
            });
        } else if let Some(component) = symlink_component(target_base, home_dir().as_deref()) {
            issues.push(PreflightIssue {
                level: IssueLevel::Blocking,
                code: PreflightCode::SymlinkComponent,
                message: format!("компонент пути является симлинком: {}", component.display()),
            });
        }
    }

    if filesystem.is_risky() {
        issues.push(PreflightIssue {
            level: IssueLevel::Warning,
            code: PreflightCode::RiskyFilesystem,
            message: match filesystem {
                FilesystemKind::Network => {
                    "папка на сетевой файловой системе: права и целостность зависят от сервера"
                        .into()
                }
                FilesystemKind::Synced => {
                    "папка синхронизируется: приватный ключ может попасть на другие устройства"
                        .into()
                }
                FilesystemKind::Local => String::new(),
            },
        });
    }

    PreflightReport { issues, filesystem }
}

/// Находит первый компонент пути, являющийся симлинком.
///
/// Проверяются только компоненты ниже домашнего каталога: системные
/// ссылки вроде `/var` на macOS не являются признаком подмены папки.
fn symlink_component(path: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let components: Vec<_> = path.components().collect();
    // Проверяются компоненты ниже домашнего каталога; для путей вне домашнего
    // каталога — все компоненты, кроме системных префиксов вроде /var.
    let start = match home {
        Some(home) => {
            let home_len = home.components().count();
            let under_home = path.starts_with(home) && components.len() > home_len;
            if under_home {
                home_len
            } else {
                first_checkable_index(&components)
            }
        }
        None => first_checkable_index(&components),
    };

    let mut current = PathBuf::new();
    for component in components.into_iter().skip(start) {
        current.push(component);
        if current.as_os_str().is_empty() {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&current) {
            if meta.file_type().is_symlink() {
                return Some(current);
            }
        }
    }
    None
}

/// Домашний каталог текущего пользователя.
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
}

/// Индекс первого компонента, который имеет смысл проверять на симлинк.
///
/// Системные префиксы (`/var` на macOS указывает на `/private/var`) пропускаются:
/// они не являются признаком подмены пользовательской папки.
fn first_checkable_index(components: &[std::path::Component<'_>]) -> usize {
    components
        .iter()
        .position(|component| {
            let text = component.as_os_str().to_string_lossy();
            !text.is_empty() && text != "/" && !SYSTEM_PREFIXES.contains(&text.as_ref())
        })
        .unwrap_or(components.len())
}

/// Системные каталоги, которые могут быть ссылками (на macOS `/var` указывает
/// на `/private/var`). Подмена таких компонентов не проверяется.
const SYSTEM_PREFIXES: &[&str] = &[
    "var", "tmp", "private", "etc", "usr", "opt", "bin", "sbin", "lib", "System", "Library",
    "cores", "dev", "home", "Users", "Volumes", "net", "sw",
];

/// Определяет тип файловой системы по выводу `df -Pk`.
///
/// Устройства сетевых и синхронизируемых файловых систем перечислены явно:
/// права и целостность на них не гарантируются.
pub fn classify_filesystem(df_output: &str, path: &Path) -> FilesystemKind {
    let target = path.to_string_lossy().to_string();
    let mut best: Option<(usize, String, String)> = None;

    for line in df_output.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Формат df -P: устройство, 512-блоков, занято, доступно, заполнено, точка монтирования.
        if fields.len() < 6 {
            continue;
        }
        let device = fields[0];
        // Точка монтирования может содержать пробелы: это остаток строки.
        let mount = fields[5..].join(" ");
        if target == mount || target.starts_with(&format!("{mount}/")) {
            let depth = mount.matches('/').count();
            if best.as_ref().map(|(d, _, _)| depth > *d).unwrap_or(true) {
                best = Some((depth, device.to_string(), mount.clone()));
            }
        }
    }

    let (device, mount) = match best {
        Some((_, device, mount)) => (device, mount),
        None => return FilesystemKind::Local,
    };

    let lower_device = device.to_lowercase();
    let lower_mount = mount.to_lowercase();

    if lower_device.starts_with("nfs")
        || lower_device.starts_with("smbfs")
        || lower_device.starts_with("afpfs")
        || lower_device.starts_with("webdav")
        || lower_device.starts_with("fuse.sshfs")
        || lower_device.contains(":/")
    {
        return FilesystemKind::Network;
    }
    if is_synced_marker(&lower_device) || is_synced_marker(&lower_mount) {
        return FilesystemKind::Synced;
    }
    FilesystemKind::Local
}

/// Признак синхронизируемой папки по названию устройства или точки монтирования.
fn is_synced_marker(value: &str) -> bool {
    value.contains("mobile documents")
        || value.contains("mobilesdocuments")
        || value.contains("com~apple~clouddocs")
        || value.contains("icloud")
        || value.contains("dropbox")
        || value.contains("google drive")
        || value.contains("onedrive")
        || value.contains("nextcloud")
        || value.contains("clouddocs")
}

/// Результат проверки созданной пары.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedPair {
    pub private_path: PathBuf,
    pub public_path: PathBuf,
    pub key_type: String,
    /// Полный SHA-256-отпечаток открытой части.
    pub fingerprint: String,
    pub comment: Option<String>,
    pub private_mode: u32,
    pub public_mode: u32,
}

/// Проверяет созданную пару: права, владелец, соответствие приватной и открытой части.
///
/// `derived_public` — публичная часть, полученная из приватного файла
/// (`ssh-keygen -y`). Если она передана, проверяется совпадение с `.pub`.
pub fn verify_pair(
    private_path: &Path,
    public_path: &Path,
    derived_public: Option<&str>,
) -> Result<GeneratedPair> {
    let content = fs::read_to_string(public_path).map_err(|err| {
        CoreError::io(format!(
            "не удалось прочитать {}: {err}",
            public_path.display()
        ))
    })?;
    let key: PublicKey = parse_public_key_file(&content)?;

    if derived_public.is_none() {
        return Err(CoreError::invalid("пара не проверена"));
    }
    if let Some(derived) = derived_public {
        let derived_key = crate::keys::fingerprint::parse_public_key_line(derived)
            .map_err(|_| CoreError::invalid("не удалось разобрать производную открытую часть"))?;
        if derived_key.blob != key.blob {
            return Err(CoreError::new(
                ErrorCode::ResultUnknown,
                "приватный ключ не соответствует файлу .pub",
            ));
        }
    }

    let private_mode = file_mode(private_path)?;
    let public_mode = file_mode(public_path)?;

    // Приватная часть не должна быть доступна группе или остальным.
    // Владелец приватного файла должен совпадать с владельцем домашнего каталога.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(meta), Ok(home)) = (
            std::fs::metadata(private_path),
            std::fs::metadata(crate::guard::home_dir()),
        ) {
            if meta.uid() != home.uid() {
                return Err(CoreError::new(
                    ErrorCode::ResultUnknown,
                    "приватный файл принадлежит другому пользователю",
                ));
            }
        }
    }

    // Несколько жёстких ссылок означают риск подмены файла.
    #[cfg(unix)]
    if let Ok(meta) = std::fs::metadata(private_path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // Во время публикации файл временно имеет две ссылки: подготовленную
            // и опубликованную. Больше — признак риска подмены.
            if meta.nlink() > 2 {
                return Err(CoreError::new(
                    ErrorCode::ResultUnknown,
                    "у приватного файла несколько жёстких ссылок: возможна подмена",
                ));
            }
        }
    }

    if private_mode & 0o077 != 0 {
        return Err(CoreError::new(
            ErrorCode::ResultUnknown,
            format!(
                "небезопасные права приватного файла: {:o} (ожидается 0600)",
                private_mode & 0o7777
            ),
        ));
    }
    // Открытая часть не должна быть доступна на запись группе и остальным.
    if public_mode & 0o022 != 0 {
        return Err(CoreError::new(
            ErrorCode::ResultUnknown,
            format!(
                "небезопасные права открытого файла: {:o} (ожидается 0644 или строже)",
                public_mode & 0o7777
            ),
        ));
    }

    Ok(GeneratedPair {
        private_path: private_path.to_path_buf(),
        public_path: public_path.to_path_buf(),
        key_type: key.key_type.clone(),
        fingerprint: key.fingerprint_sha256(),
        comment: key.comment,
        private_mode,
        public_mode,
    })
}

/// Публикует подготовленную пару без перезаписи существующих файлов.
///
/// Используется жёсткая ссылка: она не заменяет существующий файл и падает с
/// ошибкой, если путь уже занят. Обе части находятся в одном томе с целью.
pub fn publish_no_replace(
    staged_private: &Path,
    staged_public: &Path,
    target_private: &Path,
    target_public: &Path,
) -> Result<()> {
    let parent = target_private
        .parent()
        .ok_or_else(|| CoreError::invalid("у пути ключа нет родительской папки"))?;

    fs::hard_link(staged_private, target_private).map_err(|err| {
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            CoreError::invalid(format!(
                "файл уже существует и не был перезаписан: {}",
                target_private.display()
            ))
        } else {
            CoreError::io(format!(
                "не удалось опубликовать {}: {err}",
                target_private.display()
            ))
        }
    })?;

    if let Err(err) = fs::hard_link(staged_public, target_public) {
        // Частичная публикация: приватный файл уже создан, откатываем его.
        let _ = fs::remove_file(target_private);
        return Err(if err.kind() == std::io::ErrorKind::AlreadyExists {
            CoreError::invalid(format!(
                "файл уже существует и не был перезаписан: {}",
                target_public.display()
            ))
        } else {
            CoreError::io(format!(
                "не удалось опубликовать {}: {err}",
                target_public.display()
            ))
        });
    }

    sync_dir(parent);
    Ok(())
}

/// Синхронизирует каталог после замены файла.
pub fn sync_dir(path: &Path) {
    if let Ok(dir) = fs::File::open(path) {
        let _ = dir.sync_all();
    }
}

/// Удаляет только те временные файлы, которые создала текущая операция.
pub fn cleanup_staging(staging_dir: &Path, created: &[PathBuf]) {
    for path in created {
        if path.parent() == Some(staging_dir) && path.exists() {
            let _ = fs::remove_file(path);
        }
    }
    if staging_dir.exists() {
        let _ = fs::remove_dir(staging_dir);
    }
}

/// Состояние записи в журнале незавершённых пар.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JournalState {
    Started,
    Staged,
    Published,
    Failed,
    Cancelled,
}

/// Запись журнала.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub id: String,
    pub private_path: PathBuf,
    pub public_path: PathBuf,
    pub staging_dir: PathBuf,
    pub state: JournalState,
    /// Время в миллисекундах Unix.
    pub updated_at_ms: u64,
}

/// Путь к журналу.
pub fn journal_path(data_dir: &Path) -> PathBuf {
    data_dir.join("keygen-journal.jsonl")
}

/// Дописывает запись в журнал.
pub fn append_journal(data_dir: &Path, entry: &JournalEntry) -> Result<()> {
    fs::create_dir_all(data_dir).map_err(|e| CoreError::io(e.to_string()))?;
    let path = journal_path(data_dir);
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| CoreError::io(e.to_string()))?;
    set_private_mode(&path);
    let line = serde_json::to_string(entry)
        .map_err(|err| CoreError::io(format!("не удалось сериализовать журнал: {err}")))?;
    file.write_all(format!("{line}\n").as_bytes())
        .map_err(|e| CoreError::io(e.to_string()))?;
    Ok(())
}

/// Читает журнал: последняя запись по каждому идентификатору.
pub fn read_journal(data_dir: &Path) -> Result<Vec<JournalEntry>> {
    let path = journal_path(data_dir);
    let Ok(content) = fs::read_to_string(&path) else {
        return Ok(Vec::new());
    };
    let mut entries: Vec<JournalEntry> = Vec::new();
    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<JournalEntry>(line) {
            entries.retain(|existing| existing.id != entry.id);
            entries.push(entry);
        }
    }
    Ok(entries)
}

/// Текущее время в миллисекундах Unix.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn file_mode(path: &Path) -> Result<u32> {
    let meta = fs::metadata(path).map_err(|e| CoreError::io(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(meta.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Ok(0)
    }
}

#[cfg(unix)]
fn set_private_mode(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_mode(0o600);
        let _ = fs::set_permissions(path, perms);
    }
}

#[cfg(not(unix))]
fn set_private_mode(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(base: &Path, mode: PassphraseMode) -> KeygenRequest {
        KeygenRequest {
            algorithm: KeyAlgorithm::Ed25519,
            comment: "alex@laptop".into(),
            target_base: base.to_path_buf(),
            passphrase_mode: mode,
            acknowledged_no_passphrase_risk: mode == PassphraseMode::WithoutPassphrase,
        }
    }

    #[test]
    fn имя_по_умолчанию_составляется_из_роли_хоста_и_устройства() {
        let name = format!(
            "{}_{}_{}_{}",
            KeyAlgorithm::Ed25519.default_prefix(),
            "admin",
            "home-pc",
            "laptop"
        );
        assert_eq!(name, "id_ed25519_admin_home-pc_laptop");
    }

    #[test]
    fn аргументы_не_содержат_парольную_фразу() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let plan = plan(
            &request(&dir.path().join("key"), PassphraseMode::Prompt),
            FilesystemKind::Local,
        )
        .expect("план построен");
        let joined = plan.args.join(" ");
        assert!(!joined.contains("passphrase"));
        assert!(!joined.contains("-N"));
        assert!(plan.args.contains(&"-t".to_string()));
        assert!(plan.args.contains(&"ed25519".to_string()));
    }

    #[test]
    fn режим_без_парольной_фразы_требует_подтверждения() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let mut req = request(&dir.path().join("key"), PassphraseMode::WithoutPassphrase);
        req.acknowledged_no_passphrase_risk = false;
        assert!(plan(&req, FilesystemKind::Local).is_err());
    }

    #[test]
    fn существующие_файлы_блокируют_операцию() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let base = dir.path().join("key");
        fs::write(&base, "existing").expect("запись");
        let report = preflight(&base, FilesystemKind::Local);
        assert!(report.has_blocking());
        assert!(report
            .blocking_issues()
            .iter()
            .any(|issue| issue.code == PreflightCode::PrivateTargetExists));
    }

    #[test]
    fn родительский_симлинк_блокирует_операцию() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let real = dir.path().join("real");
        fs::create_dir(&real).expect("папка");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("симлинк");
        let report = preflight(&link.join("key"), FilesystemKind::Local);
        assert!(report.has_blocking());
    }

    #[test]
    fn сетевая_и_синхронизируемая_папка_дают_предупреждение() {
        let df = "Filesystem 512-blocks Used Available Capacity Mounted on\n\
                  /dev/disk3s1 100 10 90 10% /\n\
                  /dev/disk3s1 100 10 90 10% /Users/alex\n";
        assert_eq!(
            classify_filesystem(df, Path::new("/Users/alex/.ssh")),
            FilesystemKind::Local
        );

        let net = "Filesystem 512-blocks Used Available Capacity Mounted on\n\
                   server:/export 100 10 90 10% /mnt/keys\n";
        assert_eq!(
            classify_filesystem(net, Path::new("/mnt/keys/id_ed25519")),
            FilesystemKind::Network
        );

        let synced = "Filesystem 512-blocks Used Available Capacity Mounted on\n\
                     /dev/disk3s5 100 10 90 10% /Users/alex/Library/Mobile Documents/com~apple~CloudDocs\n";
        assert_eq!(
            classify_filesystem(
                synced,
                Path::new("/Users/alex/Library/Mobile Documents/com~apple~CloudDocs/keys")
            ),
            FilesystemKind::Synced
        );
    }

    #[test]
    fn публикация_не_перезаписывает_существующий_файл() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let staging = dir.path().join("staging");
        fs::create_dir(&staging).expect("папка");
        let staged_private = staging.join("key");
        let staged_public = staging.join("key.pub");
        fs::write(&staged_private, "private").expect("запись");
        fs::write(&staged_public, "public").expect("запись");

        let target_private = dir.path().join("final");
        let target_public = dir.path().join("final.pub");
        fs::write(&target_private, "existing").expect("запись");

        let error = publish_no_replace(
            &staged_private,
            &staged_public,
            &target_private,
            &target_public,
        )
        .expect_err("публикация не должна заменить файл");
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(
            fs::read_to_string(&target_private).expect("чтение"),
            "existing",
            "существующий файл не должен изменяться"
        );
        assert!(!target_public.exists());
    }

    #[test]
    fn журнал_хранит_последнее_состояние_записи() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let mut entry = JournalEntry {
            id: "abc".into(),
            private_path: dir.path().join("key"),
            public_path: dir.path().join("key.pub"),
            staging_dir: dir.path().join("staging"),
            state: JournalState::Started,
            updated_at_ms: now_ms(),
        };
        append_journal(dir.path(), &entry).expect("запись журнала");
        entry.state = JournalState::Published;
        append_journal(dir.path(), &entry).expect("запись журнала");

        let entries = read_journal(dir.path()).expect("чтение журнала");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].state, JournalState::Published);
    }
}
