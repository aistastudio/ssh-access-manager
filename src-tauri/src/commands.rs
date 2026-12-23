//! IPC-команды приложения.
//!
//! ТЗ, 11.2: вызовов вида `run(command)` нет. Каждая команда принимает
//! подготовленные структуры, проверки полномочий и подтверждения живут в
//! Rust. Приватные ключи не покидают процесс: наружу отдаются только
//! метаданные, открытые части и отпечатки.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use ssh_access_core::error::{CoreError, Result};
use ssh_access_core::hostkey;
use ssh_access_core::keys::{self, ImportedKey, KeyEntry};
use ssh_access_core::sshconfig::{self, effective::EffectiveConfig, ParsedConfig};

/// Пути, с которыми работает приложение по умолчанию.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppPaths {
    /// Домашний каталог пользователя.
    pub home: PathBuf,
    /// Каталог служебных данных приложения: журнал операций, кеш.
    pub data_dir: PathBuf,
    /// Папка с ключами по умолчанию.
    pub ssh_dir: PathBuf,
    /// Путь к пользовательскому SSH-конфигу.
    pub ssh_config: PathBuf,
    /// Файл доверенных ключей хоста.
    pub known_hosts: PathBuf,
    /// Управляемый приложением файл профилей.
    pub managed_config: PathBuf,
    /// Папка резервных копий управляемого файла.
    pub backups_dir: PathBuf,
}

/// Возвращает пути по умолчанию для текущего пользователя.
pub(crate) fn app_paths() -> AppPaths {
    let home = ssh_access_core::guard::home_dir();
    let ssh_dir = home.join(".ssh");
    let data_dir = std::env::var_os("SSH_ACCESS_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".ssh-access"));
    AppPaths {
        data_dir,
        managed_config: ssh_dir
            .join("config.d")
            .join(ssh_access_core::profile::MANAGED_FILE_NAME),
        backups_dir: ssh_dir.join("ssh-access-backups"),
        known_hosts: ssh_dir.join("known_hosts"),
        ssh_config: ssh_dir.join("config"),
        ssh_dir,
        home,
    }
}

/// Убираем служебный префикс канонического пути Windows перед передачей OpenSSH.
pub(crate) fn display_path(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    if let Some(value) = path.to_str().and_then(|v| v.strip_prefix(r"\\?\")) {
        if value.as_bytes().get(1) == Some(&b':') {
            return PathBuf::from(value);
        }
    }
    path
}

/// Инвентаризация ключей в одобренных папках.
///
/// Наружу отдаются только метаданные: путь, тип, полный отпечаток, права.
/// Отпечаток сверяет OpenSSH. Содержимое приватных файлов не передаётся в WebView.
#[tauri::command]
pub async fn inventory_keys(directories: Vec<String>) -> Result<Vec<KeyEntry>> {
    let approved = approved_directories();
    let mut paths = Vec::new();
    for directory in directories {
        let path = PathBuf::from(directory);
        // Сканируются только одобренные пользователем папки.
        paths.push(display_path(
            ssh_access_core::guard::ensure_within_approved(&path, &approved)?,
        ));
    }
    crate::blocking(move || {
        let mut entries = keys::inventory(&paths);
        let public_files: std::collections::HashSet<_> = entries
            .iter()
            .filter(|entry| !entry.is_private_file)
            .map(|entry| entry.path.clone())
            .collect();
        let mut pairs = std::collections::HashMap::new();
        for entry in entries.iter_mut().filter(|e| e.is_private_file) {
            // An unrecognized .pub may be a symlink, an oversized file or
            // private material. Never pass it to pair verification.
            let identity = if entry
                .public_part
                .as_ref()
                .map_or(true, |public| public_files.contains(public))
            {
                crate::keygen::inspect_identity(&entry.path).ok()
            } else {
                None
            };
            entry.fingerprint = identity.as_ref().map(|value| value.fingerprint.clone());
            if let Some(public) = &entry.public_part {
                entry.link_status = if identity.is_some_and(|v| v.public_line.is_some()) {
                    keys::LinkStatus::VerifiedPair
                } else {
                    keys::LinkStatus::InvalidPair
                };
                pairs.insert(public.clone(), entry.link_status);
            }
        }
        for entry in entries.iter_mut().filter(|e| !e.is_private_file) {
            if let Some(status) = pairs.get(&entry.path) {
                entry.link_status = *status;
            }
        }
        Ok(entries)
    })
    .await
}

/// Настройки приложения для интерфейса.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeySettingsView {
    /// Одобренные папки с ключами.
    pub key_directories: Vec<String>,
    /// Папка, предлагаемая по умолчанию.
    pub default_directory: String,
}

/// Папки, в которых приложению разрешено работать с файлами.
pub fn approved_directories() -> Vec<PathBuf> {
    let paths = app_paths();
    let stored = ssh_access_core::settings::load(&paths.data_dir);
    ssh_access_core::guard::approved_directories(&stored.key_directories)
}

/// Возвращает настройки: одобренные папки с ключами.
#[tauri::command]
pub fn key_settings() -> KeySettingsView {
    let paths = app_paths();
    let stored = ssh_access_core::settings::load(&paths.data_dir);
    let directories = ssh_access_core::guard::approved_directories(&stored.key_directories);
    let folder = |path: PathBuf| {
        let checked =
            ssh_access_core::guard::ensure_within_approved(&path, std::slice::from_ref(&path));
        display_path(checked.unwrap_or(path)).display().to_string()
    };
    KeySettingsView {
        key_directories: directories.into_iter().map(folder).collect(),
        default_directory: folder(paths.ssh_dir),
    }
}

#[cfg(windows)]
fn windows_dialog(script: &'static str) -> Result<std::process::Command> {
    use std::os::windows::process::CommandExt;
    let exe = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|root| root.is_absolute())
        .ok_or_else(|| CoreError::invalid("Не найден системный каталог Windows"))?
        .join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let mut command = std::process::Command::new(exe);
    command.creation_flags(0x08000000).args([
        "-NoProfile",
        "-NonInteractive",
        "-STA",
        "-Command",
        script,
    ]);
    Ok(command)
}

#[tauri::command]
pub async fn choose_key_directory(language: Option<String>) -> Result<KeySettingsView> {
    #[cfg(windows)]
    let _ = language;
    #[cfg(windows)]
    let out = windows_dialog(
        r#"
        $ErrorActionPreference = 'Stop'
        Add-Type -AssemblyName System.Windows.Forms
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        $folder = [System.Windows.Forms.FolderBrowserDialog]::new()
        if ($folder.ShowDialog() -eq 'OK') { [Console]::Write($folder.SelectedPath) }
    "#,
    )?
    .output()
    .map_err(|e| CoreError::io(e.to_string()))?;
    #[cfg(not(windows))]
    let out = std::process::Command::new("/usr/bin/osascript")
        .args([
            "-e",
            if language.as_deref() == Some("en") {
                "POSIX path of (choose folder with prompt \"SSH key folder\")"
            } else {
                "POSIX path of (choose folder with prompt \"Папка SSH-ключей\")"
            },
        ])
        .output()
        .map_err(|e| CoreError::io(e.to_string()))?;
    if !out.status.success() || out.stdout.is_empty() {
        return Ok(key_settings());
    }
    let path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim_end_matches('\n'))
        .canonicalize()
        .map_err(|e| CoreError::io(e.to_string()))?;
    if !path.is_dir() {
        return Err(CoreError::invalid("нужна папка"));
    }
    let mut dirs = key_settings().key_directories;
    let value = display_path(path).display().to_string();
    if !dirs.contains(&value) {
        dirs.push(value)
    }
    save_key_directories(dirs)
}
#[tauri::command]
pub fn remove_key_directory(directory: String) -> Result<KeySettingsView> {
    let mut dirs = key_settings().key_directories;
    dirs.retain(|d| *d != directory);
    save_key_directories(dirs)
}
fn save_key_directories(directories: Vec<String>) -> Result<KeySettingsView> {
    let paths = app_paths();
    let cleaned: Vec<String> = directories
        .into_iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect();
    ssh_access_core::settings::update(&paths.data_dir, |s| s.key_directories = cleaned)?;
    Ok(key_settings())
}

/// Импортирует открытый ключ в указанную папку.
///
/// Приватный материал отклоняется до сохранения, существующий файл не
/// перезаписывается.
#[tauri::command]
pub fn import_public_key(
    directory: String,
    file_name: String,
    content: String,
) -> Result<ImportedKey> {
    let approved = approved_directories();
    let directory =
        ssh_access_core::guard::ensure_within_approved(Path::new(&directory), &approved)?;
    keys::import_public_key(&display_path(directory), &file_name, &content)
}

/// Проверенная открытая часть ключа из буфера обмена.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardPublicKey {
    /// Нормализованная открытая часть.
    pub public_line: String,
    pub fingerprint: String,
    pub key_type: String,
    pub comment: Option<String>,
}

fn clipboard_command() -> Result<std::process::Command> {
    #[cfg(windows)]
    {
        windows_dialog(
            r#"
        $ErrorActionPreference = 'Stop'
        Add-Type -AssemblyName System.Windows.Forms
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        [Console]::Write([System.Windows.Forms.Clipboard]::GetText())
    "#,
        )
    }
    #[cfg(not(windows))]
    {
        let mut command = std::process::Command::new("/usr/bin/pbpaste");
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "en_US.UTF-8");
        Ok(command)
    }
}

/// Читает буфер обмена и проверяет его нативно, до интерфейса.
///
/// Приватный материал отклоняется здесь: в WebView он не попадает.
#[tauri::command]
pub async fn read_clipboard_public_key() -> Result<ClipboardPublicKey> {
    let output = clipboard_command()?.output().map_err(|err| {
        #[cfg(windows)]
        {
            CoreError::io(err.to_string())
        }
        #[cfg(not(windows))]
        {
            CoreError::io(format!("не удалось прочитать буфер обмена: {err}"))
        }
    })?;

    if !output.status.success() {
        return Err(CoreError::io("Не удалось прочитать буфер обмена"));
    }
    let text = String::from_utf8_lossy(&output.stdout).to_string();
    if text.trim().is_empty() {
        return Err(CoreError::invalid("буфер обмена пуст"));
    }
    if keys::looks_like_private_material(&text) {
        return Err(CoreError::invalid(
            "обнаружен приватный ключ, импорт отменён. Если он раскрыт, замените ключ",
        ));
    }
    if text.trim().lines().count() != 1 {
        return Err(CoreError::invalid("Вставьте один открытый ключ"));
    }
    let key = keys::parse_public_key_line(text.trim())?;
    if !key.options.is_empty() {
        return Err(CoreError::invalid(
            "вставьте только публичный ключ без опций доступа",
        ));
    }
    Ok(ClipboardPublicKey {
        public_line: key.to_authorized_line(),
        fingerprint: key.fingerprint_sha256(),
        key_type: key.key_type,
        comment: key.comment,
    })
}

/// Возвращает только полный SHA256-отпечаток корректной публичной строки.
#[tauri::command]
pub async fn read_clipboard_fingerprint() -> Result<String> {
    #[cfg(windows)]
    let result = crate::blocking(crate::clipboard::fingerprint_from_windows_clipboard).await;
    #[cfg(not(windows))]
    let result =
        crate::blocking(|| crate::clipboard::fingerprint_from_command(&mut clipboard_command()?))
            .await;
    result.map_err(|_| crate::clipboard::fingerprint_error())
}

/// Возвращает открытую часть ключа для копирования.
#[tauri::command]
pub fn read_public_key(path: String) -> Result<String> {
    let approved = approved_directories();
    let path = display_path(ssh_access_core::guard::ensure_within_approved(
        Path::new(&path),
        &approved,
    )?);
    if !path.to_string_lossy().ends_with(".pub") {
        return Err(CoreError::invalid(
            "копировать можно только открытую часть ключа (.pub)",
        ));
    }
    if let Some(private) = keys::private_sibling(&path) {
        if std::fs::symlink_metadata(&private).is_ok_and(|m| m.is_file())
            && keys::looks_like_private_key(&private)
        {
            return crate::keygen::check_pair(&private);
        }
    }
    keys::read_public_key(&path)
}

/// Результат импорта SSH-конфигурации.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportResult {
    pub config: ParsedConfig,
    /// Признак наличия рисков, из-за которых профиль нельзя отдавать OpenSSH.
    pub has_blocking_risks: bool,
}

/// Импортирует SSH-конфигурацию без исполнения.
#[tauri::command]
pub async fn import_ssh_config() -> Result<ImportResult> {
    let paths = app_paths();
    let config = sshconfig::load(
        &paths.ssh_config,
        &sshconfig::LoadOptions {
            allowed_roots: vec![paths.ssh_dir],
            max_include_depth: sshconfig::MAX_INCLUDE_DEPTH,
        },
    )?;
    Ok(ImportResult {
        has_blocking_risks: config.has_blocking_risks(),
        config,
    })
}

/// Считает эффективные параметры профиля по разобранной конфигурации.
#[tauri::command]
pub fn effective_profile(config: ParsedConfig, alias: String) -> EffectiveConfig {
    sshconfig::effective::effective_params(&config, &alias)
}

/// Результат сверки ключа хоста.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostKeyVerification {
    /// Найдена ли запись в `known_hosts`.
    pub known: bool,
    /// Отпечаток наблюдаемого ключа.
    pub observed_fingerprint: String,
}

/// Сверяет наблюдаемый ключ хоста с записью в `known_hosts`.
///
/// При неожиданной смене ключа возвращается ошибка `HOST_KEY_CHANGED`:
/// передача учётных данных и изменения на этом хосте должны быть заблокированы.
#[tauri::command]
pub fn verify_host_key(
    host: String,
    port: u16,
    observed_key_b64: String,
) -> Result<HostKeyVerification> {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;

    let paths = app_paths();
    let content = std::fs::read_to_string(&paths.known_hosts).unwrap_or_default();
    let entries = hostkey::parse_known_hosts(&content);
    let blob = BASE64
        .decode(observed_key_b64.trim())
        .map_err(|_| CoreError::invalid("наблюдаемый ключ хоста не декодируется"))?;
    let fingerprint = ssh_access_core::keys::fingerprint_of_blob(&blob);
    let confirmed = hostkey::verify(&entries, &host, port, &blob)?;
    Ok(HostKeyVerification {
        known: confirmed.is_some(),
        observed_fingerprint: fingerprint,
    })
}

/// Демонстрационный набор данных для первого запуска.
///
/// Локальный, без сети и без записи в домашнюю папку.
#[tauri::command]
pub fn demo_dataset() -> DemoDataset {
    DemoDataset {
        servers: vec![
            DemoServer {
                alias: "home-pc".to_string(),
                host_name: "192.0.2.10".to_string(),
                user: "alex".to_string(),
                port: 22,
                last_login: "2026-12-18T21:40:00Z".to_string(),
                warnings: vec![
                    "Прямой вход под root разрешён политикой узла".to_string(),
                    "Ключ ноутбука не найден в снимке за 18 декабря".to_string(),
                ],
            },
            DemoServer {
                alias: "vps".to_string(),
                host_name: "198.51.100.20".to_string(),
                user: "alex".to_string(),
                port: 2222,
                last_login: "2026-12-17T08:12:00Z".to_string(),
                warnings: vec!["Срок ключа гостя истекает через 3 дня".to_string()],
            },
        ],
        keys: vec![DemoKey {
            fingerprint: "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk".to_string(),
            owner: "Алекс".to_string(),
            device: "Ноутбук".to_string(),
            placements: 2,
        }],
    }
}

/// Демонстрационный сервер.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DemoServer {
    pub alias: String,
    pub host_name: String,
    pub user: String,
    pub port: u16,
    pub last_login: String,
    pub warnings: Vec<String>,
}

/// Демонстрационный ключ.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DemoKey {
    pub fingerprint: String,
    pub owner: String,
    pub device: String,
    pub placements: u32,
}

/// Демонстрационный набор данных.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DemoDataset {
    pub servers: Vec<DemoServer>,
    pub keys: Vec<DemoKey>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUB: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2 alex@laptop";

    #[cfg(target_os = "macos")]
    #[test]
    fn clipboard_command_uses_utf8_locale() {
        let command = clipboard_command().unwrap();
        let lang = command
            .get_envs()
            .find_map(|(name, value)| (name == "LANG").then_some(value))
            .flatten();
        assert_eq!(lang, Some(std::ffi::OsStr::new("en_US.UTF-8")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sibling_scan_and_public_import_require_same_fingerprint() {
        let _lock = crate::test_support::ENV_LOCK.lock().await;
        let home = tempfile::tempdir().unwrap();
        let _env =
            crate::test_support::IsolatedEnv::new(_lock, home.path(), home.path().join("data"));
        let ssh = home.path().join(".ssh");
        std::fs::create_dir(&ssh).unwrap();
        let ssh = ssh.canonicalize().unwrap();
        let private = ssh.join("work.pem");
        let public = ssh.join("work.pem.pub");
        assert!(std::process::Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "fixture passphrase", "-f"])
            .arg(&private)
            .status()
            .unwrap()
            .success());
        let line = std::fs::read_to_string(&public).unwrap();
        let dirs = vec![ssh.display().to_string()];
        let entries = inventory_keys(dirs.clone()).await.unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries
            .iter()
            .all(|k| k.link_status == keys::LinkStatus::VerifiedPair));
        let fingerprint = entries[0].fingerprint.clone().unwrap();
        assert_eq!(entries[0].public_part.as_ref(), Some(&public));
        assert_eq!(entries[0].encrypted, Some(true));
        assert_eq!(entries[1].encrypted, None);
        assert_eq!(entries[0].owner_is_current_user, Some(true));
        assert_eq!(entries[0].directory_owner_is_current_user, Some(true));
        assert!(entries[0].directory_mode.is_some());
        std::fs::remove_file(&public).unwrap();
        let orphan = inventory_keys(dirs.clone()).await.unwrap();
        assert_eq!(orphan[0].fingerprint.as_ref(), Some(&fingerprint));
        assert_eq!(orphan[0].link_status, keys::LinkStatus::PrivateOnly);
        assert!(import_public_key(dirs[0].clone(), "work.pem".into(), PUB.into()).is_err());
        assert!(!public.exists());
        let result = import_public_key(dirs[0].clone(), "work.pem.pub".into(), line).unwrap();
        assert_eq!(result.path, public);
        assert_eq!(result.fingerprint, fingerprint);
        std::fs::write(&public, PUB).unwrap();
        let bad = inventory_keys(dirs.clone()).await.unwrap();
        assert!(bad
            .iter()
            .all(|e| e.link_status == keys::LinkStatus::InvalidPair));
        assert!(bad[0].fingerprint.is_none());
        assert!(read_public_key(public.display().to_string()).is_err());

        // Unrecognized public parts must not be sent to keygen for verification.
        std::fs::remove_file(&public).unwrap();
        std::os::unix::fs::symlink(&private, &public).unwrap();
        let linked = inventory_keys(dirs.clone()).await.unwrap();
        assert_eq!(linked.len(), 1);
        assert_eq!(linked[0].link_status, keys::LinkStatus::InvalidPair);
        assert!(linked[0].fingerprint.is_none());
        std::fs::remove_file(&public).unwrap();
        std::fs::copy(&private, &public).unwrap();
        let mislabeled = inventory_keys(dirs.clone()).await.unwrap();
        assert_eq!(mislabeled.len(), 1);
        assert_eq!(mislabeled[0].link_status, keys::LinkStatus::InvalidPair);
        assert!(mislabeled[0].fingerprint.is_none());
        std::fs::write(&public, PUB).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&public)
            .unwrap()
            .set_len(1024 * 1024 + 1)
            .unwrap();
        let oversized = inventory_keys(dirs).await.unwrap();
        assert_eq!(oversized.len(), 1);
        assert_eq!(oversized[0].link_status, keys::LinkStatus::InvalidPair);
        assert!(oversized[0].fingerprint.is_none());
    }

    /// Экран «Мои ключи»: настройки папок и импорт открытого ключа.
    #[tokio::test]
    async fn папки_сохраняются_а_ключ_импортируется_без_перезаписи() {
        let _guard = crate::test_support::ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().expect("временный каталог");
        let data_dir = dir.path().join("data");
        let keys_dir = display_path(dir.path().canonicalize().unwrap()).join("keys");
        let _env = crate::test_support::IsolatedEnv::new(_guard, dir.path(), &data_dir);

        // Папки сохраняются и читаются обратно.
        let saved = save_key_directories(vec![keys_dir.display().to_string()]).expect("сохранение");
        assert!(saved
            .key_directories
            .contains(&keys_dir.display().to_string()));
        let stored = ssh_access_core::settings::load(&data_dir);
        assert_eq!(stored.key_directories.len(), 1);

        // Импорт открытого ключа: файл создан, отпечаток посчитан.
        let imported = import_public_key(
            keys_dir.display().to_string(),
            "id_ed25519_alex".into(),
            PUB.into(),
        )
        .expect("импорт");
        assert!(imported.path.ends_with("id_ed25519_alex.pub"));
        assert_eq!(
            imported.fingerprint,
            "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&imported.path)
                .expect("метаданные")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o644);
        }

        // Повторный импорт не перезаписывает файл.
        let error = import_public_key(
            keys_dir.display().to_string(),
            "id_ed25519_alex".into(),
            PUB.into(),
        )
        .expect_err("повтор запрещён");
        assert!(error.message.contains("не был перезаписан"));

        // Приватный материал отклоняется до сохранения.
        let error = import_public_key(
            keys_dir.display().to_string(),
            "id_ed25519_secret".into(),
            "-----BEGIN OPENSSH PRIVATE KEY-----\n".into(),
        )
        .expect_err("приватный ключ отклоняется");
        assert!(error.message.contains("приватный"));
        assert!(!keys_dir.join("id_ed25519_secret.pub").exists());

        // Инвентаризация видит импортированный ключ.
        let entries = inventory_keys(vec![keys_dir.display().to_string()])
            .await
            .expect("инвентаризация");
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].fingerprint.as_deref(),
            Some("SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk")
        );
        assert_eq!(entries[0].link_status, keys::LinkStatus::PublicOnly);
    }
}
