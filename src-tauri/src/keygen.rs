//! Адаптер создания ключей: подготовка, запуск `ssh-keygen`, публикация.
//!
//! ТЗ, K01 и правило безопасности №3: приватный ключ и парольная фраза не
//! попадают в приложение. Фраза вводится пользователем в системном терминале,
//! где её запрашивает сам `ssh-keygen`; приложение получает только результат
//! и открытую часть.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use ssh_access_core::error::{CoreError, ErrorCode, Result};
use ssh_access_core::keygen::{
    self, FilesystemKind, GeneratedPair, JournalEntry, JournalState, KeygenPlan, KeygenRequest,
    PassphraseMode,
};
use ssh_access_core::sshkeygen;

use crate::commands::app_paths;

/// Состояние задачи генерации в терминале.
/// Максимальное время ожидания ввода парольной фразы в терминале.
const TASK_TIMEOUT_MS: u64 = 10 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskState {
    /// Терминал запущен, ожидается ввод фразы.
    Waiting,
    /// `ssh-keygen` завершился успешно.
    Staged,
    /// `ssh-keygen` завершился с ошибкой.
    Failed,
    /// Пара опубликована.
    Published,
}

/// Задача генерации ключа в системном терминале.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalTask {
    pub id: String,
    pub state: TaskState,
    /// Время создания задачи: после него ожидание считается истёкшим.
    pub created_at_ms: u64,
    pub private_path: PathBuf,
    pub public_path: PathBuf,
    pub staging_dir: PathBuf,
    pub status_file: PathBuf,
    pub log_file: PathBuf,
    /// Сообщение о последней ошибке, если она была.
    pub error: Option<String>,
}

/// Состояние приложения: незавершённые задачи генерации.
#[derive(Debug, Default)]
pub struct KeygenState {
    pub tasks: Mutex<HashMap<String, TerminalTask>>,
}

/// Определяет тип файловой системы для папки назначения.
fn filesystem_kind(path: &Path) -> FilesystemKind {
    let output = Command::new("/bin/df")
        .arg("-Pk")
        .arg("--")
        .arg(path)
        .env_clear()
        .output();
    match output {
        Ok(out) => keygen::classify_filesystem(&String::from_utf8_lossy(&out.stdout), path),
        Err(_) => FilesystemKind::Local,
    }
}

/// Строит план генерации ключа.
#[tauri::command]
pub fn plan_keygen(request: KeygenRequest) -> Result<KeygenPlan> {
    // Путь раскрывается до проверки: буквальный `~/.ssh` приводил к ложному
    // предупреждению «папка будет создана».
    let target = ssh_access_core::guard::expand_home(&request.target_base);
    let request = KeygenRequest {
        target_base: target,
        ..request
    };
    let parent = request
        .target_base
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    ssh_access_core::guard::ensure_within_approved(
        &request.target_base,
        &crate::commands::approved_directories(),
    )?;
    keygen::plan(&request, filesystem_kind(&parent))
}

/// Создаёт пару ключей без парольной фразы.
///
/// Требуется явное подтверждение риска: такой ключ защищён только правами
/// доступа к файлу.
#[tauri::command]
pub async fn generate_key_without_passphrase(request: KeygenRequest) -> Result<GeneratedPair> {
    if request.passphrase_mode != PassphraseMode::WithoutPassphrase {
        return Err(CoreError::invalid(
            "эта команда создаёт ключ только без парольной фразы",
        ));
    }
    request.validate()?;

    let binary = sshkeygen::locate_keygen()?;
    // Путь назначения раскрывается и проверяется: ключ создаётся только в
    // одобренной папке, а `~` означает домашний каталог.
    let target = ssh_access_core::guard::expand_home(&request.target_base);
    let request = KeygenRequest {
        target_base: target,
        ..request
    };
    let parent = request
        .target_base
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let approved = crate::commands::approved_directories();
    ssh_access_core::guard::ensure_within_approved(&request.target_base, &approved)?;
    let plan = keygen::plan(&request, filesystem_kind(&parent))?;
    if plan.preflight.has_blocking() {
        return Err(CoreError::invalid(
            plan.preflight
                .blocking_issues()
                .first()
                .map(|issue| issue.message.clone())
                .unwrap_or_else(|| "проверка пути не пройдена".to_string()),
        ));
    }

    let data_dir = app_paths().data_dir;
    let id = crate::plans::id();
    ensure_key_directory(&parent)?;
    let stage = tempfile::Builder::new()
        .prefix(".ssh-access-")
        .tempdir_in(&parent)
        .map_err(|e| CoreError::io(e.to_string()))?;
    let staging = stage.path().to_owned();
    set_mode(&staging, 0o700)?;
    let staged_private = staging.join("key");
    let staged_public = ssh_access_core::keys::public_path(&staged_private);

    let mut entry = JournalEntry {
        id: id.clone(),
        private_path: request.target_base.clone(),
        public_path: ssh_access_core::keys::public_path(&request.target_base),
        staging_dir: staging.clone(),
        state: JournalState::Started,
        updated_at_ms: keygen::now_ms(),
    };
    keygen::append_journal(&data_dir, &entry)?;

    // Ключ создаётся во временном каталоге на том же томе.
    let staged_plan = KeygenPlan {
        private_path: staged_private.clone(),
        public_path: staged_public.clone(),
        staging_dir: staging.clone(),
        ..plan.clone()
    };
    if let Err(err) = sshkeygen::generate_without_passphrase(&binary, &staged_plan) {
        entry.state = JournalState::Failed;
        entry.updated_at_ms = keygen::now_ms();
        keygen::append_journal(&data_dir, &entry)?;
        keygen::cleanup_staging(&staging, &[staged_private.clone(), staged_public.clone()]);
        return Err(err);
    }

    entry.state = JournalState::Staged;
    entry.updated_at_ms = keygen::now_ms();
    keygen::append_journal(&data_dir, &entry)?;

    let derived = Some(sshkeygen::derive_public_key(&binary, &staged_private)?);
    let pair = keygen::verify_pair(&staged_private, &staged_public, derived.as_deref())?;

    keygen::publish_no_replace(
        &staged_private,
        &staged_public,
        &request.target_base,
        &entry.public_path,
    )?;
    keygen::cleanup_staging(&staging, &[staged_private.clone(), staged_public.clone()]);

    entry.state = JournalState::Published;
    entry.updated_at_ms = keygen::now_ms();
    keygen::append_journal(&data_dir, &entry)?;

    // Публикуемые файлы проверяются ещё раз: права и отпечаток уже в конечных путях.
    let published =
        keygen::verify_pair(&request.target_base, &entry.public_path, derived.as_deref())?;
    if published.fingerprint != pair.fingerprint {
        return Err(CoreError::new(
            ErrorCode::ResultUnknown,
            "отпечаток опубликованного ключа не совпал с подготовленным",
        ));
    }
    Ok(published)
}

/// Запускает генерацию ключа в системном терминале.
///
/// Парольную фразу вводит пользователь: приложение её не получает.
#[tauri::command]
pub async fn start_keygen_in_terminal(
    request: KeygenRequest,
    state: tauri::State<'_, KeygenState>,
) -> Result<TerminalTask> {
    if request.passphrase_mode != PassphraseMode::Prompt {
        return Err(CoreError::invalid(
            "терминальный режим используется только с парольной фразой",
        ));
    }
    request.validate()?;

    let binary = sshkeygen::locate_keygen()?;
    let target = ssh_access_core::guard::expand_home(&request.target_base);
    let request = KeygenRequest {
        target_base: target,
        ..request
    };
    let parent = request
        .target_base
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let approved = crate::commands::approved_directories();
    ssh_access_core::guard::ensure_within_approved(&request.target_base, &approved)?;
    let plan = keygen::plan(&request, filesystem_kind(&parent))?;
    if plan.preflight.has_blocking() {
        return Err(CoreError::invalid(
            plan.preflight
                .blocking_issues()
                .first()
                .map(|issue| issue.message.clone())
                .unwrap_or_else(|| "проверка пути не пройдена".to_string()),
        ));
    }

    ensure_key_directory(&parent)?;
    let stage = tempfile::Builder::new()
        .prefix(".ssh-access-")
        .tempdir_in(&parent)
        .map_err(|e| CoreError::io(e.to_string()))?;
    let staging = stage.path().to_owned();
    set_mode(&staging, 0o700)?;
    let staged_private = staging.join("key");
    let status_file = staging.join("status");
    let log_file = staging.join("ssh-keygen.log");
    let script_path = staging.join("generate.command");

    let script = sshkeygen::terminal_script(
        &binary,
        request.algorithm,
        &request.comment,
        &staged_private,
        &status_file,
        &log_file,
    );
    fs::write(&script_path, script).map_err(|e| CoreError::io(e.to_string()))?;
    set_mode(&script_path, 0o700)?;

    let id = crate::plans::id();
    let data_dir = app_paths().data_dir;
    keygen::append_journal(
        &data_dir,
        &JournalEntry {
            id: id.clone(),
            private_path: request.target_base.clone(),
            public_path: ssh_access_core::keys::public_path(&request.target_base),
            staging_dir: staging.clone(),
            state: JournalState::Started,
            updated_at_ms: keygen::now_ms(),
        },
    )?;

    crate::terminal::open_script(&script_path)?;

    let staging = stage.keep();
    let task = TerminalTask {
        id,
        state: TaskState::Waiting,
        created_at_ms: keygen::now_ms(),
        private_path: request.target_base.clone(),
        public_path: ssh_access_core::keys::public_path(&request.target_base),
        staging_dir: staging.clone(),
        status_file,
        log_file,
        error: None,
    };
    state
        .tasks
        .lock()
        .map_err(|_| CoreError::io("не удалось заблокировать состояние задач"))?
        .insert(task.id.clone(), task.clone());
    Ok(task)
}

/// Проверяет состояние задачи генерации.
#[tauri::command]
pub fn check_keygen_task(id: String, state: tauri::State<'_, KeygenState>) -> Result<TerminalTask> {
    let mut tasks = state
        .tasks
        .lock()
        .map_err(|_| CoreError::io("не удалось заблокировать состояние задач"))?;
    let task = tasks
        .get_mut(&id)
        .ok_or_else(|| CoreError::invalid("задача генерации не найдена"))?;

    if task.state == TaskState::Waiting {
        if let Ok(status) = fs::read_to_string(&task.status_file) {
            match status.trim() {
                "ok" => task.state = TaskState::Staged,
                "failed" => {
                    task.state = TaskState::Failed;
                    task.error = Some(read_log(&task.log_file));
                }
                _ => {}
            }
        }
        // Окно терминала могли закрыть, не завершив генерацию: ожидание не
        // длится бесконечно.
        if task.state == TaskState::Waiting
            && keygen::now_ms().saturating_sub(task.created_at_ms) > TASK_TIMEOUT_MS
        {
            task.state = TaskState::Failed;
            task.error =
                Some("Сеанс терминала завершён, ключ не создан. Попробуйте ещё раз.".to_string());
        }
    }
    if task.state == TaskState::Failed {
        cleanup_task(task);
    }
    Ok(task.clone())
}

/// Проверяет подготовленную пару и публикует её по плану.
#[tauri::command]
pub fn publish_keygen_task(
    id: String,
    state: tauri::State<'_, KeygenState>,
) -> Result<GeneratedPair> {
    let mut tasks = state
        .tasks
        .lock()
        .map_err(|_| CoreError::io("не удалось заблокировать состояние задач"))?;
    let task = tasks
        .get(&id)
        .ok_or_else(|| CoreError::invalid("задача генерации не найдена"))?
        .clone();

    if task.state != TaskState::Staged {
        return Err(CoreError::new(
            ErrorCode::ResultUnknown,
            "пара ключей ещё не подготовлена: дождитесь завершения ssh-keygen",
        ));
    }

    let staged_private = task.staging_dir.join("key");
    let staged_public = task.staging_dir.join("key.pub");
    let header = ssh_access_core::keys::read_private_header(&staged_private)
        .ok_or_else(|| CoreError::invalid("нет заголовка ключа"))?;
    if !ssh_access_core::keys::is_encrypted_private_key(&header) {
        return Err(CoreError::invalid(
            "Фраза пуста или формат защиты неизвестен. Отмените операцию и создайте ключ заново.",
        ));
    }
    let proof = fs::read_to_string(task.staging_dir.join("derived.pub"))
        .map_err(|e| CoreError::io(e.to_string()))?;
    let derived = Some(proof);
    let pair = keygen::verify_pair(&staged_private, &staged_public, derived.as_deref())?;
    check_pair(&staged_private)?;
    ssh_access_core::guard::ensure_within_approved(
        &task.private_path,
        &crate::commands::approved_directories(),
    )?;
    keygen::publish_no_replace(
        &staged_private,
        &staged_public,
        &task.private_path,
        &task.public_path,
    )?;
    cleanup_task(&task);
    tasks.remove(&id);

    let data_dir = app_paths().data_dir;
    keygen::append_journal(
        &data_dir,
        &JournalEntry {
            id: id.clone(),
            private_path: task.private_path.clone(),
            public_path: task.public_path.clone(),
            staging_dir: task.staging_dir.clone(),
            state: JournalState::Published,
            updated_at_ms: keygen::now_ms(),
        },
    )?;

    // Проверка опубликованных файлов: права и отпечаток уже в конечных путях.
    let published = keygen::verify_pair(&task.private_path, &task.public_path, derived.as_deref())?;
    if published.fingerprint != pair.fingerprint {
        return Err(CoreError::new(
            ErrorCode::ResultUnknown,
            "отпечаток опубликованного ключа не совпал с подготовленным",
        ));
    }
    Ok(published)
}

fn cleanup_task(task: &TerminalTask) {
    let names = [
        "key",
        "key.pub",
        "generate.command",
        "status",
        "ssh-keygen.log",
        "derived.pub",
    ];
    keygen::cleanup_staging(
        &task.staging_dir,
        &names
            .iter()
            .map(|n| task.staging_dir.join(n))
            .collect::<Vec<_>>(),
    );
}

/// Сопоставление встроенного открытого ключа с соседней .pub через OpenSSH.
pub fn check_pair(private: &Path) -> Result<String> {
    let identity = inspect_identity(private)?;
    identity
        .public_line
        .ok_or_else(|| CoreError::invalid("Восстановите файл .pub в разделе «Мои ключи»"))
}

#[derive(PartialEq, Eq)]
pub(crate) struct Identity {
    pub fingerprint: String,
    pub public_line: Option<String>,
}

/// Для входа достаточно приватного файла OpenSSH. При наличии .pub всегда
/// сверяем его с фактическим отпечатком и блокируем подменённую пару.
pub(crate) fn inspect_identity(private: &Path) -> Result<Identity> {
    use ssh_access_core::{guard, keys};
    let allowed = crate::commands::approved_directories();
    ssh_access_core::sshconfig::validate::validate_identity_path(&private.to_string_lossy())?;
    if !fs::symlink_metadata(guard::expand_home(private)).is_ok_and(|m| m.is_file()) {
        return Err(CoreError::invalid("ожидается обычный файл ключа"));
    }
    let private = crate::commands::display_path(guard::ensure_within_approved(private, &allowed)?);
    let public = ssh_access_core::keys::public_path(&private);
    guard::ensure_within_approved(&public, &allowed)?;
    if !keys::looks_like_private_key(&private) {
        return Err(CoreError::invalid("Ожидается приватный ключ OpenSSH"));
    }
    let public_key = match fs::symlink_metadata(&public) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Ok(meta) if meta.is_file() && meta.len() <= 1024 * 1024 => {
            let content = fs::read_to_string(&public).map_err(|e| CoreError::io(e.to_string()))?;
            let key = keys::parse_public_key_file(&content)?;
            if keys::looks_like_private_material(&content)
                || !key.options.is_empty()
                || key.key_type.contains("-cert-")
                || content
                    .lines()
                    .filter(|s| !s.trim().is_empty() && !s.trim().starts_with('#'))
                    .count()
                    != 1
            {
                return Err(CoreError::invalid(
                    "нужен один открытый ключ без опций доступа",
                ));
            }
            Some(key)
        }
        _ => return Err(CoreError::invalid("Некорректный файл .pub")),
    };
    let fp = keys::private_fingerprint(&private)?;
    if public_key
        .as_ref()
        .is_some_and(|key| key.fingerprint_sha256() != fp)
    {
        return Err(CoreError::invalid("файлы ключевой пары не совпадают"));
    }
    Ok(Identity {
        fingerprint: fp,
        public_line: public_key.map(|key| key.to_authorized_line()),
    })
}

/// Отменяет задачу и убирает только созданные ею временные файлы.
#[tauri::command]
pub fn cancel_keygen_task(id: String, state: tauri::State<'_, KeygenState>) -> Result<()> {
    let mut tasks = state
        .tasks
        .lock()
        .map_err(|_| CoreError::io("не удалось заблокировать состояние задач"))?;
    let task = tasks
        .remove(&id)
        .ok_or_else(|| CoreError::invalid("задача генерации не найдена"))?;

    cleanup_task(&task);
    let data_dir = app_paths().data_dir;
    keygen::append_journal(
        &data_dir,
        &JournalEntry {
            id,
            private_path: task.private_path,
            public_path: task.public_path,
            staging_dir: task.staging_dir,
            state: JournalState::Cancelled,
            updated_at_ms: keygen::now_ms(),
        },
    )?;
    Ok(())
}

/// Возвращает журнал незавершённых пар.
#[tauri::command]
pub fn keygen_journal() -> Result<Vec<JournalEntry>> {
    let data_dir = app_paths().data_dir;
    keygen::read_journal(&data_dir)
}

/// Восстанавливает открытую часть из приватного ключа.
///
/// Парольную фразу при необходимости запрашивает OpenSSH в Terminal.
#[tauri::command]
pub async fn recover_public_part(
    private_path: String,
    acknowledged: bool,
) -> Result<GeneratedPair> {
    crate::blocking(move || recover(&private_path, acknowledged)).await
}
fn recover(private_path: &str, acknowledged: bool) -> Result<GeneratedPair> {
    if !acknowledged {
        return Err(CoreError::invalid(
            "восстановление открытой части требует отдельного согласия",
        ));
    }
    let binary = sshkeygen::locate_keygen()?;
    let private = ssh_access_core::guard::ensure_existing_key_file(Path::new(&private_path))?;
    let approved = crate::commands::approved_directories();
    let private = ssh_access_core::guard::ensure_within_approved(&private, &approved)?;
    let public = ssh_access_core::keys::public_path(&private);
    ssh_access_core::guard::ensure_within_approved(&public, &approved)?;
    if public
        .try_exists()
        .map_err(|e| CoreError::io(e.to_string()))?
        || !ssh_access_core::keys::looks_like_private_key(&private)
    {
        return Err(CoreError::invalid(
            "проверьте приватный файл и отсутствие .pub",
        ));
    }
    let header = ssh_access_core::keys::read_private_header(&private)
        .ok_or_else(|| CoreError::invalid("нет заголовка ключа"))?;
    let derived = if ssh_access_core::keys::is_encrypted_private_key(&header) {
        let command = format!(
            "{} -y -f {}",
            sshkeygen::sh_quote(&binary.display().to_string()),
            sshkeygen::sh_quote(&private.display().to_string())
        );
        let reply = crate::terminal::terminal_output(&command, &[])?;
        String::from_utf8(reply)
            .map_err(|_| CoreError::invalid("нет открытого ключа"))?
            .trim()
            .to_owned()
    } else {
        sshkeygen::derive_public_key(&binary, &private)?
    };
    ssh_access_core::keys::parse_public_key_line(&derived)?;
    ssh_access_core::guard::ensure_within_approved(&private, &approved)?;
    // Файл создаётся без перезаписи.
    ssh_access_core::guard::write_private_file(&public, &format!("{derived}\n"))?;
    set_mode(&public, 0o644)?;
    keygen::verify_pair(&private, &public, Some(&derived))
}

/// Готовит папку ключей: при создании выставляет права 0700.
fn ensure_key_directory(parent: &Path) -> Result<()> {
    if parent.as_os_str().is_empty() || parent.exists() {
        return Ok(());
    }
    fs::create_dir_all(parent).map_err(|e| CoreError::io(e.to_string()))?;
    set_mode(parent, 0o700)
}

fn read_log(path: &Path) -> String {
    fs::read_to_string(path)
        .map(|text| text.trim().to_string())
        .unwrap_or_else(|_| "ssh-keygen завершился с ошибкой".to_string())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)
        .map_err(|e| CoreError::io(e.to_string()))?
        .permissions();
    perms.set_mode(mode);
    fs::set_permissions(path, perms).map_err(|e| CoreError::io(e.to_string()))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_access_core::keygen::KeyAlgorithm;

    /// Конечный путь сквозного сценария без парольной фразы.
    ///
    /// Проверяются права файлов, отпечаток, невозможность перезаписи и запись
    /// в журнал незавершённых пар.
    #[tokio::test]
    async fn сценарий_без_парольной_фразы_создаёт_пару_и_не_перезаписывает_её() {
        let _guard = crate::test_support::ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().expect("временный каталог");
        let data_dir = dir.path().join("data");
        let home = dir.path().join("home");
        std::fs::create_dir_all(home.join(".ssh")).expect("папка .ssh");
        // Домашний каталог подменяется: ключ создаётся только в одобренной папке.
        let _env = crate::test_support::IsolatedEnv::new(_guard, &home, &data_dir);

        let target = home.join(".ssh").join("id_ed25519_adapter");
        let request = KeygenRequest {
            algorithm: KeyAlgorithm::Ed25519,
            comment: "adapter@example".into(),
            target_base: target.clone(),
            passphrase_mode: PassphraseMode::WithoutPassphrase,
            acknowledged_no_passphrase_risk: true,
        };

        let pair = generate_key_without_passphrase(request.clone())
            .await
            .expect("ключ создан");
        assert!(pair.private_path.is_file());
        assert!(pair.public_path.is_file());
        assert!(pair.fingerprint.starts_with("SHA256:"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&pair.private_path)
                    .expect("метаданные")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&pair.public_path)
                    .expect("метаданные")
                    .permissions()
                    .mode()
                    & 0o777,
                0o644
            );
        }

        // Вторая попытка на тот же путь не должна перезаписать файлы.
        let before = fs::read(&pair.private_path).expect("чтение");
        let error = generate_key_without_passphrase(request)
            .await
            .expect_err("повтор запрещён");
        assert!(error.message.contains("не пройдена") || error.message.contains("существует"));
        assert_eq!(fs::read(&pair.private_path).expect("чтение"), before);

        // Журнал содержит запись о публикации.
        let entries = keygen::read_journal(&data_dir).expect("журнал");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].state, JournalState::Published);
    }
}

#[test]
fn mismatched_sibling_is_not_proof() {
    let _guard = crate::test_support::ENV_LOCK.blocking_lock();
    let dir = tempfile::tempdir().unwrap();
    let ssh = dir.path().join(".ssh");
    fs::create_dir(&ssh).unwrap();
    let _env = crate::test_support::IsolatedEnv::new(_guard, dir.path(), dir.path().join("data"));
    for name in ["a", "b"] {
        assert!(Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "fixture-only", "-f"])
            .arg(ssh.join(name))
            .status()
            .unwrap()
            .success());
        assert!(check_pair(&ssh.join(name)).is_ok());
    }
    let missing = ssh.join("missing");
    assert!(Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&missing)
        .status()
        .unwrap()
        .success());
    fs::remove_file(ssh.join("missing.pub")).unwrap();
    let path = missing.to_str().unwrap();
    assert!(recover(path, false).is_err());
    recover(path, true).unwrap();
    assert!(check_pair(&missing).is_ok());
    assert!(recover(path, true).is_err());
    fs::copy(ssh.join("b.pub"), ssh.join("a.pub")).unwrap();
    assert!(check_pair(&ssh.join("a")).is_err());
}
