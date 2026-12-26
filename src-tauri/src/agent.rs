//! Адаптер агента ключей: загрузка со сроком, выгрузка, учёт известных сроков.
//!
//! ТЗ, K03: выгрузка ключа, смена фразы, отзыв на серверах и удаление
//! локального файла — четыре разные операции. Массовое очищение агента не
//! используется. Срок, известный приложению, отличается от срока сторонней
//! загрузки и не выдумывается.
//!
//! Пути к ключам принимаются только из одобренных папок и только существующие:
//! иначе значение, начинающееся с дефиса, было бы разобрано как опция
//! (`ssh-add -D` удаляет все идентичности агента).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::process::Command;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use ssh_access_core::agent::{self, AgentState, KnownLifetime};
use ssh_access_core::error::{CoreError, ErrorCode, Result};
use ssh_access_core::guard;
use ssh_access_core::keys;
use ssh_access_core::sshkeygen::{self, sh_quote};

use crate::commands::{app_paths, approved_directories};

/// Задача загрузки ключа в системный терминал.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentTerminalTask {
    pub id: String,
    /// Файл статуса: только Rust знает его путь.
    pub status_file: PathBuf,
    pub log_file: PathBuf,
    fingerprint: String,
    ttl: u64,
    created: u64,
}

/// Незавершённые задачи загрузки в терминале.
#[derive(Debug, Default)]
pub struct AgentTasks {
    pub tasks: Mutex<HashMap<String, AgentTerminalTask>>,
}

/// Состояние агента с известными приложению сроками.
#[tauri::command]
pub async fn agent_state() -> AgentState {
    agent_state_now()
}

/// Текущее состояние агента: выполняется вне UI-потока.
fn agent_state_now() -> AgentState {
    let paths = app_paths();
    let socket = std::env::var("SSH_AUTH_SOCK").ok();
    let mut state = match socket.as_ref() {
        Some(socket) => {
            let Ok(binary) = sshkeygen::locate_ssh_add() else {
                return agent::AgentState::unavailable(Some(socket.clone()));
            };
            let output = agent_command(&binary, socket).arg("-l").output();
            match output {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                    agent::state_from_exit(
                        out.status.code().unwrap_or(2),
                        &stdout,
                        Some(socket.clone()),
                    )
                }
                Err(_) => agent::AgentState::unavailable(Some(socket.clone())),
            }
        }
        None => agent::AgentState::unavailable(None),
    };
    let lifetimes = agent::load_lifetimes(&paths.data_dir);
    agent::apply_lifetimes(&mut state, &lifetimes, ssh_access_core::keygen::now_ms());
    state
}

fn agent_command(binary: &Path, socket: &str) -> std::process::Command {
    let mut cmd = sshkeygen::background_command(binary);
    cmd.env_clear().env("SSH_AUTH_SOCK", socket);
    #[cfg(windows)]
    for key in ["SystemRoot", "USERPROFILE", "TEMP", "TMP"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd
}

/// Загружает ключ в агент со сроком.
///
/// Ключ без парольной фразы загружается сразу. Для защищённого ключа нужен
/// доверенный терминал: фразу вводит сам `ssh-add`.
#[tauri::command]
pub async fn agent_add_key(identity_path: String, ttl_seconds: Option<u64>) -> Result<AgentState> {
    let identity = validated_identity_path(&identity_path)?;
    if is_encrypted(&identity) {
        return Err(CoreError::invalid(
            "ключ защищён парольной фразой: загрузите его в системном терминале",
        ));
    }
    let socket = require_socket()?;
    let binary = sshkeygen::locate_ssh_add()?;
    let (fingerprint, ttl) = pending_identity(&identity, ttl_seconds)?;
    let args = agent::add_args(&identity.display().to_string(), Some(ttl));
    let output = agent_command(&binary, &socket)
        .args(&args)
        .output()
        .map_err(|err| CoreError::io(format!("не удалось запустить ssh-add: {err}")))?;

    if !output.status.success() {
        return Err(CoreError::new(
            ErrorCode::AuthRejected,
            format!(
                "ssh-add не принял ключ: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }

    confirm_add(fingerprint, ttl, ssh_access_core::keygen::now_ms())
}

/// Открывает загрузку ключа в системном терминале.
#[tauri::command]
pub async fn agent_add_key_in_terminal(
    identity_path: String,
    ttl_seconds: Option<u64>,
    state: tauri::State<'_, AgentTasks>,
) -> Result<AgentTerminalTask> {
    let identity = validated_identity_path(&identity_path)?;
    let socket = require_socket()?;
    let binary = sshkeygen::locate_ssh_add()?;
    let (fingerprint, ttl) = pending_identity(&identity, ttl_seconds)?;
    let args = agent::add_args(&identity.display().to_string(), Some(ttl));

    let mut command = vec![sh_quote(binary.display().to_string().as_str())];
    command.extend(args.iter().map(|arg| sh_quote(arg)));
    let command = command.join(" ");

    let stage = tempfile::tempdir().map_err(|e| CoreError::io(e.to_string()))?;
    let dir = stage.path();
    guard::set_mode(dir, 0o700)?;
    let status_file = dir.join("status");
    let log_file = dir.join("ssh-add.log");
    let script_path = dir.join("add.command");

    let script = format!(
        "#!/bin/bash\n\
         # Создано приложением SSH Access Manager. Парольная фраза вводится здесь.\n\
         umask 077\n\
         export SSH_AUTH_SOCK={socket}\n\
         status={status}\n\
         log={log}\n\
         if {command} >\"$log\" 2>&1; then\n\
         \x20 printf 'ok' > \"$status\"\n\
         \x20 echo 'Ключ загружен в агент. Можно вернуться в приложение. / Key loaded into the SSH agent. You can return to the app.'\n\
         else\n\
         \x20 printf 'failed' > \"$status\"\n\
         \x20 echo 'Не удалось загрузить ключ в агент. / Could not load the key into the SSH agent.'\n\
         \x20 exit 1\n\
         fi\n\
         exit 0\n",
        socket = sh_quote(socket.as_str()),
        status = sh_quote(status_file.display().to_string().as_str()),
        log = sh_quote(log_file.display().to_string().as_str()),
        command = command,
    );
    fs::write(&script_path, script).map_err(|e| CoreError::io(e.to_string()))?;
    guard::set_mode(&script_path, 0o700)?;

    crate::terminal::open_script(&script_path)?;

    let _ = stage.keep();
    let task = AgentTerminalTask {
        fingerprint,
        ttl,
        created: ssh_access_core::keygen::now_ms(),
        id: crate::plans::id(),
        status_file,
        log_file,
    };
    state
        .tasks
        .lock()
        .map_err(|_| CoreError::io("не удалось заблокировать состояние задач"))?
        .insert(task.id.clone(), task.clone());
    Ok(task)
}

/// Проверяет результат загрузки в терминале.
///
/// Путь к файлу статуса известен только Rust: из интерфейса приходит
/// идентификатор задачи.
#[tauri::command]
pub async fn agent_terminal_status(
    id: String,
    state: tauri::State<'_, AgentTasks>,
) -> Result<String> {
    let mut tasks = state
        .tasks
        .lock()
        .map_err(|_| CoreError::io("не удалось заблокировать состояние задач"))?;
    let task = tasks
        .get(&id)
        .ok_or_else(|| CoreError::invalid("задача загрузки не найдена"))?;
    let status = fs::read_to_string(&task.status_file).unwrap_or_default();
    if status.is_empty() && ssh_access_core::keygen::now_ms().saturating_sub(task.created) < 600_000
    {
        return Ok(status);
    }
    let task = tasks.remove(&id).ok_or_else(crate::plans::stale)?;
    drop(tasks);
    let loaded = fs::metadata(&task.status_file)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(task.created);
    if let Some(dir) = task.status_file.parent() {
        ssh_access_core::keygen::cleanup_staging(
            dir,
            &[
                task.status_file.clone(),
                task.log_file,
                dir.join("add.command"),
            ],
        );
    }
    if status.trim() != "ok" {
        return Ok("failed".into());
    }
    confirm_add(task.fingerprint, task.ttl, loaded)?;
    Ok("ok".into())
}

fn agent_record_lifetime(fingerprint: String, expires: Option<u64>) -> Result<()> {
    let paths = app_paths();
    let mut lifetimes = agent::load_lifetimes(&paths.data_dir);
    lifetimes.retain(|item| item.fingerprint != fingerprint);
    if let Some(expires_at_ms) = expires {
        lifetimes.push(KnownLifetime {
            fingerprint,
            expires_at_ms,
        });
    }
    agent::save_lifetimes(&paths.data_dir, &lifetimes)
}

/// Комментарий агента не является ни путём, ни идентификатором.
#[tauri::command]
pub async fn agent_remove_key(fingerprint: String) -> Result<AgentState> {
    let socket = require_socket()?;
    let binary = sshkeygen::locate_ssh_add()?;
    let list = agent_command(&binary, &socket)
        .arg("-L")
        .output()
        .map_err(|e| CoreError::io(e.to_string()))?;
    let public = String::from_utf8_lossy(&list.stdout)
        .lines()
        .filter_map(|line| keys::parse_public_key_line(line).ok())
        .find(|key| key.fingerprint_sha256() == fingerprint)
        .ok_or_else(crate::plans::stale)?;
    let dir = tempfile::tempdir().map_err(|e| CoreError::io(e.to_string()))?;
    let path = dir.path().join("remove.pub");
    guard::write_private_file(&path, &public.to_authorized_line())?;
    let result = agent_command(&binary, &socket)
        .arg("-d")
        .arg(path)
        .output()
        .map_err(|e| CoreError::io(e.to_string()))?;
    let after = agent_state_now();
    if !result.status.success()
        || after.find(&fingerprint).is_some()
        || !matches!(
            after.availability,
            agent::AgentAvailability::Empty | agent::AgentAvailability::Available
        )
    {
        return Err(CoreError::new(
            ErrorCode::ResultUnknown,
            "выгрузка не подтверждена",
        ));
    }
    agent_record_lifetime(fingerprint, None)?;
    Ok(after)
}

/// Проверяет путь к ключу: файл существует, находится в одобренной папке и не
/// может быть разобран как опция командной строки.
fn validated_identity_path(identity_path: &str) -> Result<PathBuf> {
    let path = Path::new(identity_path);
    let existing = guard::ensure_existing_key_file(path)?;
    let approved = approved_directories();
    guard::ensure_within_approved(&existing, &approved)?;
    Ok(existing)
}

fn pending_identity(identity: &Path, ttl: Option<u64>) -> Result<(String, u64)> {
    let ttl = ttl.unwrap_or(agent::DEFAULT_TTL_SECONDS);
    if !(1..=86400).contains(&ttl) {
        return Err(CoreError::invalid("срок от 1 до 86400 секунд"));
    }
    let line = crate::keygen::check_pair(identity)?;
    let fp = keys::parse_public_key_line(&line)?.fingerprint_sha256();
    Ok((fp, ttl))
}
fn confirm_add(fingerprint: String, ttl: u64, loaded: u64) -> Result<AgentState> {
    let state = agent_state_now();
    if state.find(&fingerprint).is_none() {
        return Err(CoreError::new(
            ErrorCode::ResultUnknown,
            "агент не подтвердил загрузку выбранного ключа",
        ));
    }
    agent_record_lifetime(fingerprint, Some(loaded + ttl * 1000))?;
    Ok(agent_state_now())
}

/// Определяет, защищена ли приватная часть парольной фразой.
fn is_encrypted(identity_path: &Path) -> bool {
    // Достаточно заголовка ключа: содержимое целиком не читается.
    keys::read_private_header(identity_path)
        .map(|header| keys::is_encrypted_private_key(&header))
        .unwrap_or(false)
}

/// Требует доступный сокет агента.
fn require_socket() -> Result<String> {
    std::env::var("SSH_AUTH_SOCK")
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::AgentUnavailable,
                "агент ключей недоступен: переменная SSH_AUTH_SOCK не задана",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires an isolated empty ssh-agent socket"]
    async fn isolated_agent() {
        let _guard = crate::test_support::ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let ssh = dir.path().join(".ssh");
        fs::create_dir(&ssh).unwrap();
        let _env =
            crate::test_support::IsolatedEnv::new(_guard, dir.path(), dir.path().join("data"));
        std::env::set_var("SSH_AUTH_SOCK", std::env::var("FIXTURE_SOCKET").unwrap());
        assert_eq!(
            agent_state_now().availability,
            agent::AgentAvailability::Empty
        );
        let path = ssh.join("device.test");
        assert!(Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-C", "not-a-path", "-N", "", "-f"])
            .arg(&path)
            .status()
            .unwrap()
            .success());
        let state = agent_add_key(path.display().to_string(), Some(300))
            .await
            .unwrap();
        let loaded = &state.identities[0];
        assert!(loaded.known_ttl_seconds.is_some_and(|v| v > 0 && v <= 300));
        assert_eq!(
            agent_remove_key(loaded.fingerprint.clone())
                .await
                .unwrap()
                .availability,
            agent::AgentAvailability::Empty
        );
    }
}
