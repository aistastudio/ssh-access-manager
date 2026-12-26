//! Выполнение штатного `ssh-keygen` и подготовка доверенного терминала.
//!
//! ТЗ, K01: генерация штатным `ssh-keygen` с защищённым вводом. Парольная
//! фраза не передаётся аргументом, переменной окружения, JS-событием или
//! строкой журнала: её вводит сам пользователь в системном терминале, где
//! `ssh-keygen` запрашивает её сам.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{CoreError, ErrorCode, Result};
use crate::keygen::{KeyAlgorithm, KeygenPlan};

#[cfg(windows)]
pub fn windows_openssh(name: &str) -> Result<PathBuf> {
    if !matches!(
        name,
        "ssh.exe" | "ssh-keyscan.exe" | "ssh-keygen.exe" | "ssh-add.exe"
    ) {
        return Err(CoreError::invalid("неизвестная программа OpenSSH"));
    }
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|p| p.join("System32/OpenSSH").join(name))
        .filter(|p| p.is_file())
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::Unsupported,
                format!("Установите клиент OpenSSH для Windows. Не найден {name}."),
            )
        })
}

/// Доверенные пути к `ssh-keygen`. Другие пути не используются.
pub const TRUSTED_KEYGEN_PATHS: &[&str] = &[
    "/usr/bin/ssh-keygen",
    "/bin/ssh-keygen",
    "/opt/homebrew/bin/ssh-keygen",
    "/usr/local/bin/ssh-keygen",
];

/// Доверенные пути к `ssh-add`.
pub const TRUSTED_SSH_ADD_PATHS: &[&str] = &[
    "/usr/bin/ssh-add",
    "/bin/ssh-add",
    "/opt/homebrew/bin/ssh-add",
    "/usr/local/bin/ssh-add",
];

/// Доверенные пути к `ssh-keyscan`.
pub const TRUSTED_KEYSCAN_PATHS: &[&str] = &[
    "/usr/bin/ssh-keyscan",
    "/bin/ssh-keyscan",
    "/opt/homebrew/bin/ssh-keyscan",
    "/usr/local/bin/ssh-keyscan",
];

/// Находит доверенный `ssh-add`.
#[cfg(windows)]
pub fn locate_ssh_add() -> Result<PathBuf> {
    windows_openssh("ssh-add.exe")
}
#[cfg(not(windows))]
pub fn locate_ssh_add() -> Result<PathBuf> {
    for candidate in TRUSTED_SSH_ADD_PATHS {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Ok(path);
        }
    }
    Err(CoreError::new(
        ErrorCode::Unsupported,
        "системный ssh-add не найден в доверенных путях",
    ))
}

/// Находит доверенный `ssh-keyscan`.
#[cfg(windows)]
pub fn locate_keyscan() -> Result<PathBuf> {
    windows_openssh("ssh-keyscan.exe")
}
#[cfg(not(windows))]
pub fn locate_keyscan() -> Result<PathBuf> {
    for candidate in TRUSTED_KEYSCAN_PATHS {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Ok(path);
        }
    }
    Err(CoreError::new(
        ErrorCode::Unsupported,
        "системный ssh-keyscan не найден в доверенных путях",
    ))
}

/// Находит доверенный `ssh-keygen`.
#[cfg(windows)]
pub fn locate_keygen() -> Result<PathBuf> {
    windows_openssh("ssh-keygen.exe")
}
#[cfg(not(windows))]
pub fn locate_keygen() -> Result<PathBuf> {
    for candidate in TRUSTED_KEYGEN_PATHS {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Ok(path);
        }
    }
    Err(CoreError::new(
        ErrorCode::Unsupported,
        "системный ssh-keygen не найден в доверенных путях",
    ))
}

/// Результат запуска `ssh-keygen`.
#[derive(Debug, Clone)]
pub struct KeygenOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Direct, noninteractive OpenSSH child. Never attach a console to GUI tasks.
pub fn background_command(binary: &Path) -> Command {
    let mut command = Command::new(binary);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    command.stdin(Stdio::null());
    command
}

/// Запускает `ssh-keygen` с готовым набором аргументов.
pub fn run_keygen(binary: &Path, args: &[String]) -> Result<KeygenOutput> {
    let output = background_command(binary)
        .args(args)
        .output()
        .map_err(|err| CoreError::io(format!("не удалось запустить ssh-keygen: {err}")))?;

    Ok(KeygenOutput {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    })
}

/// Аргументы генерации ключа без парольной фразы.
///
/// Пустая парольная фраза — не секрет, поэтому передаётся штатным `-N ""`.
pub fn args_without_passphrase(plan: &KeygenPlan) -> Vec<String> {
    let mut args = crate::keygen::keygen_args(plan.algorithm, &plan.comment, &plan.private_path);
    args.push("-N".to_string());
    args.push(String::new());
    args
}

/// Генерирует пару ключей без парольной фразы.
pub fn generate_without_passphrase(binary: &Path, plan: &KeygenPlan) -> Result<KeygenOutput> {
    let args = args_without_passphrase(plan);
    let output = run_keygen(binary, &args)?;
    if output.code != Some(0) {
        return Err(CoreError::new(
            ErrorCode::ResultUnknown,
            format!(
                "ssh-keygen завершился с кодом {:?}: {}",
                output.code,
                output.stderr.trim()
            ),
        ));
    }
    Ok(output)
}

/// Получает открытую часть приватного ключа (`ssh-keygen -y`).
///
/// Работает только для ключа без парольной фразы: в остальных случаях команда
/// потребует интерактивного ввода и завершится ошибкой.
pub fn derive_public_key(binary: &Path, private_path: &Path) -> Result<String> {
    let output = run_keygen(
        binary,
        &[
            "-y".to_string(),
            "-f".to_string(),
            private_path.display().to_string(),
        ],
    )?;
    if output.code != Some(0) {
        return Err(CoreError::new(
            ErrorCode::AuthRejected,
            format!(
                "не удалось получить открытую часть из приватного ключа: {}",
                output.stderr.trim()
            ),
        ));
    }
    Ok(output.stdout.trim().to_string())
}

/// Получает полный SHA-256-отпечаток через `ssh-keygen -lf`.
pub fn fingerprint_via_keygen(binary: &Path, public_path: &Path) -> Result<String> {
    let output = run_keygen(
        binary,
        &[
            "-lf".to_string(),
            public_path.display().to_string(),
            "-E".to_string(),
            "sha256".to_string(),
        ],
    )?;
    if output.code != Some(0) {
        return Err(CoreError::new(
            ErrorCode::ResultUnknown,
            format!("не удалось получить отпечаток: {}", output.stderr.trim()),
        ));
    }
    Ok(parse_fingerprint(&output.stdout))
}

/// Извлекает отпечаток из вывода `ssh-keygen -lf`.
pub fn parse_fingerprint(stdout: &str) -> String {
    stdout
        .split_whitespace()
        .find(|token| token.starts_with("SHA256:"))
        .unwrap_or_default()
        .to_string()
}

/// Кавычки для безопасной подстановки в сценарий оболочки.
pub fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Готовит сценарий для системного терминала.
///
/// `ssh-keygen` сам запрашивает парольную фразу в терминале: значение не
/// попадает ни в аргументы, ни в окружение, ни в журнал приложения.
pub fn terminal_script(
    binary: &Path,
    algorithm: KeyAlgorithm,
    comment: &str,
    staging_private: &Path,
    status_path: &Path,
    log_path: &Path,
) -> String {
    let mut args = vec![sh_quote(binary.display().to_string().as_str())];
    for arg in crate::keygen::keygen_args(algorithm, comment, staging_private) {
        args.push(sh_quote(&arg));
    }
    let derived = staging_private.with_file_name("derived.pub");
    let command = format!(
        "{} && {} -y -f {} > {}",
        args.join(" "),
        sh_quote(&binary.to_string_lossy()),
        sh_quote(&staging_private.to_string_lossy()),
        sh_quote(&derived.to_string_lossy())
    );

    format!(
        "#!/bin/bash\n\
         # Создано приложением SSH Access Manager. Парольная фраза вводится здесь.\n\
         set -u\n\
         umask 077\n\
         status={status}\n\
         log={log}\n\
         if ( {command} ) >\"$log\" 2>&1; then\n\
         \x20 printf 'ok' > \"$status\"\n\
         \x20 echo 'Ключ создан. Окно можно закрыть. / Key created. You can close this window.'\n\
         else\n\
         \x20 printf 'failed' > \"$status\"\n\
         \x20 echo 'Не удалось создать ключ. Подробности в файле журнала. / Could not create the key. See the log file for details.'\n\
         \x20 fi\n\
         exit 0\n",
        status = sh_quote(status_path.display().to_string().as_str()),
        log = sh_quote(log_path.display().to_string().as_str()),
        command = command,
    )
}

/// Аргументы `ssh-keygen` для алгоритма без фразы — только для показа пользователю.
pub fn preview_args(plan: &KeygenPlan) -> Vec<String> {
    plan.args.clone()
}

/// Имя файла ключа по умолчанию: `id_ed25519_<роль>_<хост>_<устройство>`.
pub fn default_file_name(algorithm: KeyAlgorithm, role: &str, host: &str, device: &str) -> String {
    let clean = |value: &str| -> String {
        value
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    format!(
        "{}_{}_{}_{}",
        algorithm.default_prefix(),
        clean(role),
        clean(host),
        clean(device)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::{FilesystemKind, KeygenRequest, PassphraseMode};

    #[test]
    fn путь_исполняемого_файла_берётся_из_доверенного_списка() {
        let result = locate_keygen();
        if let Ok(path) = result {
            assert!(TRUSTED_KEYGEN_PATHS.contains(&path.to_str().unwrap_or("")));
        }
    }

    #[test]
    fn извлекает_отпечаток_из_вывода_keygen() {
        let stdout =
            "256 SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk /tmp/key.pub (ED25519)\n";
        assert_eq!(
            parse_fingerprint(stdout),
            "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk"
        );
    }

    #[test]
    fn сценарий_не_содержит_парольную_фразу() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let request = KeygenRequest {
            algorithm: KeyAlgorithm::Ed25519,
            comment: "alex@laptop".into(),
            target_base: dir.path().join("key"),
            passphrase_mode: PassphraseMode::Prompt,
            acknowledged_no_passphrase_risk: false,
        };
        let plan = crate::keygen::plan(&request, FilesystemKind::Local).expect("план");
        let script = terminal_script(
            Path::new("/usr/bin/ssh-keygen"),
            plan.algorithm,
            &plan.comment,
            &dir.path().join("staging/key"),
            &dir.path().join("status"),
            &dir.path().join("log"),
        );
        assert!(!script.contains("passphrase"));
        assert!(!script.contains("-N "));
        assert!(script.contains("ssh-keygen"));
    }

    #[test]
    fn имя_файла_очищается_от_небезопасных_символов() {
        assert_eq!(
            default_file_name(KeyAlgorithm::Ed25519, "админ", "home pc", "ноутбук"),
            "id_ed25519_админ_home_pc_ноутбук"
        );
    }
}
