//! Запуск защищённого диалога в системном терминале.
//!
//! Парольная фраза вводится пользователем в терминале, поэтому приложение
//! не закрывает окна по положению в списке Terminal.

pub use crate::terminals::open_script;
#[cfg(target_os = "macos")]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Command;

use ssh_access_core::error::{CoreError, ErrorCode, Result};
use ssh_access_core::sshkeygen::sh_quote;

/// Новая вкладка с отдельным процессом. Отправка текста в активную
/// сессию могла бы затронуть чужое подключение. Путь не встраивается в AppleScript.
#[cfg(target_os = "macos")]
pub fn open_iterm_script(path: &Path) -> Result<()> {
    use std::{fs, time::Duration};
    // iTerm2 иногда не отвечает на AppleEvent, хотя вкладка уже создана.
    // Проверяем старт через файл в приватной временной папке. Не повторяем запуск.
    const SCRIPT: &str = r#"on run argv
    set launchCommand to item 1 of argv
    with timeout of 8 seconds
        tell application id "com.googlecode.iterm2"
            if (count of windows) is 0 then
                ignoring application responses
                    create window with default profile command launchCommand
                end ignoring
            else
                tell current window
                    if miniaturized then set miniaturized to false
                    ignoring application responses
                        create tab with default profile command launchCommand
                    end ignoring
                end tell
            end if
            ignoring application responses
                activate
            end ignoring
        end tell
    end timeout
    return
end run"#;
    let path = path
        .to_str()
        .filter(|s| !s.chars().any(char::is_control))
        .ok_or_else(|| CoreError::invalid("Недопустимый путь к сценарию терминала"))?;
    let io = |e: std::io::Error| CoreError::io(e.to_string());
    let dir = tempfile::tempdir().map_err(io)?;
    ssh_access_core::guard::set_mode(dir.path(), 0o700)?;
    let launcher = dir.path().join("start.command");
    let started = dir.path().join("started");
    fs::write(
        &launcher,
        format!(
            "umask 077\n: > {} || exit 1\nexec /bin/bash {}\n",
            sh_quote(&started.to_string_lossy()),
            sh_quote(path)
        ),
    )
    .map_err(io)?;
    let command = format!("/bin/bash {}", apple_quote(&launcher.to_string_lossy()));
    let out = Command::new("/usr/bin/osascript")
        .args(["-e", SCRIPT, &command])
        .output()
        .map_err(io)?;
    if !out.status.success() {
        #[cfg(test)]
        eprintln!("{}", String::from_utf8_lossy(&out.stderr));
        return Err(CoreError::io("iTerm2 не ответил. Проверьте открытые диалоги и разрешение в настройках macOS → Конфиденциальность и безопасность → Автоматизация."));
    }
    for _ in 0..160 {
        if started.is_file() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(CoreError::new(
        ErrorCode::ResultUnknown,
        "iTerm2 не подтвердил запуск. Проверьте вкладки перед повтором.",
    ))
}

/// Открывает сценарий в одном окне системного терминала.
///
/// Сначала используется AppleScript: он открывает ровно одно окно для операции. Если Terminal недоступен для
/// автоматизации, используется обычный запуск документа.
#[cfg(target_os = "macos")]
pub fn open_system_script(script_path: &Path) -> Result<()> {
    let command = format!(
        "/bin/bash {}",
        sh_quote(script_path.display().to_string().as_str())
    );
    let apple_script = format!(
        "tell application \"Terminal\"\n\
         \x20 activate\n\
         \x20 do script {}\n\
         end tell",
        apple_quote(&command)
    );

    let output = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(&apple_script)
        .output();

    match output {
        Ok(result) if result.status.success() => Ok(()),
        _ => open_document(script_path),
    }
}

/// Открывает документ обычным способом — запасной путь.
#[cfg(target_os = "macos")]
fn open_document(script_path: &Path) -> Result<()> {
    let output = Command::new("/usr/bin/open")
        .arg("-a")
        .arg("Terminal")
        .arg(script_path)
        .output()
        .map_err(|err| CoreError::io(format!("не удалось открыть терминал: {err}")))?;

    if !output.status.success() {
        return Err(CoreError::new(
            ErrorCode::Unsupported,
            format!(
                "системный терминал не открылся: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    Ok(())
}

/// Экранирует строку для AppleScript.
#[cfg(any(test, target_os = "macos"))]
fn apple_quote(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

pub(crate) fn terminal_output(cmd: &str, input: &[u8]) -> Result<Vec<u8>> {
    use std::{
        fs,
        time::{Duration, Instant},
    };
    let io = |e: std::io::Error| CoreError::io(e.to_string());
    let unknown = || {
        CoreError::new(
            ErrorCode::ResultUnknown,
            "Терминал не подтвердил операцию. Проверьте результат перед повтором.",
        )
    };
    let dir = tempfile::tempdir().map_err(io)?;
    let path = dir.path();
    ssh_access_core::guard::set_mode(path, 0o700)?;
    let script = path.join("operation.command");
    fs::write(path.join("request"), input).map_err(io)?;
    let body = format!(
        r#"#!/bin/bash
umask 077
cd {} || exit 1
ulimit -f 64
{} <request >response
rc=$?
printf '%s\n' "$rc" >pending
/bin/mv pending status
echo 'Операция завершена. Вернитесь в приложение. / Operation finished. Return to the app.'
"#,
        sh_quote(&path.to_string_lossy()),
        cmd
    );
    fs::write(&script, body).map_err(io)?;
    ssh_access_core::guard::set_mode(&script, 0o700)?;
    open_script(&script)?;
    let start = Instant::now();
    loop {
        if let Ok(status) = fs::read_to_string(path.join("status")) {
            if status.trim() != "0" {
                return Err(unknown());
            }
            let response = fs::read(path.join("response")).map_err(io)?;
            return if response.len() <= 32768 {
                Ok(response)
            } else {
                Err(unknown())
            };
        }
        if start.elapsed() > Duration::from_secs(300) {
            return Err(unknown());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn экранирование_apple_script_сохраняет_кавычки() {
        assert_eq!(apple_quote("bash '/tmp/a b.sh'"), "\"bash '/tmp/a b.sh'\"");
        assert_eq!(apple_quote("say \"hi\""), "\"say \\\"hi\\\"\"");
    }
}
