//! Обнаружение без запуска программ. WebView выбирает только идентификатор
//! из каталога текущей платформы, пути и аргументы определяет Rust.
use crate::commands::app_paths;
use serde::Serialize;
use ssh_access_core::{settings, CoreError, ErrorCode, Result};

#[derive(Serialize, Debug)]
pub struct Terminal {
    id: &'static str,
    name: &'static str,
    selectable: bool,
    #[serde(skip)]
    launch: Launch,
}

#[derive(Debug)]
enum Launch {
    System,
    #[cfg(target_os = "macos")]
    Iterm2,
    #[cfg(target_os = "macos")]
    Mac(&'static str, &'static [&'static str]),
    #[cfg(any(windows, test))]
    Windows(std::path::PathBuf, &'static [&'static str]),
    DetectOnly,
}

impl Terminal {
    fn new(id: &'static str, name: &'static str, launch: Launch) -> Self {
        Self {
            id,
            name,
            selectable: !matches!(launch, Launch::DetectOnly),
            launch,
        }
    }
}

#[derive(Serialize)]
pub struct Catalog {
    selected: String,
    appearance: Option<settings::TerminalAppearance>,
    platform: &'static str,
    apps: Vec<Terminal>,
}

#[cfg(target_os = "macos")]
fn installed() -> Vec<Terminal> {
    use objc2_app_kit::NSWorkspace;
    use objc2_foundation::NSString;
    let workspace = NSWorkspace::sharedWorkspace();
    mac_apps(|id| {
        workspace
            .URLForApplicationWithBundleIdentifier(&NSString::from_str(id))
            .is_some()
    })
}

#[cfg(target_os = "macos")]
fn mac_apps(found: impl Fn(&str) -> bool) -> Vec<Terminal> {
    let mut apps = Vec::new();
    if found("com.apple.Terminal") {
        apps.push(Terminal::new("system", "Terminal", Launch::System));
    }
    if found("com.googlecode.iterm2") {
        apps.push(Terminal::new("iterm2", "iTerm2", Launch::Iterm2));
    }
    for (id, name, bundle, args) in [
        (
            "ghostty",
            "Ghostty",
            "com.mitchellh.ghostty",
            Some(&["-e"][..]),
        ),
        (
            "wezterm",
            "WezTerm",
            "com.github.wez.wezterm",
            Some(&["start", "--"][..]),
        ),
        ("alacritty", "Alacritty", "org.alacritty", Some(&["-e"][..])),
        ("kitty", "kitty", "net.kovidgoyal.kitty", Some(&["--"][..])),
        ("warp", "Warp", "dev.warp.Warp-Stable", None),
        ("hyper", "Hyper", "co.zeit.hyper", None),
        ("tabby", "Tabby", "org.tabby", None),
    ] {
        if found(bundle) {
            apps.push(Terminal::new(
                id,
                name,
                args.map_or(Launch::DetectOnly, |a| Launch::Mac(bundle, a)),
            ));
        }
    }
    apps
}

#[cfg(windows)]
fn installed() -> Vec<Terminal> {
    windows_apps(
        |key| std::env::var_os(key).map(Into::into),
        |p| {
            // App Execution Aliases are reparse points, not regular executable files.
            p.is_file()
                || (p
                    .parent()
                    .and_then(|dir| dir.file_name())
                    .is_some_and(|s| s == "WindowsApps")
                    && std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_dir()))
        },
    )
}

#[cfg(any(windows, test))]
fn windows_apps(
    env: impl Fn(&str) -> Option<std::path::PathBuf>,
    exists: impl Fn(&std::path::Path) -> bool,
) -> Vec<Terminal> {
    let mut apps = vec![Terminal::new("system", "Системная консоль", Launch::System)];
    // Не ищем исполняемые файлы в текущем каталоге или произвольном PATH.
    let mut add = |id, name, paths: &[(&str, &str)], args: Option<&'static [&'static str]>| {
        let path = paths
            .iter()
            .filter_map(|(root, tail)| env(root).filter(|p| p.is_absolute()).map(|p| p.join(tail)))
            .find(|p| exists(p));
        if let Some(path) = path {
            apps.push(Terminal::new(
                id,
                name,
                args.map_or(Launch::DetectOnly, |a| Launch::Windows(path, a)),
            ));
        }
    };
    let local = "LOCALAPPDATA";
    let pf = "ProgramFiles";
    let win = "SystemRoot";
    add(
        "wt",
        "Windows Terminal",
        &[
            (local, "Microsoft/WindowsApps/wt.exe"),
            (pf, "Windows Terminal/WindowsTerminal.exe"),
        ],
        Some(&["new-tab"]),
    );
    add(
        "wezterm",
        "WezTerm",
        &[
            (pf, "WezTerm/wezterm-gui.exe"),
            (local, "Programs/WezTerm/wezterm-gui.exe"),
        ],
        Some(&["start", "--"]),
    );
    add(
        "alacritty",
        "Alacritty",
        &[
            (pf, "Alacritty/alacritty.exe"),
            (local, "Programs/Alacritty/alacritty.exe"),
        ],
        Some(&["-e"]),
    );
    add(
        "conemu",
        "ConEmu",
        &[
            (pf, "ConEmu/ConEmu64.exe"),
            ("ProgramFiles(x86)", "ConEmu/ConEmu.exe"),
        ],
        Some(&["-run"]),
    );
    add(
        "pwsh",
        "PowerShell 7",
        &[
            (pf, "PowerShell/7/pwsh.exe"),
            (local, "Microsoft/WindowsApps/pwsh.exe"),
        ],
        None,
    );
    add(
        "powershell",
        "Windows PowerShell",
        &[(win, "System32/WindowsPowerShell/v1.0/powershell.exe")],
        None,
    );
    add(
        "cmd",
        "Командная строка",
        &[(win, "System32/cmd.exe")],
        None,
    );
    add(
        "git-bash",
        "Git Bash",
        &[
            (pf, "Git/git-bash.exe"),
            (local, "Programs/Git/git-bash.exe"),
        ],
        None,
    );
    add(
        "tabby",
        "Tabby",
        &[(local, "Programs/Tabby/Tabby.exe"), (pf, "Tabby/Tabby.exe")],
        None,
    );
    add(
        "hyper",
        "Hyper",
        &[
            (local, "Programs/Hyper/Hyper.exe"),
            (local, "hyper/Hyper.exe"),
        ],
        None,
    );
    add(
        "warp",
        "Warp",
        &[(local, "Programs/Warp/warp.exe"), (pf, "Warp/warp.exe")],
        None,
    );
    apps
}

#[cfg(not(any(windows, target_os = "macos")))]
fn installed() -> Vec<Terminal> {
    Vec::new()
}

fn unavailable() -> CoreError {
    CoreError::new(
        ErrorCode::Unsupported,
        "Терминал недоступен. Выберите другое приложение в настройках внешнего терминала.",
    )
}

fn resolve(apps: &[Terminal], id: &str) -> Result<usize> {
    apps.iter()
        .position(|a| a.id == id && a.selectable)
        .ok_or_else(unavailable)
}

fn selected() -> Result<String> {
    Ok(settings::try_load(&app_paths().data_dir)?
        .terminal
        .unwrap_or_else(|| "system".into()))
}

#[tauri::command]
pub fn terminal_catalog() -> Result<Catalog> {
    let saved = settings::try_load(&app_paths().data_dir)?;
    Ok(Catalog {
        selected: saved.terminal.unwrap_or_else(|| "system".into()),
        appearance: saved.terminal_appearance,
        platform: std::env::consts::OS,
        apps: installed(),
    })
}

#[tauri::command]
pub fn save_terminal_settings(
    id: Option<String>,
    appearance: Option<settings::TerminalAppearance>,
) -> Result<()> {
    if let Some(app) = &id {
        resolve(&installed(), app)?;
    }
    if appearance.as_ref().is_some_and(|style| !style.valid()) {
        return Err(CoreError::invalid(
            "Проверьте параметры оформления терминала.",
        ));
    }
    settings::update(&app_paths().data_dir, |s| {
        if id.is_some() {
            s.terminal = id;
        }
        if appearance.is_some() {
            s.terminal_appearance = appearance;
        }
    })
}

fn current() -> Result<Terminal> {
    let mut apps = installed();
    let index = resolve(&apps, &selected()?)?;
    Ok(apps.swap_remove(index))
}

#[cfg(target_os = "macos")]
pub fn open_script(script: &std::path::Path) -> Result<()> {
    let terminal = current()?;
    match terminal.launch {
        Launch::System => crate::terminal::open_system_script(script),
        Launch::Iterm2 => crate::terminal::open_iterm_script(script),
        Launch::Mac(bundle, prefix) => {
            let mut cmd = std::process::Command::new("/usr/bin/open");
            cmd.args(["-b", bundle]);
            cmd.args(["-n", "--args"]).args(prefix).arg("/bin/bash");
            let output = cmd
                .arg(script)
                .output()
                .map_err(|e| CoreError::io(e.to_string()))?;
            if !output.status.success() {
                return Err(CoreError::io(format!(
                    "Не удалось открыть {}. Проверьте выбор терминала.",
                    terminal.name
                )));
            }
            Ok(())
        }
        _ => Err(unavailable()),
    }
}

#[cfg(not(target_os = "macos"))]
pub fn open_script(_script: &std::path::Path) -> Result<()> {
    Err(CoreError::new(
        ErrorCode::Unsupported,
        "Эта операция с ключами пока доступна только в macOS.",
    ))
}

#[cfg(windows)]
pub fn open_ssh(args: &[String]) -> Result<Option<std::process::Child>> {
    use std::{os::windows::process::CommandExt, process::Command};
    let ssh = ssh_access_core::sshkeygen::windows_openssh("ssh.exe")?;
    let terminal = current()?;
    let direct = matches!(terminal.launch, Launch::System);
    let mut cmd = match terminal.launch {
        Launch::System => {
            let mut cmd = Command::new(&ssh);
            cmd.creation_flags(0x10); // CREATE_NEW_CONSOLE
            cmd
        }
        Launch::Windows(exe, prefix) => {
            let mut cmd = Command::new(exe);
            cmd.args(prefix).arg(ssh);
            cmd
        }
        _ => return Err(unavailable()),
    };
    let child = cmd
        .args(args)
        .spawn()
        .map_err(|e| CoreError::io(format!("Не удалось открыть {}: {e}", terminal.name)))?;
    Ok(direct.then_some(child))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_discovery_checks_known_paths_and_keeps_one_entry_per_app() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let files = [
            "LOCALAPPDATA/Microsoft/WindowsApps/wt.exe",
            "ProgramFiles/WezTerm/wezterm-gui.exe",
            "LOCALAPPDATA/Programs/WezTerm/wezterm-gui.exe",
            "ProgramFiles/Git/git-bash.exe",
            "SystemRoot/System32/cmd.exe",
            "ProgramFiles/PowerShell/7/pwsh.exe",
            "ProgramFiles/Alacritty/alacritty.exe",
            "SystemRoot/System32/WindowsPowerShell/v1.0/powershell.exe",
        ];
        let apps = windows_apps(
            |name| Some(root.join(name)),
            |p| files.iter().any(|f| root.join(f) == p),
        );
        assert_eq!(apps.len(), 8);
        let Launch::Windows(exe, prefix) = &apps[resolve(&apps, "wt").unwrap()].launch else {
            panic!()
        };
        assert_eq!(*exe, root.join(files[0]));
        assert_eq!(*prefix, &["new-tab"]);
        assert!(resolve(&apps, "git-bash").is_err());
        assert!(resolve(&apps, "wt.exe & echo").is_err());
        assert!(resolve(&apps, "iterm2").is_err());
        assert!(!serde_json::to_string(&apps).unwrap().contains(".exe"));
        let missing = windows_apps(|_| Some("relative".into()), |_| true);
        assert!(resolve(&missing, "wt").is_err());
        assert!(resolve(&missing, "system").is_ok());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_detection_distinguishes_removed_and_unsupported_apps() {
        let apps = mac_apps(|id| {
            matches!(
                id,
                "com.apple.Terminal" | "com.googlecode.iterm2" | "dev.warp.Warp-Stable"
            )
        });
        assert_eq!(apps.len(), 3);
        assert!(resolve(&apps, "iterm2").is_ok());
        assert!(resolve(&apps, "warp").is_err());
        assert!(resolve(&apps, "/bin/bash").is_err());
        assert!(resolve(&mac_apps(|_| false), "iterm2").is_err());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    #[ignore = "opens two local iTerm2 test tabs without SSH or keys"]
    async fn iterm2_native_launch() {
        let _lock = crate::test_support::ENV_LOCK.lock().await;
        let dir = tempfile::Builder::new()
            .prefix("test terminal ")
            .tempdir()
            .unwrap();
        let _env =
            crate::test_support::IsolatedEnv::new(_lock, dir.path(), dir.path().join("data"));
        let catalog = terminal_catalog().unwrap();
        println!("{}", serde_json::to_string(&catalog).unwrap());
        assert_eq!(catalog.selected, "system");
        save_terminal_settings(Some("iterm2".into()), None).unwrap();
        assert_eq!(terminal_catalog().unwrap().selected, "iterm2");
        assert!(save_terminal_settings(Some("/bin/bash".into()), None).is_err());
        let launch = |name: &str| {
            let script = dir.path().join(name);
            std::fs::write(
                &script,
                r#"#!/bin/bash
if test -t 0 && test -t 1 && test "$TERM_PROGRAM" = iTerm.app; then
  printf '%s' "$ITERM_SESSION_ID" > "$0.result"
fi
for i in {1..100}; do
  test -e "$(dirname "$0")/second.command.result" && break
  /bin/sleep 0.1
done
/bin/sleep 2
echo 'SSH Access Manager — проверка терминала завершена. Вкладку можно закрыть.'
"#,
            )
            .unwrap();
            ssh_access_core::guard::set_mode(&script, 0o700).unwrap();
            open_script(&script).unwrap();
            for _ in 0..60 {
                if let Ok(result) =
                    std::fs::read_to_string(dir.path().join(format!("{name}.result")))
                {
                    if let Some((window, tab)) = result.split_once('t') {
                        return (window.to_owned(), tab.split('p').next().unwrap().to_owned());
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            panic!("no iTerm2 session id");
        };
        let first = launch("first.command");
        let second = launch("second.command");
        assert_eq!(first.0, second.0, "expected the same window");
        assert_ne!(first.1, second.1, "expected different tabs");
    }
}
