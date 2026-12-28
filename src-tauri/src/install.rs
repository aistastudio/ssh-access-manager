//! Установка в свой authorized_keys. План, запись и пробный вход — разные операции.
use crate::{
    connect::{profile_by_alias, ssh_args},
    history::{Attempt, Kind},
    plans::stale,
};
use serde::Serialize;
use ssh_access_core::{keys, profiles::ServerProfile, CoreError, ErrorCode, Result};
use std::path::Path;

pub(crate) mod plan;
#[cfg(target_os = "macos")]
mod prompt;

#[derive(Serialize)]
pub(crate) struct InstallResult {
    installed: bool,
    verified: bool,
    fingerprint: String,
    message: String,
    profile_plan: Option<crate::changes::Preview>,
}

// Terminal даёт OpenSSH настоящий tty. Пароли и фразы обрабатывает OpenSSH.
#[cfg(not(windows))]
fn terminal_exchange(args: &[String], input: &[u8]) -> Result<Vec<u8>> {
    crate::terminal::terminal_output(&crate::connect::command(args), input)
}

type Exchange = fn(&[String], &[u8]) -> Result<Vec<u8>>;

fn verify_login(p: &ServerProfile, private: Option<&Path>, run: Exchange) -> Result<()> {
    Attempt::profile(Kind::Login, p)?.run(|| {
        // Только профиль с явным первым входом по паролю может обойтись без ключа.
        if private.is_none()
            && (!matches!(p.method.as_str(), "password" | "new-key") || p.identity_path.is_some())
        {
            return Err(CoreError::invalid("Выберите ключ для проверки входа"));
        }
        let mut args = ssh_args(p, private)?;
        #[cfg(windows)]
        if private.is_none_or(|path| {
            keys::read_private_header(path).is_some_and(|s| keys::is_encrypted_private_key(&s))
        }) {
            return Err(CoreError::new(
                ErrorCode::Unsupported,
                "Для входа с паролем или парольной фразой откройте внешний терминал.",
            ));
        }
        args.push("exec /usr/bin/id -un".to_string());
        let reply = run(&args, &[])?;
        verify_user(&reply, &p.user)
    })
}
/// Одна проверка именно выбранного файла. До согласования плана не
/// создаём постоянную запись known_hosts и не изменяем профиль.
pub(crate) fn verify_draft_key(
    draft: &ssh_access_core::connect::ConnectDraft,
    pin: &str,
    expected: &str,
) -> Result<crate::keygen::Identity> {
    use ssh_access_core::{connect, guard};
    connect::validate_draft(draft)?;
    let p = ServerProfile::from_draft(draft, String::new(), String::new());
    Attempt::profile(Kind::Draft, &p)?.run(|| {
        ssh_access_core::sshconfig::validate::validate_user(&p.user)?;
        let private = Path::new(p.identity_path.as_deref().ok_or_else(stale)?);
        let identity = crate::keygen::inspect_identity(private)?;
        if identity.fingerprint != expected {
            return Err(CoreError::invalid(
                "Отпечаток ключа изменился. Заново выберите ключ.",
            ));
        }
        let dir = tempfile::tempdir().map_err(|e| CoreError::io(e.to_string()))?;
        guard::set_mode(dir.path(), 0o700)?;
        let path = dir.path().join("known_hosts");
        guard::write_private_file(&path, pin)?;
        let path = path.to_string_lossy();
        #[cfg(windows)]
        let path = path.replace('\\', "/");
        ssh_access_core::sshconfig::validate::validate_identity_path(&path)?;
        let mut args = crate::connect::key_args(&p, Some(private), &path)?;
        args.push("exec /usr/bin/id -un".to_string());
        let encrypted =
            keys::read_private_header(private).is_some_and(|s| keys::is_encrypted_private_key(&s));
        let reply = if encrypted {
            #[cfg(windows)]
            return Err(CoreError::new(ErrorCode::Unsupported,
                "Ключ защищён парольной фразой. Снимите флажок проверки входа и после сохранения откройте внешний терминал."));
            #[cfg(not(windows))]
            terminal_exchange(&args, &[])?
        } else {
            batch_login(&args)?
        };
        verify_user(&reply, &p.user)?;
        Ok(identity)
    })
}

fn batch_login(args: &[String]) -> Result<Vec<u8>> {
    batch_output(args, 256)
}

fn batch_output(args: &[String], limit: u64) -> Result<Vec<u8>> {
    use std::{
        process::Stdio,
        time::{Duration, Instant},
    };
    let io = |e: std::io::Error| CoreError::io(e.to_string());
    #[cfg(windows)]
    let exe = ssh_access_core::sshkeygen::windows_openssh("ssh.exe")?;
    #[cfg(not(windows))]
    let exe = "/usr/bin/ssh";
    let mut child = ssh_access_core::sshkeygen::background_command(Path::new(&exe))
        .args(["-o", "BatchMode=yes", "-o", "LogLevel=ERROR"])
        .args(args)
        .env("LC_ALL", "C")
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SSH_ASKPASS")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(io)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let remaining = || deadline.saturating_duration_since(Instant::now());
    let timed_out = || CoreError::io("Сервер не подтвердил вход за 20 секунд.");
    let result = (|| {
        let stdout =
            read_ssh_pipe(child.stdout.take().expect("piped stdout"), limit).map_err(io)?;
        let stderr = read_ssh_pipe(child.stderr.take().expect("piped stderr"), 8192).map_err(io)?;
        let status = loop {
            if let Some(status) = child.try_wait().map_err(io)? {
                break status;
            }
            if remaining().is_zero() {
                return Err(timed_out());
            }
            std::thread::sleep(remaining().min(Duration::from_millis(50)));
        };
        if status.success() {
            stdout
                .recv_timeout(remaining())
                .map_err(|_| timed_out())?
                .map_err(io)
        } else {
            let diagnostics = stderr
                .recv_timeout(remaining())
                .map_err(|_| timed_out())?
                .map_err(io)?;
            Err(batch_login_error(&diagnostics))
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn read_ssh_pipe(
    pipe: impl std::io::Read + Send + 'static,
    limit: u64,
) -> std::io::Result<std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>> {
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new().spawn(move || {
        use std::io::Read;
        let mut bytes = Vec::new();
        let result = pipe.take(limit).read_to_end(&mut bytes).map(|_| bytes);
        let _ = sender.send(result);
    })?;
    Ok(receiver)
}

fn batch_login_error(diagnostics: &[u8]) -> CoreError {
    let details = String::from_utf8_lossy(diagnostics);
    if details
        .lines()
        .any(|line| line == "Host key verification failed.")
    {
        return CoreError::new(
            ErrorCode::HostKeyChanged,
            "Ключ хоста не подтверждён, изменился или отозван. Сверьте его независимо.",
        );
    }
    if details
        .lines()
        .any(|line| line.contains(": Permission denied (") && line.ends_with(")."))
    {
        return CoreError::new(
            ErrorCode::AuthRejected,
            "Вход этим ключом не подтверждён. Проверьте логин, доступ к серверу и наличие ключа в authorized_keys.",
        );
    }
    CoreError::io("SSH-соединение прервалось до подтверждения входа. Проверьте адрес, порт и настройки сервера.")
}

fn verify_user(reply: &[u8], user: &str) -> Result<()> {
    if reply != format!("{user}\n").as_bytes() {
        return Err(CoreError::new(
            ErrorCode::AuthRejected,
            "Не подтверждён пользователь",
        ));
    }
    Ok(())
}
#[tauri::command]
pub async fn verify_profile_login(alias: String) -> Result<ServerProfile> {
    crate::blocking(move || {
        let mut p = profile_by_alias(&alias)?;
        #[cfg(windows)]
        let run: Exchange = |args, _| batch_login(args);
        #[cfg(not(windows))]
        let run = terminal_exchange;
        verify_login(&p, p.identity_path.as_deref().map(Path::new), run)?;
        crate::changes::record_login(&mut p)?;
        Ok(p)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        changes,
        connect::{confirm_observed_pin, observe},
        plans::Registry,
    };
    use ssh_access_core::connect::{ConnectDraft, LoginMethod, Target};
    use std::process::{Command, Stdio};
    use std::{fs, io::Write};
    #[test]
    fn confirm_only_expected_login() {
        assert!(verify_user(b"alice\n", "alice").is_ok());
        assert!(verify_user(b"bob\n", "alice").is_err());
        assert!(verify_user(b"", "alice").is_err());
    }

    #[test]
    fn batch_login_distinguishes_handshake_and_authentication_failures() {
        assert_eq!(
            batch_login_error(b"tester@127.0.0.1: Permission denied (publickey).\r\n").code,
            ErrorCode::AuthRejected
        );
        assert_eq!(
            batch_login_error(b"Host key verification failed.\r\n").code,
            ErrorCode::HostKeyChanged
        );
        let transport = batch_login_error(
            b"kex_exchange_identification: Connection closed by remote host\nprivate diagnostic",
        );
        assert_eq!(transport.code, ErrorCode::Io);
        assert!(!transport.retryable);
        assert!(!transport.message.contains("private diagnostic"));
    }
    fn exchange(args: &[String], input: &[u8]) -> Result<Vec<u8>> {
        assert_eq!(args[0], "-F");
        let mut child = Command::new("/usr/bin/ssh")
            .args(args)
            .env_remove("SSH_AUTH_SOCK")
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DISPLAY", "fixture")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success());
        Ok(result.stdout)
    }
    // Requires a disposable loopback Debian fixture with account tester.
    #[test]
    #[ignore = "requires explicit disposable SSH fixture"]
    fn t05_loopback() {
        let _lock = crate::test_support::ENV_LOCK.blocking_lock();
        let root = tempfile::tempdir().unwrap();
        let ssh = root.path().join(".ssh");
        fs::create_dir(&ssh).unwrap();
        let _env =
            crate::test_support::IsolatedEnv::new(_lock, root.path(), root.path().join("data"));
        let private = ssh.join("мои ключи");
        let key_type = std::env::var("FIXTURE_KEY_TYPE").unwrap_or_else(|_| "ed25519".into());
        assert!(matches!(key_type.as_str(), "ed25519" | "ecdsa" | "rsa"));
        assert!(Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", &key_type, "-N", "", "-f"])
            .arg(&private)
            .status()
            .unwrap()
            .success());
        let host = "127.0.0.1";
        let port = std::env::var("FIXTURE_PORT").unwrap().parse().unwrap();
        let fp = std::env::var("FIXTURE_PIN").unwrap();
        let observed = observe(host, port).unwrap();
        assert_eq!(observed.fingerprint.as_deref(), Some(fp.as_str()));
        assert!(observed.trusted_fingerprint.is_none());
        assert!(confirm_observed_pin(host, port, "wrong", observed.key_type.as_deref()).is_err());
        let line = confirm_observed_pin(host, port, &fp, observed.key_type.as_deref()).unwrap();
        let registry = Registry::default();
        let draft = ConnectDraft {
            name: "local".into(),
            method: LoginMethod::Password,
            target: Target {
                host: host.into(),
                user: Some("tester".into()),
                port,
            },
        };
        let key_draft = ConnectDraft {
            name: "imported".into(),
            target: draft.target.clone(),
            method: LoginMethod::ExistingKey {
                identity_path: private.display().to_string(),
            },
        };
        let expected = crate::keygen::inspect_identity(&private)
            .unwrap()
            .fingerprint;
        let server_pin = (fp.clone(), line.clone());
        assert!(changes::checked_draft(
            key_draft.clone(),
            server_pin.clone(),
            "SHA256:wrong",
            None,
            &registry
        )
        .is_err());
        assert!(changes::list_profiles().unwrap().is_empty());
        assert!(!ssh.join("known_hosts").exists());
        let preview = changes::prepare(Some(draft), None, Some((fp, line)), &registry).unwrap();
        let p = changes::commit(registry.take(&preview.plan_id).unwrap()).unwrap();
        let local = Registry::default();
        verify_login(&p, None, exchange).unwrap();
        let plan = plan::tests::loopback_checks(&p, &private, &expected, exchange, &local);
        let public = ssh_access_core::keys::public_path(&private);
        let promoted = changes::commit(local.take(&plan.plan_id).unwrap()).unwrap();
        assert_eq!(promoted.method, "key");
        assert!(promoted.last_checked_ms.is_some());
        let pin = fs::read_to_string(crate::connect::pin_path(&p)).unwrap();
        fs::write(ssh.join("known_hosts"), &pin).unwrap();
        let observed = observe(host, port).unwrap();
        assert_eq!(observed.trusted_fingerprint.as_ref(), Some(&server_pin.0));
        fs::remove_file(&public).unwrap();
        let config = format!("Host imported\n  HostName {host}\n  Port {port}\n  User tester\n  IdentityFile \"{}\"\n", private.display());
        fs::write(ssh.join("config"), &config).unwrap();
        let source = crate::import::read_host("imported").unwrap().source;
        let managed = crate::commands::app_paths().managed_config;
        let before = fs::read(&managed).unwrap();
        let confirmed =
            confirm_observed_pin(host, port, &server_pin.0, observed.key_type.as_deref()).unwrap();
        assert_eq!(confirmed, server_pin.1);
        let preview = changes::checked_draft(
            key_draft.clone(),
            server_pin.clone(),
            &expected,
            Some(source),
            &local,
        )
        .unwrap();
        assert_eq!(changes::list_profiles().unwrap().len(), 1);
        let imported = changes::commit(local.take(&preview.plan_id).unwrap()).unwrap();
        assert!(imported.last_checked_ms.is_some());
        assert!(imported.config_source.is_some());
        assert_eq!(fs::read_to_string(ssh.join("config")).unwrap(), config);
        assert_eq!(fs::read(&managed).unwrap(), before);
        assert!(ssh_args(&imported, None).is_ok());
        assert_eq!(imported.method, "key");
        assert!(!public.exists());

        let uninstalled = ssh.join("uninstalled");
        assert!(Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&uninstalled)
            .status()
            .unwrap()
            .success());
        // Run the read-only checks before deliberately testing an invalid
        // credential. OpenSSH 10 may rate-limit further traffic after it.
        if let Some(inspect) = std::env::var_os("FIXTURE_INSPECT") {
            crate::preview_probe::loopback_checks(&imported, &uninstalled, &inspect);
            crate::audit::receipt_loopback::check(&imported, &uninstalled, &inspect);
            crate::audit::receipt_loopback::check_preview_backup(&imported, &uninstalled, &inspect);
        }
        let uninstalled_fingerprint = crate::keygen::inspect_identity(&uninstalled)
            .unwrap()
            .fingerprint;
        let err = changes::checked_draft(
            ConnectDraft {
                method: LoginMethod::ExistingKey {
                    identity_path: uninstalled.display().to_string(),
                },
                ..key_draft
            },
            server_pin,
            &uninstalled_fingerprint,
            None,
            &local,
        )
        .err()
        .unwrap();
        assert_eq!(err.code, ErrorCode::AuthRejected);
        assert_eq!(changes::list_profiles().unwrap().len(), 2);
        use crate::history::{assert_logged, Status};
        assert_logged(Kind::Draft, Status::Failed, 2);
        assert_logged(Kind::Draft, Status::Done, 1);
        assert_logged(Kind::Login, Status::Done, 3);
        assert_logged(Kind::Scan, Status::Done, 2);
        assert_logged(Kind::Pin, Status::Failed, 1);
        assert_logged(Kind::InspectKeys, Status::Done, 8);
        assert_logged(Kind::InstallKey, Status::Done, 1);
        assert_logged(Kind::InstallKey, Status::Failed, 2);
        fs::write(ssh.join("known_hosts"), format!("@revoked {pin}")).unwrap();
        assert!(ssh_args(&p, None).is_err());
    }
}
