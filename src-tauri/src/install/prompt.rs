//! Installer-only OpenSSH exchange with a local, ephemeral credential sheet.
use crate::{
    app_lock::AppLock,
    askpass::{Broker, InstallerPrompt},
    plans::stale,
};
use ssh_access_core::{guard, profiles::ServerProfile, CoreError, ErrorCode, Result};
use std::{
    io::{self, Read},
    os::{fd::AsRawFd, unix::process::CommandExt},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};
use tauri::Manager;

const TIMEOUT: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(50);
const STDOUT_LIMIT: usize = 4096;
const STDERR_LIMIT: usize = 8192;

fn transport_error() -> CoreError {
    CoreError::io("Не удалось выполнить операцию через системный OpenSSH.")
}

pub(super) fn exchange(
    window: &tauri::WebviewWindow,
    profile: &ServerProfile,
    revision: u64,
    english: bool,
    args: &[String],
    revalidate: Arc<dyn Fn() -> Result<()> + Send + Sync>,
    epoch_current: impl Fn() -> bool,
) -> Result<Vec<u8>> {
    let [options @ .., destination, _remote_command] = args else {
        return Err(stale());
    };
    // The plan supplies option/value pairs followed by the pinned destination
    // and one remote command. Match the key used in this exchange, including a
    // candidate used solely to prove the new login.
    let mut pairs = options.chunks_exact(2);
    if pairs.next().is_none_or(|pair| pair != ["-F", "/dev/null"])
        || !pairs.remainder().is_empty()
        || destination != &format!("{}@{}", profile.user, profile.host)
    {
        return Err(stale());
    }
    let mut identities = pairs.filter(|pair| pair[0] == "-i");
    let identity = identities.next().map(|pair| &pair[1]);
    if identities.next().is_some() {
        return Err(stale());
    }
    let prompt_path = identity.map(|path| guard::expand_home(Path::new(path)));
    let prompt_path = prompt_path
        .as_deref()
        .map(|path| path.to_str().ok_or_else(stale))
        .transpose()?;
    let preferred = if identity.is_some() {
        "PreferredAuthentications=publickey"
    } else {
        "PreferredAuthentications=password"
    };
    let mut command = Command::new("/usr/bin/ssh");
    command
        .env_clear()
        .env("LC_ALL", "C")
        .args([
            "-T",
            "-e",
            "none",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "BatchMode=no",
            "-o",
            "UseKeychain=no",
            "-o",
            "AddKeysToAgent=no",
            "-o",
            "IdentityAgent=none",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "NumberOfPasswordPrompts=1",
            "-o",
            "LogLevel=ERROR",
            "-o",
            preferred,
        ])
        .args(args)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let deadline = Instant::now() + TIMEOUT;
    let gate = window.state::<AppLock>();
    let (rejected, rejection) = mpsc::sync_channel(1);
    let broker = Broker::prepare_installer(
        &mut command,
        profile,
        prompt_path,
        english,
        window,
        revision,
        InstallerPrompt {
            deadline,
            revalidate: revalidate.clone(),
            rejected,
        },
    )?;
    let active = Arc::new(AtomicBool::new(true));
    let current = || {
        if !epoch_current() {
            return Err(stale());
        }
        gate.check_preview_revision(revision)?;
        if Instant::now() >= deadline {
            return Err(CoreError::io("Время ожидания операции SSH истекло."));
        }
        if !active.load(Ordering::Acquire) {
            return Err(rejection.try_recv().unwrap_or_else(|_| {
                CoreError::new(
                    ErrorCode::AuthRejected,
                    "Ввод данных входа отменён или недоступен.",
                )
            }));
        }
        Ok(())
    };
    current()?;
    revalidate()?;
    current()?;
    let mut child = command.spawn().map_err(|_| transport_error())?;
    let pid = child.id();
    let broker_active = active.clone();
    let outcome = thread::Builder::new()
        .spawn(move || broker.serve(pid, broker_active))
        .map_err(|_| transport_error())
        .and_then(|_| collect(&mut child, deadline, &current));

    // The broker may still be closing its native sheet. Invalidate its
    // request before stopping SSH and any askpass process in its group.
    let result = match outcome {
        Ok((status, stdout, stderr)) => current().and_then(|()| {
            if status.success() {
                Ok(stdout)
            } else {
                Err(super::batch_login_error(&stderr))
            }
        }),
        Err(error) => {
            active.store(false, Ordering::Release);
            stop(&mut child);
            Err(error)
        }
    };
    active.store(false, Ordering::Release);
    result
}

fn stop(child: &mut Child) {
    // SAFETY: this is the process group created for this still-owned child.
    unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
    let _ = child.kill();
    let _ = child.wait();
}

fn collect(
    child: &mut Child,
    deadline: Instant,
    current: impl Fn() -> Result<()>,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let mut stdout = child.stdout.take().ok_or_else(transport_error)?;
    let mut stderr = child.stderr.take().ok_or_else(transport_error)?;
    nonblocking(&stdout)?;
    nonblocking(&stderr)?;
    let mut output = Vec::new();
    let mut diagnostics = Vec::new();
    loop {
        current()?;
        let stdout_closed = drain(&mut stdout, &mut output, STDOUT_LIMIT)?;
        let stderr_closed = drain(&mut stderr, &mut diagnostics, STDERR_LIMIT)?;
        // Keep the child unreaped on failure so cleanup can target its group
        // even if an askpass process is still holding either pipe open.
        if stdout_closed && stderr_closed {
            if let Some(status) = child.try_wait().map_err(|_| transport_error())? {
                return Ok((status, output, diagnostics));
            }
        }
        thread::sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
    }
}

fn nonblocking(pipe: &impl AsRawFd) -> Result<()> {
    let fd = pipe.as_raw_fd();
    // SAFETY: the pipe owns this valid descriptor throughout both calls.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(transport_error());
    }
    Ok(())
}

fn drain(pipe: &mut impl Read, output: &mut Vec<u8>, limit: usize) -> Result<bool> {
    let mut buffer = [0; 4096];
    loop {
        match pipe.read(&mut buffer) {
            Ok(0) => return Ok(true),
            Ok(len) if output.len() + len <= limit => output.extend_from_slice(&buffer[..len]),
            Ok(_) => return Err(CoreError::io("Превышен допустимый размер ответа SSH.")),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(false);
            }
            Err(_) => return Err(transport_error()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn refuses_oversized_output_without_returning_a_partial_reply() {
        let mut output = Vec::new();
        let mut exact = io::repeat(b'x').take(STDOUT_LIMIT as u64);
        assert!(drain(&mut exact, &mut output, STDOUT_LIMIT).unwrap());
        assert_eq!(output.len(), STDOUT_LIMIT);

        let mut output = Vec::new();
        let mut overflow = io::repeat(b'x').take(STDOUT_LIMIT as u64 + 1);
        assert!(drain(&mut overflow, &mut output, STDOUT_LIMIT).is_err());
        assert!(output.len() <= STDOUT_LIMIT);
    }

    #[test]
    fn cancels_and_reaps_a_child_waiting_with_open_pipes() {
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + POLL;
        let result = collect(&mut child, deadline, || {
            if Instant::now() < deadline {
                Ok(())
            } else {
                Err(stale())
            }
        });
        stop(&mut child);
        assert_eq!(result.unwrap_err().code, ErrorCode::PlanStale);
        assert_eq!(
            child.try_wait().unwrap().unwrap().signal(),
            Some(libc::SIGKILL)
        );
    }
}
