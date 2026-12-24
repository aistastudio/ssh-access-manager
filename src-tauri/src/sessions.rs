//! Вкладке доступен только PTY системного SSH для проверенного профиля.
//! На клиент не передаются аргументы запуска, переменные среды или путь к программе.
use crate::{
    app_lock::AppLock,
    clipboard, connect,
    history::{Attempt, Kind},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use serde::Serialize;
use ssh_access_core::{profiles::ServerProfile, CoreError, Result};
use std::{
    collections::HashMap,
    io::{Read, Write},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    time::Duration,
};

const LIMIT: usize = 12;
const CHUNK: usize = 16384;
type Reader = Arc<Mutex<Box<dyn Read + Send>>>;
type Writer = Arc<Mutex<Box<dyn Write + Send>>>;
type Master = Arc<Mutex<Option<Box<dyn MasterPty + Send>>>>;

#[derive(Default, Clone)]
pub struct Sessions(Arc<Mutex<Store>>);
#[derive(Default)]
struct Store {
    generation: u64,
    sessions: HashMap<String, Session>,
}
struct Session {
    reader: Reader,
    writer: Writer,
    master: Master,
    stop: mpsc::Sender<()>,
    status: mpsc::Receiver<u32>,
    active: Arc<AtomicBool>,
}
#[derive(Serialize)]
pub struct Frame {
    data: String,
    exit: Option<u32>,
}

fn ended() -> CoreError {
    CoreError::invalid("Сеанс уже завершён.")
}
fn pty_error(_: impl std::fmt::Display) -> CoreError {
    CoreError::io("Ошибка терминала. Проверьте доступность системного OpenSSH.")
}
fn size(cols: u16, rows: u16) -> Result<PtySize> {
    if !(2..=1000).contains(&cols) || !(1..=500).contains(&rows) {
        return Err(CoreError::invalid("Недопустимый размер терминала"));
    }
    Ok(PtySize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    })
}

fn ssh_command(profile: &ServerProfile) -> Result<(CommandBuilder, Option<String>)> {
    let (args, fingerprint) = connect::ssh_args_with_identity(profile, None)?;
    #[cfg(windows)]
    let mut cmd = CommandBuilder::new(ssh_access_core::sshkeygen::windows_openssh("ssh.exe")?);
    #[cfg(not(windows))]
    let mut cmd = CommandBuilder::new("/usr/bin/ssh");
    cmd.env_clear();
    for key in [
        "HOME",
        "USER",
        "LANG",
        "SSH_AUTH_SOCK",
        "SystemRoot",
        "USERPROFILE",
        "TEMP",
        "TMP",
        "LOCALAPPDATA",
        "APPDATA",
    ] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    // Нельзя переключать клиент в локальную командную строку через escape SSH.
    cmd.args(["-tt", "-e", "none", "-o", "PermitLocalCommand=no"]);
    #[cfg(not(target_os = "macos"))]
    {
        if profile.identity_path.is_none() {
            return Err(CoreError::invalid(
                "Для входа по паролю откройте внешний терминал.",
            ));
        }
        cmd.args(["-o", "BatchMode=yes"]);
    }
    #[cfg(target_os = "macos")]
    if profile.identity_path.is_none() {
        cmd.args([
            "-o",
            "PreferredAuthentications=password,keyboard-interactive",
        ]);
    }
    cmd.args(args);
    Ok((cmd, fingerprint))
}

#[cfg(target_os = "macos")]
type Helper = crate::askpass::Broker;
#[cfg(not(target_os = "macos"))]
type Helper = ();

impl Session {
    fn launch(
        cmd: CommandBuilder,
        size: PtySize,
        _helper: Option<Helper>,
        mut attempt: Attempt,
    ) -> Result<Self> {
        let (reader, writer, child, master) = attempt.check((|| {
            let pair = native_pty_system().openpty(size).map_err(pty_error)?;
            let reader = Arc::new(Mutex::new(
                pair.master.try_clone_reader().map_err(pty_error)?,
            ));
            let writer = Arc::new(Mutex::new(pair.master.take_writer().map_err(pty_error)?));
            let child = pair.slave.spawn_command(cmd).map_err(pty_error)?;
            drop(pair.slave);
            let master = Arc::new(Mutex::new(Some(pair.master)));
            Ok((reader, writer, child, master))
        })())?;
        let handle = master.clone();
        let (stop, cancel) = mpsc::channel();
        let (finished, status) = mpsc::channel();
        let active = Arc::new(AtomicBool::new(true));
        let child_active = active.clone();
        #[cfg(target_os = "macos")]
        if let (Some(broker), Some(pid)) = (_helper, child.process_id()) {
            let running = active.clone();
            std::thread::spawn(move || broker.serve(pid, running));
        }
        // Единственный владелец процесса ждёт его завершения и освобождает
        // ConPTY даже при заблокированном чтении или закрытии окна.
        std::thread::spawn(move || {
            let code = supervise(child, cancel, attempt, &child_active);
            let _ = finished.send(code);
            if let Ok(mut guard) = handle.lock() {
                guard.take();
            }
        });
        Ok(Self {
            reader,
            writer,
            master,
            stop,
            status,
            active,
        })
    }

    fn finish(self, cancel: bool) -> u32 {
        if cancel {
            let _ = self.stop.send(());
        }
        self.status
            .recv_timeout(Duration::from_secs(2))
            .unwrap_or(1)
    }
}

fn supervise(
    mut child: Box<dyn Child + Send + Sync>,
    cancel: mpsc::Receiver<()>,
    attempt: Attempt,
    active: &AtomicBool,
) -> u32 {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                active.store(false, Ordering::Release);
                let code = status.exit_code();
                attempt.exit(Some(code), false);
                return code;
            }
            Ok(None)
                if matches!(
                    cancel.recv_timeout(Duration::from_millis(100)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) =>
            {
                continue
            }
            result => {
                active.store(false, Ordering::Release);
                let _ = child.kill();
                let _ = child.wait();
                attempt.exit(None, result.is_ok());
                return 1;
            }
        }
    }
}

impl Sessions {
    fn open(
        &self,
        shown: &ServerProfile,
        size: PtySize,
        english: bool,
        window: Option<&tauri::WebviewWindow>,
    ) -> Result<String> {
        #[cfg(not(target_os = "macos"))]
        let _ = (english, window);
        let mut attempt = Attempt::profile(Kind::Embedded, shown)?;
        let (mut store, cmd, helper) = attempt.check((|| {
            let generation = self.0.lock().map_err(pty_error)?.generation;
            // Повторный импорт может сохранить id и изменить адрес или ключ.
            let profile = connect::profile_by_alias(&shown.alias)?;
            if &profile != shown {
                return Err(crate::plans::stale());
            }
            let (cmd, _fingerprint) = ssh_command(&profile)?;
            #[cfg(target_os = "macos")]
            let (cmd, helper) = {
                let mut cmd = cmd;
                let helper = if let Some(window) = window {
                    Some(Helper::prepare(
                        &mut cmd,
                        &profile,
                        _fingerprint.as_deref(),
                        english,
                        window,
                    )?)
                } else {
                    None
                };
                (cmd, helper)
            };
            #[cfg(not(target_os = "macos"))]
            let helper = None;
            let store = self.0.lock().map_err(pty_error)?;
            if store.generation != generation {
                return Err(ended());
            }
            if store.sessions.len() >= LIMIT {
                return Err(CoreError::invalid("Закройте одну из 12 открытых вкладок."));
            }
            Ok((store, cmd, helper))
        })())?;
        let key = attempt.id().to_owned();
        store
            .sessions
            .insert(key.clone(), Session::launch(cmd, size, helper, attempt)?);
        Ok(key)
    }

    fn with<T>(&self, id: &str, f: impl FnOnce(&Session) -> T) -> Result<T> {
        let store = self.0.lock().map_err(pty_error)?;
        Ok(f(store.sessions.get(id).ok_or_else(ended)?))
    }

    fn with_active(&self, id: &str, work: impl FnOnce() -> Result<()>) -> Result<()> {
        self.with(id, |session| {
            if !session.active.load(Ordering::Acquire) {
                return Err(ended());
            }
            work()
        })?
    }

    // Одновременно передаём не больше одного блока на вкладку. Следующий
    // запрашивается после записи в xterm, поэтому нет очереди вывода в памяти.
    fn read(&self, id: &str) -> Result<Frame> {
        let reader = self.with(id, |s| s.reader.clone())?;
        let mut reader = reader.try_lock().map_err(pty_error)?;
        let mut bytes = [0; CHUNK];
        let count = loop {
            match reader.read(&mut bytes) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                #[cfg(unix)]
                Err(e) if e.raw_os_error() == Some(libc::EIO) => break 0,
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => break 0,
                Err(e) => return Err(pty_error(e)),
            }
        };
        let exit = if count == 0 {
            let session = self
                .0
                .lock()
                .map_err(pty_error)?
                .sessions
                .remove(id)
                .ok_or_else(ended)?;
            Some(session.finish(false))
        } else {
            None
        };
        Ok(Frame {
            data: STANDARD.encode(&bytes[..count]),
            exit,
        })
    }

    fn write(&self, id: &str, data: &[u8]) -> Result<()> {
        if data.len() > CHUNK {
            return Err(CoreError::invalid("Слишком большой блок ввода"));
        }
        let writer = self.with(id, |s| s.writer.clone())?;
        let mut writer = writer.lock().map_err(pty_error)?;
        writer
            .write_all(data)
            .and_then(|_| writer.flush())
            .map_err(pty_error)
    }

    fn resize(&self, id: &str, size: PtySize) -> Result<()> {
        let master = self.with(id, |s| s.master.clone())?;
        let guard = master.lock().map_err(pty_error)?;
        guard
            .as_ref()
            .ok_or_else(ended)?
            .resize(size)
            .map_err(pty_error)
    }

    fn close(&self, id: &str) -> Result<()> {
        let session = self.0.lock().map_err(pty_error)?.sessions.remove(id);
        if let Some(session) = session {
            session.finish(true);
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        if let Ok(mut store) = self.0.lock() {
            store.generation = store.generation.wrapping_add(1);
            let sessions = std::mem::take(&mut store.sessions);
            drop(store);
            for s in sessions.values() {
                let _ = s.stop.send(());
            }
            for s in sessions.into_values() {
                s.finish(false);
            }
        }
    }
}

#[tauri::command]
pub async fn session_secret_saved(shown: ServerProfile) -> Result<bool> {
    #[cfg(target_os = "macos")]
    return crate::blocking(move || {
        if connect::profile_by_alias(&shown.alias)? != shown {
            return Err(crate::plans::stale());
        }
        crate::askpass::saved(&shown.id)
    })
    .await;
    #[cfg(not(target_os = "macos"))]
    {
        let _ = shown;
        Ok(false)
    }
}

#[tauri::command]
pub async fn forget_session_secret(shown: ServerProfile) -> Result<()> {
    #[cfg(target_os = "macos")]
    return crate::blocking(move || {
        if connect::profile_by_alias(&shown.alias)? != shown {
            return Err(crate::plans::stale());
        }
        crate::askpass::forget(&shown.id)
    })
    .await;
    #[cfg(not(target_os = "macos"))]
    {
        let _ = shown;
        Ok(())
    }
}

#[tauri::command]
pub async fn session_open(
    window: tauri::WebviewWindow,
    shown: ServerProfile,
    cols: u16,
    rows: u16,
    language: Option<String>,
    sessions: tauri::State<'_, Sessions>,
) -> Result<String> {
    let sessions = sessions.inner().clone();
    crate::blocking(move || {
        sessions.open(
            &shown,
            size(cols, rows)?,
            language.as_deref() == Some("en"),
            Some(&window),
        )
    })
    .await
}

#[tauri::command]
pub async fn session_read(id: String, sessions: tauri::State<'_, Sessions>) -> Result<Frame> {
    let sessions = sessions.inner().clone();
    crate::blocking(move || sessions.read(&id)).await
}

#[tauri::command]
pub async fn session_write(
    id: String,
    data: Vec<u8>,
    sessions: tauri::State<'_, Sessions>,
) -> Result<()> {
    let sessions = sessions.inner().clone();
    crate::blocking(move || sessions.write(&id, &data)).await
}

#[tauri::command]
pub async fn session_resize(
    id: String,
    cols: u16,
    rows: u16,
    sessions: tauri::State<'_, Sessions>,
) -> Result<()> {
    let sessions = sessions.inner().clone();
    crate::blocking(move || sessions.resize(&id, size(cols, rows)?)).await
}

#[tauri::command]
pub async fn session_copy_text(
    id: String,
    text: String,
    window: tauri::WebviewWindow,
    gate: tauri::State<'_, AppLock>,
    sessions: tauri::State<'_, Sessions>,
) -> Result<()> {
    let text = zeroize::Zeroizing::new(text);
    clipboard::validate_session_text(&text)?;
    let gate = gate.inner().clone();
    let sessions = sessions.inner().clone();
    let caller = window.clone();
    let (send, mut receive) = tauri::async_runtime::channel(1);
    window
        .run_on_main_thread(move || {
            let result = gate.while_unlocked(|| {
                sessions.with_active(&id, || {
                    if !caller
                        .is_focused()
                        .map_err(|_| clipboard::session_copy_error())?
                    {
                        return Err(CoreError::invalid("Окно приложения не в фокусе."));
                    }
                    clipboard::write_session_text(&caller, &text)
                })
            });
            let _ = send.try_send(result);
        })
        .map_err(|_| clipboard::session_copy_error())?;
    receive
        .recv()
        .await
        .ok_or_else(clipboard::session_copy_error)?
}

#[tauri::command]
pub async fn session_close(id: String, sessions: tauri::State<'_, Sessions>) -> Result<()> {
    let sessions = sessions.inner().clone();
    crate::blocking(move || sessions.close(&id)).await
}

#[cfg(test)]
#[test]
fn session_copy_requires_an_existing_live_session() {
    let sessions = Sessions::default();
    assert!(sessions
        .with_active("fixture", || panic!("write for an unknown session"))
        .is_err());

    let active = Arc::new(AtomicBool::new(true));
    sessions.0.lock().unwrap().sessions.insert(
        "fixture".into(),
        Session {
            reader: Arc::new(Mutex::new(Box::new(std::io::empty()))),
            writer: Arc::new(Mutex::new(Box::new(std::io::sink()))),
            master: Arc::new(Mutex::new(None)),
            stop: mpsc::channel().0,
            status: mpsc::channel().1,
            active: active.clone(),
        },
    );
    assert!(sessions.with_active("fixture", || Ok(())).is_ok());
    active.store(false, Ordering::Release);
    assert!(sessions
        .with_active("fixture", || panic!("write for an exited session"))
        .is_err());
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn test_pty(store: &Sessions, key: &str) {
        let mut cmd = CommandBuilder::new("/bin/sh");
        cmd.cwd("/");
        cmd.args([
            "-c",
            "read -r line && /bin/stty size && printf 'read:%s\\n' \"$line\"; exit 7",
        ]);
        let session = Session::launch(
            cmd,
            size(80, 24).unwrap(),
            None,
            Attempt::host(Kind::Embedded, "fixture.test", 22).unwrap(),
        )
        .unwrap();
        store.0.lock().unwrap().sessions.insert(key.into(), session);
    }

    fn collect(store: &Sessions, key: &'static str) -> mpsc::Receiver<(String, Option<u32>)> {
        let store = store.clone();
        let (send, receive) = mpsc::channel();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let exit = loop {
                match store.read(key) {
                    Ok(Frame {
                        exit: Some(code), ..
                    }) => break Some(code),
                    Ok(frame) => out.extend(STANDARD.decode(frame.data).unwrap()),
                    Err(_) => break None,
                }
            };
            send.send((String::from_utf8_lossy(&out).into_owned(), exit))
                .unwrap();
        });
        receive
    }

    #[test]
    fn separate_tabs_resize_exit_and_close() {
        let _lock = crate::test_support::ENV_LOCK.blocking_lock();
        let logs = tempfile::tempdir().unwrap();
        let _env = crate::test_support::IsolatedEnv::new(_lock, logs.path(), logs.path());
        let store = Sessions::default();
        test_pty(&store, "a");
        test_pty(&store, "b");
        let a = collect(&store, "a");
        let b = collect(&store, "b");
        store.close("a").unwrap();
        store.close("a").unwrap();
        assert_eq!(a.recv_timeout(Duration::from_secs(5)).unwrap().1, None);
        assert!(store.write("a", b"x").is_err());
        assert!(store.write("b", &[0; CHUNK + 1]).is_err());
        store.resize("b", size(101, 33).unwrap()).unwrap();
        store.write("b", b"second\r").unwrap();
        let (out, exit) = b.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(exit, Some(7));
        use crate::history::{assert_logged, Status};
        assert_logged(Kind::Embedded, Status::Stopped, 1);
        assert_logged(Kind::Embedded, Status::Exited, 1);
        for f in std::fs::read_dir(logs.path().join("connection-log")).unwrap() {
            assert!(!std::fs::read_to_string(f.unwrap().path())
                .unwrap()
                .contains("second"));
        }
        assert!(
            out.contains("read:second") && out.contains("33 101"),
            "{out:?}"
        );
        assert!(store.0.lock().unwrap().sessions.is_empty());
    }

    #[test]
    #[ignore = "requires a temporary fixture with imported Terminal.Test loopback profile"]
    fn loopback_tabs() {
        let _lock = crate::test_support::ENV_LOCK.blocking_lock();
        let home = std::path::PathBuf::from(std::env::var_os("FIXTURE_HOME").unwrap())
            .canonicalize()
            .unwrap();
        assert!(home.starts_with(std::env::temp_dir().canonicalize().unwrap()));
        let _env = crate::test_support::IsolatedEnv::new(_lock, &home, home.join("data"));
        let p = connect::profile_by_alias("Terminal.Test").unwrap();
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.user, "tester");
        assert!(std::path::Path::new(p.identity_path.as_ref().unwrap())
            .canonicalize()
            .unwrap()
            .starts_with(&home));
        let store = Sessions::default();
        let size = size(91, 29).unwrap();
        let mut stale = p.clone();
        stale.port = 0;
        assert!(store.open(&stale, size, false, None).is_err());
        let a = store.open(&p, size, false, None).unwrap();
        let b = store.open(&p, size, false, None).unwrap();
        let run = |key: String| {
            let store = store.clone();
            let (send, receive) = mpsc::channel();
            std::thread::spawn(move || {
                let mut out = Vec::new();
                let mut sent = false;
                loop {
                    let frame = store.read(&key).unwrap();
                    if let Some(code) = frame.exit {
                        send.send((code, String::from_utf8_lossy(&out).into_owned()))
                            .unwrap();
                        break;
                    }
                    out.extend(STANDARD.decode(frame.data).unwrap());
                    if !sent && out.ends_with(b"$ ") {
                        store
                            .write(&key, b"id -un; stty size; tty; exit 0\r")
                            .unwrap();
                        sent = true;
                    }
                }
            });
            receive
        };
        let both = [run(a), run(b)];
        for rx in both {
            let (code, out) = rx.recv_timeout(Duration::from_secs(15)).unwrap();
            assert_eq!(code, 0, "{out}");
            assert!(
                out.replace('\r', "").contains("tester\n29 91\n/dev/pts/"),
                "{out}"
            );
        }
        assert!(store.0.lock().unwrap().sessions.is_empty());
    }

    #[test]
    fn shutdown_releases_blocked_readers_and_invalidates_ids() {
        let _lock = crate::test_support::ENV_LOCK.blocking_lock();
        assert!(size(0, 40).is_err());
        assert!(size(80, 501).is_err());
        let logs = tempfile::tempdir().unwrap();
        let _env = crate::test_support::IsolatedEnv::new(_lock, logs.path(), logs.path());
        let store = Sessions::default();
        test_pty(&store, "a");
        let a = collect(&store, "a");
        store.shutdown();
        assert_eq!(a.recv_timeout(Duration::from_secs(5)).unwrap().1, None);
        assert!(store.read("a").is_err());
        assert!(store.resize("a", size(90, 30).unwrap()).is_err());
        crate::history::assert_logged(Kind::Embedded, crate::history::Status::Stopped, 1);
    }
}
