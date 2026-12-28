//! macOS only. OpenSSH starts a copy of this executable in client mode.
//! The parent app owns the prompt, storage and verified profile. The client
//! has no operation for specifying a profile or reading arbitrary credentials.
use crate::{app_lock::AppLock, audit::vault::login, commands};
use portable_pty::CommandBuilder;
use ssh_access_core::{profiles::ServerProfile, CoreError, Result};
use std::{
    io::{Read, Write},
    os::unix::{
        ffi::OsStrExt,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::SyncSender,
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};
use tauri::Manager;
use zeroize::Zeroizing;

const SOCKET: &str = "SSH_ACCESS_ASKPASS_SOCKET";
const MAX_PROMPT: usize = 4096;
static PROMPT: Mutex<()> = Mutex::new(());

fn root() -> PathBuf {
    commands::app_paths().data_dir.join("login-secrets")
}
fn unavailable() -> CoreError {
    CoreError::io("Хранилище данных входа недоступно.")
}

pub(crate) fn forget(id: &str) -> Result<()> {
    login::forget(&root(), id).map_err(|_| unavailable())
}

pub(crate) fn saved(id: &str) -> Result<bool> {
    login::saved(&root(), id).map_err(|_| unavailable())
}

pub fn client_if_requested() {
    if let Some(socket) = std::env::var_os(SOCKET) {
        let prompt = std::env::args_os().nth(1);
        let ok = std::env::var_os("SSH_ASKPASS_PROMPT").is_none()
            && prompt.is_some_and(|p| relay(socket.into(), p.as_bytes()).is_ok());
        std::process::exit(if ok { 0 } else { 1 });
    }
}

fn relay(socket: PathBuf, prompt: &[u8]) -> std::io::Result<()> {
    if prompt.len() > MAX_PROMPT {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(150)))?;
    stream.write_all(prompt)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut answer = Zeroizing::new(Vec::with_capacity(login::MAX + 1));
    stream
        .take(login::MAX as u64 + 1)
        .read_to_end(&mut answer)?;
    if !valid(&answer) {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut output = std::io::stdout().lock();
    output.write_all(&answer)?;
    output.flush()
}

fn valid(answer: &[u8]) -> bool {
    !answer.is_empty()
        && answer.len() <= login::MAX
        && !answer.iter().any(|b| matches!(b, 0 | 10 | 13))
}

// Authenticate the socket peer by its kernel-reported PID and parent. A
// second local process cannot ask the broker to deliver a stored secret.
fn child_of(stream: &UnixStream, ssh_pid: u32) -> bool {
    use std::{
        mem::{size_of, zeroed},
        os::fd::AsRawFd,
    };
    let mut pid: libc::pid_t = 0;
    let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: both output buffers have the exact sizes passed to Darwin.
    unsafe {
        if libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut len,
        ) != 0
            || pid <= 0
        {
            return false;
        }
        let mut info: libc::proc_bsdinfo = zeroed();
        let size = size_of::<libc::proc_bsdinfo>() as i32;
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        ) == size
            && info.pbi_ppid == ssh_pid
            && info.pbi_uid == libc::geteuid()
    }
}

// OpenSSH 8.5+ prefixes remote keyboard-interactive prompts with (user@host).
// On older/unknown clients never store or replay a string based on prompt text.
fn supports_local_prompts() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        let Ok(out) = std::process::Command::new("/usr/bin/ssh")
            .arg("-V")
            .output()
        else {
            return false;
        };
        let version = String::from_utf8_lossy(&out.stderr);
        let Some((major, minor)) = version
            .strip_prefix("OpenSSH_")
            .and_then(|v| v.split_once('.'))
        else {
            return false;
        };
        let Ok(major) = major.parse::<u32>() else {
            return false;
        };
        let minor = minor
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|v| v.parse::<u32>().ok());
        out.status.success() && (major > 8 || major == 8 && minor.is_some_and(|v| v >= 5))
    })
}

#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(i32)]
enum Kind {
    Challenge,
    Password,
    Passphrase,
    SaveError,
}

fn classify(p: &ServerProfile, prompt: &[u8]) -> Kind {
    if let Some(path) = &p.identity_path {
        // OpenSSH formats the identity path as %.100s.
        let path = path.as_bytes();
        let expected = [
            b"Enter passphrase for key '".as_slice(),
            &path[..path.len().min(100)],
            b"': ",
        ]
        .concat();
        if prompt == expected {
            return Kind::Passphrase;
        }
    } else if prompt == format!("{}@{}'s password: ", p.user, p.host).as_bytes()
        || prompt == format!("{}@{}'s password: ", p.user, p.host.to_ascii_lowercase()).as_bytes()
    {
        return Kind::Password;
    }
    Kind::Challenge
}

fn binding(p: &ServerProfile, fingerprint: Option<&str>) -> Result<Vec<u8>> {
    serde_json::to_vec(&(
        &p.alias,
        &p.user,
        &p.host,
        p.port,
        &p.host_key_fingerprint,
        &p.method,
        &p.identity_path,
        fingerprint,
    ))
    .map_err(|_| unavailable())
}

struct Context {
    window: usize,
    gate: AppLock,
    revision: u64,
    english: bool,
    profile: ServerProfile,
    policy: PromptPolicy,
}

enum PromptPolicy {
    Saved(Vec<u8>),
    Installer(InstallerPrompt),
}

pub(crate) struct InstallerPrompt {
    pub deadline: Instant,
    pub revalidate: Arc<dyn Fn() -> Result<()> + Send + Sync>,
    pub rejected: SyncSender<CoreError>,
}

struct Request<'a> {
    context: &'a Context,
    active: &'a AtomicBool,
}

impl Request<'_> {
    fn running(&self) -> bool {
        self.active.load(Ordering::Acquire)
            && match &self.context.policy {
                PromptPolicy::Saved(_) => true,
                PromptPolicy::Installer(installer) => Instant::now() < installer.deadline,
            }
    }

    fn alive(&self) -> bool {
        self.running() && self.context.gate.login_valid(self.context.revision)
    }

    fn allow_reply(&self) -> bool {
        if let PromptPolicy::Installer(installer) = &self.context.policy {
            if !self.alive() {
                return false;
            }
            if let Err(error) = (installer.revalidate)() {
                let _ = installer.rejected.try_send(error);
                return false;
            }
        }
        self.alive()
    }

    fn prompt(&self, kind: Kind, notice: i32) -> Option<(Zeroizing<Vec<u8>>, bool)> {
        use std::ffi::{c_void, CString};
        extern "C" fn alive(data: *const c_void) -> i32 {
            // SAFETY: the synchronous call only checks this request on the calling thread.
            i32::from(unsafe { &*data.cast::<Request>() }.alive())
        }
        extern "C" fn running(data: *const c_void) -> i32 {
            // SAFETY: the native call keeps the request alive until its sheet
            // and completion handler finish. The main thread reads only the
            // immutable deadline and atomic running flag.
            i32::from(unsafe { &*data.cast::<Request>() }.running())
        }
        extern "C" {
            fn ssh_login_prompt(
                window: usize,
                endpoint: *const libc::c_char,
                kind: i32,
                notice: i32,
                english: i32,
                allow_remember: i32,
                output: *mut u8,
                capacity: usize,
                presentable: Option<extern "C" fn(*const c_void) -> i32>,
                check: extern "C" fn(*const c_void) -> i32,
                data: *const c_void,
            ) -> i32;
        }
        let p = &self.context.profile;
        let allow_remember = matches!(self.context.policy, PromptPolicy::Saved(_));
        let mut endpoint = format!("{} · {}@{}:{}", p.alias, p.user, p.host, p.port);
        if !allow_remember && kind == Kind::Passphrase {
            endpoint.push('\n');
            endpoint.push_str(p.identity_path.as_deref()?);
        }
        let endpoint = CString::new(endpoint).ok()?;
        let mut answer = Zeroizing::new(vec![0u8; login::MAX + 1]);
        // SAFETY: the native sheet finishes or cancels before returning. It
        // does not retain the request or the caller's output afterwards.
        let result = unsafe {
            ssh_login_prompt(
                self.context.window,
                endpoint.as_ptr(),
                kind as i32,
                notice,
                i32::from(self.context.english),
                i32::from(allow_remember),
                answer.as_mut_ptr(),
                answer.len(),
                (!allow_remember).then_some(running),
                alive,
                (self as *const Self).cast(),
            )
        };
        let n = answer.iter().position(|v| *v == 0)?;
        answer.truncate(n);
        (result != 0 && valid(&answer) && self.alive()).then_some((answer, result == 2))
    }

    fn answer(
        &self,
        kind: Kind,
        retry: bool,
        mut prompt: impl FnMut(Kind, i32) -> Option<(Zeroizing<Vec<u8>>, bool)>,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let ctx = self.context;
        let PromptPolicy::Saved(binding) = &ctx.policy else {
            if !matches!(kind, Kind::Password | Kind::Passphrase) {
                return None;
            }
            let _sheet = PROMPT.try_lock().ok()?;
            if !self.alive() {
                return None;
            }
            let (secret, _) = prompt(kind, 0)?;
            return (self.alive() && valid(&secret)).then_some(secret);
        };
        let id = &ctx.profile.id;
        let _sheet = PROMPT.lock().ok()?;
        if !self.alive() {
            return None;
        }
        if kind == Kind::Challenge {
            return prompt(kind, 0).map(|p| p.0);
        }
        let mut notice = 0;
        if retry {
            // Never replay the same rejected value a second time.
            notice = 1;
            let _ = forget(id);
        } else {
            match login::load(&root(), id, binding) {
                Ok(Some(secret)) if valid(&secret) => return Some(secret),
                Ok(None) => (),
                _ => notice = 2,
            }
        }
        if !self.alive() {
            return None;
        }
        let (secret, remember) = prompt(kind, notice)?;
        if !self.alive() || !valid(&secret) {
            return None;
        }
        if remember && login::save(&root(), id, binding, &secret).is_err() && self.alive() {
            prompt(Kind::SaveError, 0);
        }
        Some(secret)
    }
}

pub struct Broker {
    _dir: tempfile::TempDir,
    listener: UnixListener,
    context: Context,
}

impl Broker {
    pub fn prepare(
        cmd: &mut CommandBuilder,
        profile: &ServerProfile,
        fingerprint: Option<&str>,
        english: bool,
        window: &tauri::WebviewWindow,
    ) -> Result<Self> {
        let gate = window.state::<AppLock>().inner().clone();
        let context = Context {
            window: window.ns_window().map_err(|_| unavailable())? as usize,
            revision: gate.login_revision()?,
            gate,
            english,
            profile: profile.clone(),
            policy: PromptPolicy::Saved(binding(profile, fingerprint)?),
        };
        let (broker, path) = Self::bind(context)?;
        cmd.env(
            "SSH_ASKPASS",
            std::env::current_exe().map_err(|_| unavailable())?,
        );
        cmd.env("SSH_ASKPASS_REQUIRE", "force");
        cmd.env(SOCKET, path);
        Ok(broker)
    }

    pub(crate) fn prepare_installer(
        cmd: &mut Command,
        profile: &ServerProfile,
        identity: Option<&str>,
        english: bool,
        window: &tauri::WebviewWindow,
        revision: u64,
        installer: InstallerPrompt,
    ) -> Result<Self> {
        let failed = || CoreError::io("Не удалось открыть системный запрос данных входа SSH.");
        let gate = window.state::<AppLock>().inner().clone();
        gate.check_preview_revision(revision)?;
        let mut profile = profile.clone();
        profile.identity_path = identity.map(str::to_owned);
        let context = Context {
            window: window.ns_window().map_err(|_| failed())? as usize,
            gate,
            revision,
            english,
            profile,
            policy: PromptPolicy::Installer(installer),
        };
        let (broker, path) = Self::bind(context).map_err(|_| failed())?;
        cmd.env(
            "SSH_ASKPASS",
            std::env::current_exe().map_err(|_| failed())?,
        )
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env(SOCKET, path);
        Ok(broker)
    }

    fn bind(context: Context) -> Result<(Self, PathBuf)> {
        // Keep the path below Darwin's sockaddr_un limit even with long TMPDIRs.
        let dir = tempfile::Builder::new()
            .prefix("ssh-access-")
            .tempdir_in("/private/tmp")
            .map_err(|_| unavailable())?;
        ssh_access_core::guard::set_mode(dir.path(), 0o700)?;
        let path = dir.path().join("prompt");
        let listener = UnixListener::bind(&path).map_err(|_| unavailable())?;
        listener.set_nonblocking(true).map_err(|_| unavailable())?;
        Ok((
            Self {
                _dir: dir,
                listener,
                context,
            },
            path,
        ))
    }

    pub fn serve(self, pid: u32, active: Arc<AtomicBool>) {
        let request = Request {
            context: &self.context,
            active: &active,
        };
        let mut tried = false;
        let installer = matches!(self.context.policy, PromptPolicy::Installer(_));
        let start = Instant::now();
        while request.running() && start.elapsed() < Duration::from_secs(300) {
            let mut fd = libc::pollfd {
                fd: std::os::fd::AsRawFd::as_raw_fd(&self.listener),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: fd stays alive through this bounded poll.
            if unsafe { libc::poll(&mut fd, 1, 500) } <= 0 {
                continue;
            }
            let Ok((mut stream, _)) = self.listener.accept() else {
                continue;
            };
            if !child_of(&stream, pid) {
                continue;
            }
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let mut prompt = Vec::new();
            if (&stream)
                .take(MAX_PROMPT as u64 + 1)
                .read_to_end(&mut prompt)
                .is_err()
                || prompt.len() > MAX_PROMPT
            {
                break;
            }
            let kind = if installer || supports_local_prompts() {
                classify(&self.context.profile, &prompt)
            } else {
                Kind::Challenge
            };
            let Some(answer) = request.answer(kind, tried, |k, n| request.prompt(k, n)) else {
                break;
            };
            if kind != Kind::Challenge {
                tried = true;
            }
            if !request.allow_reply() || stream.write_all(&answer).is_err() {
                break;
            }
        }
        if installer {
            active.store(false, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn profile() -> ServerProfile {
        ServerProfile {
            id: "fixture".into(),
            name: "demo".into(),
            alias: "demo".into(),
            config_source: None,
            host: "demo.example".into(),
            user: "guest".into(),
            port: 2222,
            method: "password".into(),
            identity_path: None,
            host_key_fingerprint: Some("host-A".into()),
            host_key_verified: true,
            created_at_ms: 0,
            last_checked_ms: None,
        }
    }

    #[test]
    fn only_exact_local_prompts_match() {
        let mut p = profile();
        let password = b"guest@demo.example's password: ";
        let phrase = b"Enter passphrase for key '/test/key': ";
        assert_eq!(classify(&p, password), Kind::Password);
        for unknown in [
            b"Password: ".as_slice(),
            phrase,
            b"(guest@demo.example) Password: ",
            b"Verification code: ",
            b"other@demo.example's password: ",
            b"Enter PIN for authenticator: ",
        ] {
            assert_eq!(classify(&p, unknown), Kind::Challenge);
        }
        let scope = binding(&p, None).unwrap();
        p.host_key_fingerprint = Some("host-B".into());
        assert_ne!(scope, binding(&p, None).unwrap());
        p.identity_path = Some("/test/key".into());
        assert_eq!(classify(&p, phrase), Kind::Passphrase);
        assert_eq!(classify(&p, password), Kind::Challenge);
        assert_eq!(
            classify(
                &p,
                b"(guest@demo.example) Enter passphrase for key '/test/key': "
            ),
            Kind::Challenge
        );
        assert_ne!(
            binding(&p, Some("key1")).unwrap(),
            binding(&p, Some("key2")).unwrap()
        );
        assert!(!valid(b""));
        assert!(!valid(b"abc\nnext"));
        assert!(!valid(&[b'a'; login::MAX + 1]));
    }

    #[test]
    fn remembers_only_by_consent_and_never_replays_for_mfa_or_retry() {
        let lock = crate::test_support::ENV_LOCK.blocking_lock();
        let temp = tempfile::tempdir().unwrap();
        let _env = crate::test_support::IsolatedEnv::new(lock, temp.path(), temp.path());
        let gate = AppLock::new(temp.path().to_owned());
        let active = AtomicBool::new(true);
        for kind in [Kind::Password, Kind::Passphrase] {
            let mut profile = profile();
            if kind == Kind::Passphrase {
                profile.identity_path = Some("/test/key".into());
                profile.method = "key".into();
            }
            let context = Context {
                window: 0,
                revision: gate.login_revision().unwrap(),
                gate: gate.clone(),
                english: true,
                policy: PromptPolicy::Saved(binding(&profile, None).unwrap()),
                profile,
            };
            let request = Request {
                context: &context,
                active: &active,
            };
            let fixture = || Zeroizing::new("тест phrase".as_bytes().to_vec());
            assert!(request.answer(kind, false, |_, _| None).is_none());
            assert_eq!(
                request.answer(kind, false, |_, _| Some((fixture(), false))),
                Some(fixture())
            );
            assert!(!saved("fixture").unwrap());
            assert_eq!(
                request.answer(kind, false, |_, _| Some((fixture(), true))),
                Some(fixture())
            );
            assert!(saved("fixture").unwrap());
            assert_eq!(
                request.answer(kind, false, |_, _| panic!("unexpected repeat prompt")),
                Some(fixture())
            );
            assert!(request
                .answer(Kind::Challenge, false, |_, _| None)
                .is_none());
            assert!(saved("fixture").unwrap());
            active.store(false, Ordering::Release);
            assert!(request
                .answer(kind, false, |_, _| panic!("ended session"))
                .is_none());
            active.store(true, Ordering::Release);
            assert!(request
                .answer(kind, true, |_, n| {
                    assert_eq!(n, 1);
                    None
                })
                .is_none());
            assert!(!saved("fixture").unwrap());
        }
    }

    #[test]
    fn installer_leaves_saved_credentials_alone_and_revalidates_before_release() {
        use std::sync::mpsc;

        let lock = crate::test_support::ENV_LOCK.blocking_lock();
        let temp = tempfile::tempdir().unwrap();
        let _env = crate::test_support::IsolatedEnv::new(lock, temp.path(), temp.path());
        let gate = AppLock::new(temp.path().to_owned());
        let profile = profile();
        let binding = binding(&profile, None).unwrap();
        login::save(&root(), &profile.id, &binding, b"saved fixture").unwrap();
        let active = AtomicBool::new(true);
        let recheck = Arc::new(AtomicBool::new(true));
        let (rejected, rejection) = mpsc::sync_channel(1);
        let context = Context {
            window: 0,
            revision: gate.login_revision().unwrap(),
            gate,
            english: true,
            profile,
            policy: PromptPolicy::Installer(InstallerPrompt {
                deadline: Instant::now() + Duration::from_secs(30),
                revalidate: {
                    let recheck = recheck.clone();
                    Arc::new(move || {
                        if recheck.load(Ordering::Acquire) {
                            Ok(())
                        } else {
                            Err(crate::plans::stale())
                        }
                    })
                },
                rejected,
            }),
        };
        let request = Request {
            context: &context,
            active: &active,
        };

        assert!(request
            .answer(Kind::Challenge, false, |_, _| panic!("unrecognized prompt"))
            .is_none());
        for retry in [false, true] {
            let entered = || Zeroizing::new(b"entered fixture".to_vec());
            assert_eq!(
                request.answer(Kind::Password, retry, |kind, notice| {
                    assert_eq!((kind, notice), (Kind::Password, 0));
                    Some((entered(), true))
                }),
                Some(entered())
            );
            assert_eq!(
                login::load(&root(), &context.profile.id, &binding)
                    .unwrap()
                    .unwrap()
                    .as_slice(),
                b"saved fixture"
            );
        }
        assert!(request.allow_reply());
        recheck.store(false, Ordering::Release);
        assert!(!request.allow_reply());
        assert_eq!(
            rejection.try_recv().unwrap().code,
            ssh_access_core::ErrorCode::PlanStale
        );
    }

    #[test]
    fn socket_checks_real_parent() {
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let file = dir.path().join("socket");
        let listener = UnixListener::bind(&file).unwrap();
        let _client = UnixStream::connect(&file).unwrap();
        let server = listener.accept().unwrap().0;
        assert!(!child_of(&server, std::process::id()));
        assert!(child_of(&server, unsafe { libc::getppid() } as u32));
    }
}
