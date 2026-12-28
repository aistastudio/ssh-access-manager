//! One signed authentication request on a fresh, directly pinned connection.
mod agent;

use super::{cancelled, pin_changed, pin_snapshot, PreviewWindow, ScanControl, ScanSession};
use crate::{
    commands,
    history::{Attempt, Kind, Status},
};
use russh::{
    client::{self, AuthResult},
    keys::{
        agent::AgentIdentity, ssh_key, Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg,
        PublicKey, PublicKeyOrCertificate,
    },
    Signer,
};
use ssh_access_core::{guard, hostkey, profiles::ServerProfile, CoreError, ErrorCode, Result};
use std::{
    cell::Cell,
    fs::File,
    future::Future,
    io::{self, Read},
    path::{Component, Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{lookup_host, TcpStream},
};
use zeroize::Zeroizing;

const MAX_IDENTITY_BYTES: usize = 64 * 1024;
const LOGIN_DEADLINE: Duration = Duration::from_secs(12);
const AGENT_LOGIN_DEADLINE: Duration = Duration::from_secs(42);
const CANCEL_POLL: Duration = Duration::from_millis(40);

#[derive(Clone, Copy)]
enum LoginMethod {
    Direct,
    Agent,
    PreviewBackup,
    PreviewBackupAgent,
}

impl LoginMethod {
    fn uses_agent(self) -> bool {
        matches!(self, Self::Agent | Self::PreviewBackupAgent)
    }
}

pub(super) fn authenticate(
    profile: &ServerProfile,
    path: &Path,
    fingerprint: &str,
    control: &ScanControl,
) -> Result<()> {
    authenticate_with(profile, path, fingerprint, control, LoginMethod::Direct)
}

pub(super) fn authenticate_agent(
    profile: &ServerProfile,
    path: &Path,
    fingerprint: &str,
    control: &ScanControl,
) -> Result<()> {
    authenticate_with(profile, path, fingerprint, control, LoginMethod::Agent)
}

pub(crate) fn authenticate_preview_backup(
    profile: &ServerProfile,
    path: &Path,
    fingerprint: &str,
    control: &ScanControl,
    use_agent: bool,
) -> Result<()> {
    if control.preview_window.is_none()
        || !control
            .session
            .as_ref()
            .is_some_and(|session| session.preview)
    {
        return Err(super::stale());
    }
    let method = if use_agent {
        LoginMethod::PreviewBackupAgent
    } else {
        LoginMethod::PreviewBackup
    };
    authenticate_with(profile, path, fingerprint, control, method)
}

fn authenticate_with(
    profile: &ServerProfile,
    path: &Path,
    fingerprint: &str,
    control: &ScanControl,
    method: LoginMethod,
) -> Result<()> {
    let kind = match method {
        LoginMethod::Direct => Kind::ReceiptLogin,
        LoginMethod::Agent => Kind::ReceiptAgentLogin,
        LoginMethod::PreviewBackup => Kind::PreviewBackup,
        LoginMethod::PreviewBackupAgent => Kind::PreviewBackupAgent,
    };
    let deadline = if method.uses_agent() {
        AGENT_LOGIN_DEADLINE
    } else {
        LOGIN_DEADLINE
    };
    let attempt = Attempt::profile(kind, profile)?;
    let result = (|| {
        control.check_remote_session()?;
        let identity = read_identity(path, fingerprint, &commands::approved_directories(), method)?;
        let snapshot = pin_snapshot(profile)?;
        let pin = decode_pin(&snapshot)?;
        let root = commands::app_paths().data_dir;
        let validate_target = || {
            let current = crate::changes::read_profile_snapshot(&root, profile)
                .map_err(|_| super::stale())?;
            if !super::trusted(&current) || pin_snapshot(&current)? != snapshot {
                return Err(pin_changed());
            }
            Ok(())
        };
        let login = Login {
            host: &profile.host,
            port: profile.port,
            user: &profile.user,
            pin,
            control,
            validate_target: &validate_target,
            auth_started: Cell::new(false),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| network_error())?;
        let prepare = async {
            if !method.uses_agent() {
                return Ok(Authentication::Direct(Arc::new(identity)));
            }
            validate_target()?;
            control.check_remote_session()?;
            let public = identity.public_key().clone();
            drop(identity);
            let signer = agent::prepare(&public, login.user, control).await?;
            Ok(Authentication::Agent { public, signer })
        };
        let result = runtime.block_on(login.run(deadline, prepare, login.connect()));
        // Russh tasks run solely on this current-thread runtime. Dropping it
        // abandons the connection even if russh's handle is pending in key
        // exchange or authentication. System DNS may still be unwinding.
        runtime.shutdown_background();
        result
    })();
    if control.stopped() {
        attempt.exit(None, true);
        return result.and_then(|()| Err(cancelled()));
    }
    attempt.complete(result, Status::Done)
}

fn invalid_identity() -> CoreError {
    CoreError::invalid(
        "Выбранный файл ключа не соответствует подтверждённому ключу или недоступен безопасно.",
    )
}

fn unsupported() -> CoreError {
    CoreError::new(
        ErrorCode::Unsupported,
        "Алгоритм ключа не поддерживается для отдельного входа.",
    )
}

fn network_error() -> CoreError {
    CoreError::io("Не удалось установить отдельное SSH-соединение.")
}

fn unknown() -> CoreError {
    CoreError::new(
        ErrorCode::ResultUnknown,
        "Не получен однозначный результат отдельного входа.",
    )
}

fn rejected() -> CoreError {
    CoreError::new(
        ErrorCode::AuthRejected,
        "SSH-сервер отклонил вход с выбранным ключом.",
    )
}

fn approved_path(path: &Path, approved: &[PathBuf]) -> Result<PathBuf> {
    let path = commands::display_path(guard::expand_home(path));
    if !path.is_absolute()
        || path.file_name().is_none()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(invalid_identity());
    }
    approved
        .iter()
        .find_map(|dir| {
            let dir = commands::display_path(guard::expand_home(dir));
            path_within(&path, &dir)
        })
        .ok_or_else(invalid_identity)
}

fn path_within(path: &Path, dir: &Path) -> Option<PathBuf> {
    if !dir.is_absolute() {
        return None;
    }
    #[cfg(windows)]
    return path.starts_with(dir).then(|| path.to_owned());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let directory = dir.symlink_metadata().ok()?;
        if !directory.is_dir() {
            return None;
        }
        // Resolve aliases above the approved root, such as /var on macOS.
        // The private file and all parts below the root are opened without
        // following symlinks.
        let canonical = dir.canonicalize().ok()?;
        let resolved = canonical.symlink_metadata().ok()?;
        if !resolved.is_dir()
            || resolved.dev() != directory.dev()
            || resolved.ino() != directory.ino()
        {
            return None;
        }
        if let Ok(relative) = path.strip_prefix(dir) {
            Some(canonical.join(relative))
        } else {
            path.starts_with(canonical).then(|| path.to_owned())
        }
    }
}

pub(super) fn inspect_key(path: &Path, approved: &[PathBuf]) -> Result<(PathBuf, (String, bool))> {
    let path = approved_path(path, approved)?;
    let file = open_private(&path).ok_or_else(invalid_identity)?;
    let identity =
        ssh_access_core::keys::openssh_public_header(file).ok_or_else(invalid_identity)?;
    Ok((path, identity))
}

fn load_identity(path: &Path, approved: &[PathBuf]) -> Result<PrivateKey> {
    let path = approved_path(path, approved)?;
    let file = open_private(&path).ok_or_else(invalid_identity)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_IDENTITY_BYTES + 1));
    file.take((MAX_IDENTITY_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid_identity())?;
    if bytes.len() > MAX_IDENTITY_BYTES {
        return Err(invalid_identity());
    }
    PrivateKey::from_openssh(bytes.as_slice()).map_err(|error| match error {
        ssh_key::Error::AlgorithmUnknown | ssh_key::Error::AlgorithmUnsupported { .. } => {
            unsupported()
        }
        _ => invalid_identity(),
    })
}

fn read_identity(
    path: &Path,
    fingerprint: &str,
    approved: &[PathBuf],
    method: LoginMethod,
) -> Result<PrivateKey> {
    let identity = load_identity(path, approved)?;
    if identity.fingerprint(HashAlg::Sha256).to_string() != fingerprint {
        return Err(invalid_identity());
    }
    match (method.uses_agent(), identity.is_encrypted()) {
        (false, true) => {
            return Err(CoreError::new(
                ErrorCode::KeyLocked,
                "Выбранный ключ зашифрован. Для отдельного входа нужен доступный ключ подписи.",
            ))
        }
        (true, false) => return Err(invalid_identity()),
        _ => {}
    }
    if !matches!(
        identity.algorithm(),
        Algorithm::Ed25519 | Algorithm::Ecdsa { .. } | Algorithm::Rsa { .. }
    ) {
        return Err(unsupported());
    }
    Ok(identity)
}

#[cfg(unix)]
fn open_private(path: &Path) -> Option<File> {
    use std::{
        ffi::CString,
        fs::OpenOptions,
        mem::MaybeUninit,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::{
                ffi::OsStrExt,
                fs::{MetadataExt, OpenOptionsExt},
            },
        },
    };

    let dir_flags = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags(dir_flags)
        .open("/")
        .ok()?;
    let mut parts = path.components();
    if parts.next()? != Component::RootDir {
        return None;
    }
    let mut parts = parts.peekable();
    while let Some(Component::Normal(name)) = parts.next() {
        let name = CString::new(name.as_bytes()).ok()?;
        let last = parts.peek().is_none();
        let mut candidate = MaybeUninit::<libc::stat>::uninit();
        let flags = if last {
            // Avoid opening devices even briefly and reject a replaced entry
            // below by checking the opened inode before reading any bytes.
            if unsafe {
                libc::fstatat(
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    candidate.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
                || unsafe { candidate.assume_init_ref() }.st_mode & libc::S_IFMT != libc::S_IFREG
            {
                return None;
            }
            libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC
        } else {
            dir_flags
        };
        // Each component is looked up relative to a directory we opened
        // without following links. A rename cannot redirect the open.
        let fd =
            unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | flags) };
        if fd < 0 {
            return None;
        }
        let file = unsafe { File::from_raw_fd(fd) };
        if !last {
            directory = file;
            continue;
        }
        let before = unsafe { candidate.assume_init() };
        let meta = file.metadata().ok()?;
        return (meta.is_file()
            && meta.dev() == before.st_dev as u64
            && meta.ino() == before.st_ino as u64
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o077 == 0
            && meta.nlink() == 1
            && meta.len() <= MAX_IDENTITY_BYTES as u64
            && private_acl(&file))
        .then_some(file);
    }
    None
}

#[cfg(target_os = "macos")]
fn private_acl(file: &File) -> bool {
    use std::{ffi::c_void, os::fd::AsRawFd, ptr};
    extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_int) -> *mut c_void;
        fn acl_get_entry(acl: *mut c_void, id: libc::c_int, entry: *mut *mut c_void)
            -> libc::c_int;
        fn acl_free(obj: *mut c_void) -> libc::c_int;
    }
    const ACL_TYPE_EXTENDED: libc::c_int = 0x100;
    const ACL_FIRST_ENTRY: libc::c_int = 0;
    // macOS extended ACLs can grant rights beyond the POSIX mode bits.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT);
    }
    let mut entry = ptr::null_mut();
    let empty = unsafe { acl_get_entry(acl, ACL_FIRST_ENTRY, &mut entry) } == -1
        && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL);
    unsafe { acl_free(acl) };
    empty
}

#[cfg(all(unix, not(target_os = "macos")))]
fn private_acl(_: &File) -> bool {
    // POSIX ACL grants to other users are masked by the file's group bits.
    true
}

fn decode_pin(snapshot: &str) -> Result<PublicKey> {
    let records = hostkey::parse_known_hosts(snapshot);
    let [record] = records.as_slice() else {
        return Err(pin_changed());
    };
    if record.marker.is_some() || record.key_type.contains("-cert-") {
        return Err(pin_changed());
    }
    let key = PublicKey::from_bytes(&record.blob).map_err(|_| unsupported())?;
    if key.algorithm().as_str() != record.key_type
        || !key.to_bytes().is_ok_and(|blob| blob == record.blob)
    {
        return Err(pin_changed());
    }
    Ok(key)
}

struct PinnedHost {
    key: PublicKey,
    mismatch: Arc<AtomicBool>,
}

impl client::Handler for PinnedHost {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        presented: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let matched = matches!(presented, PublicKeyOrCertificate::PublicKey { key, .. }
            if key.key_data() == self.key.key_data());
        if !matched {
            self.mismatch.store(true, Ordering::Release);
        }
        Ok(matched)
    }

    async fn check_server_key_rekey(
        &mut self,
        rekey: client::RekeyServerKey<'_>,
    ) -> std::result::Result<bool, Self::Error> {
        self.check_server_key(rekey.presented).await
    }
}

struct SessionStream<S> {
    stream: S,
    stop: Arc<AtomicBool>,
    session: ScanSession,
    preview_window: Option<PreviewWindow>,
}

impl<S> SessionStream<S> {
    fn new(stream: S, control: &ScanControl) -> Result<Self> {
        let session = control.session.clone().ok_or_else(super::stale)?;
        Ok(Self {
            stream,
            stop: control.stop.clone(),
            session,
            preview_window: control.preview_window.clone(),
        })
    }

    fn allow_write(&self) -> io::Result<()> {
        // Russh writes in its own task after authentication has been queued.
        // A stopped or relocked operation must also lose permission here.
        if !self.stop.load(Ordering::Acquire) && self.session.check().is_err() {
            self.stop.store(true, Ordering::Release);
        }
        if self.stop.load(Ordering::Acquire)
            || self
                .preview_window
                .as_ref()
                .is_some_and(|window| window.check().is_err())
        {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SessionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SessionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.allow_write()?;
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.allow_write()?;
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

enum Authentication {
    Direct(Arc<PrivateKey>),
    Agent {
        public: PublicKey,
        signer: agent::AgentSigner,
    },
}

impl Authentication {
    fn algorithm(&self) -> Algorithm {
        match self {
            Self::Direct(identity) => identity.algorithm(),
            Self::Agent { public, .. } => public.algorithm(),
        }
    }
}

struct AgentAuthError(CoreError);

impl From<russh::SendError> for AgentAuthError {
    fn from(_: russh::SendError) -> Self {
        Self(unknown())
    }
}

struct PinnedAgent<'a> {
    signer: agent::AgentSigner,
    validate_target: &'a (dyn Fn() -> Result<()> + Sync),
}

impl Signer for PinnedAgent<'_> {
    type Error = AgentAuthError;

    async fn auth_sign(
        &mut self,
        key: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, Self::Error> {
        // The server can delay its reply to the unsigned offer. Recheck
        // the target before asking the agent and again before sending its signature.
        (self.validate_target)().map_err(AgentAuthError)?;
        let signed = self.signer.auth_sign(key, hash_alg, to_sign).await;
        (self.validate_target)().map_err(AgentAuthError)?;
        signed.map_err(|error| {
            AgentAuthError(match error {
                agent::SignError::Transport => unknown(),
                agent::SignError::Agent => CoreError::new(
                    ErrorCode::AgentSignFailed,
                    "Агент SSH не предоставил действительную подпись выбранным ключом.",
                ),
            })
        })
    }
}

fn confirmed_agent_result(
    result: std::result::Result<AuthResult, AgentAuthError>,
    signed: bool,
) -> Result<AuthResult> {
    // Russh can surface an authentication reply to the unsigned offer.
    // Both checks require a verified signature from the selected identity.
    match result {
        Ok(
            AuthResult::Success
            | AuthResult::Failure {
                partial_success: true,
                ..
            },
        ) if !signed => Err(unknown()),
        result => result.map_err(|error| error.0),
    }
}

struct Login<'a> {
    host: &'a str,
    port: u16,
    user: &'a str,
    pin: PublicKey,
    control: &'a ScanControl,
    validate_target: &'a (dyn Fn() -> Result<()> + Sync),
    auth_started: Cell<bool>,
}

impl Login<'_> {
    async fn run<S>(
        &self,
        deadline: Duration,
        prepare: impl Future<Output = Result<Authentication>>,
        connect: impl Future<Output = Result<S>>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        tokio::select! {
            biased;
            error = self.watch_session() => Err(error),
            result = tokio::time::timeout(deadline, self.exchange(prepare, connect)) => {
                result.unwrap_or_else(|_| Err(if self.auth_started.get() { unknown() } else { network_error() }))
            }
        }
    }

    async fn watch_session(&self) -> CoreError {
        loop {
            if let Err(error) = self.control.check_remote_session() {
                return error;
            }
            tokio::time::sleep(CANCEL_POLL).await;
        }
    }

    async fn connect(&self) -> Result<TcpStream> {
        let address = lookup_host((self.host, self.port))
            .await
            .map_err(|_| network_error())?
            .next()
            .ok_or_else(network_error)?;
        (self.validate_target)()?;
        self.control.check_remote_session()?;
        TcpStream::connect(address)
            .await
            .map_err(|_| network_error())
    }

    async fn exchange<S>(
        &self,
        prepare: impl Future<Output = Result<Authentication>>,
        connect: impl Future<Output = Result<S>>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut config = client::Config::default();
        config.max_channels = 0;
        let algorithm = self.pin.algorithm();
        let rsa_host = algorithm.clone().is_rsa();
        let host_algorithms: Vec<_> = config
            .preferred
            .key
            .iter()
            .filter(|candidate| {
                if rsa_host {
                    matches!(candidate, Algorithm::Rsa { hash: Some(_) })
                } else {
                    **candidate == algorithm
                }
            })
            .cloned()
            .collect();
        if host_algorithms.is_empty() {
            return Err(unsupported());
        }
        config.preferred.key = host_algorithms.into();
        config.preferred.host_key_certificates = Default::default();

        let authentication = prepare.await?;
        let socket = SessionStream::new(connect.await?, self.control)?;
        let mismatch = Arc::new(AtomicBool::new(false));
        let handler = PinnedHost {
            key: self.pin.clone(),
            mismatch: mismatch.clone(),
        };
        let mut session = client::connect_stream(Arc::new(config), socket, handler)
            .await
            .map_err(|error| match error {
                russh::Error::UnknownKey
                | russh::Error::WrongServerSig
                | russh::Error::NoCommonAlgo {
                    kind: russh::AlgorithmKind::Key,
                    ..
                } => pin_changed(),
                russh::Error::NoCommonAlgo { .. } => unsupported(),
                _ => network_error(),
            })?;
        let rsa_hash = if authentication.algorithm().is_rsa() {
            match session.best_supported_rsa_hash().await.map_err(|_| {
                if mismatch.load(Ordering::Acquire) {
                    pin_changed()
                } else {
                    network_error()
                }
            })? {
                Some(Some(hash)) => Some(hash),
                // Stay with SHA-2 even when the server omits the extension.
                None => Some(HashAlg::Sha512),
                Some(None) => return Err(unsupported()),
            }
        } else {
            None
        };
        (self.validate_target)()?;
        self.control.check_remote_session()?;
        self.auth_started.set(true);
        let result = match authentication {
            Authentication::Direct(identity) => {
                let key = PrivateKeyWithHashAlg::new(identity, rsa_hash);
                session
                    .authenticate_publickey_direct(self.user, key)
                    .await
                    .map_err(|_| unknown())
            }
            Authentication::Agent { public, signer } => {
                let mut signer = PinnedAgent {
                    signer,
                    validate_target: self.validate_target,
                };
                let result = session
                    .authenticate_publickey_with(self.user, public, rsa_hash, &mut signer)
                    .await;
                confirmed_agent_result(result, signer.signer.signed())
            }
        };
        self.control.check_remote_session()?;
        if mismatch.load(Ordering::Acquire) {
            return Err(pin_changed());
        }
        match result {
            Ok(AuthResult::Success) => Ok(()),
            Ok(AuthResult::Failure {
                partial_success: true,
                ..
            }) => Err(CoreError::new(
                ErrorCode::PartialCoverage,
                "SSH-сервер требует дополнительные способы аутентификации для отдельного входа.",
            )),
            Ok(AuthResult::Failure {
                remaining_methods, ..
            }) if !remaining_methods.is_empty() => Err(rejected()),
            // Russh also returns an empty failure when the reply channel
            // closes. NoAuthMethod is the explicit empty server rejection.
            Ok(AuthResult::Failure { .. })
                if matches!(session.await, Err(russh::Error::NoAuthMethod)) =>
            {
                Err(rejected())
            }
            Ok(AuthResult::Failure { .. }) => Err(unknown()),
            Err(error) => Err(error),
        }
    }
}

#[cfg(windows)]
pub(super) fn pin_directory(path: &Path) -> Option<Vec<File>> {
    windows_walk(path, true).map(|(directories, _)| directories)
}

#[cfg(windows)]
fn windows_walk(path: &Path, include_final_dir: bool) -> Option<(Vec<File>, PathBuf)> {
    use std::{
        fs::OpenOptions,
        os::windows::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
        path::Prefix,
    };
    use windows::{
        core::PCWSTR,
        Win32::Storage::FileSystem::{
            GetDriveTypeW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ,
        },
    };

    let mut parts = path.components();
    let Component::Prefix(prefix) = parts.next()? else {
        return None;
    };
    let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = prefix.kind() else {
        return None;
    };
    if parts.next()? != Component::RootDir {
        return None;
    }
    let drive_root = [u16::from(drive), b':' as u16, b'\\' as u16, 0];
    const DRIVE_FIXED: u32 = 3;
    if unsafe { GetDriveTypeW(PCWSTR(drive_root.as_ptr())) } != DRIVE_FIXED {
        return None;
    }

    // Verbatim paths prevent DOS device-name and trailing-dot aliases. Hold
    // every ancestor open without delete sharing so it cannot be replaced
    // while resolving a child. Reject any NTFS reparse point on the path.
    let mut full = PathBuf::from(format!(r"\\?\{}:\", drive as char));
    let mut parents = Vec::new();
    let mut parts = parts.peekable();
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            return None;
        };
        if name
            .encode_wide()
            .any(|c| [0, b':' as u16, b'/' as u16, b'\\' as u16].contains(&c))
        {
            return None;
        }
        full.push(name);
        if include_final_dir || parts.peek().is_some() {
            let directory = OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES.0 | FILE_LIST_DIRECTORY.0)
                .share_mode(FILE_SHARE_READ.0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
                .open(&full)
                .ok()?;
            let meta = directory.metadata().ok()?;
            if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
                return None;
            }
            parents.push(directory);
        }
    }
    Some((parents, full))
}

#[cfg(windows)]
pub(super) fn open_public(path: &Path) -> Option<File> {
    open_windows_file(path)
}

#[cfg(windows)]
fn open_windows_file(path: &Path) -> Option<File> {
    use std::{
        fs::OpenOptions,
        os::windows::{
            fs::{MetadataExt, OpenOptionsExt},
            io::AsRawHandle,
        },
    };
    use windows::Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{
            GetFileType, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_SHARE_READ, FILE_TYPE_DISK,
        },
    };

    let (_parents, path) = windows_walk(path, false)?;
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(&path)
        .ok()?;
    let meta = file.metadata().ok()?;
    (meta.is_file()
        && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
        && unsafe { GetFileType(HANDLE(file.as_raw_handle())) } == FILE_TYPE_DISK)
        .then_some(file)
}

#[cfg(windows)]
fn open_private(path: &Path) -> Option<File> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION},
    };

    let file = open_windows_file(path)?;
    if file.metadata().ok()?.len() > MAX_IDENTITY_BYTES as u64 {
        return None;
    }
    let handle = HANDLE(file.as_raw_handle());
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(handle, &mut information) }.ok()?;
    (information.nNumberOfLinks == 1 && windows_private_acl(handle) == Some(true)).then_some(file)
}

#[cfg(windows)]
fn windows_private_acl(handle: windows::Win32::Foundation::HANDLE) -> Option<bool> {
    use std::{
        mem::{size_of, size_of_val},
        os::windows::io::{FromRawHandle, OwnedHandle},
        ptr,
    };
    use windows::Win32::{
        Foundation::{LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL},
        Security::{
            AclSizeInformation,
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            EqualSid, GetAce, GetAclInformation, GetTokenInformation, IsWellKnownSid, TokenUser,
            WinBuiltinAdministratorsSid, WinLocalSystemSid, ACCESS_ALLOWED_ACE, ACE_HEADER,
            ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    struct Descriptor(PSECURITY_DESCRIPTOR);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            if !self.0 .0.is_null() {
                unsafe { LocalFree(Some(HLOCAL(self.0 .0))) };
            }
        }
    }

    // Query security metadata from the opened file and native process token.
    // These OS APIs validate the descriptor and return aligned ACE/SID pointers.
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
        let _owned_token = OwnedHandle::from_raw_handle(token.0);
        let mut storage = [0usize; 32];
        let buffer = storage.as_mut_ptr().cast();
        let mut token_size = 0;
        GetTokenInformation(
            token,
            TokenUser,
            Some(buffer),
            size_of_val(&storage) as u32,
            &mut token_size,
        )
        .ok()?;
        let user = (*buffer.cast::<TOKEN_USER>()).User.Sid;

        let mut descriptor = Descriptor(PSECURITY_DESCRIPTOR::default());
        let mut owner = PSID::default();
        let mut acl = ptr::null_mut();
        if GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut acl),
            None,
            Some(&mut descriptor.0),
        ) != ERROR_SUCCESS
            || owner.0.is_null()
            || acl.is_null()
            || EqualSid(owner, user).is_err()
        {
            return Some(false);
        }

        let mut info = ACL_SIZE_INFORMATION::default();
        GetAclInformation(
            acl,
            ptr::from_mut(&mut info).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
        .ok()?;
        const ACCESS_ALLOWED: u8 = 0;
        const ACCESS_DENIED: u8 = 1;
        for index in 0..info.AceCount {
            let mut ace = ptr::null_mut();
            GetAce(acl, index, &mut ace).ok()?;
            let header = &*ace.cast::<ACE_HEADER>();
            match header.AceType {
                ACCESS_DENIED => (),
                ACCESS_ALLOWED
                    if usize::from(header.AceSize) >= size_of::<ACCESS_ALLOWED_ACE>() =>
                {
                    let allow = &*ace.cast::<ACCESS_ALLOWED_ACE>();
                    let sid = PSID(ptr::from_ref(&allow.SidStart).cast_mut().cast());
                    if EqualSid(sid, owner).is_err()
                        && !IsWellKnownSid(sid, WinLocalSystemSid).as_bool()
                        && !IsWellKnownSid(sid, WinBuiltinAdministratorsSid).as_bool()
                    {
                        return Some(false);
                    }
                }
                // Other allow ACE shapes need separate parsing. Fail closed.
                _ => return Some(false),
            }
        }
    }
    Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_lock::managed_plan::{fixture_gate, fixture_relock, session_revision};
    use russh::{
        keys::{signature, ssh_encoding::Encode, ssh_key::private::Ed25519Keypair},
        server::{self, Auth, VerifiedPublicKey},
    };
    use std::sync::{atomic::AtomicUsize, Mutex};
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};

    fn fixture_key(seed: u8) -> PrivateKey {
        PrivateKey::new(
            Ed25519Keypair::from_seed(&[seed; 32]).into(),
            "receipt fixture",
        )
        .unwrap()
    }

    fn fixture_control(root: &Path) -> ScanControl {
        let gate = fixture_gate(root).unwrap();
        ScanControl::for_receipt(&gate, session_revision(&gate).unwrap())
    }

    fn stale_at_validation(stale_at: Option<usize>) -> impl Fn() -> Result<()> + Sync {
        let validations = AtomicUsize::new(0);
        move || {
            if Some(validations.fetch_add(1, Ordering::Relaxed)) == stale_at {
                Err(super::super::stale())
            } else {
                Ok(())
            }
        }
    }

    fn field(value: &[u8], buffer: &mut Vec<u8>) {
        buffer.extend_from_slice(&(value.len() as u32).to_be_bytes());
        buffer.extend_from_slice(value);
    }

    #[derive(Clone, Copy)]
    enum Reply {
        Accept,
        RejectOffer,
        Reject,
        RejectEmpty,
        Partial,
        Disconnect,
    }

    struct Peer {
        expected: PublicKey,
        reply: Reply,
        seen: Arc<Mutex<Vec<&'static str>>>,
    }

    impl server::Handler for Peer {
        type Error = russh::Error;

        async fn auth_none(&mut self, _: &str) -> std::result::Result<Auth, Self::Error> {
            self.seen.lock().unwrap().push("none");
            Ok(Auth::reject())
        }

        async fn auth_password(
            &mut self,
            _: &str,
            _: &str,
        ) -> std::result::Result<Auth, Self::Error> {
            self.seen.lock().unwrap().push("password");
            Ok(Auth::reject())
        }

        async fn auth_publickey_offered(
            &mut self,
            user: &str,
            offer: server::PublicKeyOffer<'_>,
        ) -> std::result::Result<Auth, Self::Error> {
            assert_eq!(user, "receipt");
            assert_eq!(offer.public_key.key_data(), self.expected.key_data());
            self.seen.lock().unwrap().push("offered");
            if matches!(self.reply, Reply::RejectOffer) {
                Ok(Auth::reject())
            } else {
                Ok(Auth::Accept)
            }
        }

        async fn auth_publickey(
            &mut self,
            user: &str,
            key: VerifiedPublicKey<'_>,
        ) -> std::result::Result<Auth, Self::Error> {
            assert_eq!(user, "receipt");
            assert_eq!(key.public_key.key_data(), self.expected.key_data());
            self.seen.lock().unwrap().push("signed");
            match self.reply {
                Reply::Accept => Ok(Auth::Accept),
                Reply::RejectOffer => panic!("the rejected offer must not be signed"),
                Reply::Reject => Ok(Auth::reject()),
                Reply::RejectEmpty => Ok(Auth::Reject {
                    proceed_with_methods: Some(russh::MethodSet::empty()),
                    partial_success: false,
                }),
                Reply::Partial => Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: true,
                }),
                Reply::Disconnect => Err(russh::Error::Disconnect),
            }
        }

        async fn channel_open_session(
            &mut self,
            _: russh::Channel<server::Msg>,
            _: server::ChannelOpenHandle,
            _: &mut server::Session,
        ) -> std::result::Result<(), Self::Error> {
            self.seen.lock().unwrap().push("channel");
            Ok(())
        }
    }

    async fn exchange_fixture(
        reply: Reply,
        pin_matches: bool,
        stale_on_auth: bool,
    ) -> (Result<()>, Vec<&'static str>) {
        let temp = tempfile::tempdir().unwrap();
        let control = fixture_control(temp.path());
        exchange_with_fixture(
            reply,
            pin_matches,
            stale_at_validation(stale_on_auth.then_some(1)),
            None,
            &control,
        )
        .await
    }

    async fn exchange_with_fixture(
        reply: Reply,
        pin_matches: bool,
        validate_target: impl Fn() -> Result<()> + Sync,
        agent_stream: Option<DuplexStream>,
        control: &ScanControl,
    ) -> (Result<()>, Vec<&'static str>) {
        let identity = fixture_key(29);
        let host_key = fixture_key(17);
        let pin = if pin_matches {
            host_key.public_key().clone()
        } else {
            fixture_key(18).public_key().clone()
        };
        let (client_stream, server_stream) = duplex(64 * 1024);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let peer = Peer {
            expected: identity.public_key().clone(),
            reply,
            seen: seen.clone(),
        };
        let mut server_config = server::Config::default();
        server_config.keys = vec![host_key];
        server_config.auth_rejection_time = Duration::ZERO;
        let server_config = Arc::new(server_config);
        let server = tokio::spawn(async move {
            if let Ok((_, protocol)) =
                server::start_stream(server_config, server_stream, peer).await
            {
                let _ = protocol.await;
            }
        });
        let login = Login {
            host: "127.0.0.1",
            port: 22,
            user: "receipt",
            pin,
            control,
            auth_started: Cell::new(false),
            validate_target: &validate_target,
        };
        let prepare = async {
            match agent_stream {
                Some(stream) => {
                    let public = identity.public_key().clone();
                    let signer =
                        agent::prepare_fixture(&public, login.user, login.control, stream).await?;
                    Ok(Authentication::Agent { signer, public })
                }
                None => Ok(Authentication::Direct(Arc::new(identity))),
            }
        };
        let result = login
            .run(Duration::from_secs(3), prepare, async {
                (login.validate_target)()?;
                login.control.check_remote_session()?;
                Ok(client_stream)
            })
            .await;
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
        let events = seen.lock().unwrap().clone();
        (result, events)
    }

    #[tokio::test]
    async fn verifies_one_signed_auth_without_any_channel() {
        let (result, events) = exchange_fixture(Reply::Accept, true, false).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(events, ["offered", "signed"]);
    }

    async fn serve_agent_fixture(mut stream: DuplexStream, sign: bool) -> bool {
        let identity = fixture_key(29);
        let selected = identity.public_key().to_bytes().unwrap();
        assert_eq!(stream.read_u32().await.unwrap(), 1);
        assert_eq!(stream.read_u8().await.unwrap(), 11);
        let mut identities = vec![12];
        identities.extend_from_slice(&2u32.to_be_bytes());
        for key in [
            fixture_key(30).public_key().to_bytes().unwrap(),
            selected.clone(),
        ] {
            field(&key, &mut identities);
            field(b"fixture", &mut identities);
        }
        stream.write_u32(identities.len() as u32).await.unwrap();
        stream.write_all(&identities).await.unwrap();
        let length = match stream.read_u32().await {
            Ok(length) => length,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return false,
            Err(error) => panic!("{error:?}"),
        };
        assert_eq!(stream.read_u8().await.unwrap(), 13);
        assert_eq!(stream.read_u32().await.unwrap() as usize, selected.len());
        let mut key = vec![0; selected.len()];
        stream.read_exact(&mut key).await.unwrap();
        assert_eq!(key, selected);
        let payload_length = stream.read_u32().await.unwrap();
        assert_eq!(length, 13 + key.len() as u32 + payload_length);
        let mut payload = vec![0; payload_length as usize];
        stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(stream.read_u32().await.unwrap(), 0);
        let mut reply = vec![5];
        if sign {
            let signature: ssh_key::Signature =
                signature::Signer::try_sign(&identity, &payload).unwrap();
            let mut blob = Vec::new();
            signature.encode(&mut blob).unwrap();
            reply[0] = 14;
            field(&blob, &mut reply);
        }
        stream.write_u32(reply.len() as u32).await.unwrap();
        stream.write_all(&reply).await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        true
    }

    #[tokio::test]
    async fn agent_signs_only_the_selected_key_for_the_pinned_peer() {
        for (reply, pin_matches, stale_at, accepts_sign, expected_error, expected_events) in [
            (
                Reply::Accept,
                true,
                None,
                true,
                None,
                &["offered", "signed"][..],
            ),
            (
                Reply::Accept,
                true,
                None,
                false,
                Some(ErrorCode::AgentSignFailed),
                &["offered"][..],
            ),
            (
                Reply::RejectOffer,
                true,
                None,
                true,
                Some(ErrorCode::AuthRejected),
                &["offered"][..],
            ),
            (
                Reply::Accept,
                true,
                Some(2),
                true,
                Some(ErrorCode::PlanStale),
                &["offered"][..],
            ),
            (
                Reply::Accept,
                false,
                None,
                true,
                Some(ErrorCode::HostKeyChanged),
                &[][..],
            ),
        ] {
            // AppLock initialization performs password derivation. Its duration
            // under parallel test load is independent of the protocol deadline.
            let temp = tempfile::tempdir().unwrap();
            let control = fixture_control(temp.path());
            let (agent_client, agent_server) = duplex(64 * 1024);
            let ((result, events), sign_requested) =
                tokio::time::timeout(Duration::from_secs(8), async {
                    tokio::join!(
                        exchange_with_fixture(
                            reply,
                            pin_matches,
                            stale_at_validation(stale_at),
                            Some(agent_client),
                            &control
                        ),
                        serve_agent_fixture(agent_server, accepts_sign),
                    )
                })
                .await
                .unwrap();

            assert_eq!(result.err().map(|error| error.code), expected_error);
            assert_eq!(events, expected_events);
            assert_eq!(
                sign_requested,
                matches!(expected_error, None | Some(ErrorCode::AgentSignFailed))
            );
        }
    }

    #[tokio::test]
    async fn preview_cancellation_blocks_a_verified_signature_queued_by_russh() {
        let temp = tempfile::tempdir().unwrap();
        let gate = crate::app_lock::AppLock::new(temp.path().into());
        let start = std::time::Instant::now();
        let control = ScanControl::for_preview_backup(
            0..u64::MAX,
            start..start + Duration::from_secs(8),
            &gate,
            0,
        );
        let validations = AtomicUsize::new(0);
        let validate_target = || {
            // Cancel during the target check after the agent has verified its
            // reply. Returning Ok lets russh queue that signature for writing.
            if validations.fetch_add(1, Ordering::Relaxed) == 3 {
                control.cancel();
            }
            Ok(())
        };
        let (agent_client, agent_server) = duplex(64 * 1024);
        let ((result, events), sign_requested) =
            tokio::time::timeout(Duration::from_secs(8), async {
                tokio::join!(
                    exchange_with_fixture(
                        Reply::Accept,
                        true,
                        validate_target,
                        Some(agent_client),
                        &control
                    ),
                    serve_agent_fixture(agent_server, true),
                )
            })
            .await
            .unwrap();
        assert!(sign_requested);
        assert_eq!(validations.load(Ordering::Relaxed), 4);
        assert_eq!(result.unwrap_err().code, ErrorCode::InvalidInput);
        assert_eq!(events, ["offered"]);
    }

    #[test]
    fn rejects_server_success_without_a_verified_agent_signature() {
        assert_eq!(
            confirmed_agent_result(Ok(AuthResult::Success), false)
                .unwrap_err()
                .code,
            ErrorCode::ResultUnknown
        );
        assert_eq!(
            confirmed_agent_result(Ok(AuthResult::Success), true).unwrap(),
            AuthResult::Success
        );
    }

    #[tokio::test]
    async fn blocks_a_mismatched_host_or_stale_profile_before_authentication() {
        for (pin_matches, stale_on_auth, code) in [
            (false, false, ErrorCode::HostKeyChanged),
            (true, true, ErrorCode::PlanStale),
        ] {
            let (result, events) =
                exchange_fixture(Reply::Accept, pin_matches, stale_on_auth).await;
            assert_eq!(result.unwrap_err().code, code);
            assert!(events.is_empty());
        }
    }

    #[tokio::test]
    async fn separates_rejection_partial_success_and_an_ambiguous_drop() {
        for (reply, code) in [
            (Reply::Reject, ErrorCode::AuthRejected),
            (Reply::RejectEmpty, ErrorCode::AuthRejected),
            (Reply::Partial, ErrorCode::PartialCoverage),
            (Reply::Disconnect, ErrorCode::ResultUnknown),
        ] {
            let (result, events) = exchange_fixture(reply, true, false).await;
            assert_eq!(result.unwrap_err().code, code);
            assert_eq!(events, ["offered", "signed"]);
        }
    }

    #[tokio::test]
    async fn stops_a_stalled_handshake_on_cancel_or_deadline() {
        for cancel in [true, false] {
            let (client_stream, mut server_stream) = duplex(64 * 1024);
            let identity = Arc::new(fixture_key(29));
            let temp = tempfile::tempdir().unwrap();
            let control = fixture_control(temp.path());
            let login = Login {
                host: "127.0.0.1",
                port: 22,
                user: "receipt",
                pin: fixture_key(17).public_key().clone(),
                control: &control,
                auth_started: Cell::new(false),
                validate_target: &|| Ok(()),
            };
            let deadline = if cancel {
                Duration::from_secs(3)
            } else {
                Duration::from_millis(100)
            };
            let prepare = std::future::ready(Ok(Authentication::Direct(identity)));
            let (result, ()) = tokio::join!(
                login.run(deadline, prepare, async { Ok(client_stream) }),
                async {
                    tokio::time::timeout(Duration::from_secs(3), server_stream.read_u8())
                        .await
                        .unwrap()
                        .unwrap();
                    if cancel {
                        control.cancel();
                    } else {
                        tokio::time::sleep(deadline * 2).await;
                    }
                }
            );
            assert_eq!(
                result.unwrap_err().code,
                if cancel {
                    ErrorCode::InvalidInput
                } else {
                    ErrorCode::Io
                }
            );
            assert!(!login.auth_started.get());
        }
    }

    #[tokio::test]
    async fn cancellation_and_relock_deny_already_queued_writes() {
        for cancel in [true, false] {
            let temp = tempfile::tempdir().unwrap();
            let gate = fixture_gate(temp.path()).unwrap();
            let control = ScanControl::for_receipt(&gate, session_revision(&gate).unwrap());
            let (stream, mut peer) = duplex(64);
            let mut socket = SessionStream::new(stream, &control).unwrap();
            socket
                .write_all(b"allowed before cancellation")
                .await
                .unwrap();
            let mut read = [0; 27];
            peer.read_exact(&mut read).await.unwrap();
            assert_eq!(&read, b"allowed before cancellation");
            if cancel {
                control.cancel();
            } else {
                fixture_relock(&gate).unwrap();
            }
            assert_eq!(
                socket
                    .write_all(b"blocked pending write")
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            drop(socket);
            assert_eq!(peer.read(&mut read).await.unwrap(), 0);
            assert!(control.stopped());
        }
    }

    #[tokio::test]
    async fn preview_expiry_stops_authentication_and_denies_queued_writes() {
        use crate::app_lock::AppLock;
        use std::time::Instant;

        let temp = tempfile::tempdir().unwrap();
        let gate = AppLock::new(temp.path().into());
        let (client_stream, _silent_peer) = duplex(64 * 1024);
        let start = Instant::now();
        let control = ScanControl::for_preview_backup(
            0..u64::MAX,
            start..start + Duration::from_millis(100),
            &gate,
            0,
        );
        let login = Login {
            host: "127.0.0.1",
            port: 22,
            user: "preview",
            pin: fixture_key(17).public_key().clone(),
            control: &control,
            auth_started: Cell::new(false),
            validate_target: &|| Ok(()),
        };
        let identity = Arc::new(fixture_key(29));
        let result = login
            .run(
                Duration::from_secs(3),
                std::future::ready(Ok(Authentication::Direct(identity))),
                async { Ok(client_stream) },
            )
            .await;
        assert_eq!(result.unwrap_err().code, ErrorCode::PlanStale);
        assert!(!login.auth_started.get());

        let (stream, mut peer) = duplex(64);
        let mut socket = SessionStream::new(stream, &control).unwrap();
        let error = socket
            .write_all(b"expired pending write")
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        drop(socket);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn rejects_certificate_even_for_the_exact_pinned_public_key() {
        use ssh_key::certificate::{Builder, CertType};
        let key = fixture_key(94).public_key().clone();
        let mut builder = Builder::new([42; 16], key.key_data().clone(), 1, 100).unwrap();
        builder
            .cert_type(CertType::Host)
            .unwrap()
            .all_principals_valid()
            .unwrap();
        let cert = builder.sign(&fixture_key(95)).unwrap();
        let mismatch = Arc::new(AtomicBool::new(false));
        let mut handler = PinnedHost {
            key,
            mismatch: mismatch.clone(),
        };
        assert!(
            !client::Handler::check_server_key(&mut handler, &cert.into())
                .await
                .unwrap()
        );
        assert!(mismatch.load(Ordering::Acquire));
    }

    #[cfg(unix)]
    #[test]
    fn checks_private_key_path_permissions_and_fingerprint() {
        use std::{
            fs,
            os::unix::fs::{symlink, PermissionsExt},
        };
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().canonicalize().unwrap();
        let allowed = [dir.clone()];
        let key = fixture_key(29);
        let path = dir.join("identity");
        let encoded = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        guard::write_private_file(&path, encoded.as_str()).unwrap();
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let direct = LoginMethod::Direct;
        assert!(read_identity(&path, &fingerprint, &allowed, direct).is_ok());
        assert!(read_identity(&path, &fingerprint, &[], direct).is_err());
        assert!(read_identity(&path, "SHA256:other", &allowed, direct).is_err());
        assert_eq!(
            read_identity(&path, &fingerprint, &allowed, LoginMethod::Agent)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        symlink(&path, dir.join("key-link")).unwrap();
        assert!(read_identity(&dir.join("key-link"), &fingerprint, &allowed, direct).is_err());
        fs::create_dir(dir.join("child")).unwrap();
        fs::rename(&path, dir.join("child/key")).unwrap();
        symlink(dir.join("child"), dir.join("dir-link")).unwrap();
        assert!(read_identity(&dir.join("dir-link/key"), &fingerprint, &allowed, direct).is_err());
        let path = dir.join("child/key");
        let alias = dir.join("parent-alias");
        symlink(&dir, &alias).unwrap();
        assert!(read_identity(
            &alias.join("child/key"),
            &fingerprint,
            &[alias.join("child")],
            LoginMethod::PreviewBackup,
        )
        .is_ok());
        assert!(read_identity(
            &dir.join("dir-link/key"),
            &fingerprint,
            &[dir.join("dir-link")],
            LoginMethod::PreviewBackup,
        )
        .is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_identity(&path, &fingerprint, &allowed, direct).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn encrypted_identity_matches_public_fingerprint_but_cannot_sign() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let key = fixture_key(29);
        let mut envelope = b"openssh-key-v1\0".to_vec();
        field(b"aes256-ctr", &mut envelope);
        field(b"bcrypt", &mut envelope);
        let mut kdf = Vec::new();
        field(&[1; 16], &mut kdf);
        kdf.extend_from_slice(&16u32.to_be_bytes());
        field(&kdf, &mut envelope);
        envelope.extend_from_slice(&1u32.to_be_bytes());
        field(&key.public_key().to_bytes().unwrap(), &mut envelope);
        // A structural encrypted-key fixture suffices: receipt login never decrypts.
        field(&[42; 32], &mut envelope);
        let payload = STANDARD.encode(envelope);
        let wrapped = payload
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let encoded = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{wrapped}\n-----END OPENSSH PRIVATE KEY-----\n"
        );
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().canonicalize().unwrap();
        let allowed = [dir.clone()];
        let path = dir.join("locked");
        guard::write_private_file(&path, &encoded).unwrap();
        let fingerprint = key.fingerprint(HashAlg::Sha256);
        let loaded = load_identity(&path, &allowed).unwrap();
        assert_eq!(loaded.fingerprint(HashAlg::Sha256), fingerprint);
        assert!(loaded.is_encrypted());
        assert_eq!(
            read_identity(
                &path,
                &fingerprint.to_string(),
                &allowed,
                LoginMethod::Direct
            )
            .unwrap_err()
            .code,
            ErrorCode::KeyLocked
        );
        assert!(read_identity(
            &path,
            &fingerprint.to_string(),
            &allowed,
            LoginMethod::Agent
        )
        .is_ok());
        assert!(read_identity(&path, "SHA256:other", &allowed, LoginMethod::Agent).is_err());
    }
}
