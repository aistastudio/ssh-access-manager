//! A single SSH user authentication signature from the local system agent.
use super::{ScanControl, SessionStream};
use russh::keys::{
    agent::AgentIdentity, signature::Verifier, ssh_key::Signature, Algorithm, HashAlg, PublicKey,
};
use ssh_access_core::{CoreError, ErrorCode, Result};
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const USERAUTH_REQUEST: u8 = 50;
const RSA_SHA2_256: u32 = 2;
const RSA_SHA2_512: u32 = 4;
const MAX_IDENTITIES_FRAME: usize = 256 * 1024;
const MAX_IDENTITIES: u32 = 4096;
const MAX_SIGN_FRAME: usize = 16 * 1024;
const PREPARE_DEADLINE: Duration = Duration::from_secs(3);
const SIGN_DEADLINE: Duration = Duration::from_secs(30);

trait AgentIo: AsyncRead + AsyncWrite + Unpin + Send {
    fn verify_peer(&self) -> bool;
}

#[cfg(target_os = "macos")]
impl AgentIo for tokio::net::UnixStream {
    fn verify_peer(&self) -> bool {
        macos_peer_pid(self).is_some_and(is_macos_agent)
    }
}

#[cfg(windows)]
impl AgentIo for tokio::net::windows::named_pipe::NamedPipeClient {
    fn verify_peer(&self) -> bool {
        // The server PID and pipe owner were checked on the opened handle.
        true
    }
}

#[cfg(test)]
impl AgentIo for tokio::io::DuplexStream {
    fn verify_peer(&self) -> bool {
        true
    }
}

pub(super) struct AgentSigner {
    stream: Option<SessionStream<Box<dyn AgentIo>>>,
    public: PublicKey,
    blob: Vec<u8>,
    user: String,
    signed: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum SignError {
    Transport,
    Agent,
}

impl From<russh::SendError> for SignError {
    fn from(_: russh::SendError) -> Self {
        Self::Transport
    }
}

fn unavailable() -> CoreError {
    CoreError::new(
        ErrorCode::AgentUnavailable,
        "Локальный SSH-агент недоступен.",
    )
}

pub(super) async fn prepare(
    public: &PublicKey,
    user: &str,
    control: &ScanControl,
) -> Result<AgentSigner> {
    control.check_remote_session()?;
    let result = tokio::time::timeout(PREPARE_DEADLINE, async {
        let endpoint = connect_local().await?;
        prepare_on(public, user, control, endpoint).await
    })
    .await;
    control.check_remote_session()?;
    result.map_err(|_| unavailable())?
}

#[cfg(test)]
pub(super) async fn prepare_fixture(
    public: &PublicKey,
    user: &str,
    control: &ScanControl,
    stream: tokio::io::DuplexStream,
) -> Result<AgentSigner> {
    prepare_on(public, user, control, Box::new(stream)).await
}

async fn prepare_on(
    public: &PublicKey,
    user: &str,
    control: &ScanControl,
    endpoint: Box<dyn AgentIo>,
) -> Result<AgentSigner> {
    control.check_remote_session()?;
    let blob = public.to_bytes().map_err(|_| unavailable())?;
    let mut stream = SessionStream::new(endpoint, control)?;
    let response = exchange(&mut stream, &[REQUEST_IDENTITIES], MAX_IDENTITIES_FRAME).await;
    control.check_remote_session()?;
    let response = response.map_err(|_| unavailable())?;
    // On macOS launchd may open the listening socket. After it has served
    // a response, the connected peer must be the genuine ssh-agent process.
    if !stream.stream.verify_peer() {
        return Err(unavailable());
    }
    if !has_key(&response, &blob).ok_or_else(unavailable)? {
        return Err(CoreError::new(
            ErrorCode::AgentKeyMissing,
            "Выбранный ключ не загружен в локальный SSH-агент.",
        ));
    }

    Ok(AgentSigner {
        stream: Some(stream),
        public: public.clone(),
        blob,
        user: user.to_owned(),
        signed: false,
    })
}

impl AgentSigner {
    pub(super) fn signed(&self) -> bool {
        self.signed
    }
}

impl russh::Signer for AgentSigner {
    type Error = SignError;

    async fn auth_sign(
        &mut self,
        identity: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        mut payload: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, SignError> {
        let mut stream = self.stream.take().ok_or(SignError::Agent)?;
        let AgentIdentity::PublicKey { key, .. } = identity else {
            return Err(SignError::Agent);
        };
        let (algorithm, flags) =
            signing_algorithm(self.public.algorithm(), hash_alg).ok_or(SignError::Agent)?;
        if !stream.stream.verify_peer()
            || key.key_data() != self.public.key_data()
            || !is_userauth(&payload, &self.user, &self.blob, &algorithm)
        {
            return Err(SignError::Agent);
        }

        let mut request = vec![SIGN_REQUEST];
        push_string(&mut request, &self.blob);
        push_string(&mut request, &payload);
        request.extend_from_slice(&flags.to_be_bytes());
        // SessionStream checks the same gate before each write poll.
        stream.allow_write().map_err(|_| SignError::Agent)?;
        let response = tokio::time::timeout(
            SIGN_DEADLINE,
            exchange(&mut stream, &request, MAX_SIGN_FRAME),
        )
        .await
        .map_err(|_| SignError::Agent)?
        .map_err(|_| SignError::Agent)?;
        stream.allow_write().map_err(|_| SignError::Agent)?;

        let signature = signature_blob(&response, &algorithm, &self.public, &payload)
            .ok_or(SignError::Agent)?;
        stream.allow_write().map_err(|_| SignError::Agent)?;
        push_string(&mut payload, signature);
        self.signed = true;
        Ok(payload)
    }
}

fn signing_algorithm(algorithm: Algorithm, hash: Option<HashAlg>) -> Option<(Algorithm, u32)> {
    match (algorithm, hash) {
        (Algorithm::Rsa { .. }, Some(HashAlg::Sha256)) => {
            Some((Algorithm::Rsa { hash }, RSA_SHA2_256))
        }
        (Algorithm::Rsa { .. }, Some(HashAlg::Sha512)) => {
            Some((Algorithm::Rsa { hash }, RSA_SHA2_512))
        }
        (algorithm @ (Algorithm::Ed25519 | Algorithm::Ecdsa { .. }), None) => Some((algorithm, 0)),
        _ => None,
    }
}

fn is_userauth(mut payload: &[u8], user: &str, blob: &[u8], algorithm: &Algorithm) -> bool {
    payload.len() <= MAX_SIGN_FRAME
        && ssh_string(&mut payload).is_some_and(|id| matches!(id.len(), 20 | 32 | 48 | 64))
        && take(&mut payload, 1) == Some(&[USERAUTH_REQUEST])
        && ssh_string(&mut payload) == Some(user.as_bytes())
        && ssh_string(&mut payload) == Some(b"ssh-connection")
        && ssh_string(&mut payload) == Some(b"publickey")
        && take(&mut payload, 1) == Some(&[1])
        && ssh_string(&mut payload) == Some(algorithm.as_str().as_bytes())
        && ssh_string(&mut payload) == Some(blob)
        && payload.is_empty()
}

fn has_key(mut response: &[u8], blob: &[u8]) -> Option<bool> {
    if take(&mut response, 1)? != [IDENTITIES_ANSWER] {
        return None;
    }
    let count = read_u32(&mut response)?;
    if count > MAX_IDENTITIES {
        return None;
    }
    let mut found = false;
    for _ in 0..count {
        // Compare the entire blob: a certificate carrying this same public
        // key has a different wire encoding. Ignore all comments.
        found |= ssh_string(&mut response)? == blob;
        ssh_string(&mut response)?;
    }
    response.is_empty().then_some(found)
}

fn signature_blob<'a>(
    mut response: &'a [u8],
    algorithm: &Algorithm,
    public: &PublicKey,
    payload: &[u8],
) -> Option<&'a [u8]> {
    if take(&mut response, 1)? != [SIGN_RESPONSE] {
        return None;
    }
    let blob = ssh_string(&mut response)?;
    let mut fields = blob;
    if !response.is_empty() || ssh_string(&mut fields)? != algorithm.as_str().as_bytes() {
        return None;
    }
    let raw = ssh_string(&mut fields)?;
    if !fields.is_empty() {
        return None;
    }
    let signature = Signature::new(algorithm.clone(), raw).ok()?;
    Verifier::verify(public, payload, &signature).ok()?;
    Some(blob)
}

async fn exchange(
    stream: &mut SessionStream<Box<dyn AgentIo>>,
    request: &[u8],
    limit: usize,
) -> io::Result<Vec<u8>> {
    stream.write_u32(request.len() as u32).await?;
    stream.write_all(request).await?;
    stream.flush().await?;
    let size = stream.read_u32().await? as usize;
    if !(1..=limit).contains(&size) {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let mut response = vec![0; size];
    stream.read_exact(&mut response).await?;
    Ok(response)
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let (value, rest) = input.split_at_checked(size)?;
    *input = rest;
    Some(value)
}

fn read_u32(input: &mut &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(take(input, 4)?.try_into().ok()?))
}

fn ssh_string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = read_u32(input)? as usize;
    take(input, size)
}

fn push_string(output: &mut Vec<u8>, field: &[u8]) {
    output.extend_from_slice(&(field.len() as u32).to_be_bytes());
    output.extend_from_slice(field);
}

#[cfg(target_os = "macos")]
async fn connect_local() -> Result<Box<dyn AgentIo>> {
    use std::os::unix::fs::MetadataExt;
    use tokio::net::UnixStream;

    let socket = std::env::var_os("SSH_AUTH_SOCK").ok_or_else(unavailable)?;
    // Filesystem resolution may stall. Keep it off the runtime thread and
    // let the caller's deadline stop waiting without starting an agent request.
    let path = tokio::task::spawn_blocking(move || macos_agent_path(std::path::Path::new(&socket)))
        .await
        .map_err(|_| unavailable())??;
    let endpoint = UnixStream::connect(&path.socket)
        .await
        .map_err(|_| unavailable())?;
    let peer = endpoint.peer_cred().map_err(|_| unavailable())?;
    let pid = macos_peer_pid(&endpoint).ok_or_else(unavailable)?;
    // A forwarded agent is also a local Unix socket. Its peer is sshd
    // or a relay rather than the system ssh-agent or its launchd listener.
    if !trusted_macos_listener(path.launchd, path.uid, peer.uid(), pid, is_macos_agent(pid)) {
        return Err(unavailable());
    }

    let after = tokio::task::spawn_blocking(move || path.socket.symlink_metadata())
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
    if path.ino != after.ino() || path.dev != after.dev() {
        return Err(unavailable());
    }
    Ok(Box::new(endpoint))
}

#[cfg(target_os = "macos")]
struct MacAgentPath {
    socket: std::path::PathBuf,
    launchd: bool,
    uid: libc::uid_t,
    ino: u64,
    dev: u64,
}

#[cfg(target_os = "macos")]
fn macos_agent_path(socket: &std::path::Path) -> Result<MacAgentPath> {
    use std::{
        os::unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt},
        },
        path::{Component, Path},
    };

    if !socket.is_absolute() || socket.components().any(|part| part == Component::ParentDir) {
        return Err(unavailable());
    }
    let name = socket.file_name().ok_or_else(unavailable)?;
    let parent = socket
        .parent()
        .and_then(|path| path.canonicalize().ok())
        .ok_or_else(unavailable)?;
    let socket = parent.join(name);
    let launchd = name == "Listeners"
        && parent
            .file_name()
            .is_some_and(|name| name.as_bytes().starts_with(b"com.apple.launchd."))
        && parent.parent().is_some_and(|base| {
            base == Path::new("/private/tmp") || base == Path::new("/private/var/run")
        });
    let directory = parent.symlink_metadata().map_err(|_| unavailable())?;
    let before = socket.symlink_metadata().map_err(|_| unavailable())?;
    // SAFETY: geteuid has no arguments.
    let uid = unsafe { libc::geteuid() };
    let trusted_path = if launchd {
        [0, uid].contains(&directory.uid())
            && directory.mode() & 0o022 == 0
            && [0, uid].contains(&before.uid())
    } else {
        directory.uid() == uid && directory.mode() & 0o077 == 0 && before.uid() == uid
    };
    if !trusted_path || !directory.is_dir() || !before.file_type().is_socket() {
        return Err(unavailable());
    }

    Ok(MacAgentPath {
        socket,
        launchd,
        uid,
        ino: before.ino(),
        dev: before.dev(),
    })
}

#[cfg(target_os = "macos")]
fn trusted_macos_listener(
    launchd: bool,
    uid: libc::uid_t,
    peer: libc::uid_t,
    pid: libc::pid_t,
    is_agent: bool,
) -> bool {
    (peer == uid || (launchd && peer == 0)) && (is_agent || (launchd && pid == 1))
}

#[cfg(target_os = "macos")]
fn macos_peer_pid(stream: &tokio::net::UnixStream) -> Option<libc::pid_t> {
    use std::os::fd::AsRawFd;

    let mut pid: libc::pid_t = 0;
    let size = std::mem::size_of_val(&pid) as libc::socklen_t;
    let mut reported = size;
    // SAFETY: the live fd is a Unix socket and the in/out arguments refer
    // to the writable PID buffer and its length. LOCAL_PEERPID returns the
    // process using the peer socket, including after launchd activation.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut reported,
        )
    };
    (status == 0 && reported == size && pid > 0).then_some(pid)
}

#[cfg(target_os = "macos")]
fn is_macos_agent(pid: libc::pid_t) -> bool {
    let mut path = [0; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer is writable for exactly the length passed.
    let len = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
    len > 0
        && std::ffi::CStr::from_bytes_until_nul(&path)
            .is_ok_and(|name| name.to_bytes() == b"/usr/bin/ssh-agent")
}

#[cfg(windows)]
async fn connect_local() -> Result<Box<dyn AgentIo>> {
    use std::{
        fs::OpenOptions,
        os::windows::{
            fs::OpenOptionsExt,
            io::{AsRawHandle, IntoRawHandle},
        },
    };
    use tokio::net::windows::named_pipe::NamedPipeClient;
    use windows::Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{
            FILE_CREATE_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
            SECURITY_IDENTIFICATION,
        },
    };

    // Generic write includes permission to create pipe instances. The
    // native service grants ordinary clients I/O but denies that permission.
    // Identification lets the service identify the client without acting as it.
    let access = FILE_GENERIC_READ.0 | (FILE_GENERIC_WRITE.0 & !FILE_CREATE_PIPE_INSTANCE.0);
    let file = tokio::task::spawn_blocking(move || {
        let file = OpenOptions::new()
            .access_mode(access)
            .custom_flags(FILE_FLAG_OVERLAPPED.0)
            .security_qos_flags(SECURITY_IDENTIFICATION.0)
            .open(r"\\.\pipe\openssh-ssh-agent")
            .map_err(|_| unavailable())?;
        if !is_windows_agent(HANDLE(file.as_raw_handle())).unwrap_or_default() {
            return Err(unavailable());
        }
        Ok(file)
    })
    .await
    .map_err(|_| unavailable())??;
    // SAFETY: this is an owned, overlapped pipe client handle. Tokio takes
    // ownership, including if registering the client with the runtime fails.
    let endpoint = unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }
        .map_err(|_| unavailable())?;
    Ok(Box::new(endpoint))
}

#[cfg(windows)]
fn is_windows_agent(pipe: windows::Win32::Foundation::HANDLE) -> Option<bool> {
    use windows::Win32::{
        Foundation::{LocalFree, HLOCAL},
        Security::{
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
            OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        },
        System::Pipes::GetNamedPipeServerProcessId,
    };

    // The static name alone can be claimed by an ordinary user while the
    // service is stopped. Check the owner on this exact opened pipe.
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the pipe stays open throughout these checks. On success
    // Windows allocates the descriptor and owner points into that allocation.
    let trusted_owner = unsafe {
        GetSecurityInfo(
            pipe,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        )
        .ok()
        .ok()?;
        let trusted = !owner.0.is_null()
            && (IsWellKnownSid(owner, WinLocalSystemSid).as_bool()
                || IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool());
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        trusted
    };
    if !trusted_owner {
        return Some(false);
    }
    let mut pid = 0;
    // SAFETY: the live client handle remains open and pid is writable.
    unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) }.ok()?;
    Some(pid != 0 && pid == windows_agent_service_pid()?)
}

#[cfg(windows)]
fn windows_agent_service_pid() -> Option<u32> {
    use windows::{
        core::{w, PCWSTR},
        Win32::System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
            SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
            SERVICE_STATUS_PROCESS,
        },
    };

    struct ServiceHandle(SC_HANDLE);
    impl Drop for ServiceHandle {
        fn drop(&mut self) {
            // SAFETY: this wrapper owns the handle returned by SCM.
            let _ = unsafe { CloseServiceHandle(self.0) };
        }
    }

    // SAFETY: null machine and database names select the local active SCM.
    let manager = unsafe {
        ServiceHandle(OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT).ok()?)
    };
    // SAFETY: the manager stays open and the service name is static.
    let service = unsafe {
        ServiceHandle(OpenServiceW(manager.0, w!("ssh-agent"), SERVICE_QUERY_STATUS).ok()?)
    };
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    // SAFETY: Windows expects a writable SERVICE_STATUS_PROCESS buffer.
    // The output structure is C-layout and holds only integer values.
    unsafe {
        let buffer = std::slice::from_raw_parts_mut(
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        );
        QueryServiceStatusEx(service.0, SC_STATUS_PROCESS_INFO, Some(buffer), &mut needed).ok()?;
    }
    (status.dwCurrentState == SERVICE_RUNNING).then_some(status.dwProcessId)
}

#[cfg(not(any(target_os = "macos", windows)))]
async fn connect_local() -> Result<Box<dyn AgentIo>> {
    Err(unavailable())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_lock::managed_plan::{fixture_gate, fixture_relock, session_revision};
    use russh::{
        keys::{
            ssh_key::private::{Ed25519Keypair, KeypairData},
            PrivateKey,
        },
        Signer,
    };
    use tokio::io::DuplexStream;

    fn key(seed: u8) -> PrivateKey {
        PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[seed; 32])),
            "fixture",
        )
        .unwrap()
    }

    fn payload(user: &str, blob: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        push_string(&mut payload, &[1; 32]);
        payload.push(USERAUTH_REQUEST);
        push_string(&mut payload, user.as_bytes());
        push_string(&mut payload, b"ssh-connection");
        push_string(&mut payload, b"publickey");
        payload.push(1);
        push_string(&mut payload, b"ssh-ed25519");
        push_string(&mut payload, blob);
        payload
    }

    fn identities(blobs: &[&[u8]]) -> Vec<u8> {
        let mut response = vec![IDENTITIES_ANSWER];
        response.extend_from_slice(&(blobs.len() as u32).to_be_bytes());
        for blob in blobs {
            push_string(&mut response, blob);
            push_string(&mut response, b"ignored comment");
        }
        response
    }

    async fn read_request(agent: &mut DuplexStream) -> Vec<u8> {
        let size = agent.read_u32().await.unwrap() as usize;
        assert!(size <= 1024);
        let mut request = vec![0; size];
        agent.read_exact(&mut request).await.unwrap();
        request
    }

    async fn respond(agent: &mut DuplexStream, reply: &[u8]) {
        agent.write_u32(reply.len() as u32).await.unwrap();
        agent.write_all(reply).await.unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn launchd_listener_allows_cached_root_credentials_only_on_its_socket() {
        let uid = 501;
        assert!(trusted_macos_listener(true, uid, 0, 1, false));
        assert!(trusted_macos_listener(true, uid, 0, 42, true));
        assert!(trusted_macos_listener(true, uid, uid, 42, true));
        assert!(!trusted_macos_listener(true, uid, uid, 42, false));
        assert!(!trusted_macos_listener(true, uid, uid + 1, 42, true));
        assert!(!trusted_macos_listener(false, uid, 0, 1, false));
        assert!(!trusted_macos_listener(false, uid, 0, 42, true));
        assert!(trusted_macos_listener(false, uid, uid, 42, true));
    }

    #[test]
    fn identities_compare_the_whole_wire_blob_and_validate_all_entries() {
        let blob = key(1).public_key().to_bytes().unwrap();
        let mut certificate = Vec::new();
        push_string(&mut certificate, b"ssh-ed25519-cert-v01@openssh.com");
        certificate.extend_from_slice(&blob);
        assert_eq!(has_key(&identities(&[&certificate]), &blob), Some(false));
        let mut response = identities(&[&blob, &certificate]);
        assert_eq!(has_key(&response, &blob), Some(true));
        response.pop();
        assert_eq!(has_key(&response, &blob), None);
        assert_eq!(
            has_key(&[IDENTITIES_ANSWER, 255, 255, 255, 255], &blob),
            None
        );
    }

    #[test]
    fn userauth_requires_the_selected_user_key_algorithm_and_signed_form() {
        let blob = key(2).public_key().to_bytes().unwrap();
        let another = key(3).public_key().to_bytes().unwrap();
        let mut payload = payload("alice", &blob);
        assert!(is_userauth(&payload, "alice", &blob, &Algorithm::Ed25519));
        assert!(!is_userauth(&payload, "bob", &blob, &Algorithm::Ed25519));
        assert!(!is_userauth(
            &payload,
            "alice",
            &another,
            &Algorithm::Ed25519
        ));
        assert!(!is_userauth(
            &payload,
            "alice",
            &blob,
            &Algorithm::Rsa {
                hash: Some(HashAlg::Sha512)
            }
        ));
        payload.push(0);
        assert!(!is_userauth(&payload, "alice", &blob, &Algorithm::Ed25519));
        assert_eq!(signing_algorithm(Algorithm::Rsa { hash: None }, None), None);
        for (hash, flags) in [
            (HashAlg::Sha256, RSA_SHA2_256),
            (HashAlg::Sha512, RSA_SHA2_512),
        ] {
            assert_eq!(
                signing_algorithm(Algorithm::Rsa { hash: None }, Some(hash)),
                Some((Algorithm::Rsa { hash: Some(hash) }, flags))
            );
        }
    }

    #[tokio::test]
    async fn rejects_oversized_agent_reply_before_reading_its_body() {
        let directory = tempfile::tempdir().unwrap();
        let gate = fixture_gate(directory.path()).unwrap();
        let control = ScanControl::for_receipt(&gate, session_revision(&gate).unwrap());
        let (stream, mut mock) = tokio::io::duplex(128);
        let public = key(4).public_key().clone();
        let (result, ()) =
            tokio::join!(prepare_fixture(&public, "alice", &control, stream), async {
                assert_eq!(read_request(&mut mock).await, [REQUEST_IDENTITIES]);
                mock.write_u32(u32::MAX).await.unwrap();
            });
        assert_eq!(result.err().unwrap().code, ErrorCode::AgentUnavailable);
    }

    #[tokio::test]
    async fn verifies_signature_once_and_discards_wrong_key_or_relocked_response() {
        for case in 0..3 {
            let directory = tempfile::tempdir().unwrap();
            let gate = fixture_gate(directory.path()).unwrap();
            let control = ScanControl::for_receipt(&gate, session_revision(&gate).unwrap());
            let private = key(5);
            let public = private.public_key();
            let other = key(6);
            let blob = public.to_bytes().unwrap();
            let extra = other.public_key().to_bytes().unwrap();
            let payload = payload("alice", &blob);
            let (stream, mut mock) = tokio::io::duplex(2048);
            let (signer, ()) =
                tokio::join!(prepare_fixture(public, "alice", &control, stream), async {
                    assert_eq!(read_request(&mut mock).await, [REQUEST_IDENTITIES]);
                    respond(&mut mock, &identities(&[&extra, &blob])).await;
                });
            let mut signer = signer.unwrap();
            let identity = AgentIdentity::from(public.clone());
            let (result, ()) =
                tokio::join!(signer.auth_sign(&identity, None, payload.clone()), async {
                    let request = read_request(&mut mock).await;
                    let mut fields = request.as_slice();
                    assert_eq!(take(&mut fields, 1).unwrap(), [SIGN_REQUEST]);
                    assert_eq!(ssh_string(&mut fields), Some(blob.as_slice()));
                    assert_eq!(ssh_string(&mut fields), Some(payload.as_slice()));
                    assert_eq!(read_u32(&mut fields), Some(0));
                    assert!(fields.is_empty());

                    if case == 2 {
                        fixture_relock(&gate).unwrap();
                    }
                    let signing_key = if case == 1 { &other } else { &private };
                    let signature: Signature =
                        russh::keys::signature::Signer::try_sign(signing_key, &payload).unwrap();
                    let mut signature_blob = Vec::new();
                    push_string(&mut signature_blob, b"ssh-ed25519");
                    push_string(&mut signature_blob, signature.as_bytes());
                    let mut reply = vec![SIGN_RESPONSE];
                    push_string(&mut reply, &signature_blob);
                    respond(&mut mock, &reply).await;
                });
            assert_eq!(signer.signed(), case == 0);
            if case == 0 {
                let result = result.unwrap();
                let mut suffix = result.strip_prefix(payload.as_slice()).unwrap();
                assert!(ssh_string(&mut suffix).is_some());
                assert!(suffix.is_empty());
            } else {
                assert_eq!(result, Err(SignError::Agent));
            }
            assert_eq!(
                signer.auth_sign(&identity, None, payload).await,
                Err(SignError::Agent)
            );
            assert_eq!(mock.read(&mut [0]).await.unwrap(), 0);
        }
    }
}
