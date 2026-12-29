//! Версионированное локальное хранилище очищенных снимков аудита.
//! Системное хранилище защищает случайный ключ, ring — содержимое контейнера.
#[cfg(any(target_os = "macos", test))]
pub(crate) mod login;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    digest::{digest, SHA256},
    rand::{SecureRandom, SystemRandom},
};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const DATA_FILE: &str = "access-audits.vault";
const LOCK_FILE: &str = "access-audits.lock";
const FORMAT: &[u8] = b"SSHAUD\x01";
const MAX_PLAINTEXT: usize = 16 * 1024 * 1024;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const OVERHEAD: usize = FORMAT.len() + NONCE_LEN + TAG_LEN;
const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + OVERHEAD;

type Key = Zeroizing<[u8; 32]>;
type Result<T> = std::result::Result<T, VaultError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VaultError {
    Unavailable,
    Conflict,
}
use VaultError::{Conflict, Unavailable};

impl From<io::Error> for VaultError {
    fn from(_: io::Error) -> Self {
        Unavailable
    }
}

fn reparse(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

fn directory(dir: &Path, create: bool) -> Result<Option<PathBuf>> {
    let metadata = match fs::symlink_metadata(dir) {
        Ok(data) => data,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir)?;
            fs::symlink_metadata(dir)?
        }
        Err(_) => return Err(Unavailable),
    };
    if !metadata.is_dir() || reparse(&metadata) {
        return Err(Unavailable);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Каталог приложения может быть доступен для чтения, но не чужой записи.
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
            return Err(Unavailable);
        }
    }
    Ok(Some(dir.canonicalize()?))
}

pub(super) fn private_child(root: &Path, name: &str, create: bool) -> Result<Option<PathBuf>> {
    let Some(root) = directory(root, create)? else {
        return Ok(None);
    };
    let path = root.join(name);
    let Some(dir) = directory(&path, create)? else {
        return Ok(None);
    };
    if dir != path {
        return Err(Unavailable);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fs::metadata(&dir)?.mode() & 0o077 != 0 {
            return Err(Unavailable);
        }
    }
    Ok(Some(dir))
}

// Запрещаем переход по ссылкам непосредственно при открытии, в том числе если
// ссылку поставили после предварительной проверки. O_NONBLOCK защищает от FIFO.
fn open_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
    }
    options
}

fn regular(metadata: &Metadata) -> bool {
    if !metadata.is_file() || reparse(metadata) {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 || metadata.uid() != unsafe { libc::geteuid() } {
            return false;
        }
    }
    true
}

fn read_bounded(path: &Path, limit: usize) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if regular(&metadata) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        _ => return Err(Unavailable),
    }
    let file = open_options().read(true).open(path)?;
    let metadata = file.metadata()?;
    if !regular(&metadata) || metadata.len() > limit as u64 {
        return Err(Unavailable);
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Unavailable);
    }
    Ok(Some(bytes))
}

// Все участники используют один постоянный lock-файл. Никогда не удаляем его:
// иначе два процесса могут взять блокировки на разных inode.
pub(super) struct Lock(File);

impl Lock {
    fn acquire(dir: &Path) -> Result<Self> {
        Self::open(dir, true, true)?.ok_or(Unavailable)
    }

    fn existing(dir: &Path, exclusive: bool) -> Result<Option<Self>> {
        let lock = Self::open(dir, false, exclusive)?;
        if lock.is_some() {
            return Ok(lock);
        }
        // A container always has a permanent lock before its first publication.
        match fs::symlink_metadata(dir.join(DATA_FILE)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            _ => Err(Unavailable),
        }
    }

    fn open(dir: &Path, create: bool, exclusive: bool) -> Result<Option<Self>> {
        let path = dir.join(LOCK_FILE);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if regular(&metadata) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if !create {
                    return Ok(None);
                }
            }
            _ => return Err(Unavailable),
        }
        let mut options = open_options();
        options
            .read(true)
            .write(exclusive)
            .create(create)
            .truncate(false);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
            options.share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0);
        }
        let file = options.open(path)?;
        if !regular(&file.metadata()?) {
            return Err(Unavailable);
        }
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let mode = if exclusive {
                libc::LOCK_EX
            } else {
                libc::LOCK_SH
            };
            if unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
                    return Err(Conflict);
                }
                return Err(Unavailable);
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows::Win32::{
                Foundation::{ERROR_LOCK_VIOLATION, HANDLE},
                Storage::FileSystem::{
                    LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
                },
            };
            let mut offset = Default::default();
            let mut flags = LOCKFILE_FAIL_IMMEDIATELY;
            if exclusive {
                flags |= LOCKFILE_EXCLUSIVE_LOCK;
            }
            let result =
                unsafe { LockFileEx(HANDLE(file.as_raw_handle()), flags, None, 1, 0, &mut offset) };
            if let Err(error) = result {
                if error.code() == ERROR_LOCK_VIOLATION.to_hresult() {
                    return Err(Conflict);
                }
                return Err(Unavailable);
            }
        }
        Ok(Some(Self(file)))
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows::Win32::{Foundation::HANDLE, Storage::FileSystem::UnlockFileEx};
            let mut offset = Default::default();
            let _ =
                unsafe { UnlockFileEx(HANDLE(self.0.as_raw_handle()), None, 1, 0, &mut offset) };
        }
    }
}

#[cfg(test)]
std::thread_local! {
    pub(super) static FAILED_DIRECTORY_SYNCS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

fn sync_directory(dir: &Path) -> io::Result<()> {
    #[cfg(test)]
    if FAILED_DIRECTORY_SYNCS.with(|state| {
        if let Some(count) = state.get() {
            state.set(Some(count + 1));
            true
        } else {
            false
        }
    }) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn atomic_write(dir: &Path, name: &str, data: &[u8], replace: bool) -> Result<()> {
    publish(dir, name, data, replace, false)
}

fn publish(dir: &Path, name: &str, data: &[u8], replace: bool, strict: bool) -> Result<()> {
    replace_file(dir, name, stage_file(dir, data)?, replace, strict)
}

fn stage_file(dir: &Path, data: &[u8]) -> Result<tempfile::NamedTempFile> {
    let mut temp = tempfile::Builder::new()
        .prefix(".audit-")
        .tempfile_in(dir)?;
    temp.write_all(data)?;
    temp.as_file().sync_all()?;
    Ok(temp)
}

fn replace_file(
    dir: &Path,
    name: &str,
    temp: tempfile::NamedTempFile,
    replace: bool,
    strict: bool,
) -> Result<()> {
    let path = dir.join(name);
    #[cfg(windows)]
    if strict {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{
            MoveFileExW, SetFileAttributesW, FILE_ATTRIBUTE_NORMAL, MOVEFILE_REPLACE_EXISTING,
            MOVEFILE_WRITE_THROUGH,
        };
        let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
        let source = temp.into_temp_path();
        let from = wide(&source);
        let to = wide(&path);
        let mut flags = MOVEFILE_WRITE_THROUGH;
        if replace {
            flags |= MOVEFILE_REPLACE_EXISTING;
        }
        // Mirror tempfile::persist. A permanent vault must lose TEMPORARY.
        unsafe { SetFileAttributesW(PCWSTR(from.as_ptr()), FILE_ATTRIBUTE_NORMAL) }
            .map_err(|_| Unavailable)?;
        // Same directory, closed and flushed temporary file, no copy fallback.
        unsafe { MoveFileExW(PCWSTR(from.as_ptr()), PCWSTR(to.as_ptr()), flags) }
            .map_err(|_| Unavailable)?;
        return sync_directory(dir).map_err(|_| Unavailable);
    }
    if replace {
        temp.persist(path).map_err(|_| Unavailable)?;
    } else {
        temp.persist_noclobber(path).map_err(|error| {
            if error.error.kind() == io::ErrorKind::AlreadyExists {
                Conflict
            } else {
                Unavailable
            }
        })?;
    }
    // A visible receipt may survive a failed sync. Never authorize dispatch
    // after that error. The caller must reload before any further operation.
    if strict {
        sync_directory(dir)?;
        sync_directory(dir.parent().ok_or(Unavailable)?)?;
        return Ok(());
    }
    // После persist новый файл уже доступен читателям. Сбой синхронизации
    // каталога не отменяет фиксацию и не должен менять результат CAS.
    let _ = sync_directory(dir);
    Ok(())
}

// The app password verifier is independent of the audit encryption key.
// Reuse the same bounded file I/O and cross-process lock without opening Keychain.
const APP_LOCK: &str = "app-lock.json";

pub(crate) fn read_app_lock(dir: &Path) -> Result<Option<Vec<u8>>> {
    let Some(dir) = directory(dir, false)? else {
        return Ok(None);
    };
    read_bounded(&dir.join(APP_LOCK), 4096)
}

pub(crate) fn save_app_lock(
    dir: &Path,
    expected: Option<&[u8]>,
    bytes: Option<&[u8]>,
) -> Result<()> {
    let dir = directory(dir, true)?.ok_or(Unavailable)?;
    let _lock = Lock::acquire(&dir)?;
    let path = dir.join(APP_LOCK);
    if read_bounded(&path, 4096)?.as_deref() != expected {
        return Err(Conflict);
    }
    if let Some(bytes) = bytes {
        atomic_write(&dir, APP_LOCK, bytes, expected.is_some())
    } else {
        fs::remove_file(path)?;
        let _ = sync_directory(&dir);
        Ok(())
    }
}

pub(super) fn write_export(dir: &Path, name: &str, data: &[u8]) -> Result<PathBuf> {
    let root = directory(dir, true)?.ok_or(Unavailable)?;
    let folder = root.join("exports");
    directory(&folder, true)?.ok_or(Unavailable)?;
    atomic_write(&folder, name, data, false)?;
    Ok(folder.join(name))
}

pub(super) fn revision(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(digest(&SHA256, bytes).as_ref())
}

// Канонический путь в AAD привязывает контейнер к каталогу, независимо от того,
// сможет ли кто-либо скопировать и сам защищённый ключ в другой каталог.
fn context(dir: &Path) -> Vec<u8> {
    let mut bytes = b"app.sshkey.manager/access-audits\0".to_vec();
    bytes.extend_from_slice(FORMAT);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        bytes.extend_from_slice(dir.as_os_str().as_bytes());
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        for unit in dir.as_os_str().encode_wide() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
    }
    bytes
}

fn random_key() -> Result<Key> {
    let mut key = Zeroizing::new([0; 32]);
    SystemRandom::new()
        .fill(key.as_mut())
        .map_err(|_| Unavailable)?;
    Ok(key)
}

fn cipher(key: &Key) -> Result<LessSafeKey> {
    let key = UnboundKey::new(&AES_256_GCM, key.as_ref()).map_err(|_| Unavailable)?;
    Ok(LessSafeKey::new(key))
}

fn encrypt(key: &Key, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| Unavailable)?;
    let mut payload = Zeroizing::new(plaintext.to_vec());
    cipher(key)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut *payload,
        )
        .map_err(|_| Unavailable)?;
    let mut bytes = Vec::with_capacity(FORMAT.len() + NONCE_LEN + payload.len());
    bytes.extend_from_slice(FORMAT);
    bytes.extend_from_slice(&nonce);
    bytes.extend_from_slice(&payload);
    Ok(bytes)
}

fn decrypt(key: &Key, aad: &[u8], bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let nonce = Nonce::try_assume_unique_for_key(&bytes[FORMAT.len()..FORMAT.len() + NONCE_LEN])
        .map_err(|_| Unavailable)?;
    let mut payload = Zeroizing::new(bytes[FORMAT.len() + NONCE_LEN..].to_vec());
    let len = cipher(key)?
        .open_in_place(nonce, Aad::from(aad), &mut payload)
        .map_err(|_| Unavailable)?
        .len();
    payload.truncate(len);
    Ok(payload)
}

fn read_container(dir: &Path, limit: usize) -> Result<Option<Vec<u8>>> {
    let bytes = read_bounded(&dir.join(DATA_FILE), limit)?;
    if bytes
        .as_ref()
        .is_some_and(|bytes| bytes.len() < OVERHEAD || !bytes.starts_with(FORMAT))
    {
        return Err(Unavailable);
    }
    Ok(bytes)
}

pub(super) fn lock_receipt_revision(
    dir: &Path,
    max_plaintext: usize,
) -> Result<Option<(String, Lock)>> {
    let Some(dir) = directory(dir, false)? else {
        return Ok(None);
    };
    let Some(lock) = Lock::existing(&dir, false)? else {
        return Ok(None);
    };
    Ok(
        read_container(&dir, max_plaintext.min(MAX_PLAINTEXT) + OVERHEAD)?
            .map(|bytes| (revision(&bytes), lock)),
    )
}

struct Existing {
    plaintext: Zeroizing<Vec<u8>>,
    revision: String,
    key: Key,
}

// Keep the exclusive lock from the authenticated read through the guarded CAS
// publication. Preparing the publication consumes the plaintext and key.
pub(super) struct ReceiptReplacement {
    dir: PathBuf,
    lock: Lock,
    aad: Vec<u8>,
    plaintext: Zeroizing<Vec<u8>>,
    key: Key,
}

impl ReceiptReplacement {
    pub(super) fn open(dir: &Path, expected: &str, max_plaintext: usize) -> Result<Self> {
        let dir = directory(dir, false)?.ok_or(Conflict)?;
        let lock = Lock::existing(&dir, true)?.ok_or(Conflict)?;
        let bytes =
            read_container(&dir, max_plaintext.min(MAX_PLAINTEXT) + OVERHEAD)?.ok_or(Conflict)?;
        if revision(&bytes) != expected {
            return Err(Conflict);
        }
        let aad = context(&dir);
        let key = Session::default().key(&dir, &aad, false)?;
        let plaintext = decrypt(&key, &aad, &bytes)?;
        Ok(Self {
            dir,
            lock,
            aad,
            plaintext,
            key,
        })
    }

    pub(super) fn plaintext(&self) -> &[u8] {
        &self.plaintext
    }

    pub(super) fn prepare(self, plaintext: &[u8]) -> Result<impl FnOnce() -> Result<()>> {
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(Unavailable);
        }
        let bytes = encrypt(&self.key, &self.aad, plaintext)?;
        let temp = stage_file(&self.dir, &bytes)?;
        let Self { dir, lock, .. } = self;
        Ok(move || {
            let _lock = lock;
            replace_file(&dir, DATA_FILE, temp, true, true)
        })
    }
}

// Один сеанс владеет ключом только для подтверждённого канонического каталога.
#[derive(Default)]
pub(crate) struct Session {
    directory: Option<PathBuf>,
    #[cfg(any(target_os = "macos", test))]
    cached: Option<(Key, protector::Stamp)>,
}

const TRANSCRIPT_LIMIT: usize = 4 * 1024 * 1024;
pub(crate) enum Transcript<'a> {
    Save(&'a str, bool),
    Read,
    Delete,
}

impl Session {
    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }

    fn bind(&mut self, dir: Option<&Path>) -> Result<()> {
        if self
            .directory
            .as_deref()
            .is_some_and(|previous| Some(previous) != dir)
        {
            self.reset();
            return Err(Conflict);
        }
        self.directory = dir.map(Path::to_path_buf);
        Ok(())
    }

    fn key(&mut self, dir: &Path, aad: &[u8], create: bool) -> Result<Key> {
        #[cfg(any(target_os = "macos", test))]
        {
            if let Some((key, stamp)) = &self.cached {
                protector::validate(dir, aad, stamp)?;
                return Ok(key.clone());
            }
            let (key, stamp) = protector::open(dir, aad, create)?;
            self.cached = stamp.map(|stamp| (key.clone(), stamp));
            Ok(key)
        }
        #[cfg(not(any(target_os = "macos", test)))]
        {
            protector::key(dir, aad, create)
        }
    }

    // Use the same platform protector as audits, with a separate directory,
    // a separate key and authenticated binding to the individual log entry.
    pub(crate) fn transcript(
        &mut self,
        root: &Path,
        id: &str,
        action: Transcript<'_>,
    ) -> Result<Option<String>> {
        let dir = directory(root, true)?.ok_or(Unavailable)?;
        self.bind(Some(&dir))?;
        let _lock = Lock::acquire(&dir)?;
        let name = format!("{id}.vault");
        let path = dir.join(&name);
        let scope = context(&dir);
        let mut aad = scope.clone();
        aad.extend_from_slice(b"\0session\0");
        aad.extend_from_slice(id.as_bytes());
        match action {
            Transcript::Delete => {
                if !regular(&fs::symlink_metadata(&path)?) {
                    return Err(Unavailable);
                }
                fs::remove_file(path)?;
                let _ = sync_directory(&dir);
                Ok(None)
            }
            Transcript::Read => {
                let bytes = read_bounded(&path, TRANSCRIPT_LIMIT + OVERHEAD)?.ok_or(Unavailable)?;
                if bytes.len() < OVERHEAD || !bytes.starts_with(FORMAT) {
                    return Err(Unavailable);
                }
                let key = self.key(&dir, &scope, false)?;
                let text = decrypt(&key, &aad, &bytes)?;
                Ok(Some(
                    std::str::from_utf8(&text)
                        .map_err(|_| Unavailable)?
                        .to_owned(),
                ))
            }
            Transcript::Save(text, create) => {
                if text.is_empty() || text.len() > TRANSCRIPT_LIMIT {
                    return Err(Unavailable);
                }
                if !create && !regular(&fs::symlink_metadata(&path)?) {
                    return Err(Unavailable);
                }
                let key = self.key(&dir, &scope, create)?;
                let bytes = encrypt(&key, &aad, text.as_bytes())?;
                atomic_write(&dir, &name, &bytes, !create)?;
                Ok(None)
            }
        }
    }

    fn existing(&mut self, dir: &Path, aad: &[u8], limit: usize) -> Result<Option<Existing>> {
        let Some(bytes) = read_container(dir, limit)? else {
            return Ok(None);
        };
        // Ключ существующего контейнера никогда не создаётся заново.
        let key = self.key(dir, aad, false)?;
        let plaintext = decrypt(&key, aad, &bytes)?;
        Ok(Some(Existing {
            plaintext,
            revision: revision(&bytes),
            key,
        }))
    }

    pub(super) fn load(&mut self, dir: &Path) -> Result<Option<(Vec<u8>, String)>> {
        self.load_bounded(dir, MAX_PLAINTEXT)
    }

    pub(super) fn load_bounded(
        &mut self,
        dir: &Path,
        max_plaintext: usize,
    ) -> Result<Option<(Vec<u8>, String)>> {
        self.load_with_lock(dir, max_plaintext, true)
    }

    pub(super) fn load_receipt_history(
        &mut self,
        dir: &Path,
        max_plaintext: usize,
    ) -> Result<Option<(Vec<u8>, String)>> {
        self.load_with_lock(dir, max_plaintext, false)
    }

    fn load_with_lock(
        &mut self,
        dir: &Path,
        max_plaintext: usize,
        create_lock: bool,
    ) -> Result<Option<(Vec<u8>, String)>> {
        let result = self.load_inner(
            dir,
            max_plaintext.min(MAX_PLAINTEXT) + OVERHEAD,
            create_lock,
        );
        if result.is_err() {
            self.reset();
        }
        result
    }

    fn load_inner(
        &mut self,
        dir: &Path,
        limit: usize,
        create_lock: bool,
    ) -> Result<Option<(Vec<u8>, String)>> {
        let dir = directory(dir, false)?;
        self.bind(dir.as_deref())?;
        let Some(dir) = dir else {
            return Ok(None);
        };
        let lock = if create_lock {
            Some(Lock::acquire(&dir)?)
        } else {
            Lock::existing(&dir, false)?
        };
        let Some(_lock) = lock else {
            return Ok(None);
        };
        Ok(self
            .existing(&dir, &context(&dir), limit)?
            .map(|mut current| (std::mem::take(&mut *current.plaintext), current.revision)))
    }

    pub(super) fn save(
        &mut self,
        dir: &Path,
        expected: Option<&str>,
        plaintext: &[u8],
    ) -> Result<String> {
        let result = self.save_inner(dir, expected, plaintext, false);
        if result.is_err() {
            self.reset();
        }
        result
    }

    pub(super) fn save_receipts(
        &mut self,
        dir: &Path,
        expected: Option<&str>,
        plaintext: &[u8],
    ) -> Result<String> {
        let result = self.save_inner(dir, expected, plaintext, true);
        if result.is_err() {
            self.reset();
        }
        result
    }

    fn save_inner(
        &mut self,
        dir: &Path,
        expected: Option<&str>,
        plaintext: &[u8],
        strict: bool,
    ) -> Result<String> {
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(Unavailable);
        }
        let Some(dir) = directory(dir, expected.is_none())? else {
            return Err(Conflict);
        };
        self.bind(Some(&dir))?;
        let _lock = Lock::acquire(&dir)?;
        let aad = context(&dir);
        let current = self.existing(&dir, &aad, MAX_CIPHERTEXT)?;
        if current.as_ref().map(|current| current.revision.as_str()) != expected {
            return Err(Conflict);
        }
        let key = match current {
            Some(current) => current.key,
            None => self.key(&dir, &aad, true)?,
        };
        let bytes = encrypt(&key, &aad, plaintext)?;
        publish(&dir, DATA_FILE, &bytes, expected.is_some(), strict)?;
        Ok(revision(&bytes))
    }

    pub(super) fn clear(&mut self, dir: &Path, expected: Option<&str>) -> Result<()> {
        let result = self.clear_inner(dir, expected);
        self.reset();
        result
    }

    fn clear_inner(&mut self, dir: &Path, expected: Option<&str>) -> Result<()> {
        let dir = directory(dir, false)?;
        self.bind(dir.as_deref())?;
        let Some(dir) = dir else {
            return if expected.is_none() {
                Ok(())
            } else {
                Err(Conflict)
            };
        };
        let _lock = Lock::acquire(&dir)?;
        let current = self.existing(&dir, &context(&dir), MAX_CIPHERTEXT)?;
        if current.as_ref().map(|current| current.revision.as_str()) != expected {
            return Err(Conflict);
        }
        if current.is_some() {
            fs::remove_file(dir.join(DATA_FILE))?;
            let _ = sync_directory(&dir);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn load(dir: &Path) -> Result<Option<(Vec<u8>, String)>> {
    Session::default().load(dir)
}

#[cfg(test)]
pub(super) fn save(dir: &Path, expected: Option<&str>, plaintext: &[u8]) -> Result<String> {
    Session::default().save(dir, expected, plaintext)
}

#[cfg(test)]
pub(super) fn clear(dir: &Path, expected: Option<&str>) -> Result<()> {
    Session::default().clear(dir, expected)
}

#[cfg(any(target_os = "macos", test))]
fn cacheable_stamp(
    before: Option<&[u8]>,
    actual: &[u8],
    started: Option<&[u8]>,
    created: bool,
) -> bool {
    // mdat имеет точность до секунды. В секунду начала чтения любое
    // число изменений записи может оставить ту же метку.
    started.is_some_and(|second| actual < second) && (created || before == Some(actual))
}

#[cfg(all(target_os = "macos", not(test)))]
mod protector {
    use super::*;
    use core_foundation::{
        base::{CFRelease, TCFType},
        data::{CFData, CFDataRef},
    };
    use security_framework_sys::{
        base::{
            errSecItemNotFound, SecKeychainAttribute, SecKeychainAttributeList, SecKeychainItemRef,
            SecKeychainRef,
        },
        keychain::{SecKeychainAddGenericPassword, SecKeychainFindGenericPassword},
        keychain_item::SecKeychainItemFreeContent,
    };
    use std::{ffi::c_void, ptr, slice};
    use zeroize::Zeroize;

    const SERVICE: &[u8] = b"app.sshkey.manager.access-audits.v1";

    // Legacy Keychain API matches the existing generic-password storage.
    extern "C" {
        fn SecKeychainGetStatus(keychain: SecKeychainRef, status: *mut u32) -> i32;
        fn SecKeychainItemCopyContent(
            item: SecKeychainItemRef,
            class: *mut u32,
            attributes: *mut SecKeychainAttributeList,
            length: *mut u32,
            data: *mut *mut c_void,
        ) -> i32;
        fn SecKeychainItemCopyFromPersistentReference(
            reference: CFDataRef,
            item: *mut SecKeychainItemRef,
        ) -> i32;
        fn SecKeychainItemCopyKeychain(
            item: SecKeychainItemRef,
            keychain: *mut SecKeychainRef,
        ) -> i32;
        fn SecKeychainItemCreatePersistentReference(
            item: SecKeychainItemRef,
            reference: *mut CFDataRef,
        ) -> i32;
    }

    struct Owned<T>(*mut T);
    impl<T> Drop for Owned<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0.cast()) };
            }
        }
    }

    #[derive(PartialEq, Eq)]
    pub(super) struct Stamp {
        reference: Vec<u8>,
        modified: Vec<u8>,
    }

    fn utc_second() -> Option<String> {
        let now = unsafe { libc::time(ptr::null_mut()) };
        let mut utc = std::mem::MaybeUninit::<libc::tm>::uninit();
        if now == -1 || unsafe { libc::gmtime_r(&now, utc.as_mut_ptr()) }.is_null() {
            return None;
        }
        let utc = unsafe { utc.assume_init() };
        let year = utc.tm_year + 1900;
        if !(0..=9999).contains(&year) {
            return None;
        }
        Some(format!(
            "{year:04}{:02}{:02}{:02}{:02}{:02}Z",
            utc.tm_mon + 1,
            utc.tm_mday,
            utc.tm_hour,
            utc.tm_min,
            utc.tm_sec
        ))
    }

    fn item_stamp(item: SecKeychainItemRef) -> Result<Stamp> {
        if item.is_null() {
            return Err(Unavailable);
        }
        let mut chain = Owned(ptr::null_mut());
        if unsafe { SecKeychainItemCopyKeychain(item, &mut chain.0) } != 0 || chain.0.is_null() {
            return Err(Unavailable);
        }
        let mut state = 0;
        if unsafe { SecKeychainGetStatus(chain.0, &mut state) } != 0 || state & 1 == 0 {
            return Err(Unavailable);
        }
        // kSecModDateItemAttr: дата изменения именно этой записи.
        let mut attribute = SecKeychainAttribute {
            tag: u32::from_be_bytes(*b"mdat"),
            length: 0,
            data: ptr::null_mut(),
        };
        let mut attributes = SecKeychainAttributeList {
            count: 1,
            attr: &mut attribute,
        };
        let status = unsafe {
            SecKeychainItemCopyContent(
                item,
                ptr::null_mut(),
                &mut attributes,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(Unavailable);
        }
        let mut modified = if !attribute.data.is_null() && matches!(attribute.length, 15 | 16) {
            unsafe { slice::from_raw_parts(attribute.data.cast::<u8>(), attribute.length as usize) }
                .to_vec()
        } else {
            Vec::new()
        };
        let freed = unsafe { SecKeychainItemFreeContent(&mut attributes, ptr::null_mut()) } == 0;
        if modified.last() == Some(&0) {
            modified.pop();
        }
        if !freed
            || modified.len() != 15
            || modified[14] != b'Z'
            || !modified[..14].iter().all(u8::is_ascii_digit)
        {
            return Err(Unavailable);
        }

        let mut reference = ptr::null();
        if unsafe { SecKeychainItemCreatePersistentReference(item, &mut reference) } != 0
            || reference.is_null()
        {
            return Err(Unavailable);
        }
        let reference = unsafe { CFData::wrap_under_create_rule(reference) };
        if reference.is_empty() {
            return Err(Unavailable);
        }
        // Повторная проверка блокировки после чтения метаданных.
        if unsafe { SecKeychainGetStatus(chain.0, &mut state) } != 0 || state & 1 == 0 {
            return Err(Unavailable);
        }
        Ok(Stamp {
            reference: reference.bytes().to_vec(),
            modified,
        })
    }

    pub(super) fn stamp(_: &Path, aad: &[u8]) -> Result<Stamp> {
        let account = revision(aad);
        let mut item = Owned(ptr::null_mut());
        // Запрашиваем только ссылку на запись: не читаем секрет и не
        // инициируем повторное подтверждение доступа к паролю.
        let status = unsafe {
            SecKeychainFindGenericPassword(
                ptr::null(),
                SERVICE.len() as u32,
                SERVICE.as_ptr().cast(),
                account.len() as u32,
                account.as_ptr().cast(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut item.0,
            )
        };
        if status != 0 {
            return Err(Unavailable);
        }
        item_stamp(item.0)
    }

    pub(super) fn validate(dir: &Path, aad: &[u8], expected: &Stamp) -> Result<()> {
        let reference = CFData::from_buffer(&expected.reference);
        let mut item = Owned(ptr::null_mut());
        if unsafe {
            SecKeychainItemCopyFromPersistentReference(reference.as_concrete_TypeRef(), &mut item.0)
        } != 0
            || item_stamp(item.0)? != *expected
            || stamp(dir, aad)? != *expected
        {
            return Err(Unavailable);
        }
        Ok(())
    }

    pub(super) fn open(dir: &Path, aad: &[u8], create: bool) -> Result<(Key, Option<Stamp>)> {
        let account = revision(aad);
        let started = utc_second();
        let before = stamp(dir, aad).ok();
        let mut item = Owned(ptr::null_mut());
        let mut length = 0;
        let mut password: *mut c_void = ptr::null_mut();
        let status = unsafe {
            SecKeychainFindGenericPassword(
                ptr::null(),
                SERVICE.len() as u32,
                SERVICE.as_ptr().cast(),
                account.len() as u32,
                account.as_ptr().cast(),
                &mut length,
                &mut password,
                &mut item.0,
            )
        };
        let created = status != 0;
        let key = if status == 0 {
            let mut key = Zeroizing::new([0; 32]);
            let valid = !password.is_null() && length == key.len() as u32;
            if !password.is_null() {
                let bytes =
                    unsafe { slice::from_raw_parts_mut(password.cast::<u8>(), length as usize) };
                if valid {
                    key.copy_from_slice(bytes);
                }
                bytes.zeroize();
            }
            let freed = unsafe { SecKeychainItemFreeContent(ptr::null_mut(), password) } == 0;
            if !valid || !freed {
                return Err(Unavailable);
            }
            key
        } else {
            if status != errSecItemNotFound || !create || before.is_some() {
                return Err(Unavailable);
            }
            let key = random_key()?;
            // Добавляем, но никогда не обновляем существующую запись.
            let status = unsafe {
                SecKeychainAddGenericPassword(
                    ptr::null_mut(),
                    SERVICE.len() as u32,
                    SERVICE.as_ptr().cast(),
                    account.len() as u32,
                    account.as_ptr().cast(),
                    key.len() as u32,
                    key.as_ptr().cast(),
                    &mut item.0,
                )
            };
            if status != 0 {
                return Err(Unavailable);
            }
            key
        };
        let actual = item_stamp(item.0)?;
        // Первое разрешение доступа может изменить ACL записи. Проверяем,
        // что запись та же, но не связываем прочитанный ключ с новой датой.
        if before
            .as_ref()
            .is_some_and(|previous| previous.reference != actual.reference)
            || stamp(dir, aad)? != actual
        {
            return Err(Unavailable);
        }
        let cacheable = cacheable_stamp(
            before.as_ref().map(|previous| previous.modified.as_slice()),
            &actual.modified,
            started.as_deref().map(str::as_bytes),
            created,
        );
        Ok((key, cacheable.then_some(actual)))
    }
}

#[cfg(all(windows, not(test)))]
mod protector {
    use super::*;
    use std::{ptr, slice};
    use windows::{
        core::PCWSTR,
        Win32::{
            Foundation::{LocalFree, HLOCAL},
            Security::Cryptography::{
                CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
            },
        },
    };
    use zeroize::Zeroize;

    const KEY_FILE: &str = "access-audits.dpapi";
    const MAX_WRAPPED: usize = 64 * 1024;

    struct Blob(CRYPT_INTEGER_BLOB);
    impl Blob {
        fn new() -> Self {
            Self(CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: ptr::null_mut(),
            })
        }
        fn bytes(&self, max: usize) -> Result<&[u8]> {
            if self.0.pbData.is_null() || self.0.cbData == 0 || self.0.cbData as usize > max {
                return Err(Unavailable);
            }
            Ok(unsafe { slice::from_raw_parts(self.0.pbData, self.0.cbData as usize) })
        }
    }
    impl Drop for Blob {
        fn drop(&mut self) {
            if !self.0.pbData.is_null() {
                unsafe {
                    slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize).zeroize();
                    LocalFree(Some(HLOCAL(self.0.pbData.cast())));
                }
            }
        }
    }
    fn input(bytes: &[u8]) -> Result<CRYPT_INTEGER_BLOB> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: bytes.len().try_into().map_err(|_| Unavailable)?,
            pbData: bytes.as_ptr().cast_mut(),
        })
    }

    pub(super) fn key(dir: &Path, aad: &[u8], create: bool) -> Result<Key> {
        let entropy = input(aad)?;
        let mut output = Blob::new();
        if let Some(wrapped) = read_bounded(&dir.join(KEY_FILE), MAX_WRAPPED)? {
            unsafe {
                CryptUnprotectData(
                    &input(&wrapped)?,
                    None,
                    Some(&entropy),
                    None,
                    None,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output.0,
                )
            }
            .map_err(|_| Unavailable)?;
            let mut key = Zeroizing::new([0; 32]);
            let bytes = output.bytes(key.len())?;
            if bytes.len() != key.len() {
                return Err(Unavailable);
            }
            key.copy_from_slice(bytes);
            return Ok(key);
        }
        if !create {
            return Err(Unavailable);
        }
        let key = random_key()?;
        // По умолчанию DPAPI связывает ключ с текущим пользователем Windows.
        unsafe {
            CryptProtectData(
                &input(key.as_ref())?,
                PCWSTR::null(),
                Some(&entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        }
        .map_err(|_| Unavailable)?;
        publish(dir, KEY_FILE, output.bytes(MAX_WRAPPED)?, false, true)?;
        Ok(key)
    }
}

#[cfg(all(not(test), not(any(target_os = "macos", windows))))]
mod protector {
    use super::*;
    pub(super) fn key(_: &Path, _: &[u8], _: bool) -> Result<Key> {
        Err(Unavailable)
    }
}

// Тесты не используют системную связку ключей или DPAPI.
#[cfg(test)]
mod protector {
    use super::*;
    use std::{
        collections::HashMap,
        sync::{Mutex, OnceLock},
    };
    static KEYS: OnceLock<Mutex<HashMap<String, Key>>> = OnceLock::new();
    pub(super) fn keys() -> &'static Mutex<HashMap<String, Key>> {
        KEYS.get_or_init(|| Mutex::new(HashMap::new()))
    }
    // Подменный protector: это только синтетические ключи тестов.
    pub(super) type Stamp = String;
    type TestState = HashMap<String, (usize, bool)>;
    static STATE: OnceLock<Mutex<TestState>> = OnceLock::new();
    pub(super) fn state() -> &'static Mutex<TestState> {
        STATE.get_or_init(|| Mutex::new(HashMap::new()))
    }
    pub(super) fn stamp(_: &Path, aad: &[u8]) -> Result<Stamp> {
        let account = revision(aad);
        if state()
            .lock()
            .map_err(|_| Unavailable)?
            .get(&account)
            .is_some_and(|entry| entry.1)
        {
            return Err(Unavailable);
        }
        let keys = keys().lock().map_err(|_| Unavailable)?;
        Ok(revision(&**keys.get(&account).ok_or(Unavailable)?))
    }
    pub(super) fn validate(dir: &Path, aad: &[u8], expected: &Stamp) -> Result<()> {
        if stamp(dir, aad)? == *expected {
            Ok(())
        } else {
            Err(Unavailable)
        }
    }

    pub(super) fn open(dir: &Path, aad: &[u8], create: bool) -> Result<(Key, Option<Stamp>)> {
        {
            let mut state = state().lock().map_err(|_| Unavailable)?;
            let entry = state.entry(revision(aad)).or_default();
            entry.0 += 1;
            if entry.1 {
                return Err(Unavailable);
            }
        }
        let key = key(dir, aad, create)?;
        let stamp = stamp(dir, aad)?;
        Ok((key, Some(stamp)))
    }

    pub(super) fn key(_: &Path, aad: &[u8], create: bool) -> Result<Key> {
        let mut keys = keys().lock().map_err(|_| Unavailable)?;
        let account = revision(aad);
        if let Some(key) = keys.get(&account) {
            return Ok(key.clone());
        }
        if !create {
            return Err(Unavailable);
        }
        let key = random_key()?;
        keys.insert(account, key.clone());
        Ok(key)
    }
}

#[cfg(test)]
pub(super) fn test_read_count(dir: &Path) -> usize {
    let account = revision(&context(&dir.canonicalize().unwrap()));
    protector::state()
        .lock()
        .unwrap()
        .get(&account)
        .map_or(0, |entry| entry.0)
}

#[cfg(test)]
pub(super) fn test_lock(dir: &Path, locked: bool) {
    let account = revision(&context(&dir.canonicalize().unwrap()));
    protector::state()
        .lock()
        .unwrap()
        .entry(account)
        .or_default()
        .1 = locked;
}

#[cfg(test)]
pub(super) fn test_replace_key(dir: &Path) {
    let account = revision(&context(&dir.canonicalize().unwrap()));
    protector::keys()
        .lock()
        .unwrap()
        .insert(account, random_key().unwrap());
}

#[cfg(test)]
pub(super) fn test_set_key(dir: &Path, key: [u8; 32]) -> Result<()> {
    let key = Zeroizing::new(key);
    let dir = directory(dir, false)?.ok_or(Unavailable)?;
    protector::keys()
        .lock()
        .map_err(|_| Unavailable)?
        .insert(revision(&context(&dir)), key);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keychain_stamp_cache_requires_stable_older_second() {
        let old = b"20261231235959Z";
        let current = b"20270101000000Z";
        let future = b"20270101000001Z";
        assert!(cacheable_stamp(Some(old), old, Some(current), false));
        assert!(!cacheable_stamp(
            Some(current),
            current,
            Some(current),
            false
        ));
        assert!(!cacheable_stamp(Some(future), future, Some(current), false));
        assert!(!cacheable_stamp(Some(old), current, Some(current), false));
        assert!(!cacheable_stamp(Some(current), old, Some(current), false));
        assert!(!cacheable_stamp(None, old, Some(current), false));
        assert!(!cacheable_stamp(Some(old), old, None, false));
        assert!(cacheable_stamp(None, old, Some(current), true));
        assert!(!cacheable_stamp(None, current, Some(current), true));
    }

    fn account(dir: &Path) -> String {
        revision(&context(&dir.canonicalize().unwrap()))
    }

    #[test]
    #[cfg(windows)]
    fn receipt_is_published_without_temporary_attribute() {
        use std::os::windows::fs::MetadataExt;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_TEMPORARY;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("receipts");
        let mut session = Session::default();
        session.save_receipts(&dir, None, b"checkpoint").unwrap();
        let attributes = dir.join(DATA_FILE).metadata().unwrap().file_attributes();
        assert_eq!(attributes & FILE_ATTRIBUTE_TEMPORARY.0, 0);
    }

    #[test]
    fn receipt_sync_failure_blocks_dispatch_even_if_file_is_visible() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("receipts");
        let mut session = Session::default();
        FAILED_DIRECTORY_SYNCS.with(|state| state.set(Some(0)));
        let result = session.save_receipts(&dir, None, b"checkpoint");
        FAILED_DIRECTORY_SYNCS.with(|state| state.set(None));
        assert_eq!(result, Err(Unavailable));
        assert_eq!(load(&dir).unwrap().unwrap().0, b"checkpoint");
        assert_eq!(session.save_receipts(&dir, None, b"retry"), Err(Conflict));
    }

    #[test]
    fn receipt_history_does_not_initialize_storage() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("receipts");
        let mut reader = Session::default();
        assert_eq!(reader.load_receipt_history(&dir, MAX_PLAINTEXT), Ok(None));
        assert!(!dir.exists());

        fs::create_dir(&dir).unwrap();
        assert_eq!(reader.load_receipt_history(&dir, MAX_PLAINTEXT), Ok(None));
        assert!(fs::read_dir(&dir).unwrap().next().is_none());
        assert_eq!(test_read_count(&dir), 0);
        assert!(!protector::keys()
            .lock()
            .unwrap()
            .contains_key(&account(&dir)));
    }

    #[test]
    fn receipt_history_requires_the_existing_lock() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        Session::default()
            .save_receipts(dir, None, b"checkpoint")
            .unwrap();
        let ciphertext = fs::read(dir.join(DATA_FILE)).unwrap();
        let count = test_read_count(dir);
        fs::remove_file(dir.join(LOCK_FILE)).unwrap();

        assert_eq!(
            Session::default().load_receipt_history(dir, MAX_PLAINTEXT),
            Err(Unavailable)
        );
        assert!(!dir.join(LOCK_FILE).exists());
        assert_eq!(fs::read(dir.join(DATA_FILE)).unwrap(), ciphertext);
        assert_eq!(test_read_count(dir), count);
    }

    #[test]
    fn receipt_history_reads_bounded_authenticated_data_under_the_vault_lock() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let plaintext = b"checkpoint";
        let revision = Session::default()
            .save_receipts(dir, None, plaintext)
            .unwrap();
        let mut ciphertext = fs::read(dir.join(DATA_FILE)).unwrap();
        let mut reader = Session::default();

        let lock = Lock::acquire(&dir.canonicalize().unwrap()).unwrap();
        assert_eq!(
            reader.load_receipt_history(dir, plaintext.len()),
            Err(Conflict)
        );
        drop(lock);
        assert_eq!(
            reader.load_receipt_history(dir, plaintext.len()),
            Ok(Some((plaintext.to_vec(), revision)))
        );
        assert_eq!(
            reader.load_receipt_history(dir, plaintext.len() - 1),
            Err(Unavailable)
        );
        assert_eq!(fs::read(dir.join(DATA_FILE)).unwrap(), ciphertext);

        *ciphertext.last_mut().unwrap() ^= 0x80;
        fs::write(dir.join(DATA_FILE), &ciphertext).unwrap();
        assert_eq!(
            reader.load_receipt_history(dir, plaintext.len()),
            Err(Unavailable)
        );
        assert_eq!(fs::read(dir.join(DATA_FILE)).unwrap(), ciphertext);
    }

    #[test]
    fn directory_sync_failure_after_commit_preserves_success() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        FAILED_DIRECTORY_SYNCS.with(|state| state.set(Some(0)));
        let first = save(dir, None, b"new data").unwrap();
        assert_eq!(load(dir), Ok(Some((b"new data".to_vec(), first.clone()))));
        let second = save(dir, Some(&first), b"replacement").unwrap();
        assert_eq!(
            load(dir),
            Ok(Some((b"replacement".to_vec(), second.clone())))
        );
        assert_eq!(clear(dir, Some(&second)), Ok(()));
        assert_eq!(load(dir), Ok(None));
        assert_eq!(
            FAILED_DIRECTORY_SYNCS.with(|state| state.replace(None)),
            Some(3)
        );
    }

    #[test]
    fn roundtrip_cas_and_clear_preserve_key_and_other_files() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("data");
        assert_eq!(load(&dir), Ok(None));
        assert_eq!(clear(&dir, None), Ok(()));
        assert!(!dir.exists());
        fs::create_dir(&dir).unwrap();
        let account = account(&dir);
        assert_eq!(load(&dir), Ok(None));
        assert!(!protector::keys().lock().unwrap().contains_key(&account));
        fs::write(dir.join("profiles.json"), b"unrelated").unwrap();

        let plaintext = b"sensitive audit marker absent from the container";
        let first = save(&dir, None, plaintext).unwrap();
        let ciphertext = fs::read(dir.join(DATA_FILE)).unwrap();
        assert!(!ciphertext
            .windows(plaintext.len())
            .any(|part| part == plaintext));
        assert_eq!(load(&dir), Ok(Some((plaintext.to_vec(), first.clone()))));
        assert_eq!(save(&dir, None, b"other"), Err(Conflict));
        let second = save(&dir, Some(&first), plaintext).unwrap();
        assert_ne!(first, second);
        assert_ne!(ciphertext, fs::read(dir.join(DATA_FILE)).unwrap());
        assert_eq!(clear(&dir, Some(&first)), Err(Conflict));
        let key = protector::keys()
            .lock()
            .unwrap()
            .get(&account)
            .unwrap()
            .clone();
        assert_eq!(clear(&dir, Some(&second)), Ok(()));
        assert_eq!(load(&dir), Ok(None));
        assert_eq!(clear(&dir, None), Ok(()));
        assert_eq!(fs::read(dir.join("profiles.json")).unwrap(), b"unrelated");
        assert_eq!(save(&dir, Some(&second), plaintext), Err(Conflict));
        save(&dir, None, b"new data").unwrap();
        assert_eq!(
            &**protector::keys().lock().unwrap().get(&account).unwrap(),
            &*key
        );
    }

    #[test]
    fn invalid_container_is_never_replaced_or_cleared() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let first = save(dir, None, b"data").unwrap();
        let original = fs::read(dir.join(DATA_FILE)).unwrap();
        // Повреждение версии, nonce, шифротекста, тега и усечение.
        for (index, truncate) in [
            (0, false),
            (FORMAT.len(), false),
            (FORMAT.len() + NONCE_LEN, false),
            (original.len() - 1, false),
            (0, true),
        ] {
            let mut modified = original.clone();
            if truncate {
                modified.pop();
            } else {
                modified[index] ^= 0x80;
            }
            fs::write(dir.join(DATA_FILE), &modified).unwrap();
            assert_eq!(load(dir), Err(Unavailable));
            assert_eq!(save(dir, Some(&first), b"new"), Err(Unavailable));
            assert_eq!(save(dir, None, b"new"), Err(Unavailable));
            assert_eq!(clear(dir, Some(&revision(&modified))), Err(Unavailable));
            assert_eq!(fs::read(dir.join(DATA_FILE)).unwrap(), modified);
        }
    }

    #[test]
    fn lost_key_is_not_regenerated() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let first = save(dir, None, b"data").unwrap();
        let account = account(dir);
        let old_key = protector::keys().lock().unwrap().remove(&account).unwrap();
        assert_eq!(load(dir), Err(Unavailable));
        assert_eq!(save(dir, None, b"new"), Err(Unavailable));
        assert_eq!(save(dir, Some(&first), b"new"), Err(Unavailable));
        assert_eq!(clear(dir, Some(&first)), Err(Unavailable));
        assert!(!protector::keys().lock().unwrap().contains_key(&account));
        protector::keys().lock().unwrap().insert(account, old_key);
        assert_eq!(load(dir), Ok(Some((b"data".to_vec(), first))));
    }

    #[test]
    fn relocated_container_fails_authentication_even_with_same_key() {
        let left = tempfile::tempdir().unwrap();
        let right = tempfile::tempdir().unwrap();
        save(left.path(), None, b"data").unwrap();
        let mut keys = protector::keys().lock().unwrap();
        let key = keys.get(&account(left.path())).unwrap().clone();
        keys.insert(account(right.path()), key);
        drop(keys);
        fs::copy(left.path().join(DATA_FILE), right.path().join(DATA_FILE)).unwrap();
        assert_eq!(load(right.path()), Err(Unavailable));
        assert_eq!(save(right.path(), None, b"new"), Err(Unavailable));
    }

    #[test]
    fn oversized_storage_and_input_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        assert_eq!(
            save(dir, None, &vec![0; MAX_PLAINTEXT + 1]),
            Err(Unavailable)
        );
        assert_eq!(load(dir), Ok(None));
        let data = vec![0; MAX_PLAINTEXT];
        let first = save(dir, None, &data).unwrap();
        assert_eq!(load(dir), Ok(Some((data, first.clone()))));
        File::options()
            .write(true)
            .open(dir.join(DATA_FILE))
            .unwrap()
            .set_len(MAX_CIPHERTEXT as u64 + 1)
            .unwrap();
        assert_eq!(load(dir), Err(Unavailable));
        assert_eq!(clear(dir, Some(&first)), Err(Unavailable));
        assert_eq!(
            fs::metadata(dir.join(DATA_FILE)).unwrap().len(),
            MAX_CIPHERTEXT as u64 + 1
        );
    }

    #[test]
    fn competing_writers_and_clear_conflict() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let first = save(dir, None, b"data").unwrap();
        let lock = Lock::acquire(&dir.canonicalize().unwrap()).unwrap();
        assert_eq!(save(dir, Some(&first), b"new"), Err(Conflict));
        assert_eq!(clear(dir, Some(&first)), Err(Conflict));
        drop(lock);
        let results = std::thread::scope(|scope| {
            let left = scope.spawn(|| save(dir, Some(&first), b"left"));
            let right = scope.spawn(|| save(dir, Some(&first), b"right"));
            [left.join().unwrap(), right.join().unwrap()]
        });
        assert_eq!(results.iter().filter(|x| x.is_ok()).count(), 1);
        assert_eq!(results.iter().filter(|x| **x == Err(Conflict)).count(), 1);
        let new = results.into_iter().find_map(|x| x.ok()).unwrap();
        assert_eq!(load(dir).unwrap().unwrap().1, new);
        assert_eq!(clear(dir, Some(&first)), Err(Conflict));
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_never_followed_or_replaced() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("data");
        let outside = root.path().join("outside");
        fs::create_dir(&dir).unwrap();
        fs::create_dir(&outside).unwrap();
        symlink(&outside, dir.join("link")).unwrap();
        assert_eq!(load(&dir.join("link")), Err(Unavailable));
        assert_eq!(save(&dir.join("link"), None, b"new"), Err(Unavailable));
        let marker = outside.join("marker");
        fs::write(&marker, b"unchanged").unwrap();
        for name in [DATA_FILE, LOCK_FILE] {
            let path = dir.join(name);
            if path.exists() {
                fs::remove_file(&path).unwrap();
            }
            symlink(&marker, &path).unwrap();
            assert_eq!(load(&dir), Err(Unavailable));
            assert_eq!(save(&dir, None, b"new"), Err(Unavailable));
            assert_eq!(clear(&dir, None), Err(Unavailable));
            assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
            assert_eq!(fs::read(&marker).unwrap(), b"unchanged");
            fs::remove_file(&path).unwrap();
        }
    }
}
