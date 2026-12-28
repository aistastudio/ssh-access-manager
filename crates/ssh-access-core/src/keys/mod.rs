//! Локальные ключи: тип, полный отпечаток, владелец, устройство, защита, агент.
//!
//! ТЗ, K02: сканирование только одобренных папок. Сначала индексируются
//! открытые ключи, сертификаты и публичные идентичности агента. Приватные
//! файлы учитываются по метаданным и связанной `.pub`. Соседство по имени
//! означает предполагаемую пару; верификация через OpenSSH выполняется
//! отдельно.

pub mod fingerprint;
pub mod options;

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

pub use fingerprint::{
    fingerprint_of_blob, fingerprint_of_public_key_file, parse_public_key_file,
    parse_public_key_line, PublicKey,
};
pub use options::KeyOptions;

/// Тип ключа.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyKind {
    Ed25519,
    Ed448,
    Rsa,
    Ecdsa,
    Certificate,
    Hardware,
    Unknown,
}

impl KeyKind {
    /// Определяет тип по строке типа ключа OpenSSH.
    pub fn from_key_type(key_type: &str) -> Self {
        if key_type.contains("-cert-v01@openssh.com") {
            KeyKind::Certificate
        } else if key_type.starts_with("sk-") {
            KeyKind::Hardware
        } else if key_type == "ssh-ed25519" {
            KeyKind::Ed25519
        } else if key_type == "ssh-ed448" {
            KeyKind::Ed448
        } else if key_type == "ssh-rsa" || key_type == "ssh-dss" {
            KeyKind::Rsa
        } else if key_type.starts_with("ecdsa-") {
            KeyKind::Ecdsa
        } else {
            KeyKind::Unknown
        }
    }
}

/// Состояние связи приватной и открытой части.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkStatus {
    /// Найдены обе части, пара предполагается по имени.
    PairedByName,
    /// Отпечатки проверены независимо при сканировании.
    VerifiedPair,
    /// Соседний .pub не удалось сопоставить с приватным файлом.
    InvalidPair,
    /// Открытая часть без приватной рядом.
    PublicOnly,
    /// Приватная часть без `.pub` — связь не проверена.
    PrivateOnly,
}

/// Одна найденная запись о ключе.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyEntry {
    pub path: PathBuf,
    pub file_name: String,
    /// Запись указывает на приватный файл ключа.
    pub is_private_file: bool,
    pub kind: KeyKind,
    pub key_type: Option<String>,
    /// Полный SHA-256-отпечаток, если открытая часть прочитана.
    pub fingerprint: Option<String>,
    pub comment: Option<String>,
    /// Путь к связанной открытой части для приватного файла.
    pub public_part: Option<PathBuf>,
    pub private_present: bool,
    pub link_status: LinkStatus,
    /// Права файла в битах (unix).
    pub mode: Option<u32>,
    pub is_symlink: bool,
    /// Число жёстких ссылок: больше единицы означает риск подмены.
    pub hard_links: Option<u64>,
    /// Владелец файла совпадает с effective UID процесса (Unix).
    pub owner_is_current_user: Option<bool>,
    /// Права непосредственной одобренной папки (Unix).
    pub directory_mode: Option<u32>,
    /// Владелец папки совпадает с effective UID процесса (Unix).
    pub directory_owner_is_current_user: Option<bool>,
    /// Приватная часть защищена парольной фразой (по заголовку файла).
    pub encrypted: Option<bool>,
}

/// OpenSSH добавляет .pub к полному имени, включая имеющееся расширение.
pub fn public_path(private: &Path) -> PathBuf {
    let mut name = private.as_os_str().to_os_string();
    name.push(".pub");
    PathBuf::from(name)
}

pub fn private_sibling(public: &Path) -> Option<PathBuf> {
    (public.extension()? == "pub").then(|| public.with_extension(""))
}

/// В openssh-key-v1 публичный блок предшествует закрытому и доступен
/// даже у защищённых ключей. Читаем только до конца публичного блока,
/// без копий файла и без привилегии создания символьных ссылок на Windows.
fn embedded_fingerprint(path: &Path) -> Option<String> {
    openssh_public_header(fs::File::open(path).ok()?).map(|(fingerprint, _)| fingerprint)
}

/// Reads the public fingerprint and cipher flag from an already approved handle.
/// A header is a discovery hint only. It cannot prove possession of a signing key.
pub fn openssh_public_header(file: fs::File) -> Option<(String, bool)> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::io::{BufRead, BufReader, Read};

    let mut file = BufReader::with_capacity(64, file.take(16 * 1024));
    let mut marker = String::new();
    file.by_ref().take(64).read_line(&mut marker).ok()?;
    if marker.trim_end() != "-----BEGIN OPENSSH PRIVATE KEY-----" {
        return None;
    }
    let mut input = file.bytes().filter_map(|b| match b {
        Ok(b'\r' | b'\n') => None,
        other => Some(other),
    });
    let mut decoded = Vec::new();
    let mut take = |n: usize| -> Option<Vec<u8>> {
        if n > 8192 {
            return None;
        }
        while decoded.len() < n {
            let quartet = [
                input.next()?.ok()?,
                input.next()?.ok()?,
                input.next()?.ok()?,
                input.next()?.ok()?,
            ];
            STANDARD.decode_vec(quartet, &mut decoded).ok()?;
        }
        Some(decoded.drain(..n).collect())
    };
    if take(15)? != b"openssh-key-v1\0" {
        return None;
    }
    // Сначала три строки SSH (ciphername, kdfname, kdfoptions), затем число ключей.
    let cipher_len = u32::from_be_bytes(take(4)?.try_into().ok()?);
    let encrypted = take(cipher_len as usize)? != b"none";
    for _ in 0..2 {
        let len = u32::from_be_bytes(take(4)?.try_into().ok()?);
        take(len as usize)?;
    }
    if take(4)? != 1u32.to_be_bytes() {
        return None;
    }
    let len = u32::from_be_bytes(take(4)?.try_into().ok()?);
    let public = take(len as usize)?;
    (!public.is_empty()).then(|| (fingerprint_of_blob(&public), encrypted))
}

/// ssh-keygen -lf может предпочесть соседний .pub. Сверяем результат с
/// публичным блоком внутри самого ключа, даже если у файлов одинаковое имя.
pub fn private_fingerprint(private: &Path) -> Result<String> {
    use crate::sshkeygen;
    if !fs::symlink_metadata(private).is_ok_and(|m| m.is_file()) || !looks_like_private_key(private)
    {
        return Err(CoreError::invalid("Нужен обычный приватный файл OpenSSH"));
    }
    let fp = embedded_fingerprint(private)
        .ok_or_else(|| CoreError::invalid("Не удалось прочитать открытый блок ключа OpenSSH"))?;
    let actual = sshkeygen::fingerprint_via_keygen(&sshkeygen::locate_keygen()?, private)?;
    if actual != fp {
        return Err(CoreError::invalid("файлы ключевой пары не совпадают"));
    }
    Ok(fp)
}

/// Сканирует одобренные папки и возвращает записи о ключах.
///
/// Папки вне списка не читаются. Ошибки чтения отдельного файла не прерывают
/// обход: такой файл просто не попадает в результат.
pub fn inventory(directories: &[PathBuf]) -> Vec<KeyEntry> {
    let mut entries: Vec<KeyEntry> = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();

    for directory in directories {
        let Ok(read_dir) = fs::read_dir(directory) else {
            continue;
        };
        let Ok(dir_meta) = fs::metadata(directory) else {
            continue;
        };
        let directory_mode = mode_of(&dir_meta);
        let directory_owner_is_current_user = owned_by_current_user(&dir_meta);

        let mut items: Vec<PathBuf> = read_dir
            .flatten()
            .filter(|item| item.file_type().is_ok_and(|kind| kind.is_file()))
            .map(|item| item.path())
            .collect();
        items.sort();

        // Read public files once, with the same size limit as pair verification.
        let mut public_keys = std::collections::HashMap::new();
        for path in &items {
            if path.extension().is_some_and(|ext| ext == "pub") {
                if let Some(key) = inventory_public_key(path) {
                    public_keys.insert(path.clone(), key);
                }
            }
        }

        for path in items {
            if seen.contains(&path) {
                continue;
            }
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let mode = mode_of(&meta);
            let hard_links = nlink_of(&meta);

            if path.extension().map(|e| e == "pub").unwrap_or(false) {
                let Some(key) = public_keys.get(&path) else {
                    continue;
                };
                seen.push(path.clone());
                // Приватная часть с тем же именем — предполагаемая пара,
                // верификация выполняется отдельно через OpenSSH.
                let Some(sibling_private) = private_sibling(&path) else {
                    continue;
                };
                let private_present = fs::symlink_metadata(&sibling_private)
                    .is_ok_and(|m| m.is_file())
                    && looks_like_private_key(&sibling_private);
                entries.push(KeyEntry {
                    is_private_file: false,
                    kind: KeyKind::from_key_type(&key.key_type),
                    key_type: Some(key.key_type.clone()),
                    fingerprint: Some(key.fingerprint_sha256()),
                    comment: key.comment.clone(),
                    public_part: None,
                    private_present,
                    link_status: if private_present {
                        LinkStatus::PairedByName
                    } else {
                        LinkStatus::PublicOnly
                    },
                    mode,
                    is_symlink: false,
                    hard_links,
                    owner_is_current_user: owned_by_current_user(&meta),
                    directory_mode,
                    directory_owner_is_current_user,
                    encrypted: None,
                    path: path.clone(),
                    file_name,
                });
            } else if looks_like_private_key(&path) {
                // Читается только заголовок: содержимое приватного ключа целиком
                // не загружается (ТЗ, K02).
                let content = read_private_header(&path).unwrap_or_default();
                let public_part = public_path(&path);
                let has_public = fs::symlink_metadata(&public_part).is_ok();
                seen.push(path.clone());
                let sibling_fingerprint = public_keys
                    .get(&public_part)
                    .map(PublicKey::fingerprint_sha256);
                entries.push(KeyEntry {
                    is_private_file: true,
                    kind: KeyKind::Unknown,
                    key_type: None,
                    fingerprint: sibling_fingerprint,
                    comment: None,
                    public_part: if has_public { Some(public_part) } else { None },
                    private_present: true,
                    link_status: if has_public {
                        LinkStatus::PairedByName
                    } else {
                        LinkStatus::PrivateOnly
                    },
                    mode,
                    is_symlink: false,
                    hard_links,
                    owner_is_current_user: owned_by_current_user(&meta),
                    directory_mode,
                    directory_owner_is_current_user,
                    encrypted: private_key_encryption(&content),
                    path: path.clone(),
                    file_name,
                });
            }
        }
    }

    entries
}

/// Open ordinary files only. On Unix, reject final-component symlinks and
/// avoid waiting on a FIFO even if a directory entry changes during the scan.
fn open_regular_file(path: &Path) -> Option<fs::File> {
    if !fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    file.metadata().ok()?.is_file().then_some(file)
}

fn inventory_public_key(path: &Path) -> Option<PublicKey> {
    use std::io::Read;
    const MAX_PUBLIC_BYTES: u64 = 1024 * 1024;
    const PRIVATE_PREFIX: &[u8] = b"-----BEGIN";
    let mut file = open_regular_file(path)?;
    if file.metadata().ok()?.len() > MAX_PUBLIC_BYTES {
        return None;
    }
    let mut prefix = [0u8; PRIVATE_PREFIX.len()];
    file.read_exact(&mut prefix).ok()?;
    if prefix == PRIVATE_PREFIX {
        return None;
    }
    let mut content = String::new();
    prefix
        .as_slice()
        .chain(file)
        .take(MAX_PUBLIC_BYTES + 1)
        .read_to_string(&mut content)
        .ok()?;
    if content.len() as u64 > MAX_PUBLIC_BYTES || looks_like_private_material(&content) {
        return None;
    }
    parse_public_key_file(&content).ok()
}

/// Проверяет, что файл начинается с заголовка приватного ключа OpenSSH.
pub fn looks_like_private_key(path: &Path) -> bool {
    let Some(mut file) = open_regular_file(path) else {
        return false;
    };
    use std::io::Read;
    const MARKER: &[u8] = b"-----BEGIN OPENSSH PRIVATE KEY-----";
    let mut head = [0u8; MARKER.len()];
    file.read_exact(&mut head).is_ok() && head == MARKER
}

/// Читает начало приватного ключа: достаточно для определения шифра.
pub fn read_private_header(path: &Path) -> Option<String> {
    use std::io::Read;
    let file = open_regular_file(path)?;
    let mut buffer = Vec::new();
    file.take(1024).read_to_end(&mut buffer).ok()?;
    Some(String::from_utf8_lossy(&buffer).to_string())
}

/// Определяет, защищена ли приватная часть парольной фразой.
pub fn is_encrypted_private_key(content: &str) -> bool {
    private_key_encryption(content) == Some(true)
}

/// Encryption is known only when the OpenSSH cipher and KDF fields agree.
/// Decode only the necessary Base64 quartets from the already bounded header.
fn private_key_encryption(content: &str) -> Option<bool> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut lines = content.lines();
    if lines.next()? != "-----BEGIN OPENSSH PRIVATE KEY-----" {
        return None;
    }
    let mut bytes = lines
        .take_while(|line| !line.starts_with("-----END"))
        .flat_map(str::bytes)
        .take(1024);
    let mut decoded = Vec::new();
    let mut take = |n: usize| -> Option<Vec<u8>> {
        if n > 1024 {
            return None;
        }
        while decoded.len() < n {
            let quartet = [bytes.next()?, bytes.next()?, bytes.next()?, bytes.next()?];
            STANDARD.decode_vec(quartet, &mut decoded).ok()?;
            // Base64 padding terminates the body; independently padded chunks
            // cannot be concatenated to create an otherwise valid header.
            if quartet.contains(&b'=') && bytes.next().is_some() {
                return None;
            }
        }
        Some(decoded.drain(..n).collect())
    };
    if take(15)? != b"openssh-key-v1\0" {
        return None;
    }
    let mut field = || -> Option<Vec<u8>> {
        let len = u32::from_be_bytes(take(4)?.try_into().ok()?) as usize;
        take(len)
    };
    let cipher = field()?;
    let kdf = field()?;
    let options = field()?;
    match (cipher.as_slice(), kdf.as_slice()) {
        (b"none", b"none") if options.is_empty() => Some(false),
        (
            b"3des-cbc"
            | b"aes128-cbc"
            | b"aes192-cbc"
            | b"aes256-cbc"
            | b"aes128-ctr"
            | b"aes192-ctr"
            | b"aes256-ctr"
            | b"aes128-gcm@openssh.com"
            | b"aes256-gcm@openssh.com"
            | b"chacha20-poly1305@openssh.com",
            b"bcrypt",
        ) => {
            // bcrypt options encode a nonempty salt string followed by rounds.
            let salt_len = u32::from_be_bytes(options.get(..4)?.try_into().ok()?) as usize;
            if salt_len == 0 || salt_len != options.len().checked_sub(8)? {
                return None;
            }
            let rounds = u32::from_be_bytes(options.get(4 + salt_len..)?.try_into().ok()?);
            (rounds > 0).then_some(true)
        }
        _ => None,
    }
}

/// Результат импорта открытого ключа.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedKey {
    pub path: PathBuf,
    pub fingerprint: String,
    pub key_type: String,
    pub comment: Option<String>,
}

/// Проверяет, что содержимое не является приватным материалом.
///
/// Приватный ключ не должен попадать в приложение и в хранилище: его
/// отклоняют до сохранения, не показывая содержимое обратно.
pub fn looks_like_private_material(content: &str) -> bool {
    let upper = content.to_uppercase();
    upper.contains("PRIVATE KEY") || upper.contains("-----BEGIN") || upper.contains("PASSPHRASE")
}

/// Импортирует открытый ключ в папку.
///
/// Ключ проверяется до записи: приватный материал отклоняется, строка с
/// опциями требует отдельного решения и не импортируется молча. Существующий
/// файл не перезаписывается.
pub fn import_public_key(directory: &Path, file_name: &str, content: &str) -> Result<ImportedKey> {
    if looks_like_private_material(content) {
        return Err(CoreError::invalid(
            "похоже на приватный ключ: импортируется только открытая часть",
        ));
    }

    let mut parsed: Option<PublicKey> = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if parsed.is_some() {
            return Err(CoreError::invalid("Импортируйте один открытый ключ за раз"));
        }
        let key = parse_public_key_line(trimmed)?;
        if key.is_certificate {
            return Err(CoreError::invalid(
                "Для пары нужен открытый ключ без сертификата",
            ));
        }
        if !key.options.is_empty() {
            return Err(CoreError::invalid(
                "в строке есть опции доступа: выберите политику явно перед импортом",
            ));
        }
        parsed = Some(key);
    }

    let key = parsed.ok_or_else(|| CoreError::invalid("в содержимом нет открытого ключа"))?;

    let name = file_name.trim();
    if name.is_empty() {
        return Err(CoreError::invalid("пустое имя файла ключа"));
    }
    if name.contains(['/', '\\', ':'])
        || name.chars().any(|c| c.is_control())
        || name.starts_with('-')
    {
        return Err(CoreError::invalid("недопустимое имя файла ключа"));
    }
    let base = name.strip_suffix(".pub").unwrap_or(name);
    if matches!(base, "" | "." | "..") {
        return Err(CoreError::invalid("недопустимое имя файла ключа"));
    }
    let private = directory.join(base);
    let path = public_path(&private);
    if fs::symlink_metadata(&private).is_ok() {
        let expected = private_fingerprint(&private)?;
        if key.fingerprint_sha256() != expected {
            return Err(CoreError::invalid(
                "Этот .pub не соответствует соседнему приватному ключу. Выберите другое имя.",
            ));
        }
    }
    fs::create_dir_all(directory).map_err(|e| CoreError::io(e.to_string()))?;

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                CoreError::invalid(format!(
                    "файл уже существует и не был перезаписан: {}",
                    path.display()
                ))
            } else {
                CoreError::io(format!("не удалось создать {}: {err}", path.display()))
            }
        })?;
    use std::io::Write;
    file.write_all(format!("{}\n", key.to_authorized_line()).as_bytes())
        .map_err(|e| CoreError::io(e.to_string()))?;
    set_public_mode(&path);

    Ok(ImportedKey {
        path,
        fingerprint: key.fingerprint_sha256(),
        key_type: key.key_type,
        comment: key.comment,
    })
}

/// Читает открытую часть ключа для копирования.
///
/// Возвращается только распознанная открытая часть: содержимое приватного
/// ключа или произвольного файла наружу не отдаётся.
pub fn read_public_key(path: &Path) -> Result<String> {
    let content = fs::read_to_string(path)
        .map_err(|err| CoreError::io(format!("не удалось прочитать {}: {err}", path.display())))?;
    if looks_like_private_material(&content) {
        return Err(CoreError::invalid(
            "это приватный ключ: наружу отдаётся только открытая часть",
        ));
    }
    let key = parse_public_key_file(&content)?;
    Ok(key.to_authorized_line())
}

#[cfg(unix)]
fn set_public_mode(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_mode(0o644);
        let _ = fs::set_permissions(path, perms);
    }
}

#[cfg(not(unix))]
fn set_public_mode(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    const PUB: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2 alex@laptop";

    #[test]
    fn rejects_multiple_public_keys_and_truncated_private_headers() {
        let dir = tempfile::tempdir().unwrap();
        assert!(import_public_key(dir.path(), "a.pem.pub", &format!("{PUB}\n{PUB}")).is_err());
        assert!(!dir.path().join("a.pem.pub").exists());
        let path = dir.path().join("a.pem");
        fs::write(
            &path,
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA/////w==\n",
        )
        .unwrap();
        assert!(embedded_fingerprint(&path).is_none());
    }

    #[test]
    fn encryption_requires_recognized_cipher_and_kdf_header() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let encode = |cipher: &[u8], kdf: &[u8], options: &[u8]| {
            let mut payload = b"openssh-key-v1\0".to_vec();
            for field in [cipher, kdf, options] {
                payload.extend((field.len() as u32).to_be_bytes());
                payload.extend(field);
            }
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n",
                STANDARD.encode(payload)
            )
        };
        let plain_header = encode(b"none", b"none", b"");
        let plain_body = STANDARD
            .decode(plain_header.lines().nth(1).unwrap())
            .unwrap();
        let concatenated = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}{}\n",
            STANDARD.encode(&plain_body[..1]),
            STANDARD.encode(&plain_body[1..])
        );
        assert_eq!(private_key_encryption(&concatenated), None);

        let bcrypt_options = [0, 0, 0, 4, 1, 2, 3, 4, 0, 0, 0, 16];
        assert_eq!(
            private_key_encryption(&encode(b"none", b"none", b"")),
            Some(false)
        );
        assert_eq!(
            private_key_encryption(&encode(b"aes128-ctr", b"bcrypt", &bcrypt_options)),
            Some(true)
        );
        assert_eq!(
            private_key_encryption(&encode(b"future-cipher", b"bcrypt", &bcrypt_options)),
            None
        );
        assert_eq!(
            private_key_encryption(&encode(b"aes256-ctr", b"none", b"")),
            None
        );
        assert_eq!(
            private_key_encryption(&encode(b"none", b"none", b"bad")),
            None
        );
        assert_eq!(
            private_key_encryption(&encode(b"aes256-ctr", b"bcrypt", &[0, 0, 0, 4])),
            None
        );
        assert_eq!(
            private_key_encryption(&encode(b"aes256-ctr", b"bcrypt", &[])),
            None
        );
        assert_eq!(
            private_key_encryption(
                "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA/////w==\n"
            ),
            None
        );
        assert_eq!(
            private_key_encryption("-----BEGIN RSA PRIVATE KEY-----\nbm9uZQ=="),
            None
        );
        assert_eq!(
            private_key_encryption("-----BEGIN OPENSSH PRIVATE KEY-----\ninvalid!!"),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn inventory_reports_local_metadata_and_rejects_nonpublic_pub_files() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let set_mode = |path: &Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap()
        };
        set_mode(dir.path(), 0o770);
        for (name, passphrase) in [("plain", ""), ("encrypted", "fixture passphrase")] {
            let path = dir.path().join(name);
            assert!(std::process::Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", passphrase, "-f"])
                .arg(&path)
                .status()
                .unwrap()
                .success());
            let (fp, encrypted) = openssh_public_header(fs::File::open(&path).unwrap()).unwrap();
            assert_eq!(fp, private_fingerprint(&path).unwrap());
            assert_eq!(encrypted, !passphrase.is_empty());
        }
        set_mode(&dir.path().join("plain"), 0o644);
        set_mode(&dir.path().join("plain.pub"), 0o664);
        fs::hard_link(dir.path().join("plain"), dir.path().join("copy")).unwrap();
        fs::write(outside.path().join("other.pub"), PUB).unwrap();
        symlink(
            outside.path().join("other.pub"),
            dir.path().join("copy.pub"),
        )
        .unwrap();
        symlink(dir.path().join("plain"), dir.path().join("linked")).unwrap();
        fs::copy(dir.path().join("plain"), dir.path().join("secret.pub")).unwrap();
        let oversized = dir.path().join("large.pub");
        fs::write(&oversized, PUB).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(oversized)
            .unwrap()
            .set_len(1024 * 1024 + 1)
            .unwrap();
        fs::write(
            dir.path().join("unknown"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA/////w==\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("mixed.pub"),
            format!("{PUB}\n-----BEGIN OPENSSH PRIVATE KEY-----\n"),
        )
        .unwrap();
        let entries = inventory(&[dir.path().to_path_buf()]);
        let find = |name| {
            entries
                .iter()
                .find(|entry| entry.file_name == name)
                .unwrap()
        };
        assert_eq!(entries.len(), 6);
        let plain = find("plain");
        let plain_public = find("plain.pub");
        assert_eq!(plain.encrypted, Some(false));
        assert_eq!(plain.mode, Some(0o644));
        assert_eq!(plain.hard_links, Some(2));
        assert_eq!(plain_public.mode, Some(0o664));
        assert_eq!(plain_public.encrypted, None);
        assert_eq!(plain.fingerprint, plain_public.fingerprint);
        assert_eq!(find("encrypted").encrypted, Some(true));
        assert_eq!(find("unknown").encrypted, None);
        assert!(find("copy").fingerprint.is_none());
        for entry in &entries {
            assert_eq!(entry.owner_is_current_user, Some(true));
            assert_eq!(entry.directory_mode, Some(0o770));
            assert_eq!(entry.directory_owner_is_current_user, Some(true));
            assert!(!entry.is_symlink);
            let wire = serde_json::to_string(entry).unwrap();
            assert!(!wire.contains("PRIVATE KEY"));
            assert!(!wire.contains("openssh-key-v1"));
        }
    }

    #[test]
    fn импортирует_открытый_ключ() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let imported = import_public_key(dir.path(), "id_ed25519_alex", PUB).expect("импорт");
        assert!(imported.path.ends_with("id_ed25519_alex.pub"));
        assert_eq!(
            imported.fingerprint,
            "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk"
        );
        assert_eq!(imported.key_type, "ssh-ed25519");
        assert_eq!(imported.comment.as_deref(), Some("alex@laptop"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&imported.path)
                .expect("метаданные")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o644);
        }
    }

    #[test]
    fn приватный_материал_отклоняется_до_сохранения() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let error = import_public_key(
            dir.path(),
            "id_ed25519",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n",
        )
        .expect_err("приватный ключ отклоняется");
        assert!(error.message.contains("приватный"));
        assert!(!dir.path().join("id_ed25519.pub").exists());
    }

    #[test]
    fn существующий_файл_не_перезаписывается() {
        let dir = tempfile::tempdir().expect("временный каталог");
        import_public_key(dir.path(), "id_ed25519_alex", PUB).expect("первый импорт");
        let error = import_public_key(dir.path(), "id_ed25519_alex", PUB).expect_err("повтор");
        assert!(error.message.contains("не был перезаписан"));
    }

    #[test]
    fn строка_с_опциями_не_импортируется_молча() {
        let dir = tempfile::tempdir().expect("временный каталог");
        let error = import_public_key(
            dir.path(),
            "id_ed25519_alex",
            "restrict,from=\"10.0.0.0/8\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2",
        )
        .expect_err("опции требуют решения");
        assert!(error.message.contains("опции"));
    }

    #[test]
    fn недопустимое_имя_файла_отклоняется() {
        let dir = tempfile::tempdir().expect("временный каталог");
        assert!(import_public_key(dir.path(), "../escape", PUB).is_err());
        assert!(import_public_key(dir.path(), "-flag", PUB).is_err());
    }
}

#[cfg(unix)]
fn mode_of(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn mode_of(_meta: &fs::Metadata) -> Option<u32> {
    None
}

#[cfg(unix)]
fn nlink_of(meta: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.nlink())
}

#[cfg(not(unix))]
fn nlink_of(_meta: &fs::Metadata) -> Option<u64> {
    None
}

#[cfg(unix)]
fn owned_by_current_user(meta: &fs::Metadata) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    // geteuid has no arguments or failure mode and reports the process identity.
    Some(meta.uid() == unsafe { libc::geteuid() })
}

#[cfg(not(unix))]
fn owned_by_current_user(_meta: &fs::Metadata) -> Option<bool> {
    None
}

#[cfg(test)]
mod import_tests {
    use super::*;

    #[test]
    fn определяет_тип_ключа() {
        assert_eq!(KeyKind::from_key_type("ssh-ed25519"), KeyKind::Ed25519);
        assert_eq!(KeyKind::from_key_type("ssh-rsa"), KeyKind::Rsa);
        assert_eq!(
            KeyKind::from_key_type("ecdsa-sha2-nistp256"),
            KeyKind::Ecdsa
        );
        assert_eq!(
            KeyKind::from_key_type("ssh-ed25519-cert-v01@openssh.com"),
            KeyKind::Certificate
        );
        assert_eq!(
            KeyKind::from_key_type("sk-ssh-ed25519@openssh.com"),
            KeyKind::Hardware
        );
        assert_eq!(KeyKind::from_key_type("unknown"), KeyKind::Unknown);
    }

    #[test]
    fn инвентаризация_видит_пару_и_приватный_файл_без_pub() {
        let dir = tempfile::tempdir().expect("временный каталог");
        fs::write(
            dir.path().join("id_ed25519_a.pub"),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2 alex@laptop\n",
        )
        .expect("запись .pub");
        fs::write(
            dir.path().join("id_ed25519_a"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
        )
        .expect("запись приватного файла пары");
        fs::write(
            dir.path().join("id_ed25519_b"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
        )
        .expect("запись приватного файла без пары");

        let entries = inventory(&[dir.path().to_path_buf()]);
        assert_eq!(entries.len(), 3);

        let public = entries
            .iter()
            .find(|e| e.file_name.ends_with(".pub"))
            .expect("публичная запись");
        assert_eq!(public.link_status, LinkStatus::PairedByName);
        assert!(public.private_present);
        assert_eq!(
            public.fingerprint.as_deref(),
            Some("SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk")
        );

        let orphan = entries
            .iter()
            .find(|e| e.file_name == "id_ed25519_b")
            .expect("приватная запись");
        assert!(orphan.private_present);
        assert_eq!(orphan.link_status, LinkStatus::PrivateOnly);
        assert_eq!(orphan.public_part, None);
    }
}
