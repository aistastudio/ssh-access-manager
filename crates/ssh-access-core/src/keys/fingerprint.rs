//! Разбор открытого ключа OpenSSH и вычисление полного SHA-256-отпечатка.
//!
//! ТЗ, K02: отпечаток считается из бинарного публичного ключа OpenSSH
//! с SHA-256 и Base64 без завершающего заполнения. Комментарий, имя файла,
//! текстовая строка и длина файла ключ не идентифицируют.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::engine::general_purpose::STANDARD_NO_PAD as BASE64_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};

/// Типы ключей и сертификатов, которые понимает OpenSSH.
pub const KNOWN_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-ed448",
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-ed25519-cert-v01@openssh.com",
    "ssh-ed448-cert-v01@openssh.com",
    "ssh-rsa-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
];

/// Разобранный открытый ключ.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PublicKey {
    /// Тип ключа, например `ssh-ed25519`.
    pub key_type: String,
    /// Бинарное представление публичного ключа (то, что кодируется в base64).
    pub blob: Vec<u8>,
    /// Комментарий из строки, если он был.
    pub comment: Option<String>,
    /// Опции строки `authorized_keys`, если они были перед ключом.
    pub options: Vec<String>,
    /// Признак сертификата.
    pub is_certificate: bool,
}

impl PublicKey {
    /// Полный SHA-256-отпечаток в формате `SHA256:...` без заполнения Base64.
    pub fn fingerprint_sha256(&self) -> String {
        fingerprint_of_blob(&self.blob)
    }

    /// Строка `authorized_keys` без опций: только тип, ключ и комментарий.
    pub fn to_authorized_line(&self) -> String {
        let mut line = format!("{} {}", self.key_type, BASE64.encode(&self.blob));
        if let Some(comment) = &self.comment {
            line.push(' ');
            line.push_str(comment);
        }
        line
    }
}

/// Разбирает строку открытого ключа, опционально с опциями `authorized_keys`.
pub fn parse_public_key_line(line: &str) -> Result<PublicKey> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(CoreError::invalid("пустая строка открытого ключа"));
    }
    if trimmed.chars().any(|c| c.is_control() && c != '\t') {
        return Err(CoreError::invalid("строка открытого ключа содержит управляющие символы"));
    }

    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    for index in 0..tokens.len() {
        let Some(blob_token) = tokens.get(index + 1) else { continue };
        let Some(blob) = decode_blob(blob_token) else { continue };
        let Some((first, _)) = read_ssh_string(&blob) else { continue };
        if first != tokens[index] {
            continue;
        }
        let comment = if tokens.len() > index + 2 {
            Some(tokens[index + 2..].join(" "))
        } else {
            None
        };
        return Ok(PublicKey {
            is_certificate: tokens[index].ends_with("-cert-v01@openssh.com"),
            key_type: tokens[index].to_string(),
            blob,
            comment,
            options: tokens[..index].iter().map(|s| s.to_string()).collect(),
        });
    }

    Err(CoreError::invalid("строка не распознана как открытый ключ OpenSSH"))
}

/// Разбирает публичную часть из файла `.pub`.
pub fn parse_public_key_file(content: &str) -> Result<PublicKey> {
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        return parse_public_key_line(line);
    }
    Err(CoreError::invalid("в файле не найдено открытых ключей"))
}

/// Отпечаток публичного ключа по содержимому файла.
pub fn fingerprint_of_public_key_file(content: &str) -> Result<String> {
    Ok(parse_public_key_file(content)?.fingerprint_sha256())
}

/// SHA-256 от бинарного представления ключа в формате OpenSSH.
pub fn fingerprint_of_blob(blob: &[u8]) -> String {
    let digest = Sha256::digest(blob);
    // Base64 без завершающего заполнения — как в выводе ssh-keygen.
    format!("SHA256:{}", BASE64_NO_PAD.encode(digest))
}

fn decode_blob(token: &str) -> Option<Vec<u8>> {
    BASE64.decode(token).ok()
}

/// Читает SSH-строку (длина big-endian + байты) из начала блоба.
fn read_ssh_string(blob: &[u8]) -> Option<(String, &[u8])> {
    if blob.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    if blob.len() < 4 + len {
        return None;
    }
    let text = std::str::from_utf8(&blob[4..4 + len]).ok()?.to_string();
    Some((text, &blob[4 + len..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ed25519 без комментария.
    const ED25519: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2 alex@laptop";
    // ed25519 с опциями.
    const ED25519_RESTRICTED: &str = "restrict,from=\"10.0.0.0/8\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2 worker";

    #[test]
    fn отпечаток_имеет_вид_sha256_без_заполнения() {
        let key = parse_public_key_line(ED25519).expect("ключ разобран");
        let fp = key.fingerprint_sha256();
        assert!(fp.starts_with("SHA256:"));
        assert!(!fp.contains('='), "Base64 без завершающего заполнения");
        assert_eq!(fp, fingerprint_of_blob(&key.blob));
    }

    #[test]
    fn отпечаток_совпадает_с_openssh() {
        // Эталон взят из вывода системного ssh-keygen -lf -E sha256.
        let key = parse_public_key_line(ED25519).expect("ключ разобран");
        assert_eq!(
            key.fingerprint_sha256(),
            "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk"
        );
    }

    #[test]
    fn опции_отделяются_от_ключа() {
        let key = parse_public_key_line(ED25519_RESTRICTED).expect("ключ разобран");
        assert_eq!(key.options, vec!["restrict,from=\"10.0.0.0/8\""]);
        assert_eq!(key.key_type, "ssh-ed25519");
        assert_eq!(key.comment.as_deref(), Some("worker"));
    }

    #[test]
    fn комментарий_не_влияет_на_отпечаток() {
        let a = parse_public_key_line(ED25519).expect("a");
        let b = parse_public_key_line("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2 другой@узел")
            .expect("b");
        assert_eq!(a.fingerprint_sha256(), b.fingerprint_sha256());
    }

    #[test]
    fn мусор_отклоняется() {
        assert!(parse_public_key_line("не ключ").is_err());
        assert!(parse_public_key_line("").is_err());
        assert!(parse_public_key_line("ssh-ed25519 не-base64").is_err());
    }
}
