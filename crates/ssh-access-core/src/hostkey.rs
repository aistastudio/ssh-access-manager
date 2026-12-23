//! Доверие к ключу хоста: разбор `known_hosts` и обнаружение смены ключа.
//!
//! ТЗ, C03 и правило безопасности №4: при неожиданной смене ключа хоста
//! блокируется передача учётных данных и изменения на хосте. Новое значение
//! не принимается автоматически, старая запись не стирается.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;

use crate::error::{CoreError, ErrorCode, Result};
use crate::keys::fingerprint::fingerprint_of_blob;
use crate::sshconfig;

/// Одна запись `known_hosts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHostEntry {
    /// Шаблоны узлов, для которых запись действительна.
    pub patterns: Vec<String>,
    /// Маркер записи: `revoked` или `cert-authority`.
    pub marker: Option<String>,
    /// Запись хеширована (формат `|1|salt|hash`).
    pub hashed: bool,
    pub key_type: String,
    pub blob: Vec<u8>,
    pub comment: Option<String>,
    pub line: usize,
}

impl KnownHostEntry {
    /// Полный SHA-256-отпечаток ключа из записи.
    pub fn fingerprint_sha256(&self) -> String {
        fingerprint_of_blob(&self.blob)
    }
}

/// Разбирает `known_hosts` (обычные и хешированные записи).
pub fn parse_known_hosts(content: &str) -> Vec<KnownHostEntry> {
    let mut entries = Vec::new();
    for (index, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else { continue };
        // Записи могут начинаться с маркера: @revoked или @cert-authority.
        let (marker, patterns_field) = match first.strip_prefix('@') {
            Some(marker) => (Some(marker.to_string()), tokens.next()),
            None => (None, Some(first)),
        };
        let Some(patterns_field) = patterns_field else {
            continue;
        };
        let Some(key_type) = tokens.next() else {
            continue;
        };
        let Some(blob_text) = tokens.next() else {
            continue;
        };
        let Ok(blob) = BASE64.decode(blob_text) else {
            continue;
        };

        let hashed = patterns_field.starts_with("|1|");
        let patterns = patterns_field
            .split(',')
            .map(|part| part.to_string())
            .filter(|part| !part.is_empty())
            .collect();

        entries.push(KnownHostEntry {
            patterns,
            marker,
            hashed,
            key_type: key_type.to_string(),
            blob,
            comment: tokens.next().map(|c| c.to_string()),
            line: index + 1,
        });
    }
    entries
}

/// Статус доверия к ключу хоста.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustStatus {
    /// Ключ не подтверждён независимо.
    Unverified,
    /// Ключ сверен с консолью провайдера или доверенным центром.
    Verified,
    /// Доверие к ключу отозвано, запись сохранена.
    Withdrawn,
    /// Есть признаки подмены ключа.
    Compromised,
}

/// Доверие к ключу хоста.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostTrust {
    pub status: TrustStatus,
    /// Отпечаток, к которому относится доверие.
    pub fingerprint: Option<String>,
    /// Источник подтверждения.
    pub source: Option<String>,
}

/// Результат поиска ключа хоста в `known_hosts`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostKeyLookup {
    /// Найдена ли запись для узла.
    pub found: bool,
    /// Отпечатки найденных ключей.
    pub fingerprints: Vec<String>,
    /// Отпечатки ключей, помеченных как отозванные.
    pub revoked: Vec<String>,
    /// Строки найденных записей.
    pub lines: Vec<usize>,
}

/// Ищет ключи узла в `known_hosts` по имени и порту.
pub fn lookup(entries: &[KnownHostEntry], host: &str, port: u16) -> HostKeyLookup {
    let port_form = format!("[{host}]:{port}");
    let mut result = HostKeyLookup {
        found: false,
        fingerprints: Vec::new(),
        revoked: Vec::new(),
        lines: Vec::new(),
    };

    for entry in entries {
        if !entry_applies(
            entry,
            &if port == 22 {
                host.to_lowercase()
            } else {
                port_form.to_lowercase()
            },
        ) {
            continue;
        }
        result.found = true;
        result.fingerprints.push(entry.fingerprint_sha256());
        result.lines.push(entry.line);
        if entry.marker.as_deref() == Some("revoked") {
            result.revoked.push(entry.fingerprint_sha256());
        }
    }
    result
}

/// Определяет, относится ли запись к узлу.
///
/// Шаблоны `known_hosts` поддерживают `*` и `?`; первая подходящая строка
/// определяет судьбу записи, как в OpenSSH.
fn entry_applies(entry: &KnownHostEntry, host: &str) -> bool {
    let mut positive = false;
    for pattern in &entry.patterns {
        let text = pattern.trim_start_matches('!');
        if if entry.hashed {
            hashed_matches(text, host)
        } else {
            sshconfig::glob_match(&text.to_lowercase(), host)
        } {
            if pattern.starts_with('!') {
                return false;
            }
            positive = true;
        }
    }
    positive
}

/// Проверяет наблюдаемый ключ хоста против `known_hosts`.
///
/// Возвращает `Ok(None)`, если записи для узла нет: это ещё не подтверждение.
/// Возвращает ошибку `HOST_KEY_CHANGED`, если запись есть, а ключ отличается.
pub fn verify(
    entries: &[KnownHostEntry],
    host: &str,
    port: u16,
    observed_blob: &[u8],
) -> Result<Option<String>> {
    let found = lookup(entries, host, port);
    if !found.found {
        return Ok(None);
    }
    let observed = fingerprint_of_blob(observed_blob);

    // Отозванный ключ не может считаться подтверждённым.
    if found.revoked.iter().any(|fp| fp == &observed) {
        return Err(CoreError::new(
            ErrorCode::HostKeyChanged,
            format!("ключ хоста {host}:{port} помечен как отозванный в known_hosts"),
        ));
    }

    // Записи центров сертификации не подтверждают ключ самого узла.
    let known_key = entries.iter().any(|entry| {
        found.lines.contains(&entry.line)
            && entry.blob == observed_blob
            && entry.marker.as_deref() != Some("cert-authority")
    });

    if known_key {
        Ok(Some(observed))
    } else {
        Err(CoreError::new(
            ErrorCode::HostKeyChanged,
            format!(
                "ключ хоста {host}:{port} изменился: известный {}, наблюдаемый {observed}",
                found.fingerprints.join(", ")
            ),
        ))
    }
}

/// Проверка хешированной записи `|1|salt|hash`.
fn hashed_matches(pattern: &str, host: &str) -> bool {
    let parts: Vec<&str> = pattern.split('|').collect();
    // Формат: ["", "1", salt, hash]
    if parts.len() != 4 || parts[1] != "1" {
        return false;
    }
    let Ok(salt) = BASE64.decode(parts[2]) else {
        return false;
    };
    let Ok(expected) = BASE64.decode(parts[3]) else {
        return false;
    };

    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&salt).expect("HMAC принимает любой ключ");
    mac.update(host.as_bytes());
    mac.finalize().into_bytes().as_slice() == expected.as_slice()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: &str = "192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2\n[192.0.2.11]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2\n";

    #[test]
    fn разбирает_обычные_записи() {
        let entries = parse_known_hosts(PLAIN);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].patterns, vec!["192.0.2.10".to_string()]);
        assert!(!entries[0].hashed);
        assert_eq!(
            entries[0].fingerprint_sha256(),
            "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk"
        );
    }

    #[test]
    fn находит_запись_по_порту() {
        let entries = parse_known_hosts(PLAIN);
        let found = lookup(&entries, "192.0.2.11", 2222);
        assert!(found.found);
        let missing = lookup(&entries, "192.0.2.11", 22);
        assert!(!missing.found);
    }

    #[test]
    fn смена_ключа_хоста_обнаруживается() {
        let entries = parse_known_hosts(PLAIN);
        let other = BASE64
            .decode(
                "AAAAC3NzaC1lZDI1NTE5AAAAIFdifferentdifferentdifferentdifferentdifferentdifferent",
            )
            .expect("base64");
        let error = verify(&entries, "192.0.2.10", 22, &other).expect_err("ключ отличается");
        assert_eq!(error.code, ErrorCode::HostKeyChanged);
    }

    #[test]
    fn совпадающий_ключ_подтверждается() {
        let entries = parse_known_hosts(PLAIN);
        let blob = BASE64
            .decode("AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2")
            .expect("base64");
        let verified = verify(&entries, "192.0.2.10", 22, &blob).expect("проверка");
        assert_eq!(
            verified.as_deref(),
            Some("SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk")
        );
    }

    #[test]
    fn отсутствие_записи_не_является_подтверждением() {
        let entries = parse_known_hosts(PLAIN);
        let verified = verify(&entries, "198.51.100.5", 22, b"any").expect("проверка");
        assert!(verified.is_none());
    }
}
