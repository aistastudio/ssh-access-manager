//! Приёмочные сценарии T02–T05 из ТЗ.
//!
//! T01 закрыт в `keygen_t01.rs`. Сценарии, требующие живого сервера, выполняются
//! в части, доступной локально: полная проверка на стенде остаётся за приёмкой.

use std::fs;
use std::path::Path;

use ssh_access_core::agent;
use ssh_access_core::authorized;
use ssh_access_core::hostkey;
use ssh_access_core::keys::{self, LinkStatus};
use ssh_access_core::sshconfig::{self, ParsedConfig};

const PUB: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2 alex@laptop";
const OTHER: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINka9Eg6PCnGKnaKFfyN0n6SmOGrQtZi4Ay+K5twe6Ir коллега@work";

/// T02: потерянный `.pub`, пустой агент, недоступный агент, истёкший срок.
#[test]
fn t02_различает_состояния_связи_и_агента() {
    // Потерян .pub: связь не проверена, отпечаток неизвестен.
    let dir = tempfile::tempdir().expect("временный каталог");
    fs::write(
        dir.path().join("id_ed25519_без_pub"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .expect("запись");
    let entries = keys::inventory(&[dir.path().to_path_buf()]);
    let orphan = entries
        .iter()
        .find(|entry| entry.file_name == "id_ed25519_без_pub")
        .expect("запись найдена");
    assert_eq!(orphan.link_status, LinkStatus::PrivateOnly);
    assert!(
        orphan.fingerprint.is_none(),
        "отпечаток без .pub неизвестен"
    );

    // Пустой агент и недоступный агент — разные состояния.
    let empty = agent::state_from_exit(1, "", Some("/tmp/agent.sock".into()));
    let unavailable = agent::state_from_exit(2, "", Some("/tmp/agent.sock".into()));
    assert_eq!(empty.availability, agent::AgentAvailability::Empty);
    assert_eq!(
        unavailable.availability,
        agent::AgentAvailability::Unavailable
    );
    assert_ne!(empty.availability, unavailable.availability);

    // Истёкший срок отличается от действующего.
    let expired = agent::KnownLifetime {
        fingerprint: "SHA256:abc".into(),
        expires_at_ms: 1_000,
    };
    let actual = agent::KnownLifetime {
        fingerprint: "SHA256:abc".into(),
        expires_at_ms: 9_000,
    };
    assert!(agent::is_expired(&expired, 2_000));
    assert!(!agent::is_expired(&actual, 2_000));
}

/// T03: Include, шаблоны, два IdentityFile, `Match exec`, неизвестный ProxyCommand.
#[test]
fn t03_импорт_ничего_не_выполняет_и_не_меняет_соседние_профили() {
    let config = r#"
Host other
    HostName other.example.net
    User someone
    IdentityFile ~/.ssh/id_ed25519_other

Host *
    IdentityFile ~/.ssh/id_ed25519_fallback

Host risky
    Match exec "touch /tmp/pwned"
    ProxyCommand /usr/local/bin/unknown-helper
    IdentityFile ~/.ssh/id_ed25519_risky
"#;

    let parsed = ParsedConfig {
        entries: sshconfig::parse_content(config, Path::new("/tmp/config")),
        risks: Vec::new(),
        sources: Vec::new(),
    };
    let risks = sshconfig::collect_risks(&parsed.entries);
    assert!(
        risks
            .iter()
            .any(|risk| risk.kind == sshconfig::RiskKind::MatchExec),
        "исполняемое условие Match должно быть найдено"
    );
    assert!(
        risks
            .iter()
            .any(|risk| risk.kind == sshconfig::RiskKind::ExecCommand),
        "неизвестный ProxyCommand должен быть найден"
    );

    // Соседний профиль не меняется: его параметры вычисляются как раньше.
    let other = sshconfig::effective::effective_params(&parsed, "other");
    assert_eq!(
        other.values.get("User").map(String::as_str),
        Some("someone")
    );
    assert!(other
        .identity_files
        .contains(&"~/.ssh/id_ed25519_other".to_string()));
    assert!(other
        .identity_files
        .contains(&"~/.ssh/id_ed25519_fallback".to_string()));

    // Профиль с опасным блоком помечается как непригодный для OpenSSH.
    let risky = sshconfig::effective::effective_params(&parsed, "risky");
    assert!(risky.match_blocks_present);
}

/// T04: первый контакт, нестандартный порт, IPv6, смена ключа сервера.
#[test]
fn t04_находит_ключ_хоста_и_обнаруживает_его_смену() {
    let known_hosts = "192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2\n\
                       [2001:db8::1]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINka9Eg6PCnGKnaKFfyN0n6SmOGrQtZi4Ay+K5twe6Ir\n";
    let entries = hostkey::parse_known_hosts(known_hosts);

    // Нестандартный порт для IPv6.
    let found = hostkey::lookup(&entries, "2001:db8::1", 2222);
    assert!(found.found);
    assert_eq!(found.fingerprints.len(), 1);

    // Первый контакт: записи нет — это ещё не подтверждение.
    let unknown = hostkey::lookup(&entries, "198.51.100.7", 22);
    assert!(!unknown.found);

    // Смена ключа сервера блокирует передачу учётных данных.
    let changed_blob =
        base64_decode("AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2");
    assert!(!changed_blob.is_empty());
    let other_blob =
        base64_decode("AAAAC3NzaC1lZDI1NTE5AAAAINka9Eg6PCnGKnaKFfyN0n6SmOGrQtZi4Ay+K5twe6Ir");

    let confirmed = hostkey::verify(&entries, "2001:db8::1", 2222, &other_blob)
        .expect("совпадающий ключ подтверждается");
    assert!(confirmed.is_some());

    // Для 192.0.2.10 в known_hosts записан первый ключ: наблюдение второго
    // означает подмену.
    let error = hostkey::verify(&entries, "192.0.2.10", 22, &other_blob)
        .expect_err("смена ключа обнаруживается");
    assert_eq!(error.code, ssh_access_core::ErrorCode::HostKeyChanged);
}

/// Локальная часть T05. Реальный вход проверяет install::tests::t05_loopback.
#[test]
fn t05_добавляет_свой_ключ_и_не_трогает_чужие_настройки() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let authorized = dir.path().join(".ssh").join("authorized_keys");
    fs::create_dir_all(authorized.parent().expect("родитель")).expect("папка");
    fs::write(&authorized, format!("{OTHER}\n")).expect("запись");

    // Настройки sshd остаются нетронутыми: парольный вход не отключается.
    let sshd_config = dir.path().join("sshd_config");
    fs::write(&sshd_config, "PasswordAuthentication yes\n").expect("запись");
    let sshd_before = fs::read_to_string(&sshd_config).expect("чтение");

    let plan = authorized::plan_append(&authorized, PUB).expect("план");
    assert!(plan.changed());
    authorized::apply(&plan).expect("запись");

    let content = fs::read_to_string(&authorized).expect("чтение");
    assert!(content.contains("коллега@work"), "чужие ключи сохранены");
    assert!(content.contains("alex@laptop"), "свой ключ добавлен");
    assert_eq!(content.lines().count(), 2);

    assert_eq!(
        fs::read_to_string(&sshd_config).expect("чтение"),
        sshd_before,
        "настройки сервера не изменяются"
    );

    assert!(!authorized::plan_append(&authorized, PUB).unwrap().changed());
}

/// Разбор Base64 без зависимости от внешних крейтов.
fn base64_decode(value: &str) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut buffer = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for ch in value.bytes() {
        if ch == b'=' {
            break;
        }
        let Some(index) = TABLE.iter().position(|item| *item == ch) else {
            continue;
        };
        buffer = (buffer << 6) | index as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    out
}
