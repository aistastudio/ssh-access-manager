//! Адаптер мастера подключения и карточки сервера.
//!
//! ТЗ, раздел 2.1 и C03: подключение выполняется установленным терминалом,
//! сетевой ответ сам по себе не подтверждает личность сервера, а неожиданная
//! смена ключа хоста блокирует передачу учётных данных.

#[cfg(windows)]
use crate::host_probe::{revoked_key_type, scan_host_keys};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(any(not(windows), test))]
use std::process::Command;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use ssh_access_core::connect::{self, ConnectDraft, ConnectionPlan, Target};
use ssh_access_core::error::{CoreError, ErrorCode, Result};
use ssh_access_core::hostkey;
use ssh_access_core::hostkey::{HostTrust, TrustStatus};
use ssh_access_core::keys::fingerprint::fingerprint_of_blob;
use ssh_access_core::profile::{content_hash, read_optional};
use ssh_access_core::profiles::{self, ServerProfile};
#[cfg(not(windows))]
use ssh_access_core::sshkeygen::sh_quote;

use crate::{
    commands::app_paths,
    history::{Attempt, Kind, Status},
};

/// Разбирает адрес, введённый пользователем.
#[tauri::command]
pub fn parse_target(address: String, port: u16) -> Result<Target> {
    connect::parse_target(&address, port)
}

/// Строит план подключения по черновику мастера.
#[tauri::command]
pub fn connection_plan(draft: ConnectDraft) -> Result<ConnectionPlan> {
    connect::connection_plan(&draft)
}

#[cfg(test)]
fn save_profile(draft: ConnectDraft) -> Result<ServerProfile> {
    let registry = crate::plans::Registry::default();
    let preview = crate::changes::prepare(Some(draft), None, None, &registry)?;
    crate::changes::commit(registry.take(&preview.plan_id)?)
}
#[cfg(test)]
fn delete_profile(alias: String) -> Result<()> {
    let registry = crate::plans::Registry::default();
    let preview = crate::changes::prepare(None, Some(alias), None, &registry)?;
    crate::changes::commit(registry.take(&preview.plan_id)?)?;
    Ok(())
}
#[cfg(test)]
fn list_profiles() -> Vec<ServerProfile> {
    crate::changes::list_profiles().unwrap()
}

/// Наблюдённый ключ сервера.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostKeyObservation {
    /// Ключ найден по сети.
    pub observed: bool,
    /// Полный SHA-256-отпечаток наблюдённого ключа.
    pub fingerprint: Option<String>,
    /// Тип ключа.
    pub key_type: Option<String>,
    /// Есть ли ранее подтверждённая запись в `known_hosts`.
    pub known_before: bool,
    /// Отпечатки из `known_hosts`.
    pub known_fingerprints: Vec<String>,
    /// Совпадение с обычной записью known_hosts, без CA и отозванных ключей.
    pub trusted_fingerprint: Option<String>,
    /// Ключ изменился по сравнению с `known_hosts`.
    pub changed: bool,
    /// Все наблюдённые ключи сервера: тип и отпечаток.
    pub observed_fingerprints: Vec<String>,
    /// Все дополнительные типы удалось проверить или исключить.
    pub scan_complete: bool,
    /// Пояснение: сетевой ответ не подтверждает личность сервера.
    pub note: String,
}

/// Получает публичные ключи до входа и сверяет их с `known_hosts`.
#[tauri::command]
pub async fn observe_host_key(host: String, port: u16) -> Result<HostKeyObservation> {
    crate::blocking(move || observe(&host, port)).await
}
pub(crate) fn observe(host: &str, port: u16) -> Result<HostKeyObservation> {
    ssh_access_core::sshconfig::validate::validate_port(port)?;
    // Узел проверяется до сетевого обращения: значение не должно разбираться
    // как опция командной строки.
    ssh_access_core::sshconfig::validate::validate_host_name(host)?;
    let attempt = Attempt::host(Kind::Scan, host, port)?;
    let result = observe_inner(host, port);
    if result.as_ref().is_ok_and(|v| v.changed) {
        attempt.failed(ErrorCode::HostKeyChanged);
        return result;
    }
    let status = match &result {
        Ok(v) if !v.observed => Status::Failed,
        _ => Status::Done,
    };
    attempt.complete(result, status)
}
fn observe_inner(host: &str, port: u16) -> Result<HostKeyObservation> {
    let paths = app_paths();
    let known_content = read_optional(&paths.known_hosts)?.unwrap_or_default();
    let known_entries = hostkey::parse_known_hosts(&known_content);
    let known = hostkey::lookup(&known_entries, host, port);

    #[cfg(windows)]
    let (observed_keys, scan_complete) = {
        let scan = scan_host_keys(
            host,
            port,
            &required_key_types(&known_entries, &known),
            None,
        )?;
        (scan.keys, scan.complete)
    };
    #[cfg(not(windows))]
    let (observed_keys, scan_complete) = (scan_host_keys(host, port, None)?, true);
    // Предпочтительный тип — ed25519, иначе первый доступный.
    let preferred = observed_keys
        .iter()
        .find(|(key_type, _)| key_type == "ssh-ed25519")
        .or_else(|| observed_keys.first());

    match preferred {
        Some((key_type, blob)) => {
            let fingerprint = fingerprint_of_blob(blob);
            // Сравнение идёт по типу ключа: сервер отдаёт несколько типов, и
            // чужой тип не должен выглядеть как подмена.
            let changed = conflict(&known_entries, &known, &observed_keys);
            let trusted_fingerprint = observed_keys.iter().find_map(|(kind, blob)| {
                (!changed
                    && known_entries.iter().any(|entry| {
                        known.lines.contains(&entry.line)
                            && entry.marker.is_none()
                            && entry.key_type == *kind
                            && entry.blob == *blob
                    }))
                .then(|| fingerprint_of_blob(blob))
            });
            Ok(HostKeyObservation {
                trusted_fingerprint,
                observed: true,
                fingerprint: Some(fingerprint),
                key_type: Some(key_type.clone()),
                known_before: known.found,
                known_fingerprints: known.fingerprints,
                changed,
                scan_complete,
                observed_fingerprints: observed_keys
                    .iter()
                    .map(|(kind, blob)| format!("{kind} {}", fingerprint_of_blob(blob)))
                    .collect(),
                note: "Сетевой ответ сам по себе не подтверждает личность сервера: сверьте отпечаток в панели провайдера.".to_string(),
            })
        }
        None => Ok(HostKeyObservation {
            observed: false,
            trusted_fingerprint: None,
            fingerprint: None,
            key_type: None,
            known_before: known.found,
            known_fingerprints: known.fingerprints,
            changed: false,
            scan_complete,
            observed_fingerprints: Vec::new(),
            note: "Ключ сервера получить не удалось: проверьте достижимость узла и порта."
                .to_string(),
        }),
    }
}

#[cfg(not(windows))]
fn scan_host_keys(host: &str, port: u16, types: Option<&str>) -> Result<Vec<(String, Vec<u8>)>> {
    let binary = ssh_access_core::sshkeygen::locate_keyscan()?;
    let mut command = Command::new(&binary);
    if let Some(types) = types {
        command.args(["-t", types]);
    }
    let output = command
        .arg("-T")
        .arg("5")
        .arg("-p")
        .arg(port.to_string())
        .arg("--")
        .arg(host)
        .env_clear()
        .output()
        .map_err(|_| CoreError::io("Не удалось запустить ssh-keyscan."))?;

    let text = String::from_utf8_lossy(&output.stdout).to_string();
    let mut keys: Vec<(String, Vec<u8>)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        // Формат строки ssh-keyscan: <узел> <тип ключа> <ключ в base64>.
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let key_type = fields[fields.len() - 2].to_string();
        if let Ok(decoded) = BASE64.decode(fields[fields.len() - 1]) {
            keys.push((key_type, decoded));
        }
    }
    Ok(keys)
}

#[cfg(not(windows))]
fn keyscan_type(kind: &str) -> Option<&'static str> {
    match kind {
        "ssh-rsa" => Some("rsa"),
        "ssh-ed25519" => Some("ed25519"),
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => Some("ecdsa"),
        _ => None,
    }
}

#[cfg(not(windows))]
fn key_blob_type(blob: &[u8]) -> Option<&str> {
    let len = u32::from_be_bytes(blob.get(..4)?.try_into().ok()?) as usize;
    std::str::from_utf8(blob.get(4..4_usize.checked_add(len)?)?).ok()
}

#[cfg(not(windows))]
fn keyscan_types(
    entries: &[hostkey::KnownHostEntry],
    known: &hostkey::HostKeyLookup,
    hint: &str,
) -> Option<String> {
    use std::collections::BTreeSet;

    // Each type creates a pre-auth connection. Rechecking an existing pin
    // requires its type and every type that can conflict with known_hosts.
    // Use discovery when a relevant entry has an unfamiliar type.
    let mut types = BTreeSet::from([keyscan_type(hint)?]);
    for entry in entries
        .iter()
        .filter(|entry| known.lines.contains(&entry.line))
    {
        let kind = match entry.marker.as_deref() {
            None => &entry.key_type,
            // Revocation matches the blob fingerprint even if its label is wrong.
            Some("revoked") => key_blob_type(&entry.blob)?,
            _ => continue,
        };
        types.insert(keyscan_type(kind)?);
    }
    Some(types.into_iter().collect::<Vec<_>>().join(","))
}

/// Формирует инструкцию владельцу сервера с открытой частью ключа.
#[tauri::command]
pub fn access_request(draft: ConnectDraft, host_fingerprint: Option<String>) -> Result<String> {
    let connect::LoginMethod::ExistingKey { identity_path } = &draft.method else {
        return Err(CoreError::invalid("сначала выберите ключ устройства"));
    };
    let public_key = crate::keygen::check_pair(Path::new(identity_path))?;
    Ok(connect::access_request(
        &draft,
        &public_key,
        host_fingerprint.as_deref(),
    ))
}

fn conflict(
    entries: &[hostkey::KnownHostEntry],
    known: &hostkey::HostKeyLookup,
    keys: &[(String, Vec<u8>)],
) -> bool {
    let relevant = entries
        .iter()
        .filter(|e| known.lines.contains(&e.line))
        .collect::<Vec<_>>();
    keys.iter().any(|(kind, blob)| {
        known.revoked.contains(&fingerprint_of_blob(blob))
            || (relevant
                .iter()
                .any(|e| e.marker.is_none() && e.key_type == *kind)
                && !relevant
                    .iter()
                    .any(|e| e.marker.is_none() && e.key_type == *kind && e.blob == *blob))
    })
}

#[cfg(windows)]
fn required_key_types(
    entries: &[hostkey::KnownHostEntry],
    known: &hostkey::HostKeyLookup,
) -> Vec<String> {
    entries
        .iter()
        .filter(|entry| known.lines.contains(&entry.line))
        .filter_map(|entry| match entry.marker.as_deref() {
            None => Some(entry.key_type.clone()),
            Some("revoked") => revoked_key_type(&entry.blob),
            _ => None,
        })
        .collect()
}

pub fn pin_path(p: &ServerProfile) -> PathBuf {
    pin_path_for_target(
        &p.host,
        p.port,
        p.host_key_fingerprint.as_deref().unwrap_or(""),
    )
}
fn pin_path_for_target(host: &str, port: u16, fp: &str) -> PathBuf {
    app_paths().data_dir.join(format!(
        "host-{}",
        content_hash(&format!("{host}:{port}:{fp}"))
    ))
}
fn host_token(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_lowercase()
    } else {
        format!("[{}]:{port}", host.to_lowercase())
    }
}
fn changed() -> CoreError {
    CoreError::new(
        ErrorCode::HostKeyChanged,
        "Ключ хоста не подтверждён, изменился или отозван. Сверьте его независимо.",
    )
}
pub fn confirm_pin(host: &str, port: u16, fp: &str) -> Result<String> {
    confirm_pin_with_hint(host, port, fp, None, None)
}
pub(crate) fn confirm_observed_pin(
    host: &str,
    port: u16,
    fp: &str,
    observed_type: Option<&str>,
) -> Result<String> {
    if let Some(kind) = observed_type {
        confirm_pin_with_hint(host, port, fp, None, Some(kind))
    } else {
        confirm_pin(host, port, fp)
    }
}
pub(crate) fn reconfirm_pin(host: &str, port: u16, fp: &str, line: &str) -> Result<String> {
    confirm_pin_with_hint(host, port, fp, Some(line), None)
}
fn confirm_pin_with_hint(
    host: &str,
    port: u16,
    fp: &str,
    line: Option<&str>,
    observed_type: Option<&str>,
) -> Result<String> {
    ssh_access_core::sshconfig::validate::validate_host_name(host)?;
    ssh_access_core::sshconfig::validate::validate_port(port)?;
    Attempt::host(Kind::Pin, host, port)?.run(|| match_pin(host, port, fp, line, observed_type))
}
fn match_pin(
    host: &str,
    port: u16,
    fp: &str,
    #[cfg_attr(windows, allow(unused_variables))] line: Option<&str>,
    #[cfg_attr(windows, allow(unused_variables))] observed_type: Option<&str>,
) -> Result<String> {
    if !crate::audit::fingerprint(fp) {
        return Err(changed());
    }
    let entries =
        hostkey::parse_known_hosts(&read_optional(&app_paths().known_hosts)?.unwrap_or_default());
    let known = hostkey::lookup(&entries, host, port);
    if known.revoked.iter().any(|revoked| revoked == fp) {
        return Err(changed());
    }
    #[cfg(windows)]
    let keys = scan_host_keys(host, port, &required_key_types(&entries, &known), Some(fp))?.keys;
    #[cfg(not(windows))]
    let keys = {
        let local = if line.is_none() {
            read_optional(&pin_path_for_target(host, port, fp))?
        } else {
            None
        };
        let pins = hostkey::parse_known_hosts(line.or(local.as_deref()).unwrap_or_default());
        let mut candidates = pins
            .iter()
            .filter(|e| e.patterns == [host_token(host, port)])
            .chain(entries.iter().filter(|e| known.lines.contains(&e.line)));
        let hint = candidates.find(|e| e.marker.is_none() && e.fingerprint_sha256() == fp);
        let types = hint
            .and_then(|e| key_blob_type(&e.blob))
            .or(observed_type)
            .and_then(|kind| keyscan_types(&entries, &known, kind));
        scan_host_keys(host, port, types.as_deref())?
    };
    if keys.is_empty() {
        return Err(CoreError::io(
            "Ключ сервера получить не удалось: проверьте достижимость узла и порта.",
        ));
    }
    if conflict(&entries, &known, &keys) {
        return Err(changed());
    }
    let (kind, blob) = keys
        .iter()
        .find(|(_, b)| fingerprint_of_blob(b) == fp)
        .ok_or_else(changed)?;
    Ok(format!(
        "{} {} {}\n",
        host_token(host, port),
        kind,
        BASE64.encode(blob)
    ))
}
pub fn profile_by_alias(alias: &str) -> Result<ServerProfile> {
    let stored = crate::changes::list_profiles()?;
    profiles::find_by_alias(&stored, alias)
        .cloned()
        .ok_or_else(|| CoreError::invalid("профиль не найден"))
}
fn validate_pin(p: &ServerProfile) -> Result<()> {
    use ssh_access_core::sshconfig::validate::*;
    validate_host_name(&p.host)?;
    validate_port(p.port)?;
    validate_user(&p.user)?;
    if !p.host_key_verified {
        return Err(changed());
    }
    let fp = p.host_key_fingerprint.as_ref().ok_or_else(changed)?;
    let pin = read_optional(&pin_path(p))?.ok_or_else(changed)?;
    let records = hostkey::parse_known_hosts(&pin);
    if records.len() != 1
        || records[0].marker.is_some()
        || records[0].patterns != [host_token(&p.host, p.port)]
        || pin
            != format!(
                "{} {} {}\n",
                host_token(&p.host, p.port),
                records[0].key_type,
                BASE64.encode(&records[0].blob)
            )
        || records[0].fingerprint_sha256() != *fp
    {
        return Err(changed());
    }
    let entries =
        hostkey::parse_known_hosts(&read_optional(&app_paths().known_hosts)?.unwrap_or_default());
    if conflict(
        &entries,
        &hostkey::lookup(&entries, &p.host, p.port),
        &[(records[0].key_type.clone(), records[0].blob.clone())],
    ) {
        return Err(changed());
    }
    Ok(())
}
pub const EMPTY_SSH_FILE: &str = if cfg!(windows) { "none" } else { "/dev/null" };

pub fn ssh_pin_file(p: &ServerProfile) -> Result<String> {
    let path = pin_path(p).to_string_lossy().into_owned();
    #[cfg(windows)]
    let path = path.replace('\\', "/");
    ssh_access_core::sshconfig::validate::validate_identity_path(&path)?;
    Ok(path)
}

/// Конкретная цель и единственный доверенный ключ одинаковы для терминала и установки.
pub fn ssh_args(p: &ServerProfile, proof: Option<&Path>) -> Result<Vec<String>> {
    ssh_args_with_identity(p, proof).map(|(args, _)| args)
}

pub(crate) fn ssh_args_with_identity(
    p: &ServerProfile,
    proof: Option<&Path>,
) -> Result<(Vec<String>, Option<String>)> {
    validate_pin(p)?;
    build_key_args(p, proof, &ssh_pin_file(p)?)
}

pub(crate) fn key_args(p: &ServerProfile, proof: Option<&Path>, pin: &str) -> Result<Vec<String>> {
    build_key_args(p, proof, pin).map(|(args, _)| args)
}

fn build_key_args(
    p: &ServerProfile,
    proof: Option<&Path>,
    pin: &str,
) -> Result<(Vec<String>, Option<String>)> {
    let mut fingerprint = None;
    let mut args = vec![
        "-F".to_string(),
        EMPTY_SSH_FILE.into(),
        "-p".into(),
        p.port.to_string(),
    ];
    for option in [
        "StrictHostKeyChecking=yes",
        &format!("GlobalKnownHostsFile={EMPTY_SSH_FILE}"),
        "UpdateHostKeys=no",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "ControlMaster=no",
        "ControlPath=none",
        "IdentitiesOnly=yes",
        "ConnectTimeout=10",
        "ServerAliveInterval=10",
        "ServerAliveCountMax=2",
    ] {
        args.extend(["-o".into(), option.into()]);
    }
    args.extend(["-o".into(), format!("UserKnownHostsFile=\"{pin}\"")]);
    if let Some(identity) = proof.or_else(|| p.identity_path.as_deref().map(Path::new)) {
        fingerprint = Some(crate::keygen::inspect_identity(identity)?.fingerprint);
        args.extend([
            "-i".into(),
            identity.display().to_string(),
            "-o".into(),
            "PasswordAuthentication=no".into(),
        ]);
        if proof.is_some() {
            if PathBuf::from(format!("{}-cert.pub", identity.display())).exists() {
                return Err(CoreError::invalid(
                    "проверка требует ключ без соседнего сертификата",
                ));
            }
            args.extend([
                "-o".into(),
                "IdentityAgent=none".into(),
                "-o".into(),
                "PreferredAuthentications=publickey".into(),
            ]);
        }
    } else {
        args.extend(["-o".into(), "PubkeyAuthentication=no".into()]);
    }
    args.push(format!("{}@{}", p.user, p.host));
    Ok((args, fingerprint))
}
#[cfg(not(windows))]
pub fn command(args: &[String]) -> String {
    format!(
        "/usr/bin/ssh {}",
        args.iter()
            .map(|arg| sh_quote(arg))
            .collect::<Vec<_>>()
            .join(" ")
    )
}
#[tauri::command]
pub async fn open_terminal_ssh(alias: String) -> Result<()> {
    crate::blocking(move || {
        let profile = profile_by_alias(&alias)?;
        let mut attempt = Attempt::profile(Kind::External, &profile)?;
        let args = attempt.check(ssh_args(&profile, None))?;
        #[cfg(windows)]
        {
            if let Some(mut ssh) = attempt.check(crate::terminals::open_ssh(&args))? {
                std::thread::spawn(move || {
                    let code = ssh.wait().ok().and_then(|s| s.code()).map(|n| n as u32);
                    attempt.exit(code, false);
                });
                return Ok(());
            }
            attempt.complete(Ok(()), Status::HandedOff)
        }
        #[cfg(not(windows))]
        {
            let result = open_unix_ssh(&args, &attempt.receipt());
            attempt.complete(result, Status::HandedOff)
        }
    })
    .await
}

#[cfg(not(windows))]
pub(crate) fn external_script(command: &str, receipt: &Path) -> String {
    let receipt = sh_quote(&receipt.to_string_lossy());
    format!(
        r#"#!/bin/bash
/bin/rm -f "$0"
/bin/rmdir "$(/usr/bin/dirname "$0")"
{command}
rc=$?
(umask 077; set -C; printf '%s\n' "$rc" > {receipt})
exit "$rc"
"#
    )
}

#[cfg(not(windows))]
fn open_unix_ssh(args: &[String], receipt: &Path) -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| CoreError::io(e.to_string()))?;
    ssh_access_core::guard::set_mode(dir.path(), 0o700)?;
    let path = dir.path().join("connect.command");
    fs::write(&path, external_script(&command(args), receipt))
        .map_err(|e| CoreError::io(e.to_string()))?;
    ssh_access_core::guard::set_mode(&path, 0o700)?;
    crate::terminal::open_script(&path)?;
    let _ = dir.keep();
    Ok(())
}
#[tauri::command]
pub fn ssh_command_for(alias: String) -> Result<String> {
    let args = ssh_args(&profile_by_alias(&alias)?, None)?;
    #[cfg(windows)]
    return Ok(format!(
        "ssh.exe {}",
        args.iter()
            .map(|arg| format!("'{}'", arg.replace('\'', "''")))
            .collect::<Vec<_>>()
            .join(" ")
    ));
    #[cfg(not(windows))]
    Ok(command(&args))
}

/// Разрешает адреса узла через DNS.
#[tauri::command]
pub fn resolve_host_addresses(host: String, port: u16) -> Vec<String> {
    use std::net::ToSocketAddrs;
    if ssh_access_core::sshconfig::validate::validate_host_name(&host).is_err() {
        return Vec::new();
    }
    match (host.as_str(), port).to_socket_addrs() {
        Ok(addresses) => {
            let mut list: Vec<String> = addresses
                .map(|address| address.ip().to_string())
                .collect::<Vec<_>>();
            list.sort();
            list.dedup();
            list
        }
        Err(_) => Vec::new(),
    }
}

/// Доверие к ключу хоста для профиля.
#[tauri::command]
pub fn host_trust(profile: ServerProfile) -> HostTrust {
    let status = if !profile.host_key_verified {
        TrustStatus::Unverified
    } else if validate_pin(&profile).is_ok() {
        TrustStatus::Verified
    } else {
        TrustStatus::Compromised
    };
    HostTrust {
        status,
        fingerprint: profile.host_key_fingerprint,
        source: profile
            .host_key_verified
            .then(|| "независимая сверка".into()),
    }
}

/// Шаг проверки подключения.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactStep {
    pub name: String,
    /// `checked`, `unknown` или `warning`.
    pub status: String,
    pub detail: String,
}

/// Этапы первого контакта с сервером.
#[tauri::command]
pub async fn first_contact_steps(profile: ServerProfile) -> Result<Vec<ContactStep>> {
    crate::blocking(move || Ok(contact_steps(profile))).await
}
fn contact_steps(profile: ServerProfile) -> Vec<ContactStep> {
    let addresses = resolve_host_addresses(profile.host.clone(), profile.port);
    let trust = host_trust(profile.clone());
    let known_hosts = fs::read_to_string(app_paths().known_hosts).unwrap_or_default();
    let known = hostkey::lookup(
        &hostkey::parse_known_hosts(&known_hosts),
        &profile.host,
        profile.port,
    );

    vec![
        ContactStep {
            name: "Разрешение имени".to_string(),
            status: if addresses.is_empty() {
                "unknown"
            } else {
                "checked"
            }
            .to_string(),
            detail: if addresses.is_empty() {
                "имя не разрешилось в адрес".to_string()
            } else {
                addresses.join(", ")
            },
        },
        ContactStep {
            name: "Маршрут и порт".to_string(),
            status: "unknown".to_string(),
            detail: format!(
                "порт {}: проверка выполняется при подключении",
                profile.port
            ),
        },
        ContactStep {
            name: "SSH-приветствие и алгоритмы".to_string(),
            status: "unknown".to_string(),
            detail: "проверяется при подключении".to_string(),
        },
        ContactStep {
            name: "Ключ сервера".to_string(),
            status: match trust.status {
                TrustStatus::Verified => "checked",
                TrustStatus::Compromised => "warning",
                _ => {
                    if known.found {
                        "warning"
                    } else {
                        "unknown"
                    }
                }
            }
            .to_string(),
            detail: match &trust.fingerprint {
                Some(fingerprint) => fingerprint.clone(),
                None => "ключ сервера ещё не наблюдался".to_string(),
            },
        },
        ContactStep {
            name: "Пользователь".to_string(),
            status: if profile.last_checked_ms.is_some() && trust.status == TrustStatus::Verified {
                "checked"
            } else {
                "unknown"
            }
            .to_string(),
            detail: if profile.user.is_empty() {
                "имя пользователя не задано".to_string()
            } else {
                profile.user.clone()
            },
        },
        ContactStep {
            name: "Повышение прав".to_string(),
            status: "unknown".to_string(),
            detail: "проверяется при подключении".to_string(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_access_core::connect::LoginMethod;

    #[cfg(not(windows))]
    #[test]
    fn pin_rescan_keeps_types_needed_for_conflict_and_revocation_checks() {
        let host = "127.0.0.1";
        let port = 2222;
        let token = host_token(host, port);
        let entries = hostkey::parse_known_hosts(&format!(
            "{token} ssh-rsa YWJj\n{token} sk-ssh-ed25519@openssh.com YWJj\n"
        ));
        let known = hostkey::lookup(&entries[..1], host, port);
        assert_eq!(
            keyscan_types(&entries, &known, "ssh-ed25519").as_deref(),
            Some("ed25519,rsa")
        );
        let known = hostkey::lookup(&entries, host, port);
        assert!(keyscan_types(&entries, &known, "ssh-ed25519").is_none());

        let kind = b"ecdsa-sha2-nistp256";
        let mut blob = (kind.len() as u32).to_be_bytes().to_vec();
        blob.extend_from_slice(kind);
        let entries = hostkey::parse_known_hosts(&format!(
            "@revoked {token} ssh-ed25519 {}\n",
            BASE64.encode(blob)
        ));
        let known = hostkey::lookup(&entries, host, port);
        assert_eq!(
            keyscan_types(&entries, &known, "ssh-ed25519").as_deref(),
            Some("ecdsa,ed25519")
        );
    }

    #[test]
    fn malformed_host_fingerprint_is_logged_and_rejected_before_io() {
        let _guard = crate::test_support::ENV_LOCK.blocking_lock();
        let dir = tempfile::tempdir().unwrap();
        let _env =
            crate::test_support::IsolatedEnv::new(_guard, dir.path(), dir.path().join("data"));
        // Каталог вместо known_hosts позволяет проверить ранний отказ без сети:
        // если проверка дошла до чтения known_hosts, оно завершится InvalidInput.
        fs::create_dir_all(app_paths().known_hosts).unwrap();
        let valid = fingerprint_of_blob(b"fixture");
        let invalid = [
            "wrong".to_string(),
            "SHA256:wrong".to_string(),
            format!("{valid}="),
            format!("{valid}\n"),
            format!("SHA256:{}", "?".repeat(43)),
            format!("SHA256:{}B", "A".repeat(42)), // Неиспользуемые биты Base64 не нулевые.
        ];
        for fp in &invalid {
            assert_eq!(
                confirm_pin("192.0.2.1", 2222, fp).unwrap_err().code,
                ErrorCode::HostKeyChanged
            );
        }
        crate::history::assert_logged(Kind::Pin, Status::Failed, invalid.len());
        assert_eq!(
            confirm_pin("192.0.2.1", 2222, &valid).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        crate::history::assert_logged(Kind::Pin, Status::Failed, invalid.len() + 1);
    }

    #[test]
    fn effective_ssh_target_and_revocation() {
        let _guard = crate::test_support::ENV_LOCK.blocking_lock();
        let dir = tempfile::tempdir().unwrap();
        let _env =
            crate::test_support::IsolatedEnv::new(_guard, dir.path(), dir.path().join("my data"));
        let paths = app_paths();
        fs::create_dir_all(&paths.data_dir).unwrap();
        fs::create_dir_all(&paths.ssh_dir).unwrap();
        let draft = ConnectDraft {
            name: "one".into(),
            method: LoginMethod::Password,
            target: Target {
                host: "192.0.2.1".into(),
                port: 2222,
                user: Some("alex".into()),
            },
        };
        let mut p = ServerProfile::from_draft(&draft, "test".into(), "one".into());
        assert!(ssh_args(&p, None).is_err());
        let line = "[192.0.2.1]:2222 ssh-ed25519 YWJj";
        p.host_key_fingerprint = Some(fingerprint_of_blob(b"abc"));
        p.host_key_verified = true;
        fs::write(pin_path(&p), format!("{line}\n# unexpected\n")).unwrap();
        assert!(ssh_args(&p, None).is_err());
        fs::write(pin_path(&p), format!("{line}\n")).unwrap();
        let args = ssh_args(&p, None).unwrap();
        #[cfg(windows)]
        let ssh = ssh_access_core::sshkeygen::windows_openssh("ssh.exe").unwrap();
        #[cfg(not(windows))]
        let ssh = PathBuf::from("/usr/bin/ssh");
        let out = Command::new(ssh).arg("-G").args(&args).output().unwrap();
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        for value in [
            "user alex",
            "hostname 192.0.2.1",
            "port 2222",
            "forwardagent no",
            "pubkeyauthentication false",
            "stricthostkeychecking true",
        ] {
            assert!(text.lines().any(|s|s==value || s==value.replace("false","no").replace("true","yes")),"{value}");
        }
        let entries = hostkey::parse_known_hosts(&format!("{line}\n[192.0.2.1]:2222 ssh-rsa YWJj"));
        let known = hostkey::lookup(&entries, &p.host, p.port);
        assert!(conflict(
            &entries,
            &known,
            &[
                ("ssh-ed25519".into(), b"abc".to_vec()),
                ("ssh-rsa".into(), b"def".to_vec())
            ]
        ));
        fs::write(paths.known_hosts, format!("@revoked {line}")).unwrap();
        assert!(ssh_args(&p, None).is_err());
    }

    /// Мастер подключения: профиль сохраняется вместе с блоком в SSH-конфиге.
    ///
    /// Домашний каталог подменяется временным: тест не трогает реальный `~/.ssh`.
    /// Два профиля должны оставаться в конфиге: добавление второго не
    /// удаляет первый.
    #[test]
    fn добавление_второго_профиля_не_удаляет_первый() {
        let _guard = crate::test_support::ENV_LOCK.blocking_lock();
        let dir = tempfile::tempdir().expect("временный каталог");
        let home = dir.path().join("home");
        std::fs::create_dir_all(home.join(".ssh")).expect("папка .ssh");
        let _env = crate::test_support::IsolatedEnv::new(_guard, &home, dir.path().join("data"));

        let first = save_profile(ConnectDraft {
            name: "Домашний".into(),
            target: Target {
                host: "192.0.2.10".into(),
                port: 22,
                user: Some("alex".into()),
            },
            method: LoginMethod::Password,
        })
        .expect("первый профиль");
        let second = save_profile(ConnectDraft {
            name: "Рабочий".into(),
            target: Target {
                host: "198.51.100.20".into(),
                port: 2222,
                user: Some("alex".into()),
            },
            method: LoginMethod::Password,
        })
        .expect("второй профиль");

        let config =
            std::fs::read_to_string(home.join(".ssh").join("config.d").join("ssh-access.conf"))
                .expect("чтение конфига");
        assert!(
            config.contains(&first.alias),
            "первый профиль должен остаться"
        );
        assert!(
            config.contains(&second.alias),
            "второй профиль должен быть добавлен"
        );

        // Удаление второго не трогает первый.
        delete_profile(second.alias.clone()).expect("удаление второго");
        let config =
            std::fs::read_to_string(home.join(".ssh").join("config.d").join("ssh-access.conf"))
                .expect("чтение конфига");
        assert!(
            config.contains(&first.alias),
            "первый профиль должен остаться"
        );
        assert!(!config.contains(&second.alias), "второй профиль удалён");
    }

    #[test]
    fn профиль_сохраняется_в_конфиг_и_удаляется_без_чужих_блоков() {
        let _guard = crate::test_support::ENV_LOCK.blocking_lock();
        let dir = tempfile::tempdir().expect("временный каталог");
        let home = dir.path().join("home");
        std::fs::create_dir_all(home.join(".ssh")).expect("папка .ssh");
        let _env = crate::test_support::IsolatedEnv::new(_guard, &home, dir.path().join("data"));

        // Чужой блок в управляемом файле должен сохраниться.
        let managed = home.join(".ssh").join("config.d").join("ssh-access.conf");
        std::fs::create_dir_all(managed.parent().expect("родитель")).expect("папка config.d");
        std::fs::write(&managed, "Host чужой\n    HostName 198.51.100.7\n").expect("запись");

        let draft = ConnectDraft {
            name: "Домашний компьютер".into(),
            target: Target {
                host: "192.0.2.10".into(),
                port: 22,
                user: Some("alex".into()),
            },
            method: LoginMethod::Password,
        };
        let profile = save_profile(draft.clone()).expect("профиль сохранён");
        assert_eq!(profile.host, "192.0.2.10");
        assert_eq!(profile.user, "alex");
        assert_eq!(profile.method, "password");

        let config = std::fs::read_to_string(&managed).expect("чтение конфига");
        assert!(config.contains("Host чужой"), "чужой блок сохраняется");
        assert!(config.contains(&profile.alias), "блок профиля записан");

        let profiles = list_profiles();
        assert_eq!(profiles.len(), 1);

        delete_profile(profile.alias.clone()).expect("удаление");
        assert!(list_profiles().is_empty());
        let config = std::fs::read_to_string(&managed).expect("чтение конфига");
        assert!(config.contains("Host чужой"), "чужой блок остаётся");
        assert!(!config.contains(&profile.alias), "блок профиля удалён");
    }
}

#[cfg(test)]
mod smoke {
    use super::*;
    use ssh_access_core::connect::{ConnectDraft, LoginMethod, Target};
    use ssh_access_core::profile::ProfileSpec;

    /// Дымовая проверка всех команд IPC: команды должны возвращать данные
    /// и не падать на пустом окружении.
    #[tokio::test]
    async fn команды_ipc_отвечают_без_ошибок() {
        // Тесты меняют HOME и каталог данных: блокировка исключает гонки.
        let _guard = crate::test_support::ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let _env =
            crate::test_support::IsolatedEnv::new(_guard, dir.path(), dir.path().join("data"));
        fs::create_dir(dir.path().join(".ssh")).unwrap();
        // Настройки и папки.
        let settings = crate::commands::key_settings();
        assert!(!settings.default_directory.is_empty());

        // Инвентаризация существующей папки.
        let entries = crate::commands::inventory_keys(vec![settings.default_directory.clone()])
            .await
            .expect("инвентаризация");
        assert!(entries.iter().all(|entry| !entry.file_name.is_empty()));

        // Агент: недоступность агента — это состояние, а не ошибка.
        let agent = crate::agent::agent_state().await;
        assert!(agent.socket.is_some() || agent.identities.is_empty());

        // Разбор адреса и план подключения.
        let target = crate::connect::parse_target("alex@home.example:2222".into(), 22)
            .expect("разбор адреса");
        assert_eq!(target.host, "home.example");
        assert_eq!(target.port, 2222);

        let draft = ConnectDraft {
            name: "Домашний".into(),
            target: Target {
                host: "192.0.2.10".into(),
                port: 22,
                user: Some("alex".into()),
            },
            method: LoginMethod::Password,
        };
        let plan = crate::connect::connection_plan(draft.clone()).expect("план");
        assert!(plan.command.contains("alex@192.0.2.10"));

        // The Windows probe reports an unavailable local SSH service as an
        // actionable IPC error. Never assume that the test host runs sshd.
        match crate::connect::observe_host_key("127.0.0.1".into(), 22).await {
            Ok(observation) => assert!(observation.note.len() > 10),
            #[cfg(windows)]
            Err(error) => {
                assert!(matches!(
                    error.code,
                    ssh_access_core::ErrorCode::Io | ssh_access_core::ErrorCode::Unsupported
                ));
                assert!(error.message.len() > 10);
            }
            #[cfg(not(windows))]
            Err(error) => panic!("наблюдение: {error}"),
        }

        // Доверие и шаги первого контакта.
        let profile = ServerProfile::from_draft(&draft, "id".into(), "home".into());
        let trust = crate::connect::host_trust(profile.clone());
        assert_eq!(trust.status, TrustStatus::Unverified);
        let steps = crate::connect::first_contact_steps(profile).await.unwrap();
        assert!(steps.len() >= 5);

        // План Include и профили.
        let include = ssh_access_core::sshconfig::plan_include(
            &std::fs::read_to_string(app_paths().ssh_config).unwrap_or_default(),
            &app_paths().managed_config,
            &[],
        );
        assert!(!include.reasons.is_empty());
        crate::changes::list_profiles().expect("чтение каталога профилей");

        // Запись профиля с контролем версии файла.
        let spec = ProfileSpec {
            alias: "home".into(),
            host_name: "192.0.2.10".into(),
            user: "alex".into(),
            port: 22,
            identity_file: "~/.ssh/id_ed25519".into(),
            extra: Default::default(),
        };
        let plan = ssh_access_core::profile::plan_managed_file(None, &[spec]).expect("план файла");
        assert!(plan.after.contains("Host home"));
    }
}
