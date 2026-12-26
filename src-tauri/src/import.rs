//! Только статический импорт. Вход на сервер запускается отдельно после сверки хоста.
use crate::commands::{app_paths, approved_directories};
use crate::keygen::inspect_identity;
use serde::{Deserialize, Serialize};
use ssh_access_core::{
    connect::Target,
    guard,
    sshconfig::{self, effective, ParsedConfig},
    CoreError, Result,
};
use std::path::{Path, PathBuf};

#[derive(Serialize)]
pub struct ImportedKey {
    path: String,
    encrypted: bool,
    fingerprint: String,
    public_part: Option<PathBuf>,
}

#[derive(Serialize)]
pub struct ImportedHost {
    pub(crate) source: ImportSource,
    host: String,
    user: String,
    port: String,
    keys: Vec<ImportedKey>,
    warnings: Vec<String>,
    explicit: bool,
}

fn expand(value: &str, alias: &str, profile: &ImportedHost) -> Result<PathBuf> {
    let home = guard::home_dir();
    let mut expanded = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            expanded.push(c);
            continue;
        }
        match chars.next() {
            Some('d') => expanded.push_str(&home.to_string_lossy()),
            Some('n') => expanded.push_str(alias),
            Some('h') => expanded.push_str(&profile.host),
            Some('p') => expanded.push_str(&profile.port),
            Some('r') if !profile.user.is_empty() => expanded.push_str(&profile.user),
            _ => return Err(CoreError::invalid("Путь требует ручной подстановки")),
        }
    }
    let path = guard::expand_home(Path::new(&expanded));
    if !path.is_absolute() {
        return Err(CoreError::invalid("Укажите абсолютный путь или путь от ~/"));
    }
    Ok(path)
}

fn candidate(path: &Path) -> Result<ImportedKey> {
    let approved = approved_directories();
    guard::ensure_within_approved(path, &approved)?;
    let private = if path.extension().is_some_and(|ext| ext == "pub") {
        if !path.is_file() {
            return Err(CoreError::invalid("Нет указанного файла .pub"));
        }
        ssh_access_core::keys::private_sibling(path)
            .ok_or_else(|| CoreError::invalid("Проверьте имя ключа"))?
    } else {
        path.to_owned()
    };
    let canonical =
        crate::commands::display_path(guard::ensure_within_approved(&private, &approved)?);
    if !private.is_file() {
        return Err(CoreError::invalid("Приватный ключ не найден"));
    }
    let identity = inspect_identity(&private)?;
    Ok(ImportedKey {
        path: canonical.to_string_lossy().into_owned(),
        encrypted: ssh_access_core::keys::read_private_header(&canonical)
            .is_some_and(|s| ssh_access_core::keys::is_encrypted_private_key(&s)),
        fingerprint: identity.fingerprint,
        public_part: identity
            .public_line
            .map(|_| ssh_access_core::keys::public_path(&canonical)),
    })
}

/// Переданный интерфейсом путь служит только для сравнения. Загрузку
/// всегда начинаем с собственного ~/.ssh/config и разрешённых Include.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSource {
    pub alias: String,
    pub file: PathBuf,
    revision: String,
}

fn load_config() -> Result<ParsedConfig> {
    let paths = app_paths();
    sshconfig::load(
        &paths.ssh_config,
        &sshconfig::LoadOptions {
            allowed_roots: vec![paths.ssh_dir],
            ..Default::default()
        },
    )
}

impl ImportedHost {
    fn matches_target(&self, target: &Target) -> bool {
        self.host.eq_ignore_ascii_case(&target.host)
            && self.port.parse::<u16>().ok() == Some(target.port)
            && (self.user.is_empty() || target.user.as_ref() == Some(&self.user))
    }
}

/// Ручной ввод с тем же именем не должен создать конкурирующий Host.
/// Не объединяем разные короткие имена только из-за общего адреса.
pub(crate) fn existing_host(
    name: &str,
    alias: &str,
    target: &Target,
) -> Result<Option<ImportSource>> {
    if !app_paths()
        .ssh_config
        .try_exists()
        .map_err(|e| CoreError::io(e.to_string()))?
    {
        return Ok(None);
    }
    let config = load_config()?;
    for candidate in [name, alias] {
        let Some(literal) = config
            .entries
            .iter()
            .filter(|entry| {
                entry.kind == sshconfig::EntryKind::Host
                    && sshconfig::host_pattern_matches(&entry.patterns, candidate)
            })
            .flat_map(|entry| &entry.patterns)
            .find(|pattern| pattern.eq_ignore_ascii_case(candidate))
        else {
            continue;
        };
        let (current, _) = resolve_settings(&config, literal)?;
        if !current.matches_target(target) {
            return Err(CoreError::invalid(format!(
                "Имя {literal} уже используется в SSH-конфигурации с другими параметрами. Выберите этот Host при импорте или укажите другое название."
            )));
        }
        return Ok(Some(current.source));
    }
    Ok(None)
}

impl ImportSource {
    pub fn check(&self, target: &Target) -> Result<()> {
        let changed = || {
            CoreError::new(
                ssh_access_core::ErrorCode::PlanStale,
                "Запись Host изменилась. Выберите профиль из config заново.",
            )
        };
        let (current, _) = resolve_settings(&load_config().map_err(|_| changed())?, &self.alias)
            .map_err(|_| changed())?;
        if current.source != *self || !current.matches_target(target) {
            return Err(changed());
        }
        Ok(())
    }
}

fn resolve_settings(config: &ParsedConfig, alias: &str) -> Result<(ImportedHost, Vec<String>)> {
    sshconfig::validate::validate_alias(alias)?;
    let entry = config
        .entries
        .iter()
        .find(|e| {
            e.kind == sshconfig::EntryKind::Host
                && e.patterns.iter().any(|s| s == alias)
                && sshconfig::host_pattern_matches(&e.patterns, alias)
        })
        .ok_or_else(|| CoreError::invalid("Профиль изменился. Обновите список из config"))?;
    let effective = effective::effective_params(config, alias);
    let source = ImportSource {
        alias: alias.to_owned(),
        file: crate::commands::display_path(entry.source.clone()),
        revision: ssh_access_core::profile::content_hash(
            &serde_json::to_string(&effective).map_err(|_| crate::plans::stale())?,
        ),
    };
    let get = |key: &str| {
        effective
            .values
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    };
    if effective
        .unknown_directives
        .iter()
        .any(|k| sshconfig::is_exec_directive(k) || k.eq_ignore_ascii_case("proxyjump"))
        || get("hostkeyalias").is_some()
    {
        return Err(CoreError::invalid("Профиль использует прокси, внешнюю команду или HostKeyAlias. Автоматический прямой вход отключён."));
    }
    let mut host = ImportedHost {
        source,
        host: get("hostname").unwrap_or(alias).replace("%h", alias),
        user: get("user").unwrap_or("").to_string(),
        port: get("port").unwrap_or("22").to_string(),
        explicit: effective
            .identity_files
            .iter()
            .any(|v| !v.eq_ignore_ascii_case("none")),
        keys: Vec::new(),
        warnings: Vec::new(),
    };
    if get("pubkeyauthentication").is_some_and(|s| s.eq_ignore_ascii_case("no"))
        || get("preferredauthentications")
            .is_some_and(|s| !s.split(',').any(|v| v.eq_ignore_ascii_case("publickey")))
    {
        host.explicit = false;
        host.warnings
            .push("Вход по ключу отключён в config.".into());
        return Ok((host, Vec::new()));
    }
    if effective.match_blocks_present
        || config
            .risks
            .iter()
            .any(|r| r.kind == sshconfig::RiskKind::UnknownInclude)
    {
        host.warnings.push(
            "Есть неразрешённые условия Match или Include. Сверьте адрес, пользователя и ключ."
                .into(),
        );
    }
    if !effective.certificate_files.is_empty() {
        host.warnings.push(
            "Сертификаты не переносятся. Проверка выполняется только выбранным ключом.".into(),
        );
    }
    let files = if !effective.identity_files.is_empty() {
        effective.identity_files
    } else {
        [
            "id_rsa",
            "id_ecdsa",
            "id_ecdsa_sk",
            "id_ed25519",
            "id_ed25519_sk",
        ]
        .iter()
        .map(|name| format!("~/.ssh/{name}"))
        .collect()
    };
    Ok((host, files))
}

fn resolve(config: &ParsedConfig, alias: &str) -> Result<ImportedHost> {
    let (mut host, files) = resolve_settings(config, alias)?;
    for file in files {
        if file.eq_ignore_ascii_case("none") {
            continue;
        }
        let result = expand(&file, alias, &host).and_then(|path| candidate(&path));
        match result {
            Ok(key) if !host.keys.iter().any(|v| v.path == key.path) => host.keys.push(key),
            Err(err) if host.explicit => host.warnings.push(format!("{file} — {}", err.message)),
            _ => {}
        }
    }
    Ok(host)
}

pub(crate) fn read_host(alias: &str) -> Result<ImportedHost> {
    resolve(&load_config()?, alias)
}

#[tauri::command]
pub async fn import_host(alias: String) -> Result<ImportedHost> {
    crate::blocking(move || read_host(&alias)).await
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, process::Command};

    #[test]
    fn resolves_config_in_order_with_includes_missing_public_and_unsafe_aliases() {
        let _guard = crate::test_support::ENV_LOCK.blocking_lock();
        let home = tempfile::tempdir().unwrap();
        let _env =
            crate::test_support::IsolatedEnv::new(_guard, home.path(), home.path().join("data"));
        let ssh = home.path().join(".ssh");
        let nested = ssh.join("архив ключей");
        fs::create_dir_all(&nested).unwrap();
        for path in [nested.join("Prod"), ssh.join("id_ed25519")] {
            assert!(Command::new("/usr/bin/ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(path)
                .status()
                .unwrap()
                .success());
        }
        fs::remove_file(nested.join("Prod.pub")).unwrap();
        fs::write(
            ssh.join("other.conf"),
            r#"
Host Prod
    hostname = public.example
    user alex
    Port 2222
    IdentityFile ~/.ssh/missing
    IdentityFile "%d/.ssh/архив ключей/%n"
Host PR* !private
    IdentityFile ~/.ssh/id_ed25519.pub
    IdentityFile ~/.ssh/id_ed25519
"#,
        )
        .unwrap();
        fs::write(
            ssh.join("config"),
            r#"
Include other.conf
Host unsafe
    ProxyCommand echo ignored
Host off
    IdentityFile none
Host private
    IdentityFile ~/outside
Host fallback
    HostName %h.example
Host *
    HostName wrong.example
    User wrong
    port 9999
"#,
        )
        .unwrap();
        let parsed = sshconfig::load(
            &ssh.join("config"),
            &sshconfig::LoadOptions {
                allowed_roots: vec![ssh.clone()],
                ..Default::default()
            },
        )
        .unwrap();
        let imported = resolve(&parsed, "Prod").unwrap();
        assert_eq!(imported.host, "public.example");
        assert_eq!(imported.port, "2222");
        assert_eq!(imported.user, "alex");
        assert_eq!(imported.keys.len(), 2);
        assert!(imported.keys[0].path.ends_with("архив ключей/Prod"));
        assert!(imported.keys[0].public_part.is_none());
        assert!(imported.keys[1].public_part.is_some());
        assert!(imported.keys[1].path.ends_with("id_ed25519"));
        assert_eq!(imported.warnings.len(), 1);
        assert!(resolve(&parsed, "unsafe").is_err());
        assert!(resolve(&parsed, "off").unwrap().keys.is_empty());
        assert!(resolve(&parsed, "private").unwrap().keys.is_empty());
        let fallback = resolve(&parsed, "fallback").unwrap();
        assert_eq!(fallback.host, "fallback.example");
        assert_eq!(fallback.keys.len(), 1);
        assert!(!fallback.explicit);
        fs::copy(ssh.join("id_ed25519.pub"), nested.join("Prod.pub")).unwrap();
        let mismatched = resolve(&parsed, "Prod").unwrap();
        assert_eq!(mismatched.keys.len(), 1);
        assert!(mismatched
            .warnings
            .iter()
            .any(|w| w.contains("не совпадают")));
        assert!(!home.path().join("data").exists());
    }
}
