//! Регрессионные тесты по замечаниям ревью.
//!
//! Каждый тест соответствует конкретному исправленному дефекту.

mod common;

use std::fs;
use std::path::Path;

use ssh_access_core::authorized;
use ssh_access_core::connect;
use ssh_access_core::guard;
use ssh_access_core::hostkey;
use ssh_access_core::keys;
use ssh_access_core::sshconfig;

const PUB: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2 alex@laptop";
const OTHER: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINka9Eg6PCnGKnaKFfyN0n6SmOGrQtZi4Ay+K5twe6Ir kollega@work";

/// Исполняемая директива в нижнем регистре тоже должна обнаруживаться.
#[test]
fn директивы_в_нижнем_регистре_распознаются() {
    let config = "Host danger\n    proxycommand ssh -W %h:%p gateway\n";
    let entries = sshconfig::parse_content(config, Path::new("/tmp/config"));
    let risks = sshconfig::collect_risks(&entries);
    assert!(
        risks
            .iter()
            .any(|risk| risk.kind == sshconfig::RiskKind::ExecCommand),
        "proxycommand в нижнем регистре должен считаться исполняемой директивой"
    );

    let config = "Host danger\n    Match Exec \"touch /tmp/pwned\"\n";
    let entries = sshconfig::parse_content(config, Path::new("/tmp/config"));
    let risks = sshconfig::collect_risks(&entries);
    assert!(
        risks
            .iter()
            .any(|risk| risk.kind == sshconfig::RiskKind::MatchExec),
        "Match Exec в верхнем регистре должен обнаруживаться"
    );
}

/// Ключевые слова эффективных параметров нечувствительны к регистру.
#[test]
fn эффективные_параметры_нечувствительны_к_регистру() {
    let config = "Host other\n    hostname 198.51.100.7\n    user someone\n    identityfile ~/.ssh/id_ed25519_other\n";
    let parsed = sshconfig::ParsedConfig {
        entries: sshconfig::parse_content(config, Path::new("/tmp/config")),
        risks: Vec::new(),
        sources: Vec::new(),
    };
    let effective = sshconfig::effective::effective_params(&parsed, "other");
    assert_eq!(
        effective.values.get("hostname").map(String::as_str),
        Some("198.51.100.7")
    );
    assert_eq!(effective.identity_files.len(), 1);
}

/// Шаблоны known_hosts со звёздочкой учитываются при сверке ключа.
#[test]
fn шаблон_known_hosts_с_звёздочкой_учитывается() {
    let content = "192.0.2.* ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2\n";
    let entries = hostkey::parse_known_hosts(content);
    let found = hostkey::lookup(&entries, "192.0.2.10", 22);
    assert!(found.found, "шаблон с wildcard должен совпасть");

    // Другой ключ при совпавшем шаблоне — это смена ключа.
    let other = keys::parse_public_key_line(OTHER).expect("ключ");
    let error = hostkey::verify(&entries, "192.0.2.10", 22, &other.blob)
        .expect_err("смена ключа должна обнаруживаться");
    assert_eq!(error.code, ssh_access_core::ErrorCode::HostKeyChanged);
}

/// Пометка отзыва в known_hosts учитывается.
#[test]
fn отозванный_ключ_не_считается_подтверждённым() {
    let content = "@revoked 192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2\n";
    let entries = hostkey::parse_known_hosts(content);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].marker.as_deref(), Some("revoked"));

    let blob = keys::parse_public_key_line(PUB).expect("ключ").blob;
    let error = hostkey::verify(&entries, "192.0.2.10", 22, &blob)
        .expect_err("отозванный ключ не подтверждается");
    assert_eq!(error.code, ssh_access_core::ErrorCode::HostKeyChanged);
}

/// Приватный ключ не отдаётся наружу как открытая часть.
#[test]
fn приватный_ключ_не_читается_как_открытая_часть() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let private = dir.path().join("id_ed25519");
    fs::write(
        &private,
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .expect("запись");

    let error = keys::read_public_key(&private).expect_err("приватный ключ отклоняется");
    assert!(error.message.contains("приватный"));

    // Открытая часть читается и возвращается в каноническом виде.
    let public = dir.path().join("id_ed25519.pub");
    fs::write(&public, format!("{PUB}\n")).expect("запись");
    let content = keys::read_public_key(&public).expect("открытая часть");
    assert!(content.starts_with("ssh-ed25519 "));
    assert!(!content.contains("PRIVATE"));
}

/// Нечитаемый как UTF-8 authorized_keys не приводит к потере чужих записей.
#[test]
fn нечитаемый_authorized_keys_не_затирается() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let path = dir.path().join("authorized_keys");
    let mut bytes = OTHER.as_bytes().to_vec();
    bytes.extend_from_slice(b"\xff\xfe not utf8\n");
    fs::write(&path, bytes).expect("запись");

    let error = authorized::plan_append(&path, PUB).expect_err("ошибка декодирования");
    assert!(error.message.contains("UTF-8"));

    // Содержимое осталось прежним.
    let after = fs::read(&path).expect("чтение");
    assert!(after.windows(OTHER.len()).any(|w| w == OTHER.as_bytes()));
}

/// Изменение файла после показа плана останавливает запись.
#[test]
fn правка_после_плана_останавливает_запись() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let path = dir.path().join("authorized_keys");
    fs::write(&path, format!("{OTHER}\n")).expect("запись");

    let plan = authorized::plan_append(&path, PUB).expect("план");
    // Пользователь добавил строку после показа плана.
    fs::write(&path, format!("{OTHER}\nещё одна запись\n")).expect("запись");

    let error = authorized::apply(&plan).expect_err("запись должна быть остановлена");
    assert_eq!(error.code, ssh_access_core::ErrorCode::PlanStale);
    let after = fs::read_to_string(&path).expect("чтение");
    assert!(
        after.contains("ещё одна запись"),
        "чужая правка сохраняется"
    );
}

/// Появление файла после плана считается изменением.
#[test]
fn появление_файла_после_плана_останавливает_запись() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let path = dir.path().join("ssh-access.conf");
    fs::write(&path, "Host чужой\n").expect("запись");

    let error =
        ssh_access_core::profile::write_managed_file_guarded(&path, "Host наш\n", None, None, None)
            .expect_err("появление файла — изменение");
    assert_eq!(error.code, ssh_access_core::ErrorCode::PlanStale);
}

/// Пути вне одобренных папок отклоняются, тильда раскрывается.
#[test]
fn пути_проверяются_по_одобренным_папкам() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let approved = vec![dir.path().to_path_buf()];
    let file = dir.path().join("key");
    fs::write(&file, "x").expect("запись");
    assert!(guard::ensure_within_approved(&file, &approved).is_ok());

    let other = tempfile::tempdir().expect("временный каталог");
    let foreign = other.path().join("key");
    fs::write(&foreign, "x").expect("запись");
    assert!(guard::ensure_within_approved(&foreign, &approved).is_err());

    // Путь с ведущим дефисом не превращается в опцию команды.
    assert!(guard::ensure_existing_key_file(Path::new("-D")).is_err());
}

/// Значения с пробелами и метасимволами не проходят валидацию.
#[test]
fn опасные_значения_не_проходят_валидацию() {
    assert!(sshconfig::validate::validate_host_name("host;id").is_err());
    assert!(sshconfig::validate::validate_host_name("host id").is_err());
    assert!(sshconfig::validate::validate_identity_path("~/.ssh/key -oProxyCommand=id").is_err());
    assert!(sshconfig::validate::validate_user("al;id").is_err());
}

/// Инструкция владельцу содержит отпечаток ключа.
#[test]
fn инструкция_содержит_отпечаток_ключа() {
    let draft = connect::ConnectDraft {
        name: "Домашний".into(),
        target: connect::Target {
            host: "192.0.2.10".into(),
            port: 22,
            user: Some("alex".into()),
        },
        method: connect::LoginMethod::Password,
    };
    let text = connect::access_request(&draft, PUB, Some("SHA256:abc"));
    assert!(text.contains("SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk"));
    assert!(text.contains("SHA256:abc"));
    assert!(!text.contains("указан в приложении"));
}

/// Внешний Include с тильдой разрешается.
#[test]
fn include_с_тильдой_разрешается() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let ssh_dir = dir.path().join(".ssh");
    fs::create_dir_all(ssh_dir.join("config.d")).expect("папка");
    fs::write(ssh_dir.join("config.d").join("other.conf"), "Host other\n").expect("запись");

    let home = dir.path().to_path_buf();
    let _home = common::IsolatedHome::new(&home);

    let main = ssh_dir.join("config");
    fs::write(&main, "Include ~/.ssh/config.d/*\n").expect("запись");

    let parsed = sshconfig::load(
        &main,
        &sshconfig::LoadOptions {
            allowed_roots: vec![ssh_dir.clone()],
            max_include_depth: sshconfig::MAX_INCLUDE_DEPTH,
        },
    )
    .expect("разбор");

    assert!(
        !parsed
            .risks
            .iter()
            .any(|risk| risk.kind == sshconfig::RiskKind::UnknownInclude),
        "шаблон Include с тильдой должен разрешаться: {:?}",
        parsed.risks
    );
    assert!(parsed
        .entries
        .iter()
        .any(|entry| entry.patterns.contains(&"other".to_string())));
}

/// План Include не дублирует уже добавленную директиву.
#[test]
fn повторный_include_не_дублируется() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let managed = dir.path().join("ssh-access.conf");
    let existing = format!("Include {}\n", managed.display());
    let plan = sshconfig::plan_include(&existing, &managed, &[]);
    assert!(plan.already_included);
    assert!(plan.diff.is_empty());
}

/// Приватный файл получает отпечаток своей пары: иначе его нельзя
/// загрузить в агент.
#[test]
fn приватный_файл_получает_отпечаток_пары() {
    let dir = tempfile::tempdir().expect("временный каталог");
    fs::write(
        dir.path().join("id_ed25519"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nA\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .expect("запись");
    fs::write(dir.path().join("id_ed25519.pub"), format!("{PUB}\n")).expect("запись");

    let entries = keys::inventory(&[dir.path().to_path_buf()]);
    let private = entries
        .iter()
        .find(|entry| entry.file_name == "id_ed25519")
        .expect("запись приватного файла");
    assert!(private.is_private_file);
    assert_eq!(
        private.fingerprint.as_deref(),
        Some("SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk"),
        "приватный файл должен знать отпечаток своей пары"
    );
}

/// Приватный материал не проходит нативную проверку буфера.
#[test]
fn приватный_материал_отклоняется_проверкой() {
    assert!(keys::looks_like_private_material(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n"
    ));
    assert!(!keys::looks_like_private_material(PUB));
}

#[test]
fn config_glob_priority_and_secret_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let options = sshconfig::LoadOptions {
        allowed_roots: vec![root.into()],
        max_include_depth: 16,
    };
    let path = root.join("config");
    fs::write(&path, "Include *.conf\nUser later\n").unwrap();
    fs::write(root.join("a.conf"), "User early\n").unwrap();
    fs::write(
        root.join("b.conf"),
        "Host two\n  Port 2222\n  ProxyCommand never-run\n",
    )
    .unwrap();
    let parsed = sshconfig::load(&path, &options).unwrap();
    assert_eq!(parsed.sources.len(), 3);
    assert!(parsed.has_blocking_risks());
    let effective = sshconfig::effective::effective_params(&parsed, "two");
    assert_eq!(effective.values["User"], "early");
    assert_eq!(effective.values["Port"], "2222");
    fs::write(
        root.join("b.conf"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture",
    )
    .unwrap();
    assert!(sshconfig::load(&path, &options).is_err());
    assert!(sshconfig::load(&root.join("b.conf"), &options).is_err());
}

#[test]
fn no_escape_for_new_files_and_includes() {
    use ssh_access_core::guard::ensure_within_approved;
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("approved");
    let other = dir.path().join("other");
    fs::create_dir(&folder).unwrap();
    fs::create_dir(&other).unwrap();
    std::os::unix::fs::symlink(&other, folder.join("link")).unwrap();
    fs::write(other.join("file"), "Host private").unwrap();
    let allowed = vec![folder.clone()];
    for path in ["link/new/key", "link/file", "../other/file"] {
        assert!(ensure_within_approved(&folder.join(path), &allowed).is_err());
    }
    fs::write(folder.join("config"), "Include link/file\n").unwrap();
    let parsed = sshconfig::load(
        &folder.join("config"),
        &sshconfig::LoadOptions {
            allowed_roots: allowed,
            max_include_depth: 16,
        },
    )
    .unwrap();
    assert_eq!(parsed.sources.len(), 1);
    assert!(parsed.has_blocking_risks());
}

#[test]
fn ipv6_with_separate_port_and_identity_with_spaces() {
    use ssh_access_core::connect::parse_target;
    let parsed = parse_target("alex@2001:db8::1", 2222).unwrap();
    assert_eq!(parsed.host, "2001:db8::1");
    assert_eq!(parsed.port, 2222);
    assert!(sshconfig::validate::validate_identity_path("/tmp/мои ключи/id").is_ok());
    assert!(parse_target("[::1]junk", 22).is_err());
    assert!(parse_target("192.0.2.0/24", 22).is_err());
}
