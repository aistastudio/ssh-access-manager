//! T01: новая пара ключей, права, полный отпечаток, повторный запуск, отмена и симлинки.
//!
//! Используются изолированные временные каталоги и системный `ssh-keygen`.
//! Сеть не используется, ключи одноразовые.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use ssh_access_core::keygen::{
    self, FilesystemKind, JournalState, KeyAlgorithm, KeygenRequest, PassphraseMode, PreflightCode,
};
use ssh_access_core::sshkeygen;

fn request(base: &Path, mode: PassphraseMode) -> KeygenRequest {
    KeygenRequest {
        algorithm: KeyAlgorithm::Ed25519,
        comment: "t01@example".into(),
        target_base: base.to_path_buf(),
        passphrase_mode: mode,
        acknowledged_no_passphrase_risk: mode == PassphraseMode::WithoutPassphrase,
    }
}

/// Создаёт пару так же, как это делает адаптер: во временном каталоге,
/// с проверкой и публикацией без перезаписи.
fn create_pair(dir: &Path, name: &str) -> Result<(PathBuf, PathBuf, String), String> {
    let binary = sshkeygen::locate_keygen().map_err(|e| e.message.clone())?;
    let base = dir.join(name);
    let req = request(&base, PassphraseMode::WithoutPassphrase);
    let plan = keygen::plan(&req, FilesystemKind::Local).map_err(|e| e.message.clone())?;
    if plan.preflight.has_blocking() {
        return Err("предварительная проверка не пройдена".into());
    }

    let staging = dir.join(format!(".staging-{name}"));
    fs::create_dir_all(&staging).map_err(|e| e.to_string())?;
    let staged_private = staging.join(name);
    let staged_public = PathBuf::from(format!("{}.pub", staged_private.display()));

    let staged_plan = keygen::KeygenPlan {
        private_path: staged_private.clone(),
        public_path: staged_public.clone(),
        staging_dir: staging.clone(),
        ..plan.clone()
    };
    sshkeygen::generate_without_passphrase(&binary, &staged_plan).map_err(|e| e.message.clone())?;

    let derived = sshkeygen::derive_public_key(&binary, &staged_private).ok();
    let pair = keygen::verify_pair(&staged_private, &staged_public, derived.as_deref())
        .map_err(|e| e.message.clone())?;
    assert!(pair.fingerprint.starts_with("SHA256:"));

    let final_public = PathBuf::from(format!("{}.pub", base.display()));
    keygen::publish_no_replace(&staged_private, &staged_public, &base, &final_public)
        .map_err(|e| e.message.clone())?;
    keygen::cleanup_staging(&staging, &[staged_private, staged_public]);

    // Итоговая пара проверяется по опубликованным файлам.
    let published = keygen::verify_pair(&base, &final_public, derived.as_deref())
        .map_err(|e| e.message.clone())?;
    Ok((
        published.private_path,
        published.public_path,
        published.fingerprint,
    ))
}

#[test]
fn t01_создаёт_пару_с_корректными_правами_и_отпечатком() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let (private_path, public_path, fingerprint) =
        create_pair(dir.path(), "id_ed25519_t01").expect("пара создана");

    assert!(private_path.is_file());
    assert!(public_path.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let private_mode = fs::metadata(&private_path)
            .expect("метаданные")
            .permissions()
            .mode()
            & 0o777;
        let public_mode = fs::metadata(&public_path)
            .expect("метаданные")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(private_mode, 0o600, "приватный файл должен быть 0600");
        assert_eq!(public_mode, 0o644, "открытый файл должен быть 0644");
    }

    // Полный отпечаток совпадает с выводом системного ssh-keygen.
    let binary = sshkeygen::locate_keygen().expect("ssh-keygen");
    let expected = sshkeygen::fingerprint_via_keygen(&binary, &public_path).expect("отпечаток");
    assert_eq!(fingerprint, expected);
    assert!(fingerprint.starts_with("SHA256:"));
    assert!(!fingerprint.ends_with('='), "Base64 без заполнения");
}

#[test]
fn t01_папка_с_пробелами_и_кириллицей_работает() {
    let parent = tempfile::tempdir().expect("временный каталог");
    let dir = parent.path().join("мои ключи с пробелами");
    fs::create_dir_all(&dir).expect("папка");

    let (private_path, _, _) = create_pair(&dir, "id_ed25519_кириллица").expect("пара создана");
    assert!(private_path.is_file());
    assert!(private_path.to_string_lossy().contains("мои ключи"));
}

#[test]
fn t01_повторный_запуск_не_перезаписывает_существующие_файлы() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let (private_path, public_path, _) =
        create_pair(dir.path(), "id_ed25519_repeat").expect("первая пара");

    let private_before = fs::read(&private_path).expect("чтение");
    let public_before = fs::read(&public_path).expect("чтение");

    // Вторая попытка: предварительная проверка должна остановить операцию.
    let base = dir.path().join("id_ed25519_repeat");
    let report = keygen::preflight(&base, FilesystemKind::Local);
    assert!(report.has_blocking());

    assert_eq!(fs::read(&private_path).expect("чтение"), private_before);
    assert_eq!(fs::read(&public_path).expect("чтение"), public_before);
}

#[test]
fn t01_симлинк_в_пути_останавливает_операцию() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let real = dir.path().join("real");
    fs::create_dir(&real).expect("папка");
    let link = dir.path().join("link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real, &link).expect("симлинк");

    let report = keygen::preflight(&link.join("id_ed25519"), FilesystemKind::Local);
    assert!(
        report.has_blocking(),
        "симлинк в пути должен блокировать операцию"
    );
}

#[test]
fn t01_отмена_убирает_только_созданные_временные_файлы() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let staging = dir.path().join(".staging-cancel");
    fs::create_dir_all(&staging).expect("папка");
    let created = staging.join("key");
    fs::write(&created, "private").expect("запись");
    let чужой = staging.join("чужой-файл");
    fs::write(&чужой, "keep").expect("запись");

    keygen::cleanup_staging(&staging, std::slice::from_ref(&created));

    assert!(
        !created.exists(),
        "созданный операцией файл должен быть убран"
    );
    assert!(чужой.exists(), "чужие файлы удалять нельзя");
    assert!(
        staging.exists(),
        "папка остаётся, если в ней были чужие файлы"
    );
}

#[test]
fn t01_журнал_фиксирует_незавершённую_пару() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let entry = keygen::JournalEntry {
        id: "t01".into(),
        private_path: dir.path().join("key"),
        public_path: dir.path().join("key.pub"),
        staging_dir: dir.path().join(".staging"),
        state: JournalState::Staged,
        updated_at_ms: keygen::now_ms(),
    };
    keygen::append_journal(dir.path(), &entry).expect("запись журнала");

    let entries = keygen::read_journal(dir.path()).expect("чтение журнала");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].state, JournalState::Staged);
}

#[test]
fn t01_сценарий_терминала_фиксирует_результат() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let status = dir.path().join("status");
    let log = dir.path().join("log");
    let script_path = dir.path().join("generate.command");

    let request = request(&dir.path().join("key"), PassphraseMode::Prompt);
    let plan = keygen::plan(&request, FilesystemKind::Local).expect("план");

    fs::create_dir(dir.path().join("staging")).unwrap();
    // Управляющая программа /bin/true имитирует успешное завершение ssh-keygen.
    let script = sshkeygen::terminal_script(
        Path::new("/usr/bin/true"),
        plan.algorithm,
        &plan.comment,
        &dir.path().join("staging/key"),
        &status,
        &log,
    );
    fs::write(&script_path, script).expect("запись сценария");
    let output = std::process::Command::new("bash")
        .arg(&script_path)
        .output()
        .expect("запуск сценария");
    assert!(output.status.success());
    assert_eq!(fs::read_to_string(&status).expect("статус").trim(), "ok");

    // Ошибка управляющей программы фиксируется как неуспех.
    let status_fail = dir.path().join("status-fail");
    let script_fail = sshkeygen::terminal_script(
        Path::new("/usr/bin/false"),
        plan.algorithm,
        &plan.comment,
        &dir.path().join("staging/key"),
        &status_fail,
        &log,
    );
    let script_fail_path = dir.path().join("fail.command");
    fs::write(&script_fail_path, script_fail).expect("запись сценария");
    let _ = std::process::Command::new("bash")
        .arg(&script_fail_path)
        .output();
    assert_eq!(
        fs::read_to_string(&status_fail).expect("статус").trim(),
        "failed"
    );
}

#[test]
fn t01_смена_отпечатка_файла_обнаруживается_при_проверке() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let binary = sshkeygen::locate_keygen().expect("ssh-keygen");

    let first = dir.path().join("key_a");
    let second = dir.path().join("key_b");
    for base in [&first, &second] {
        let plan = keygen::plan(
            &request(base, PassphraseMode::WithoutPassphrase),
            FilesystemKind::Local,
        )
        .expect("план");
        sshkeygen::generate_without_passphrase(&binary, &plan).expect("генерация");
    }

    let public_b = PathBuf::from(format!("{}.pub", second.display()));

    // Приватная часть от первого ключа не должна подходить к открытой части второго.
    let derived_a = sshkeygen::derive_public_key(&binary, &first).expect("производная часть");
    let error = keygen::verify_pair(&first, &public_b, Some(&derived_a))
        .expect_err("несоответствие ожидается");
    assert!(error.message.contains("не соответствует"));
}

/// Приватная часть защищённая парольной фразой — определяется по заголовку.
#[test]
fn t01_определение_парольной_фразы_по_заголовку_ключа() {
    use ssh_access_core::keys::is_encrypted_private_key;

    let dir = tempfile::tempdir().expect("временный каталог");
    let plain = dir.path().join("plain");
    let guarded = dir.path().join("guarded");

    let status = std::process::Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-C", "t01", "-f"])
        .arg(&plain)
        .output()
        .expect("генерация ключа без фразы");
    assert!(status.status.success());

    let status = std::process::Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "пароль-фраза", "-C", "t01", "-f"])
        .arg(&guarded)
        .output()
        .expect("генерация ключа с фразой");
    assert!(status.status.success());

    let plain_content = fs::read_to_string(&plain).expect("чтение");
    let guarded_content = fs::read_to_string(&guarded).expect("чтение");

    assert!(
        !is_encrypted_private_key(&plain_content),
        "ключ без фразы не должен считаться защищённым"
    );
    assert!(
        is_encrypted_private_key(&guarded_content),
        "ключ с фразой должен считаться защищённым"
    );
}

/// Существующая папка не должна помечаться как «будет создана».
///
/// Тильда раскрывается до проверки: буквальный путь `~/.ssh` не существует.
#[test]
fn существующая_папка_не_помечается_как_новая() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let home = dir.path().join("home");
    fs::create_dir_all(home.join(".ssh")).expect("папка .ssh");

    let _home = common::IsolatedHome::new(&home);

    let request = KeygenRequest {
        algorithm: KeyAlgorithm::Ed25519,
        comment: "t01@example".into(),
        target_base: PathBuf::from("~/.ssh/id_ed25519_t01"),
        passphrase_mode: PassphraseMode::Prompt,
        acknowledged_no_passphrase_risk: false,
    };
    let plan = keygen::plan(&request, FilesystemKind::Local).expect("план");

    assert!(
        !plan
            .preflight
            .issues
            .iter()
            .any(|issue| issue.code == PreflightCode::ParentWillBeCreated),
        "существующая папка не должна считаться новой: {:?}",
        plan.preflight.issues
    );
    assert!(
        plan.private_path.is_absolute() && plan.private_path.starts_with(&home),
        "путь в плане должен быть раскрыт: {}",
        plan.private_path.display()
    );
}

/// Сценарий терминала: одно окно, статус пишется в файл, окно закрывается само.
#[test]
fn t01_сценарий_не_закрывает_чужое_окно() {
    let dir = tempfile::tempdir().expect("временный каталог");
    let script = sshkeygen::terminal_script(
        Path::new("/usr/bin/ssh-keygen"),
        KeyAlgorithm::Ed25519,
        "t01@example",
        &dir.path().join("key"),
        &dir.path().join("status"),
        &dir.path().join("log"),
    );

    assert!(
        script.contains("printf 'ok' > \"$status\""),
        "статус должен писаться в файл"
    );
    assert!(
        script.contains("printf 'failed' > \"$status\""),
        "ошибка должна фиксироваться"
    );
    assert!(
        !script.contains("osascript"),
        "никаких действий над чужими окнами"
    );
    assert!(
        script.contains("/usr/bin/ssh-keygen"),
        "в сценарии должен быть доверенный путь к программе"
    );
    assert!(
        !script.contains("passphrase"),
        "фраза не должна попадать в сценарий"
    );
}
