//! План содержит точные версии локальных файлов и итоговые байты.
//! Журнал позволяет вернуть только собственные незавершённые изменения.
use crate::{
    commands::app_paths,
    connect::{confirm_observed_pin, pin_path, reconfirm_pin},
    import::ImportSource,
    plans::{id, stale, Registry},
};
use serde::{Deserialize, Serialize};
use ssh_access_core::{
    connect::{self, ConnectDraft},
    guard,
    profile::{self, read_optional, ProfileSpec},
    profiles::{self, ServerProfile},
    sshconfig::{self, IncludePlan},
    CoreError, ErrorCode, Result,
};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Serialize, Deserialize)]
struct Change {
    path: PathBuf,
    before: Option<String>,
    after: String,
}
impl Change {
    fn check(&self) -> Result<()> {
        if read_optional(&self.path)? != self.before {
            return Err(stale());
        }
        Ok(())
    }
}
pub struct LocalPlan {
    #[cfg(target_os = "macos")]
    remove: bool,
    files: Vec<Change>,
    source: Option<ImportSource>,
    profile: ServerProfile,
    pin: Option<String>,
    identity: Option<crate::keygen::Identity>,
}
pub struct IncludeChange {
    file: Change,
    managed: Option<String>,
    stored: Vec<ServerProfile>,
}
#[derive(Serialize)]
pub struct Preview {
    pub(crate) plan_id: String,
    diff: String,
    alias: String,
    config_source: Option<PathBuf>,
    updating: bool,
}
#[derive(Serialize)]
pub struct IncludeView {
    plan_id: String,
    plan: IncludePlan,
}

fn io(e: std::io::Error) -> CoreError {
    CoreError::io(e.to_string())
}
fn checked_config(path: &Path) -> Result<Option<String>> {
    guard::ensure_within_approved(path, &[app_paths().ssh_dir])?;
    let text = read_optional(path)?;
    if text
        .as_deref()
        .is_some_and(ssh_access_core::keys::looks_like_private_material)
    {
        return Err(CoreError::invalid("файл содержит приватный материал"));
    }
    Ok(text)
}
struct Lock {
    #[cfg_attr(windows, allow(dead_code))] // держим дескриптор до конца операции
    file: fs::File,
}
#[cfg(unix)]
impl Drop for Lock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // Освобождаем явно, даже если другой поток одновременно запускает
        // дочерний процесс и закрытие последней копии дескриптора задержится.
        // SAFETY: файл остаётся открыт до завершения drop.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(unix)]
fn acquire(dir: &Path) -> Result<Lock> {
    use std::os::fd::AsRawFd;
    let file = fs::File::open(dir).map_err(io)?;
    // SAFETY: дескриптор остаётся открыт до выхода из области действия Lock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(stale());
    }
    Ok(Lock { file })
}
#[cfg(windows)]
fn acquire(dir: &Path) -> Result<Lock> {
    acquire_windows(dir, true)
}
#[cfg(windows)]
fn acquire_windows(dir: &Path, create: bool) -> Result<Lock> {
    use std::os::windows::fs::OpenOptionsExt;
    // Без FILE_SHARE_* второй экземпляр не сможет открыть файл до закрытия первого.
    let file = fs::OpenOptions::new()
        .create(create)
        .truncate(false)
        .read(!create)
        .write(create)
        .share_mode(0)
        .open(dir.join("profiles.lock"))
        .map_err(io)?;
    Ok(Lock { file })
}

/// Keep the same exclusion as profile updates, without running lock()'s
/// journal recovery or creating files while viewing receipt history.
pub(crate) fn read_profile_snapshot(dir: &Path, shown: &ServerProfile) -> Result<ServerProfile> {
    #[cfg(unix)]
    let _lock = acquire(dir)?;
    #[cfg(windows)]
    let _lock = acquire_windows(dir, false)?;
    match fs::symlink_metadata(dir.join("profile-change.json")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err(stale()),
    }
    let stored = profiles::load(dir)?;
    let mut matching = stored
        .into_iter()
        .filter(|p| p.alias == shown.alias || p.id == shown.id);
    let current = matching.next().ok_or_else(stale)?;
    if current != *shown || matching.next().is_some() {
        return Err(stale());
    }
    Ok(current)
}

fn lock() -> Result<Lock> {
    let p = app_paths();
    guard::ensure_private_dir(&p.data_dir)?;
    let lock = acquire(&p.data_dir)?;
    let journal = p.data_dir.join("profile-change.json");
    if let Some(s) = read_optional(&journal)? {
        let files: Vec<Change> = serde_json::from_str(&s).map_err(|_| stale())?;
        if files.len() != 2
            || files[0].path != p.managed_config
            || files[1].path != profiles::profiles_path(&p.data_dir)
        {
            return Err(stale());
        }
        checked_config(&p.managed_config)?;
        if !files
            .iter()
            .all(|f| read_optional(&f.path).is_ok_and(|v| v.as_ref() == Some(&f.after)))
        {
            restore(&files)?;
        }
        fs::remove_file(journal).map_err(io)?;
    }
    Ok(lock)
}
fn restore(files: &[Change]) -> Result<()> {
    for file in files.iter().rev() {
        let now = read_optional(&file.path)?;
        if now == file.before {
            continue;
        }
        if now.as_ref() != Some(&file.after) {
            return Err(CoreError::new(
                ErrorCode::ResultUnknown,
                "конфликт восстановления, сохранён журнал profile-change.json",
            ));
        }
        match &file.before {
            Some(s) => profile::atomic_write(&file.path, s)?,
            None => fs::remove_file(&file.path).map_err(io)?,
        }
    }
    Ok(())
}
#[tauri::command]
pub fn list_profiles() -> Result<Vec<ServerProfile>> {
    if !app_paths().data_dir.try_exists().map_err(io)? {
        return Ok(vec![]);
    }
    let _lock = lock()?;
    profiles::load(&app_paths().data_dir)
}

pub fn record_login(profile: &mut ServerProfile) -> Result<()> {
    let _lock = lock()?;
    let dir = app_paths().data_dir;
    let mut stored = profiles::load(&dir)?;
    let item = stored
        .iter_mut()
        .find(|p| **p == *profile)
        .ok_or_else(stale)?;
    profile.last_checked_ms = Some(ssh_access_core::keygen::now_ms());
    *item = profile.clone();
    profiles::save(&dir, &stored)
}

#[cfg(test)]
pub fn prepare(
    draft: Option<ConnectDraft>,
    alias: Option<String>,
    pin: Option<(String, String)>,
    registry: &Registry<LocalPlan>,
) -> Result<Preview> {
    build_plan(draft, alias, pin, registry, None, None, None)
}
pub fn switch_key(
    p: &ServerProfile,
    path: &Path,
    line_expected: &str,
    registry: &Registry<LocalPlan>,
) -> Result<Preview> {
    let fp = p.host_key_fingerprint.clone().ok_or_else(stale)?;
    let line = read_optional(&pin_path(p))?.ok_or_else(stale)?;
    build_plan(
        None,
        Some(p.alias.clone()),
        Some((fp, line)),
        registry,
        Some((p, path, line_expected)),
        None,
        None,
    )
}
fn managed_spec(item: &ServerProfile) -> Result<ProfileSpec> {
    let mut extra = std::collections::BTreeMap::new();
    if item.host_key_verified {
        let path = crate::connect::ssh_pin_file(item)?;
        extra.insert("UserKnownHostsFile".into(), format!("\"{path}\""));
        extra.insert(
            "GlobalKnownHostsFile".into(),
            crate::connect::EMPTY_SSH_FILE.into(),
        );
        extra.insert("UpdateHostKeys".into(), "no".into());
    }
    for (k, v) in [
        ("StrictHostKeyChecking", "yes"),
        ("ForwardAgent", "no"),
        ("IdentitiesOnly", "yes"),
    ] {
        extra.insert(k.into(), v.into());
    }
    if item.identity_path.is_none() {
        extra.insert("PubkeyAuthentication".into(), "no".into());
    } else {
        extra.insert("PasswordAuthentication".into(), "no".into());
    }
    Ok(ProfileSpec {
        alias: item.alias.clone(),
        host_name: item.host.clone(),
        user: item.user.clone(),
        port: item.port,
        identity_file: item.identity_path.clone().unwrap_or_else(|| "none".into()),
        extra,
    })
}

fn resolve_import_source(
    draft: &ConnectDraft,
    alias: &str,
    source: Option<ImportSource>,
) -> Result<Option<ImportSource>> {
    if let Some(origin) = &source {
        origin.check(&draft.target)?;
        Ok(source)
    } else {
        crate::import::existing_host(&draft.name, alias, &draft.target)
    }
}

fn check_imported_pin(
    previous: &ServerProfile,
    target: &connect::Target,
    fingerprint: Option<&str>,
) -> Result<()> {
    if previous.config_source.is_none() {
        return Err(CoreError::invalid(
            "У этого Host уже есть управляемый профиль. Откройте его в разделе «Серверы».",
        ));
    }
    if previous.host.eq_ignore_ascii_case(&target.host)
        && previous.port == target.port
        && previous.host_key_verified
        && previous.host_key_fingerprint.as_deref() != fingerprint
    {
        return Err(CoreError::new(
            ErrorCode::HostKeyChanged,
            "Отпечаток отличается от ранее сохранённого для этого профиля.",
        ));
    }
    Ok(())
}

fn build_plan(
    draft: Option<ConnectDraft>,
    alias: Option<String>,
    pin: Option<(String, String)>,
    registry: &Registry<LocalPlan>,
    verified: Option<(&ServerProfile, &Path, &str)>,
    login: Option<crate::keygen::Identity>,
    source: Option<ImportSource>,
) -> Result<Preview> {
    let _lock = lock()?;
    let p = app_paths();
    let db = profiles::profiles_path(&p.data_dir);
    let before = read_optional(&db)?;
    let mut stored = profiles::load(&p.data_dir)?;
    let mut updating = false;
    let mut source = source;
    let mut item = if let Some(draft) = draft {
        let plan = connect::connection_plan(&draft)?;
        source = resolve_import_source(&draft, &plan.alias, source)?;
        if let Some(origin) = &source {
            let mut item = ServerProfile::from_draft(&draft, id(), origin.alias.clone());
            item.config_source = Some(origin.file.clone());
            if let Some(i) = stored
                .iter()
                .position(|v| v.alias.eq_ignore_ascii_case(&origin.alias))
            {
                let previous = stored.remove(i);
                check_imported_pin(&previous, &draft.target, pin.as_ref().map(|v| v.0.as_str()))?;
                item.id = previous.id;
                item.created_at_ms = previous.created_at_ms;
                updating = true;
            }
            item
        } else {
            let alias = profiles::unique_alias(&stored, &plan.alias);
            ServerProfile::from_draft(&draft, id(), alias)
        }
    } else {
        let i = stored
            .iter()
            .position(|v| Some(&v.alias) == alias.as_ref())
            .ok_or_else(stale)?;
        stored.remove(i)
    };
    if let Some((original, path, _)) = verified {
        if *original != item {
            return Err(stale());
        }
        item.identity_path = Some(path.display().to_string());
        item.method = "key".into();
    }
    let checked_login = verified.is_some() || login.is_some();
    if checked_login {
        item.last_checked_ms = Some(ssh_access_core::keygen::now_ms());
    }
    let remove = alias.is_some() && pin.is_none();
    if let Some((fp, _)) = &pin {
        if !checked_login && item.host_key_fingerprint.as_ref() != Some(fp) {
            item.last_checked_ms = None;
        }
        item.host_key_fingerprint = Some(fp.clone());
        item.host_key_verified = true;
    }
    if !remove {
        stored.push(item.clone());
    }
    let mut files = Vec::new();
    let mut diff = if let Some(file) = &item.config_source {
        let action = if remove {
            "Удалить из списка серверов"
        } else if updating || source.is_none() {
            "Обновить в списке серверов"
        } else {
            "Добавить в список серверов"
        };
        let mut summary = format!(
            "{action} · {}\nHost {} · {}",
            item.name,
            item.alias,
            file.display()
        );
        if !remove {
            if let Some(key) = &item.identity_path {
                summary.push_str(&format!("\nКлюч для входа · {key}"));
            } else {
                summary.push_str("\nВход по паролю");
            }
        }
        summary
    } else {
        let existing = checked_config(&p.managed_config)?;
        let plan = if remove {
            profile::plan_remove_alias(existing.as_deref(), &item.alias)?
        } else {
            profile::plan_managed_file_upsert(existing.as_deref(), &[managed_spec(&item)?])?
        };
        files.push(Change {
            path: p.managed_config.clone(),
            before: existing,
            after: plan.after,
        });
        format!(
            "{} · {}\n{}",
            p.managed_config.display(),
            item.alias,
            plan.diff
        )
    };
    files.push(Change {
        path: db,
        before,
        after: serde_json::to_string_pretty(&stored).map_err(|_| stale())?,
    });
    if let Some((fp, _)) = &pin {
        diff.push_str(&format!("\nКлюч сервера · {fp}"));
        if item.config_source.is_none() {
            diff.push_str(&format!("\n{}", pin_path(&item).display()));
        }
    }
    let alias = item.alias.clone();
    let identity = if remove {
        None
    } else {
        item.identity_path
            .as_deref()
            .map(|path| crate::keygen::inspect_identity(Path::new(path)))
            .transpose()?
    };
    if login.is_some() && identity != login {
        return Err(stale());
    }
    if let Some((_, _, expected)) = verified {
        if identity.as_ref().and_then(|v| v.public_line.as_deref()) != Some(expected) {
            return Err(stale());
        }
    }
    let config_source = item.config_source.clone();
    let plan_id = registry.register(LocalPlan {
        #[cfg(target_os = "macos")]
        remove,
        source,
        files,
        identity,
        profile: item,
        pin: pin.map(|v| v.1),
    })?;
    Ok(Preview {
        plan_id,
        diff,
        alias,
        config_source,
        updating,
    })
}

#[tauri::command]
pub async fn plan_profile_change(
    draft: Option<ConnectDraft>,
    alias: Option<String>,
    fingerprint: Option<String>,
    verify_identity: Option<String>,
    source: Option<ImportSource>,
    host_key_type: Option<String>,
    registry: tauri::State<'_, Registry<LocalPlan>>,
) -> Result<Preview> {
    let registry = registry.inner().clone();
    crate::blocking(move || {
        if draft.is_some() == alias.is_some() {
            return Err(stale());
        }
        if let Some(origin) = &source {
            origin.check(&draft.as_ref().ok_or_else(stale)?.target)?;
        }
        let pin = if let Some(fp) = fingerprint {
            let (host, port) = match &draft {
                Some(d) => (d.target.host.clone(), d.target.port),
                None => {
                    let p = crate::connect::profile_by_alias(alias.as_ref().unwrap())?;
                    (p.host, p.port)
                }
            };
            let line = confirm_observed_pin(&host, port, &fp, host_key_type.as_deref())?;
            Some((fp, line))
        } else if draft.is_some() {
            return Err(CoreError::invalid("подтвердите отпечаток сервера"));
        } else {
            None
        };
        if let Some(expected) = verify_identity {
            return checked_draft(
                draft.ok_or_else(stale)?,
                pin.ok_or_else(stale)?,
                &expected,
                source,
                &registry,
            );
        }
        build_plan(draft, alias, pin, &registry, None, None, source)
    })
    .await
}

pub(crate) fn checked_draft(
    draft: ConnectDraft,
    pin: (String, String),
    expected: &str,
    source: Option<ImportSource>,
    registry: &Registry<LocalPlan>,
) -> Result<Preview> {
    // Check the saved pin before using the user's key. build_plan checks the
    // current profile again after login, with the lock released during SSH.
    let source = {
        let _lock = lock()?;
        let plan = connect::connection_plan(&draft)?;
        let source = resolve_import_source(&draft, &plan.alias, source)?;
        if let Some(origin) = &source {
            let stored = profiles::load(&app_paths().data_dir)?;
            if let Some(previous) = stored
                .iter()
                .find(|v| v.alias.eq_ignore_ascii_case(&origin.alias))
            {
                check_imported_pin(previous, &draft.target, Some(&pin.0))?;
            }
        }
        source
    };
    let identity = crate::install::verify_draft_key(&draft, &pin.1, expected)?;
    build_plan(
        Some(draft),
        None,
        Some(pin),
        registry,
        None,
        Some(identity),
        source,
    )
}

pub fn commit(plan: LocalPlan) -> Result<ServerProfile> {
    let _lock = lock()?;
    let p = app_paths();
    let journal = p.data_dir.join("profile-change.json");
    if plan.profile.config_source.is_none() {
        checked_config(&p.managed_config)?;
    }
    if let Some(source) = &plan.source {
        source.check(&connect::Target {
            host: plan.profile.host.clone(),
            port: plan.profile.port,
            user: Some(plan.profile.user.clone()),
        })?;
    }
    for f in &plan.files {
        f.check()?;
    }
    #[cfg(target_os = "macos")]
    if plan.remove {
        crate::askpass::forget(&plan.profile.id)?;
    }
    if let Some(line) = plan.pin {
        let fp = plan
            .profile
            .host_key_fingerprint
            .as_deref()
            .ok_or_else(stale)?;
        if reconfirm_pin(&plan.profile.host, plan.profile.port, fp, &line)? != line {
            return Err(stale());
        }
        if let Some(expected) = plan.identity {
            let path = plan.profile.identity_path.as_deref().ok_or_else(stale)?;
            if crate::keygen::inspect_identity(Path::new(path))? != expected {
                return Err(stale());
            }
        }
        let path = pin_path(&plan.profile);
        if let Some(previous) = read_optional(&path)? {
            if previous != line {
                return Err(stale());
            }
        } else {
            guard::write_private_file(&path, &line)?
        }
    }
    // При импорте меняется только profiles.json. Атомарной записи
    // достаточно, журнал для двух файлов и каталог ~/.ssh не нужны.
    if plan.profile.config_source.is_some() {
        let [db] = plan.files.as_slice() else {
            return Err(stale());
        };
        if db.path != profiles::profiles_path(&p.data_dir) {
            return Err(stale());
        }
        profile::write_managed_file_guarded(
            &db.path,
            &db.after,
            Some(&p.data_dir.join("backups")),
            db.before.as_deref().map(profile::content_hash).as_deref(),
            db.before.as_deref(),
        )?;
        return Ok(plan.profile);
    }
    profile::atomic_write(
        &journal,
        &serde_json::to_string(&plan.files).map_err(|_| stale())?,
    )?;
    for file in &plan.files {
        if let Err(e) = file.check().and_then(|_| {
            profile::write_managed_file_guarded(
                &file.path,
                &file.after,
                Some(&p.backups_dir),
                file.before.as_deref().map(profile::content_hash).as_deref(),
                file.before.as_deref(),
            )
        }) {
            restore(&plan.files)?;
            fs::remove_file(&journal).map_err(io)?;
            return Err(e);
        }
    }
    fs::remove_file(&journal).map_err(io)?;
    Ok(plan.profile)
}
#[tauri::command]
pub async fn apply_profile_change(
    plan_id: String,
    registry: tauri::State<'_, Registry<LocalPlan>>,
) -> Result<ServerProfile> {
    let plan = registry.take(&plan_id)?;
    crate::blocking(move || commit(plan)).await
}

#[tauri::command]
pub fn include_in_main_config_plan(
    registry: tauri::State<'_, Registry<IncludeChange>>,
) -> Result<IncludeView> {
    build_include(&registry)
}
fn build_include(registry: &Registry<IncludeChange>) -> Result<IncludeView> {
    let p = app_paths();
    let stored = list_profiles()?;
    if !stored.is_empty() && stored.iter().all(|profile| profile.config_source.is_some()) {
        return Err(CoreError::invalid(
            "Для импортированных серверов добавлять Include не требуется.",
        ));
    }
    let before = checked_config(&p.ssh_config)?;
    let managed = checked_config(&p.managed_config)?;
    let text = before.as_deref().unwrap_or("");
    let mut plan = sshconfig::plan_include(
        text,
        &p.managed_config,
        &stored
            .iter()
            .filter(|p| p.config_source.is_none())
            .map(|p| p.alias.clone())
            .collect::<Vec<_>>(),
    );
    let mut after = text.to_owned();
    if !plan.already_included && !plan.standalone_recommended {
        let offset = text
            .split_inclusive('\n')
            .take(plan.insert_after_line)
            .map(str::len)
            .sum::<usize>();
        let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
        let sep = if offset > 0 && !text[..offset].ends_with('\n') {
            newline
        } else {
            ""
        };
        after.insert_str(offset, &format!("{sep}{}{newline}", plan.line));
        plan.diff = profile::diff_text(text, &after);
    }
    let plan_id = registry.register(IncludeChange {
        file: Change {
            path: p.ssh_config,
            before,
            after,
        },
        stored,
        managed,
    })?;
    Ok(IncludeView { plan_id, plan })
}
#[tauri::command]
pub fn include_in_main_config_apply(
    plan_id: String,
    registry: tauri::State<'_, Registry<IncludeChange>>,
) -> Result<IncludeView> {
    apply_include(plan_id, &registry)
}
fn apply_include(plan_id: String, registry: &Registry<IncludeChange>) -> Result<IncludeView> {
    let record = registry.take(&plan_id)?;
    {
        let _lock = lock()?;
        let p = app_paths();
        if profiles::load(&p.data_dir)? != record.stored
            || checked_config(&p.managed_config)? != record.managed
        {
            return Err(stale());
        }
        let f = record.file;
        checked_config(&f.path)?;
        f.check()?;
        if f.before.as_ref() == Some(&f.after) {
            return Err(stale());
        }
        profile::write_managed_file_guarded(
            &f.path,
            &f.after,
            Some(&p.backups_dir),
            f.before.as_deref().map(profile::content_hash).as_deref(),
            f.before.as_deref(),
        )?;
    }
    build_include(registry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_access_core::connect::{LoginMethod, Target};
    #[test]
    fn exclusive_profile_lock_can_be_reacquired_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let held = acquire(dir.path()).unwrap();
        assert!(acquire(dir.path()).is_err());
        drop(held);
        assert!(acquire(dir.path()).is_ok());
    }

    #[test]
    fn importing_a_host_only_changes_local_data_and_reuses_the_profile() {
        let _guard = crate::test_support::ENV_LOCK.blocking_lock();
        let dir = tempfile::tempdir().unwrap();
        let _env =
            crate::test_support::IsolatedEnv::new(_guard, dir.path(), dir.path().join("data"));
        let p = app_paths();
        fs::create_dir(&p.ssh_dir).unwrap();
        let main = "Include work.conf\nHost *\n  Port 2222\n";
        let included = "# my host\r\nHost Prod.Web\r\n  HostName host.example\r\n  User alex\r\n";
        let path = p.ssh_dir.join("work.conf");
        fs::write(&p.ssh_config, main).unwrap();
        fs::write(&path, included).unwrap();
        let registry = Registry::default();
        let draft = ConnectDraft {
            name: "Сервер".into(),
            method: LoginMethod::Password,
            target: Target {
                host: "host.example".into(),
                user: Some("alex".into()),
                port: 2222,
            },
        };
        let source = crate::import::read_host("Prod.Web").unwrap().source;
        let preview = |d| {
            build_plan(
                Some(d),
                None,
                None,
                &registry,
                None,
                None,
                Some(source.clone()),
            )
        };
        let manual = ConnectDraft {
            name: "prod.web".into(),
            ..draft.clone()
        };
        let manual_plan = prepare(Some(manual.clone()), None, None, &registry).unwrap();
        assert_eq!(manual_plan.alias, "Prod.Web");
        assert!(manual_plan.config_source.is_some());
        let mut conflict = manual;
        conflict.target.port = 2223;
        assert!(prepare(Some(conflict), None, None, &registry).is_err());
        let first = preview(draft.clone()).unwrap();
        assert_eq!(first.alias, "Prod.Web");
        assert!(first.config_source.as_ref().unwrap().ends_with("work.conf"));
        assert!(!first.updating && !first.diff.contains("ssh-access.conf"));
        let first = commit(registry.take(&first.plan_id).unwrap()).unwrap();
        assert!(!p.managed_config.parent().unwrap().exists());
        assert!(!p.backups_dir.exists());
        let again = preview(ConnectDraft {
            name: "Новое название".into(),
            ..draft.clone()
        })
        .unwrap();
        assert!(again.updating);
        let again = commit(registry.take(&again.plan_id).unwrap()).unwrap();
        assert!(build_include(&Registry::default()).is_err());
        assert_eq!(again.id, first.id);
        assert_eq!(again.created_at_ms, first.created_at_ms);
        assert_eq!(again.name, "Новое название");
        assert_eq!(list_profiles().unwrap(), vec![again.clone()]);
        assert_eq!(fs::read_to_string(&p.ssh_config).unwrap(), main);
        assert_eq!(fs::read_to_string(&path).unwrap(), included);
        assert!(!p.managed_config.parent().unwrap().exists());
        assert!(!p.backups_dir.exists());
        let stale_plan = preview(draft.clone()).unwrap();
        fs::write(&path, included.replace("alex", "other")).unwrap();
        assert!(preview(draft).is_err());
        assert_eq!(
            commit(registry.take(&stale_plan.plan_id).unwrap())
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );
        assert_eq!(list_profiles().unwrap(), vec![again.clone()]);
        // Удаление карточки работает даже после изменения исходного Host.
        let remove = prepare(None, Some(again.alias), None, &registry).unwrap();
        assert!(!remove.diff.contains("ssh-access.conf"));
        commit(registry.take(&remove.plan_id).unwrap()).unwrap();
        assert!(list_profiles().unwrap().is_empty());
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            included.replace("alex", "other")
        );
        assert_eq!(fs::read_to_string(&p.ssh_config).unwrap(), main);
        assert!(!p.managed_config.parent().unwrap().exists());
        assert!(!p.backups_dir.exists());
    }

    #[test]
    fn imported_pin_mismatch_blocks_draft_login_before_any_attempt() {
        let guard = crate::test_support::ENV_LOCK.blocking_lock();
        let dir = tempfile::tempdir().unwrap();
        let _env =
            crate::test_support::IsolatedEnv::new(guard, dir.path(), dir.path().join("data"));
        let paths = app_paths();
        fs::create_dir(&paths.ssh_dir).unwrap();
        fs::write(
            &paths.ssh_config,
            "Host Prod.Web\n  HostName host.example\n  User alex\n  Port 2222\n",
        )
        .unwrap();
        let draft = ConnectDraft {
            name: "Imported server".into(),
            method: LoginMethod::ExistingKey {
                identity_path: paths.ssh_dir.join("fixture").to_str().unwrap().into(),
            },
            target: Target {
                host: "host.example".into(),
                user: Some("alex".into()),
                port: 2222,
            },
        };
        let source = crate::import::read_host("Prod.Web").unwrap().source;
        let mut previous = ServerProfile::from_draft(&draft, "previous".into(), "PROD.WEB".into());
        previous.host = "HOST.EXAMPLE".into();
        previous.config_source = Some(source.file.clone());
        previous.host_key_verified = true;
        previous.host_key_fingerprint = Some("SHA256:previous".into());
        profiles::save(&paths.data_dir, std::slice::from_ref(&previous)).unwrap();

        let registry = Registry::default();
        let pin = (
            "SHA256:changed".into(),
            "[host.example]:2222 ssh-ed25519 YWJj\n".into(),
        );
        for (draft, source) in [
            (draft.clone(), Some(source)),
            (
                ConnectDraft {
                    name: "prod.web".into(),
                    ..draft
                },
                None,
            ),
        ] {
            let rejected = checked_draft(
                draft.clone(),
                pin.clone(),
                "unused",
                source.clone(),
                &registry,
            );
            assert_eq!(rejected.err().unwrap().code, ErrorCode::HostKeyChanged);
            let rejected = build_plan(
                Some(draft),
                None,
                Some(pin.clone()),
                &registry,
                None,
                None,
                source,
            );
            assert_eq!(rejected.err().unwrap().code, ErrorCode::HostKeyChanged);
        }
        assert!(!paths.data_dir.join("connection-log").exists());
        assert_eq!(list_profiles().unwrap(), [previous]);
    }

    #[test]
    fn repinning_a_card_clears_previous_login_only_when_the_pin_changes() {
        let guard = crate::test_support::ENV_LOCK.blocking_lock();
        let dir = tempfile::tempdir().unwrap();
        let _env =
            crate::test_support::IsolatedEnv::new(guard, dir.path(), dir.path().join("data"));
        let paths = app_paths();
        let draft = ConnectDraft {
            name: "Server".into(),
            method: LoginMethod::Password,
            target: Target {
                host: "host.example".into(),
                user: Some("alex".into()),
                port: 22,
            },
        };
        let mut previous = ServerProfile::from_draft(&draft, "previous".into(), "web".into());
        previous.config_source = Some(paths.ssh_config);
        previous.host_key_verified = true;
        previous.host_key_fingerprint = Some("SHA256:previous".into());
        previous.last_checked_ms = Some(42);
        profiles::save(&paths.data_dir, &[previous]).unwrap();
        let registry = Registry::default();
        for (fingerprint, expected_check) in
            [("SHA256:previous", Some(42)), ("SHA256:changed", None)]
        {
            let preview = prepare(
                None,
                Some("web".into()),
                Some((fingerprint.into(), "host.example ssh-ed25519 YWJj\n".into())),
                &registry,
            )
            .unwrap();
            let plan = registry.take(&preview.plan_id).unwrap();
            assert_eq!(
                plan.profile.host_key_fingerprint.as_deref(),
                Some(fingerprint)
            );
            assert_eq!(plan.profile.last_checked_ms, expected_check);
            let stored: Vec<ServerProfile> = serde_json::from_str(&plan.files[0].after).unwrap();
            assert_eq!(stored, [plan.profile]);
        }
    }

    #[test]
    fn failed_json_stale_plan_and_recovery() {
        let _guard = crate::test_support::ENV_LOCK.blocking_lock();
        let dir = tempfile::tempdir().unwrap();
        let _env =
            crate::test_support::IsolatedEnv::new(_guard, dir.path(), dir.path().join("data"));
        let p = app_paths();
        fs::create_dir_all(p.managed_config.parent().unwrap()).unwrap();
        let registry = Registry::default();
        let draft = ConnectDraft {
            name: "one".into(),
            method: LoginMethod::Password,
            target: Target {
                host: "host.example".into(),
                user: Some("alex".into()),
                port: 22,
            },
        };
        let preview = prepare(Some(draft.clone()), None, None, &registry).unwrap();
        fs::write(&p.managed_config, "# independent").unwrap();
        assert_eq!(
            commit(registry.take(&preview.plan_id).unwrap())
                .unwrap_err()
                .code,
            ErrorCode::PlanStale
        );
        assert!(list_profiles().unwrap().is_empty());
        let preview = prepare(Some(draft.clone()), None, None, &registry).unwrap();
        let change = registry.take(&preview.plan_id).unwrap();
        fs::write(
            p.data_dir.join("profile-change.json"),
            serde_json::to_string(&change.files).unwrap(),
        )
        .unwrap();
        fs::write(&p.managed_config, &change.files[0].after).unwrap();
        assert!(list_profiles().unwrap().is_empty());
        assert_eq!(
            fs::read_to_string(&p.managed_config).unwrap(),
            "# independent"
        );
        let db = profiles::profiles_path(&p.data_dir);
        let includes = Registry::default();
        let view = build_include(&includes).unwrap();
        assert!(!p.ssh_config.exists());
        assert!(
            apply_include(view.plan_id, &includes)
                .unwrap()
                .plan
                .already_included
        );
        assert_eq!(
            fs::read_to_string(&p.ssh_config).unwrap(),
            format!("{}\n", view.plan.line)
        );
        fs::write(&db, "broken").unwrap();
        assert!(prepare(Some(draft), None, None, &registry).is_err());
        assert_eq!(fs::read_to_string(db).unwrap(), "broken");
    }
}
