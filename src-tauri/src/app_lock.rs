//! Application access gate. No password, verifier or salt is returned to the UI.
use crate::audit::vault;
use ring::{
    pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use ssh_access_core::{CoreError, Result};
use std::{
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime},
};
use tauri::{Emitter, Manager};
use zeroize::Zeroizing;

const ROUNDS: u32 = 600_000;
const MINUTES: &[u16] = &[0, 1, 2, 5, 10, 15, 30, 60];

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u8,
    salt: [u8; 16],
    verifier: [u8; 32],
    minutes: u16,
    blur: bool,
    touch: bool,
}

impl Policy {
    fn new(password: &str) -> Result<Self> {
        if password.trim().chars().count() < 8 || password.len() > 1024 {
            return Err(CoreError::invalid(
                "Введите не менее 8 символов. Максимум — 1024 байта.",
            ));
        }
        let mut policy = Self {
            version: 1,
            salt: [0; 16],
            verifier: [0; 32],
            minutes: 5,
            blur: false,
            touch: false,
        };
        SystemRandom::new()
            .fill(&mut policy.salt)
            .map_err(|_| unavailable())?;
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(ROUNDS).unwrap(),
            &policy.salt,
            password.as_bytes(),
            &mut policy.verifier,
        );
        Ok(policy)
    }
    fn matches(&self, password: &str) -> bool {
        password.len() <= 1024
            && pbkdf2::verify(
                pbkdf2::PBKDF2_HMAC_SHA256,
                NonZeroU32::new(ROUNDS).unwrap(),
                &self.salt,
                password.as_bytes(),
                &self.verifier,
            )
            .is_ok()
    }
}

fn unavailable() -> CoreError {
    CoreError::io(
        "Не удалось прочитать или сохранить защиту приложения. Проверьте доступ к папке данных.",
    )
}
fn locked() -> CoreError {
    CoreError::invalid("Приложение заблокировано.")
}

#[derive(Serialize, Clone, Copy)]
pub struct Status {
    enabled: bool,
    locked: bool,
    manual: bool,
    minutes: u16,
    blur: bool,
    touch: bool,
    mac: bool,
    revision: u64,
}

struct Session {
    previews: crate::access_preview::Previews,
    receipt_checks: crate::audit::receipt_check::ReceiptChecks,
    policy: Option<Policy>,
    blocked: bool,
    manual: bool,
    failed: bool,
    revision: u64,
    activity: Instant,
    wall: SystemTime,
    failures: u8,
    retry: Option<Instant>,
}

impl Session {
    fn active(&mut self) {
        self.activity = Instant::now();
        self.wall = SystemTime::now();
    }
    fn cancel_checks(&self) {
        self.previews.reset();
        self.receipt_checks.reset();
    }

    fn lock(&mut self) {
        if self.policy.is_some() || self.failed {
            self.cancel_checks();
            self.blocked = true;
            self.manual = false;
            self.revision += 1;
        }
    }
    fn expire(&mut self) {
        if self.blocked {
            return;
        }
        let Some(policy) = &self.policy else { return };
        let limit = Duration::from_secs(u64::from(policy.minutes) * 60);
        if !limit.is_zero()
            && (self.activity.elapsed() >= limit
                || self.wall.elapsed().map_or(true, |v| v >= limit))
        {
            self.lock();
        }
    }
    fn status(&self) -> Result<Status> {
        if self.failed {
            return Err(unavailable());
        }
        let p = self.policy.as_ref();
        Ok(Status {
            enabled: p.is_some(),
            locked: self.blocked,
            manual: self.manual,
            minutes: p.map_or(5, |p| p.minutes),
            blur: p.is_some_and(|p| p.blur),
            touch: cfg!(target_os = "macos") && p.is_some_and(|p| p.touch),
            mac: cfg!(target_os = "macos"),
            revision: self.revision,
        })
    }
    fn refresh(&mut self, dir: &Path) -> Result<()> {
        let read = vault::read_app_lock(dir)
            .map_err(|_| unavailable())
            .and_then(|bytes| {
                let Some(bytes) = bytes else {
                    // Unexpected deletion during a protected session cannot unlock it.
                    return if self.policy.is_some() {
                        Err(unavailable())
                    } else {
                        Ok(None)
                    };
                };
                let policy: Policy = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
                if policy.version != 1 || !MINUTES.contains(&policy.minutes) {
                    return Err(unavailable());
                }
                Ok(Some(policy))
            });
        match read {
            Err(e) => {
                self.failed = true;
                self.lock();
                return Err(e);
            }
            Ok(policy) if self.failed || policy != self.policy => {
                self.cancel_checks();
                self.failed = false;
                self.policy = policy;
                self.blocked = self.policy.is_some();
                self.manual = false;
                self.revision += 1;
            }
            Ok(_) => {}
        }
        self.expire();
        Ok(())
    }
    fn allow_attempt(&self) -> Result<()> {
        if self.retry.is_some_and(|deadline| Instant::now() < deadline) {
            return Err(CoreError::invalid(
                "Слишком много попыток. Повторите через 30 секунд.",
            ));
        }
        Ok(())
    }
    fn password_result(&mut self, success: bool) -> Result<()> {
        if success {
            self.failures = 0;
            self.retry = None;
            return Ok(());
        }
        self.failures += 1;
        if self.failures >= 5 {
            self.failures = 0;
            self.retry = Some(Instant::now() + Duration::from_secs(30));
            self.allow_attempt()?;
        }
        Err(CoreError::invalid("Неверный пароль приложения."))
    }
}

#[derive(Clone)]
pub struct AppLock {
    dir: PathBuf,
    session: Arc<Mutex<Session>>,
    auth: Arc<Mutex<()>>,
}

impl AppLock {
    #[cfg(test)]
    pub fn new(dir: PathBuf) -> Self {
        Self::with_previews(dir, Default::default())
    }
    #[cfg(test)]
    pub fn with_previews(dir: PathBuf, previews: crate::access_preview::Previews) -> Self {
        Self::with_checks(dir, previews, Default::default())
    }

    pub(crate) fn with_checks(
        dir: PathBuf,
        previews: crate::access_preview::Previews,
        receipt_checks: crate::audit::receipt_check::ReceiptChecks,
    ) -> Self {
        let mut session = Session {
            previews,
            receipt_checks,
            policy: None,
            failed: false,
            blocked: false,
            manual: false,
            revision: 0,
            activity: Instant::now(),
            wall: SystemTime::now(),
            failures: 0,
            retry: None,
        };
        let _ = session.refresh(&dir);
        Self {
            dir,
            session: Arc::new(Mutex::new(session)),
            auth: Arc::new(Mutex::new(())),
        }
    }
    fn state(&self) -> Result<MutexGuard<'_, Session>> {
        self.session.lock().map_err(|_| unavailable())
    }
    fn current(&self) -> Result<MutexGuard<'_, Session>> {
        let mut s = self.state()?;
        s.refresh(&self.dir)?;
        Ok(s)
    }
    #[cfg(target_os = "macos")]
    pub(crate) fn login_revision(&self) -> Result<u64> {
        let s = self.current()?;
        if s.blocked {
            return Err(locked());
        }
        Ok(s.revision)
    }
    #[cfg(target_os = "macos")]
    pub(crate) fn login_valid(&self, revision: u64) -> bool {
        self.login_revision().is_ok_and(|v| v == revision)
    }
    pub fn permits(&self, command: &str) -> bool {
        if matches!(command, "app_lock_status" | "app_unlock" | "lock_app") {
            return true;
        }
        // The app may be open in another process. Check policy before starting
        // new work. PTY frames use the in-memory gate and status heartbeat.
        if matches!(
            command,
            "session_read" | "session_write" | "session_resize" | "app_activity"
        ) {
            let Ok(mut s) = self.state() else {
                return false;
            };
            s.expire();
            !s.failed && !s.blocked
        } else {
            self.current().is_ok_and(|s| !s.blocked)
        }
    }
    // Read-only previews also work before the user enables password protection.
    // A lock followed by an unlock must still discard the outstanding decision.
    pub(crate) fn check_preview_revision(&self, revision: u64) -> Result<()> {
        self.at_preview_revision(revision, || Ok(()))
    }

    /// Keep the session stable through a short in-memory transition only.
    /// Never perform I/O or re-enter AppLock inside the callback.
    pub(crate) fn at_preview_revision<T>(
        &self,
        revision: u64,
        work: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let session = self.current()?;
        if session.blocked || session.revision != revision {
            return Err(crate::plans::stale());
        }
        work()
    }

    pub(crate) fn while_unlocked(&self, work: impl FnOnce() -> Result<()>) -> Result<()> {
        let s = self.current()?;
        if s.blocked {
            return Err(locked());
        }
        work()
    }
    // Keep the reason with the revision so a concurrent status poll cannot
    // turn a manual lock into an immediate biometric prompt.
    fn manual_lock(&self) -> Result<Status> {
        let mut s = self.state()?;
        s.lock();
        s.manual = s.blocked;
        s.status()
    }
    fn lock(&self, blur_only: bool) -> Result<Status> {
        let mut s = self.state()?;
        if !blur_only || (!s.blocked && s.policy.as_ref().is_some_and(|p| p.blur)) {
            s.lock();
        }
        s.status()
    }
    fn attempt(&self) -> Result<MutexGuard<'_, ()>> {
        self.auth
            .try_lock()
            .map_err(|_| CoreError::invalid("Дождитесь завершения проверки."))
    }
    // Never hold the session mutex while waiting for Touch ID or hashing.
    // Sleep, locking and policy changes invalidate pending authentication.
    fn unlock(&self, password: Option<&str>, biometric: impl FnOnce() -> bool) -> Result<Status> {
        let _attempt = self.attempt()?;
        let (p, revision) = {
            let s = self.current()?;
            if !s.blocked {
                return s.status();
            }
            if password.is_some() {
                s.allow_attempt()?;
            }
            (s.policy.clone().ok_or_else(locked)?, s.revision)
        };
        let ok = match password {
            Some(text) => p.matches(text),
            None => p.touch && biometric(),
        };
        let mut s = self.current()?;
        if s.revision != revision {
            return Err(locked());
        }
        if password.is_none() && !ok {
            return Err(CoreError::invalid(
                "Touch ID не подтвердил вход. Повторите или введите пароль приложения.",
            ));
        }
        s.password_result(ok)?;
        s.blocked = false;
        s.manual = false;
        s.active();
        s.revision += 1;
        s.status()
    }
    fn change(&self, options: Options, current: &str, password: &str) -> Result<Status> {
        let _attempt = self.attempt()?;
        let (old, revision) = {
            let s = self.current()?;
            if s.blocked {
                return Err(locked());
            }
            s.allow_attempt()?;
            (s.policy.clone(), s.revision)
        };
        if let Some(policy) = &old {
            let ok = policy.matches(current);
            let mut s = self.current()?;
            if s.revision != revision {
                return Err(locked());
            }
            s.password_result(ok)?;
        }
        let next = if options.enabled {
            if !MINUTES.contains(&options.minutes) {
                return Err(CoreError::invalid("Выберите интервал автоблокировки."));
            }
            if options.touch && !old.as_ref().is_some_and(|p| p.touch) && !touch_available() {
                return Err(CoreError::invalid(
                    "Touch ID недоступен. Проверьте настройки macOS.",
                ));
            }
            let mut policy = match &old {
                Some(p) if password.is_empty() => p.clone(),
                _ => Policy::new(password)?,
            };
            policy.minutes = options.minutes;
            policy.blur = options.blur;
            policy.touch = options.touch;
            Some(policy)
        } else {
            if old.is_none() {
                return Err(locked());
            }
            None
        };
        let mut s = self.current()?;
        if s.blocked || s.revision != revision {
            return Err(locked());
        }
        let serialize = |p: &Policy| serde_json::to_vec(p).map_err(|_| unavailable());
        let before = old.as_ref().map(serialize).transpose()?;
        let after = next.as_ref().map(serialize).transpose()?;
        vault::save_app_lock(&self.dir, before.as_deref(), after.as_deref())
            .map_err(|_| unavailable())?;
        s.policy = next;
        s.cancel_checks();
        s.revision += 1;
        s.active();
        s.status()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    enabled: bool,
    minutes: u16,
    blur: bool,
    touch: bool,
}

#[tauri::command]
pub fn app_lock_status(gate: tauri::State<'_, AppLock>) -> Result<Status> {
    gate.current()?.status()
}

#[tauri::command]
pub fn app_activity(gate: tauri::State<'_, AppLock>) -> Result<()> {
    let mut s = gate.state()?;
    s.expire();
    if s.blocked {
        return Err(locked());
    }
    s.active();
    Ok(())
}

#[tauri::command]
pub fn lock_app(gate: tauri::State<'_, AppLock>) -> Result<Status> {
    gate.manual_lock()
}

#[tauri::command]
pub async fn app_unlock(
    gate: tauri::State<'_, AppLock>,
    password: Option<String>,
    language: Option<String>,
) -> Result<Status> {
    let gate = gate.inner().clone();
    let secret = password.map(Zeroizing::new);
    crate::blocking(move || {
        gate.unlock(secret.as_ref().map(|text| text.as_str()), || {
            touch_unlock(language.as_deref() == Some("en"))
        })
    })
    .await
}

#[tauri::command]
pub async fn save_app_lock(
    gate: tauri::State<'_, AppLock>,
    options: Options,
    current: String,
    password: String,
) -> Result<Status> {
    let gate = gate.inner().clone();
    let current = Zeroizing::new(current);
    let password = Zeroizing::new(password);
    crate::blocking(move || gate.change(options, &current, &password)).await
}

#[tauri::command]
pub fn touch_available() -> bool {
    #[cfg(target_os = "macos")]
    unsafe {
        ssh_touch_available() == 1
    }
    #[cfg(not(target_os = "macos"))]
    false
}

fn touch_unlock(english: bool) -> bool {
    #[cfg(target_os = "macos")]
    unsafe {
        ssh_touch_unlock(i32::from(english)) == 1
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = english;
        false
    }
}

pub fn lock_window(app: &tauri::AppHandle, blur_only: bool) {
    if let Ok(status) = app.state::<AppLock>().lock(blur_only) {
        if status.locked {
            let _ = app.emit("app-locked", status);
        }
    }
}

#[cfg(target_os = "macos")]
extern "C" {
    fn ssh_touch_available() -> i32;
    fn ssh_touch_unlock(english: i32) -> i32;
    fn ssh_watch_screen(lock: extern "C" fn());
    fn ssh_watch_deactivation(blur: extern "C" fn());
    fn ssh_login_sheet_active() -> i32;
}

pub fn login_sheet_active() -> bool {
    #[cfg(target_os = "macos")]
    unsafe {
        ssh_login_sheet_active() == 1
    }
    #[cfg(not(target_os = "macos"))]
    false
}

#[cfg(target_os = "macos")]
pub fn watch(app: &tauri::AppHandle) {
    static HANDLE: std::sync::OnceLock<tauri::AppHandle> = std::sync::OnceLock::new();
    extern "C" fn deactivated() {
        if let Some(app) = HANDLE.get() {
            lock_window(app, true);
        }
    }
    extern "C" fn screen_locked() {
        if let Some(app) = HANDLE.get() {
            lock_window(app, false);
        }
    }
    if HANDLE.set(app.clone()).is_ok() {
        unsafe {
            ssh_watch_screen(screen_locked);
            ssh_watch_deactivation(deactivated);
        }
        crate::preview_dialog::watch_deactivation(deactivated);
    }
}

#[cfg(test)]
mod managed_fixture;

// The managed-plan checkpoint is currently exercised by the internal test harness.
#[allow(dead_code)]
pub(crate) mod managed_plan;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const PASSWORD: &str = "local sample phrase";
    fn options() -> Options {
        Options {
            enabled: true,
            minutes: 5,
            blur: true,
            touch: false,
        }
    }
    fn fixture() -> (tempfile::TempDir, AppLock) {
        let temp = tempfile::tempdir().unwrap();
        let gate = AppLock::new(temp.path().into());
        (temp, gate)
    }

    #[test]
    fn preview_requires_continuous_access_in_the_same_revision() {
        let (_temp, gate) = fixture();
        gate.check_preview_revision(0).unwrap();
        let enabled = gate.change(options(), "", PASSWORD).unwrap();
        assert!(gate.check_preview_revision(0).is_err());
        gate.check_preview_revision(enabled.revision).unwrap();
        let locked = gate.manual_lock().unwrap();
        assert!(gate.check_preview_revision(locked.revision).is_err());
        let unlocked = gate.unlock(Some(PASSWORD), || false).unwrap();
        assert!(gate.check_preview_revision(enabled.revision).is_err());
        gate.check_preview_revision(unlocked.revision).unwrap();
        gate.state().unwrap().activity = Instant::now() - Duration::from_secs(301);
        assert!(gate.check_preview_revision(unlocked.revision).is_err());
        assert!(gate.current().unwrap().blocked);
    }

    #[test]
    fn manual_lock_survives_poll_and_blur_only_for_this_lock() {
        let (temp, gate) = fixture();
        gate.change(options(), "", PASSWORD).unwrap();
        assert!(gate.while_unlocked(|| Ok(())).is_ok());
        let status = gate.manual_lock().unwrap();
        assert!(status.locked && status.manual);
        assert!(!gate.permits("session_write"));
        assert!(!gate.permits("session_copy_text"));
        assert!(gate
            .while_unlocked(|| panic!("clipboard write while locked"))
            .is_err());
        assert!(gate.current().unwrap().status().unwrap().manual);
        let blur = gate.lock(true).unwrap();
        assert!(blur.manual && blur.revision == status.revision);
        let restart = AppLock::new(temp.path().into());
        let startup = restart.current().unwrap().status().unwrap();
        assert!(startup.locked && !startup.manual);
        assert!(!gate.unlock(Some(PASSWORD), || false).unwrap().manual);
        assert!(!gate.lock(true).unwrap().manual);
        gate.manual_lock().unwrap();
        let sleep = gate.lock(false).unwrap();
        assert!(sleep.locked && !sleep.manual);
    }

    #[test]
    fn protects_commands_on_restart_and_requires_password_to_change_or_disable() {
        let (temp, gate) = fixture();
        assert!(gate.permits("list_profiles"));
        assert!(gate.change(options(), "", "short").is_err());
        let status = gate.change(options(), "", PASSWORD).unwrap();
        assert!(status.enabled && !status.locked);
        let text = fs::read_to_string(temp.path().join("app-lock.json")).unwrap();
        assert!(!text.contains(PASSWORD));
        assert!(!serde_json::to_string(&status).unwrap().contains("verifier"));
        let gate = AppLock::new(temp.path().into());
        for command in [
            "list_profiles",
            "session_read",
            "session_write",
            "save_app_lock",
            "app_activity",
            "audit_access",
            "read_transcript",
            "unknown_command",
        ] {
            assert!(!gate.permits(command), "{command}");
        }
        assert!(gate.permits("app_unlock"));
        assert!(gate.unlock(None, || panic!("disabled biometrics")).is_err());
        assert!(gate.change(options(), PASSWORD, "").is_err());
        assert!(gate.unlock(Some("incorrect"), || false).is_err());
        assert!(gate.unlock(Some(PASSWORD), || false).is_ok());
        let off = || Options {
            enabled: false,
            ..options()
        };
        assert!(gate.change(off(), "wrong", "").is_err());
        gate.change(options(), PASSWORD, "new passphrase").unwrap();
        gate.lock(false).unwrap();
        assert!(gate.unlock(Some(PASSWORD), || false).is_err());
        gate.unlock(Some("new passphrase"), || false).unwrap();
        gate.change(off(), "new passphrase", "").unwrap();
        assert!(
            !AppLock::new(temp.path().into())
                .current()
                .unwrap()
                .status()
                .unwrap()
                .enabled
        );
    }

    #[test]
    fn idle_does_not_count_terminal_traffic_and_late_activity_cannot_unlock() {
        let (_dir, gate) = fixture();
        gate.change(
            Options {
                blur: false,
                ..options()
            },
            "",
            PASSWORD,
        )
        .unwrap();
        assert!(!gate.lock(true).unwrap().locked);
        gate.state().unwrap().activity -= Duration::from_secs(301);
        assert!(!gate.permits("session_read"));
        assert!(!gate.permits("app_activity"));
        gate.unlock(Some(PASSWORD), || false).unwrap();
        gate.change(
            Options {
                minutes: 0,
                ..options()
            },
            PASSWORD,
            "",
        )
        .unwrap();
        gate.state().unwrap().activity -= Duration::from_secs(3600);
        assert!(gate.permits("session_read"));
        assert!(gate.lock(true).unwrap().locked);
        let mut state = gate.state().unwrap();
        for _ in 0..5 {
            assert!(state.password_result(false).is_err());
        }
        assert!(state.allow_attempt().is_err());
    }

    #[test]
    fn relock_during_touch_id_rejects_late_reply() {
        let (dir, gate) = fixture();
        let mut p = Policy::new(PASSWORD).unwrap();
        p.touch = true;
        vault::save_app_lock(dir.path(), None, Some(&serde_json::to_vec(&p).unwrap())).unwrap();
        assert!(gate.current().unwrap().blocked);
        assert!(gate.unlock(None, || false).is_err());
        assert!(gate
            .unlock(None, || {
                gate.lock(false).unwrap();
                true
            })
            .is_err());
        assert!(!gate.permits("list_profiles"));
        assert!(!gate.unlock(None, || true).unwrap().locked);
    }

    #[test]
    fn settings_changed_elsewhere_require_fresh_authentication() {
        let (dir, first) = fixture();
        let other = AppLock::new(dir.path().into());
        assert!(other.permits("list_profiles"));
        first.change(options(), "", PASSWORD).unwrap();
        assert!(!other.permits("list_profiles"));
        other.unlock(Some(PASSWORD), || false).unwrap();
        assert!(other.permits("list_profiles"));
        first
            .change(options(), PASSWORD, "changed password")
            .unwrap();
        assert!(!other.permits("save_app_lock"));
        assert!(!other.permits("session_write"));
        assert!(other.unlock(Some(PASSWORD), || false).is_err());
    }

    #[test]
    fn missing_or_broken_record_fails_closed() {
        let (dir, gate) = fixture();
        gate.change(options(), "", PASSWORD).unwrap();
        let path = dir.path().join("app-lock.json");
        fs::remove_file(&path).unwrap();
        assert!(gate.current().is_err());
        assert!(!gate.permits("list_profiles"));
        fs::write(&path, "{}").unwrap();
        let restarted = AppLock::new(dir.path().into());
        assert!(!restarted.permits("save_app_lock"));
        assert!(restarted.unlock(Some(PASSWORD), || true).is_err());
    }
}
