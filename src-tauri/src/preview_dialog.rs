//! Native consent for distinct read-only and first-key creation operations.

use ssh_access_core::{CoreError, ErrorCode, Result};

#[cfg(any(target_os = "macos", windows))]
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    time::Duration,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BackupSignIn {
    pub alias: String,
    pub user: String,
    pub fingerprint: String,
    pub use_agent: bool,
    pub checked_at_ms: u64,
}

// Apply the same rules before listing a backup and before showing it.
// Allow combining marks after a base character, but reject invisible
// formatting and default-ignorable characters even inside a name.
pub(crate) fn displayable_backup(alias: &str, user: &str) -> bool {
    use icu_properties::{
        props::{DefaultIgnorableCodePoint, GeneralCategory, GeneralCategoryGroup},
        CodePointMapData, CodePointSetData,
    };
    use ssh_access_core::sshconfig::validate;
    let category = CodePointMapData::<GeneralCategory>::new();
    let ignored = CodePointSetData::new::<DefaultIgnorableCodePoint>();
    validate::validate_alias(alias).is_ok()
        && validate::validate_user(user).is_ok()
        && [alias, user].into_iter().all(|value| {
            value.chars().enumerate().all(|(i, ch)| {
                let group = category.get(ch);
                !ignored.contains(ch)
                    && !GeneralCategoryGroup::Other.contains(group)
                    && (i > 0 || !GeneralCategoryGroup::Mark.contains(group))
            })
        })
}

pub(crate) struct Prompt {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub host_fingerprint: String,
    pub key_fingerprint: String,
    pub digest: String,
    pub expires_at_ms: u64,
    pub backup: Option<BackupSignIn>,
    pub english: bool,
}

pub(crate) struct InstallPrompt {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub host_fingerprint: String,
    pub key_fingerprint: String,
    pub digest: String,
    pub expires_at_ms: u64,
    pub english: bool,
    pub create_directory: bool,
}

pub(crate) fn confirm_install(
    window: &tauri::WebviewWindow,
    install: &InstallPrompt,
    valid: impl Fn() -> bool + Send + Sync + 'static,
) -> Result<bool> {
    let prompt = Prompt {
        host: install.host.clone(),
        port: install.port,
        user: install.user.clone(),
        host_fingerprint: install.host_fingerprint.clone(),
        key_fingerprint: install.key_fingerprint.clone(),
        digest: install.digest.clone(),
        expires_at_ms: install.expires_at_ms,
        english: install.english,
        backup: None,
    };
    present(
        window,
        &prompt,
        Action::Create {
            directory: install.create_directory,
        },
        valid,
    )
}

enum Action {
    Recheck,
    Create { directory: bool },
}

pub(crate) fn confirm(
    window: &tauri::WebviewWindow,
    prompt: &Prompt,
    valid: impl Fn() -> bool + Send + Sync + 'static,
) -> Result<bool> {
    present(window, prompt, Action::Recheck, valid)
}

fn present(
    window: &tauri::WebviewWindow,
    prompt: &Prompt,
    action: Action,
    valid: impl Fn() -> bool + Send + Sync + 'static,
) -> Result<bool> {
    if window.label() != "main" {
        return Err(unavailable());
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        let current = || ssh_access_core::keygen::now_ms() < prompt.expires_at_ms && valid();
        if !current() {
            return Ok(false);
        }
        let text = DialogText::for_action(prompt, action, native::utc_parts)?;
        let (sender, receiver) = mpsc::channel();
        let live = Arc::new(AtomicBool::new(true));
        let dialog_live = live.clone();
        let owner = window.clone();
        window
            .run_on_main_thread(move || native::open(&owner, text, dialog_live, sender))
            .map_err(|_| unavailable())?;
        wait_for_answer(receiver, live, current)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (prompt, action, valid);
        Err(unavailable())
    }
}

pub(crate) fn owns_focus() -> bool {
    #[cfg(any(target_os = "macos", windows))]
    return native::owns_focus();
    #[cfg(not(any(target_os = "macos", windows)))]
    false
}

#[cfg(target_os = "macos")]
pub(crate) use native::watch_deactivation;

fn unavailable() -> CoreError {
    CoreError::new(
        ErrorCode::Unsupported,
        "Не удалось открыть системное окно подтверждения проверки.",
    )
}

#[cfg(any(target_os = "macos", windows))]
fn wait_for_answer(
    receiver: mpsc::Receiver<Result<bool>>,
    live: Arc<AtomicBool>,
    valid: impl Fn() -> bool,
) -> Result<bool> {
    struct InvalidateOnDrop(Arc<AtomicBool>);
    impl Drop for InvalidateOnDrop {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let live = InvalidateOnDrop(live);
    loop {
        // AppLock and registry checks stay on this worker. UI callbacks only read the atomic flag.
        if !valid() {
            live.0.store(false, Ordering::Release);
            let _ = receiver.recv_timeout(Duration::from_secs(1));
            return Ok(false);
        }
        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(answer) => return answer.map(|accepted| accepted && valid()),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(unavailable()),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

#[cfg(any(target_os = "macos", windows, test))]
struct DialogText {
    title: &'static str,
    summary: String,
    details: String,
    #[cfg(windows)]
    show_details: &'static str,
    #[cfg(windows)]
    hide_details: &'static str,
    recheck: &'static str,
    cancel: &'static str,
}

#[cfg(any(target_os = "macos", windows, test))]
impl DialogText {
    #[cfg(test)]
    fn new(prompt: &Prompt, utc_parts: impl Fn(u64) -> Result<[i32; 6]>) -> Result<Self> {
        Self::for_action(prompt, Action::Recheck, utc_parts)
    }

    fn for_action(
        prompt: &Prompt,
        action: Action,
        utc_parts: impl Fn(u64) -> Result<[i32; 6]>,
    ) -> Result<Self> {
        use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
        use ssh_access_core::sshconfig::validate;

        validate::validate_host_name(&prompt.host)?;
        validate::validate_port(prompt.port)?;
        validate::validate_user(&prompt.user)?;
        let fingerprint = |value: &str| {
            value.strip_prefix("SHA256:").is_some_and(|encoded| {
                encoded.len() == 43
                    && STANDARD_NO_PAD
                        .decode(encoded)
                        .is_ok_and(|bytes| bytes.len() == 32)
            })
        };
        let invalid = || CoreError::invalid("Недопустимые данные для подтверждения проверки.");
        if !prompt.host.is_ascii()
            || !prompt.user.is_ascii()
            || !fingerprint(&prompt.host_fingerprint)
            || !fingerprint(&prompt.key_fingerprint)
            || prompt.digest.len() != 64
            || !prompt
                .digest
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(invalid());
        }
        let utc = |ms| -> Result<String> {
            let [year, month, day, hour, minute, second] = utc_parts(ms)?;
            Ok(format!(
                "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{:03} UTC",
                ms % 1000
            ))
        };
        let expires = utc(prompt.expires_at_ms)?;
        let Prompt {
            host,
            port,
            user,
            host_fingerprint,
            key_fingerprint,
            digest,
            backup,
            ..
        } = prompt;
        let status = match (prompt.english, backup.is_some()) {
            (true, true) => "Backup sign-in verified for this plan.",
            (true, false) => "Backup sign-in not verified for this plan.",
            (false, true) => "Резервный вход для этого плана подтверждён.",
            (false, false) => "Резервный вход для этого плана не проверен.",
        };
        let mut text = if prompt.english {
            Self {
                title: "Recheck the SSH access plan?",
                summary: format!(
                    "This one-time recheck reads authorized_keys and the SSH context. It makes no changes.\n\n\
                     {status}\nIndependent access and rollback are unverified."
                ),
                details: format!(
                    "Host: {host}\nSSH port: {port}\nUser: {user}\n\
                     Host key fingerprint: {host_fingerprint}\nPublic key fingerprint to add: {key_fingerprint}\n\
                     Plan hash (SHA-256): {digest}\nExpires: {expires}"
                ),
                #[cfg(windows)]
                show_details: "Show details",
                #[cfg(windows)]
                hide_details: "Hide details",
                recheck: "Recheck",
                cancel: "Cancel",
            }
        } else {
            Self {
                title: "Перепроверить план доступа по SSH?",
                summary: format!(
                    "Одноразовая проверка читает authorized_keys и контекст SSH. Она не вносит изменений.\n\n\
                     {status}\nНезависимость доступа и возможность отката не подтверждены."
                ),
                details: format!(
                    "Хост: {host}\nПорт SSH: {port}\nПользователь: {user}\n\
                     Отпечаток ключа хоста: {host_fingerprint}\nОтпечаток добавляемого открытого ключа: {key_fingerprint}\n\
                     Хеш плана (SHA-256): {digest}\nСрок действия: {expires}"
                ),
                #[cfg(windows)]
                show_details: "Показать подробности",
                #[cfg(windows)]
                hide_details: "Скрыть подробности",
                recheck: "Перепроверить",
                cancel: "Отмена",
            }
        };
        if let Action::Create { directory } = action {
            if backup.is_some() {
                return Err(invalid());
            }
            if prompt.english {
                text.title = "Install this SSH key?";
                text.recheck = "Install key";
                let folder = if directory {
                    "Create ~/.ssh (0700). "
                } else {
                    ""
                };
                text.summary = format!(
                    "{user}@{host} · {port}\n{folder}Create ~/.ssh/authorized_keys (0600) with this key. An existing file will not be replaced.\n\nA separate connection will test the key. Keep your current session open. There is no automatic rollback."
                );
            } else {
                text.title = "Установить этот SSH-ключ?";
                text.recheck = "Установить ключ";
                let folder = if directory {
                    "Создать ~/.ssh (0700). "
                } else {
                    ""
                };
                text.summary = format!(
                    "{user}@{host} · {port}\n{folder}Создать ~/.ssh/authorized_keys (0600) с этим ключом. Существующий файл не заменяется.\n\nВход проверим отдельным соединением. Оставьте текущий сеанс открытым. Автоматического отката нет."
                );
            }
            return Ok(text);
        }
        if let Some(BackupSignIn {
            alias,
            user,
            fingerprint: key,
            use_agent,
            checked_at_ms,
        }) = backup
        {
            if !displayable_backup(alias, user)
                || !fingerprint(key)
                || !(1..prompt.expires_at_ms).contains(checked_at_ms)
            {
                return Err(invalid());
            }
            let checked = utc(*checked_at_ms)?;
            let method = match (prompt.english, use_agent) {
                (true, false) => "Direct OpenSSH key",
                (true, true) => "System SSH agent",
                (false, false) => "Ключ OpenSSH напрямую",
                (false, true) => "Системный SSH-агент",
            };
            if prompt.english {
                text.details.push_str(&format!(
                    "\n\nBackup profile: {alias}\nBackup user: {user}\nSign-in method: {method}\n\
                     Backup key fingerprint: {key}\nChecked: {checked}"
                ));
            } else {
                text.details.push_str(&format!(
                    "\n\nРезервный профиль: {alias}\nРезервный пользователь: {user}\nСпособ входа: {method}\n\
                     Отпечаток резервного ключа: {key}\nВремя проверки: {checked}"
                ));
            }
        }
        Ok(text)
    }
}

#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use std::{
        ffi::{c_char, c_void, CString},
        mem::MaybeUninit,
    };

    struct Pending {
        live: Arc<AtomicBool>,
        sender: mpsc::Sender<Result<bool>>,
    }

    extern "C" {
        fn ssh_preview_sheet_active() -> i32;
        fn ssh_preview_watch_deactivation(blur: extern "C" fn());
        fn ssh_preview_sheet(
            owner: *mut c_void,
            title: *const c_char,
            summary: *const c_char,
            details: *const c_char,
            recheck: *const c_char,
            cancel: *const c_char,
            pending: *mut c_void,
            alive: unsafe extern "C" fn(*const c_void) -> i32,
            done: unsafe extern "C" fn(*mut c_void, i32),
        );
    }

    pub(super) fn owns_focus() -> bool {
        unsafe { ssh_preview_sheet_active() == 1 }
    }

    pub(crate) fn watch_deactivation(blur: extern "C" fn()) {
        unsafe { ssh_preview_watch_deactivation(blur) }
    }

    pub(super) fn utc_parts(unix_ms: u64) -> Result<[i32; 6]> {
        let seconds = (unix_ms / 1000).try_into().map_err(|_| unavailable())?;
        let mut tm = MaybeUninit::uninit();
        // SAFETY: gmtime_r writes `tm` on success and the storage is writable.
        if unsafe { libc::gmtime_r(&seconds, tm.as_mut_ptr()) }.is_null() {
            return Err(unavailable());
        }
        let tm = unsafe { tm.assume_init() };
        Ok([
            tm.tm_year.checked_add(1900).ok_or_else(unavailable)?,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec,
        ])
    }

    pub(super) fn open(
        window: &tauri::WebviewWindow,
        text: DialogText,
        live: Arc<AtomicBool>,
        sender: mpsc::Sender<Result<bool>>,
    ) {
        fn show(window: &tauri::WebviewWindow, text: DialogText, pending: Pending) -> Result<()> {
            let owner = window.ns_window().map_err(|_| unavailable())?;
            let c_string = |value: &str| CString::new(value).map_err(|_| unavailable());
            let title = c_string(text.title)?;
            let summary = c_string(&text.summary)?;
            let details = c_string(&text.details)?;
            let recheck = c_string(text.recheck)?;
            let cancel = c_string(text.cancel)?;
            let context = Box::into_raw(Box::new(pending));
            // SAFETY: AppKit copies all strings before returning and owns the boxed context
            // through its final callback. Every native exit calls `done` exactly once.
            unsafe {
                ssh_preview_sheet(
                    owner,
                    title.as_ptr(),
                    summary.as_ptr(),
                    details.as_ptr(),
                    recheck.as_ptr(),
                    cancel.as_ptr(),
                    context.cast(),
                    alive,
                    done,
                );
            }
            Ok(())
        }
        if let Err(error) = show(
            window,
            text,
            Pending {
                live,
                sender: sender.clone(),
            },
        ) {
            let _ = sender.send(Err(error));
        }
    }

    unsafe extern "C" fn alive(context: *const c_void) -> i32 {
        // SAFETY: AppKit calls `alive` only before its final `done`.
        let pending = unsafe { &*context.cast::<Pending>() };
        i32::from(pending.live.load(Ordering::Acquire))
    }

    unsafe extern "C" fn done(context: *mut c_void, answer: i32) {
        // SAFETY: the native sheet transfers the box back in its single completion.
        let pending = unsafe { Box::from_raw(context.cast::<Pending>()) };
        let result = match answer {
            1 => Ok(pending.live.load(Ordering::Acquire)),
            0 => Ok(false),
            _ => Err(unavailable()),
        };
        let _ = pending.sender.send(result);
    }
}

#[cfg(windows)]
#[path = "preview_dialog_windows.rs"]
mod native;

#[cfg(test)]
mod tests {
    use super::*;

    const EXPIRES: u64 = 128_123;
    const CHECKED: u64 = 1_456;

    fn prompt(english: bool) -> Prompt {
        Prompt {
            host: "2001:DB8::9".into(),
            port: 4444,
            user: "Sample_User".into(),
            host_fingerprint: format!("SHA256:{}", "A".repeat(43)),
            key_fingerprint: format!("SHA256:{}", "Q".repeat(43)),
            digest: "12af".repeat(16),
            expires_at_ms: EXPIRES,
            backup: None,
            english,
        }
    }

    fn backup(use_agent: bool) -> BackupSignIn {
        BackupSignIn {
            alias: "резерв".into(),
            user: "backup_user".into(),
            fingerprint: format!("SHA256:{}", "w".repeat(43)),
            use_agent,
            checked_at_ms: CHECKED,
        }
    }

    fn utc_parts(ms: u64) -> Result<[i32; 6]> {
        match ms {
            EXPIRES => Ok([1970, 1, 1, 0, 2, 8]),
            CHECKED => Ok([1970, 1, 1, 0, 0, 1]),
            _ => Err(unavailable()),
        }
    }

    #[test]
    fn write_consent_names_the_mutation_and_has_no_read_only_or_backup_claims() {
        for english in [true, false] {
            for directory in [true, false] {
                let mut prompt = prompt(english);
                let render =
                    |p: &Prompt| DialogText::for_action(p, Action::Create { directory }, utc_parts);
                let text = render(&prompt).unwrap();
                assert_eq!(
                    text.recheck,
                    if english {
                        "Install key"
                    } else {
                        "Установить ключ"
                    }
                );
                assert_eq!(text.cancel, if english { "Cancel" } else { "Отмена" });
                assert_eq!(text.summary.contains("0700"), directory);
                for value in ["~/.ssh/authorized_keys", "0600", &prompt.host, &prompt.user] {
                    assert!(text.summary.contains(value));
                }
                for value in [
                    &prompt.digest,
                    &prompt.key_fingerprint,
                    &prompt.host_fingerprint,
                ] {
                    assert!(text.details.contains(value));
                }
                assert!(!text.summary.contains(if english {
                    "no changes"
                } else {
                    "не вносит"
                }));
                prompt.backup = Some(backup(false));
                assert!(render(&prompt).is_err());
            }
        }
    }

    #[test]
    fn localized_copy_includes_every_binding_and_read_only_action() {
        for english in [true, false] {
            let prompt = prompt(english);
            let text = DialogText::new(&prompt, utc_parts).unwrap();
            assert!(text
                .title
                .contains(if english { "SSH access" } else { "по SSH" }));
            assert_eq!(
                text.recheck,
                if english {
                    "Recheck"
                } else {
                    "Перепроверить"
                }
            );
            assert_eq!(text.cancel, if english { "Cancel" } else { "Отмена" });
            assert!(text.summary.contains(if english {
                "makes no changes"
            } else {
                "не вносит изменений"
            }));
            for value in [
                &prompt.host,
                &prompt.user,
                &prompt.host_fingerprint,
                &prompt.key_fingerprint,
                &prompt.digest,
                "4444",
                "1970-01-01 00:02:08.123 UTC",
            ] {
                assert!(text.details.contains(value));
            }
        }
    }

    #[test]
    fn verified_backup_shows_the_profile_method_fingerprint_and_time() {
        for (english, use_agent, method) in [
            (true, false, "Direct OpenSSH key"),
            (true, true, "System SSH agent"),
            (false, false, "Ключ OpenSSH напрямую"),
            (false, true, "Системный SSH-агент"),
        ] {
            let mut prompt = prompt(english);
            let backup = prompt.backup.insert(backup(use_agent));
            let expected = [
                backup.alias.clone(),
                backup.user.clone(),
                backup.fingerprint.clone(),
            ];
            let text = DialogText::new(&prompt, utc_parts).unwrap();
            assert!(text.summary.contains(if english {
                "Backup sign-in verified for this plan."
            } else {
                "Резервный вход для этого плана подтверждён."
            }));
            assert!(text.summary.contains(if english {
                "Independent access and rollback are unverified."
            } else {
                "Независимость доступа и возможность отката не подтверждены."
            }));
            for value in expected.iter().map(String::as_str).chain([
                method,
                "1970-01-01 00:00:01.456 UTC",
                "1970-01-01 00:02:08.123 UTC",
            ]) {
                assert!(text.details.contains(value));
            }
        }
    }

    #[test]
    fn unverified_backup_shows_status_without_backup_details() {
        for (english, status, profile) in [
            (
                true,
                "Backup sign-in not verified for this plan.",
                "Backup profile",
            ),
            (
                false,
                "Резервный вход для этого плана не проверен.",
                "Резервный профиль",
            ),
        ] {
            let text = DialogText::new(&prompt(english), utc_parts).unwrap();
            assert!(text.summary.contains(status));
            assert!(!text.details.contains(profile));
        }
    }

    #[test]
    fn preserves_decomposed_profile_names() {
        let mut prompt = prompt(true);
        prompt.backup.insert(backup(false)).alias = "cafe\u{301}".into();
        let text = DialogText::new(&prompt, utc_parts).unwrap();
        assert!(text.details.contains("Backup profile: cafe\u{301}\n"));
        for invisible in [
            "\u{301}name",
            "a\u{034f}",
            "a\u{fe0f}",
            "\u{3164}",
            "\u{ffa0}",
        ] {
            assert!(!displayable_backup(invisible, "user"));
            assert!(!displayable_backup("profile", invisible));
        }
    }

    #[test]
    fn rejects_malformed_backup_identity_and_timestamp() {
        let valid = backup(false);
        for invalid in [
            BackupSignIn {
                alias: "-profile".into(),
                ..valid.clone()
            },
            BackupSignIn {
                alias: "profile\0".into(),
                ..valid.clone()
            },
            BackupSignIn {
                alias: "profile\nfake".into(),
                ..valid.clone()
            },
            BackupSignIn {
                alias: "profile\u{202e}fake".into(),
                ..valid.clone()
            },
            BackupSignIn {
                alias: "profile\u{200b}".into(),
                ..valid.clone()
            },
            BackupSignIn {
                user: "user\u{2067}fake".into(),
                ..valid.clone()
            },
            BackupSignIn {
                user: "user\rprofile".into(),
                ..valid.clone()
            },
            BackupSignIn {
                fingerprint: format!("{} ", valid.fingerprint),
                ..valid.clone()
            },
            BackupSignIn {
                checked_at_ms: 0,
                ..valid.clone()
            },
            BackupSignIn {
                checked_at_ms: EXPIRES,
                ..valid.clone()
            },
        ] {
            let mut prompt = prompt(true);
            prompt.backup = Some(invalid);
            assert!(DialogText::new(&prompt, utc_parts).is_err());
        }
    }

    #[test]
    fn rejects_values_that_could_spoof_or_truncate_fields() {
        let mut malformed = prompt(true);
        for user in [
            "root\0other",
            "root\nother",
            "root\u{202e}other",
            "root staff",
        ] {
            malformed.user = user.into();
            assert!(DialogText::new(&malformed, utc_parts).is_err());
        }
        malformed = prompt(true);
        malformed.host.push('\n');
        assert!(DialogText::new(&malformed, utc_parts).is_err());
        malformed = prompt(true);
        malformed.key_fingerprint.push(' ');
        assert!(DialogText::new(&malformed, utc_parts).is_err());
        malformed = prompt(true);
        malformed.digest.pop();
        assert!(DialogText::new(&malformed, utc_parts).is_err());
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn acceptance_rechecks_worker_validity_and_retires_the_dialog() {
        let (sender, receiver) = mpsc::channel();
        let live = Arc::new(AtomicBool::new(true));
        let state = AtomicBool::new(true);
        sender.send(Ok(true)).unwrap();
        assert!(!wait_for_answer(receiver, live.clone(), || state
            .swap(false, Ordering::AcqRel))
        .unwrap());
        assert!(!live.load(Ordering::Acquire));
    }
}
