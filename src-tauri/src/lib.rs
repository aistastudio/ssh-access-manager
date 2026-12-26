//! Сборка приложения и регистрация IPC-команд.
//!
//! В распространяемой версии загружается только упакованный интерфейс.
//! Универсальные shell, filesystem и http-плагины не подключены.

mod agent;
mod app_lock;
#[cfg(target_os = "macos")]
mod askpass;
mod audit;
mod changes;
mod clipboard;
mod commands;
mod connect;
mod fonts;
mod history;
#[cfg(any(windows, test))]
mod host_probe;
mod import;
mod install;
mod keygen;
mod plans;
mod sessions;
mod terminal;
mod terminals;
mod window_state;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(target_os = "macos")]
    askpass::client_if_requested();
    use tauri::Manager;
    let dispatch: fn(tauri::ipc::Invoke<tauri::Wry>) -> bool = tauri::generate_handler![
        app_lock::app_lock_status,
        app_lock::app_activity,
        app_lock::app_unlock,
        app_lock::save_app_lock,
        app_lock::lock_app,
        app_lock::touch_available,
        sessions::session_secret_saved,
        sessions::forget_session_secret,
        sessions::session_open,
        sessions::session_read,
        sessions::session_write,
        sessions::session_resize,
        sessions::session_copy_text,
        sessions::session_close,
        history::connection_history,
        history::save_transcript,
        history::read_transcript,
        history::delete_transcript,
        audit::prepare_access_audit,
        audit::audit_access,
        audit::last_access_audit,
        audit::archive::open_access_report,
        audit::archive::preview_access_report,
        audit::archive::export_access_report,
        audit::cancel_access_audit,
        audit::access_matrix,
        audit::clear_access_audits,
        audit::update_watched_fingerprint,
        fonts::terminal_fonts,
        fonts::terminal_font_face,
        terminals::terminal_catalog,
        terminals::save_terminal_settings,
        commands::inventory_keys,
        commands::import_ssh_config,
        import::import_host,
        commands::effective_profile,
        changes::plan_profile_change,
        changes::apply_profile_change,
        agent::agent_state,
        agent::agent_add_key,
        agent::agent_add_key_in_terminal,
        agent::agent_terminal_status,
        agent::agent_remove_key,
        commands::verify_host_key,
        commands::demo_dataset,
        commands::key_settings,
        commands::choose_key_directory,
        commands::remove_key_directory,
        commands::import_public_key,
        commands::read_public_key,
        commands::read_clipboard_public_key,
        commands::read_clipboard_fingerprint,
        keygen::plan_keygen,
        keygen::generate_key_without_passphrase,
        keygen::start_keygen_in_terminal,
        keygen::check_keygen_task,
        keygen::publish_keygen_task,
        keygen::cancel_keygen_task,
        keygen::keygen_journal,
        keygen::recover_public_part,
        connect::parse_target,
        connect::connection_plan,
        changes::list_profiles,
        connect::observe_host_key,
        connect::access_request,
        connect::open_terminal_ssh,
        connect::ssh_command_for,
        changes::include_in_main_config_plan,
        changes::include_in_main_config_apply,
        connect::resolve_host_addresses,
        connect::host_trust,
        connect::first_contact_steps,
        install::verify_profile_login,
        install::plan_install_own_key,
        install::apply_install_own_key,
    ];
    tauri::Builder::default()
        .manage(app_lock::AppLock::new(commands::app_paths().data_dir))
        .setup(|app| {
            #[cfg(target_os = "macos")]
            app_lock::watch(app.handle());
            window_state::setup(app.handle(), &commands::app_paths().data_dir)?;
            Ok(())
        })
        .manage(sessions::Sessions::default())
        .manage(history::Recordings::default())
        .manage(audit::Audits::default())
        .on_page_load(|view, load| {
            if matches!(load.event(), tauri::webview::PageLoadEvent::Started) {
                app_lock::lock_window(view.app_handle(), false);
                view.state::<audit::Audits>().shutdown();
                view.state::<sessions::Sessions>().shutdown();
                view.state::<history::Recordings>().reset();
            }
        })
        .on_window_event(|window, event| {
            window_state::track(window, event);
            if matches!(event, tauri::WindowEvent::Focused(false))
                && !app_lock::login_sheet_active()
            {
                app_lock::lock_window(window.app_handle(), true);
            }
            if matches!(event, tauri::WindowEvent::Destroyed) {
                window.state::<audit::Audits>().shutdown();
                window.state::<sessions::Sessions>().shutdown();
                window.state::<history::Recordings>().reset();
            }
        })
        .manage(keygen::KeygenState::default())
        .manage(agent::AgentTasks::default())
        .manage(plans::Registry::<changes::LocalPlan>::default())
        .manage(plans::Registry::<changes::IncludeChange>::default())
        .manage(plans::Registry::<install::Pending>::default())
        .invoke_handler(move |invoke| {
            let allowed = invoke
                .message
                .webview_ref()
                .state::<app_lock::AppLock>()
                .permits(invoke.message.command());
            if !allowed {
                invoke.resolver.reject(
                    serde_json::json!({"code":"AppLocked", "message":"Приложение заблокировано."}),
                );
                return true;
            }
            dispatch(invoke)
        })
        .build(tauri::generate_context!())
        .expect("не удалось запустить приложение")
        .run(|app, event| {
            if matches!(event, tauri::RunEvent::Exit) {
                window_state::persist(app, &commands::app_paths().data_dir);
                app.state::<audit::Audits>().shutdown();
                app.state::<sessions::Sessions>().shutdown();
                app.state::<history::Recordings>().reset();
            }
        });
}

/// Не занимать потоки Tauri ожиданием ввода в Terminal и ответов сети.
pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> ssh_access_core::Result<T> + Send + 'static,
) -> ssh_access_core::Result<T> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|e| ssh_access_core::CoreError::io(e.to_string()))?
}

/// Общая блокировка для тестов: они меняют переменные окружения процесса.
#[cfg(test)]
pub(crate) mod test_support {
    use std::{ffi::OsString, path::Path};
    use tokio::sync::MutexGuard;

    pub static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    const ENV_NAMES: [&str; 4] = [
        "HOME",
        "USERPROFILE",
        "SSH_ACCESS_DATA_DIR",
        "SSH_AUTH_SOCK",
    ];

    /// Подмена путей для Unix и Windows на время теста под общей блокировкой.
    pub struct IsolatedEnv {
        _lock: MutexGuard<'static, ()>,
        previous: [Option<OsString>; 4],
    }

    impl IsolatedEnv {
        pub fn new(lock: MutexGuard<'static, ()>, home: &Path, data: impl AsRef<Path>) -> Self {
            let guard = Self {
                _lock: lock,
                previous: ENV_NAMES.map(std::env::var_os),
            };
            std::env::set_var("HOME", home);
            std::env::set_var("USERPROFILE", home);
            std::env::set_var("SSH_ACCESS_DATA_DIR", data.as_ref());
            std::env::remove_var("SSH_AUTH_SOCK");
            guard
        }
    }

    impl Drop for IsolatedEnv {
        fn drop(&mut self) {
            for (name, value) in ENV_NAMES.into_iter().zip(&self.previous) {
                if let Some(value) = value {
                    std::env::set_var(name, value);
                } else {
                    std::env::remove_var(name);
                }
            }
        }
    }

    #[test]
    fn isolated_env_restores_paths_and_agent_socket() {
        let lock = ENV_LOCK.blocking_lock();
        let home = tempfile::tempdir().unwrap();
        let data = home.path().join("data");
        let previous = ENV_NAMES.map(std::env::var_os);
        {
            let _env = IsolatedEnv::new(lock, home.path(), &data);
            assert_eq!(ssh_access_core::guard::home_dir(), home.path());
            assert_eq!(
                std::env::var_os("HOME").as_deref(),
                Some(home.path().as_os_str())
            );
            assert_eq!(
                std::env::var_os("USERPROFILE").as_deref(),
                Some(home.path().as_os_str())
            );
            assert_eq!(crate::commands::app_paths().data_dir, data);
            assert!(std::env::var_os("SSH_AUTH_SOCK").is_none());
        }
        let _lock = ENV_LOCK.blocking_lock();
        assert_eq!(ENV_NAMES.map(std::env::var_os), previous);
    }
}
