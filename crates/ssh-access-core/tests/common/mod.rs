use std::{
    ffi::OsString,
    path::Path,
    sync::{Mutex, MutexGuard},
};

static ENV_LOCK: Mutex<()> = Mutex::new(());
const HOME_VARS: [&str; 2] = ["HOME", "USERPROFILE"];

pub struct IsolatedHome {
    _lock: MutexGuard<'static, ()>,
    previous: [Option<OsString>; 2],
}

impl IsolatedHome {
    pub fn new(home: &Path) -> Self {
        let lock = ENV_LOCK.lock().unwrap();
        let guard = Self {
            _lock: lock,
            previous: HOME_VARS.map(std::env::var_os),
        };
        for name in HOME_VARS {
            std::env::set_var(name, home);
        }
        guard
    }
}

impl Drop for IsolatedHome {
    fn drop(&mut self) {
        for (name, value) in HOME_VARS.into_iter().zip(&self.previous) {
            if let Some(value) = value {
                std::env::set_var(name, value);
            } else {
                std::env::remove_var(name);
            }
        }
    }
}
