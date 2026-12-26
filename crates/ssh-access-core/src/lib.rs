//! Доменная логика утилиты управления SSH-доступом.
//!
//! Модуль не зависит от Tauri: содержит разбор данных, правила и модели.
//! Операции с файловой системой и запуск программ — в адаптерах `src-tauri`.

pub mod access_plan;
pub mod agent;
pub mod authorized;
pub mod connect;
pub mod error;
pub mod guard;
pub mod hostkey;
pub mod keygen;
pub mod keys;
pub mod profile;
pub mod profiles;
pub mod settings;
pub mod sshconfig;
pub mod sshkeygen;

pub use error::{CoreError, ErrorCode, Result};
