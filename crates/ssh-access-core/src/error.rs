//! Минимальный словарь ошибок (ТЗ, раздел 11.2) и безопасное описание сбоя.

use serde::{Deserialize, Serialize};

/// Код ошибки из минимального словаря ТЗ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    /// Ключ хоста изменился неожиданно.
    HostKeyChanged,
    /// Прямая проверка требует незашифрованный файл ключа.
    KeyLocked,
    /// Агент недоступен или недоступен из GUI.
    AgentUnavailable,
    /// Агент не предоставил выбранный открытый ключ.
    AgentKeyMissing,
    /// Агент не подписал запрос или подпись не прошла проверку.
    AgentSignFailed,
    /// Аутентификация отклонена.
    AuthRejected,
    /// Требуется повышение прав.
    SudoRequired,
    /// Возможность не поддерживается на этой платформе или узле.
    Unsupported,
    /// Проверка выполнена частично.
    PartialCoverage,
    /// План устарел: цель или предусловия изменились.
    PlanStale,
    /// Возврат состояния запланирован, но не подтверждён.
    RollbackPending,
    /// Результат операции неизвестен.
    ResultUnknown,
    /// Некорректные входные данные.
    InvalidInput,
    /// Ошибка ввода-вывода.
    Io,
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ErrorCode {
    /// Строковый код из ТЗ.
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::HostKeyChanged => "HOST_KEY_CHANGED",
            ErrorCode::KeyLocked => "KEY_LOCKED",
            ErrorCode::AgentUnavailable => "AGENT_UNAVAILABLE",
            ErrorCode::AgentKeyMissing => "AGENT_KEY_MISSING",
            ErrorCode::AgentSignFailed => "AGENT_SIGN_FAILED",
            ErrorCode::AuthRejected => "AUTH_REJECTED",
            ErrorCode::SudoRequired => "SUDO_REQUIRED",
            ErrorCode::Unsupported => "UNSUPPORTED",
            ErrorCode::PartialCoverage => "PARTIAL_COVERAGE",
            ErrorCode::PlanStale => "PLAN_STALE",
            ErrorCode::RollbackPending => "ROLLBACK_PENDING",
            ErrorCode::ResultUnknown => "RESULT_UNKNOWN",
            ErrorCode::InvalidInput => "INVALID_INPUT",
            ErrorCode::Io => "IO",
        }
    }
}

/// Ошибка приложения: код, безопасное описание и признак возможности повтора.
#[derive(Debug, Clone, Serialize, Deserialize, thiserror::Error)]
#[error("[{code}] {message}")]
pub struct CoreError {
    pub code: ErrorCode,
    /// Безопасное описание без секретов и содержимого удалённого вывода.
    pub message: String,
    /// Возможен ли повтор операции безопасно.
    pub retryable: bool,
}

impl CoreError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: false,
        }
    }

    pub fn retryable(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: true,
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidInput, message)
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Io, message)
    }
}

/// Результат доменной операции.
pub type Result<T> = std::result::Result<T, CoreError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn коды_ошибок_совпадают_со_словарём_тз() {
        assert_eq!(ErrorCode::HostKeyChanged.as_str(), "HOST_KEY_CHANGED");
        assert_eq!(ErrorCode::KeyLocked.as_str(), "KEY_LOCKED");
        assert_eq!(ErrorCode::AgentUnavailable.as_str(), "AGENT_UNAVAILABLE");
        assert_eq!(ErrorCode::AgentKeyMissing.as_str(), "AGENT_KEY_MISSING");
        assert_eq!(ErrorCode::AgentSignFailed.as_str(), "AGENT_SIGN_FAILED");
        assert_eq!(ErrorCode::AuthRejected.as_str(), "AUTH_REJECTED");
        assert_eq!(ErrorCode::SudoRequired.as_str(), "SUDO_REQUIRED");
        assert_eq!(ErrorCode::Unsupported.as_str(), "UNSUPPORTED");
        assert_eq!(ErrorCode::PartialCoverage.as_str(), "PARTIAL_COVERAGE");
        assert_eq!(ErrorCode::PlanStale.as_str(), "PLAN_STALE");
        assert_eq!(ErrorCode::RollbackPending.as_str(), "ROLLBACK_PENDING");
        assert_eq!(ErrorCode::ResultUnknown.as_str(), "RESULT_UNKNOWN");
    }
}
