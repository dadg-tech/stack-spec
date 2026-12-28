use thiserror::Error;

#[derive(Debug, Error)]
pub enum SpecError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// The audit ran and its verdict is FAIL. Carries the rendered card, which
    /// belongs on stdout.
    #[error("{0}")]
    AuditFailed(String),
    #[error("glob error: {0}")]
    Glob(#[from] globset::Error),
}

pub type Result<T> = std::result::Result<T, SpecError>;
