use std::fmt;
use std::io;

#[derive(Debug)]
pub enum CoreError {
    Io(io::Error),
    Http(reqwest::Error),
    Json(serde_json::Error),
    Security(String),
    NotFound(String),
    InvalidInput(String),
    Upstream(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::Io(e) => write!(f, "I/O error: {e}"),
            CoreError::Http(e) => write!(f, "HTTP error: {e}"),
            CoreError::Json(e) => write!(f, "JSON error: {e}"),
            CoreError::Security(msg) => write!(f, "Security block: {msg}"),
            CoreError::NotFound(msg) => write!(f, "Not found: {msg}"),
            CoreError::InvalidInput(msg) => write!(f, "Invalid input: {msg}"),
            CoreError::Upstream(msg) => write!(f, "Upstream error: {msg}"),
        }
    }
}

impl std::error::Error for CoreError {}

impl From<io::Error> for CoreError {
    fn from(value: io::Error) -> Self {
        CoreError::Io(value)
    }
}

impl From<reqwest::Error> for CoreError {
    fn from(value: reqwest::Error) -> Self {
        CoreError::Http(value)
    }
}

impl From<serde_json::Error> for CoreError {
    fn from(value: serde_json::Error) -> Self {
        CoreError::Json(value)
    }
}
