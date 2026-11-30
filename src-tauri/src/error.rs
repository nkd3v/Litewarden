use serde::{Serialize, Serializer};

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Msg(String),
    #[error("Network error: {}", with_causes(.0))]
    Http(#[from] reqwest::Error),
    #[error("Unexpected data: {0}")]
    Json(#[from] serde_json::Error),
    #[error("File error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Decryption failed")]
    Crypto,
    #[error("Invalid master password")]
    InvalidPassword,
    #[error("The vault is locked")]
    Locked,
    #[error("Not logged in")]
    NotLoggedIn,
    #[error("Unauthorized")]
    Unauthorized,
    #[error("Your session has expired. Please log in again.")]
    SessionExpired,
    #[error("Master password re-prompt required")]
    RepromptRequired,
}

/// reqwest only says what it was doing ("error decoding response body"); why it
/// failed (timed out, connection reset…) is in the error's sources.
fn with_causes(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        text = format!("{text}: {cause}");
        source = cause.source();
    }
    text
}

impl Error {
    pub fn msg(s: impl Into<String>) -> Self {
        Error::Msg(s.into())
    }
}

impl From<base64::DecodeError> for Error {
    fn from(_: base64::DecodeError) -> Self {
        Error::Crypto
    }
}

impl From<tauri::Error> for Error {
    fn from(e: tauri::Error) -> Self {
        Error::Msg(e.to_string())
    }
}

/// Errors cross the IPC boundary as plain strings.
impl Serialize for Error {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}
