use std::time::Duration;

/// Result type used throughout rust-nethernet.
pub type Result<T> = std::result::Result<T, NetherNetError>;

/// Errors produced by authentication, signaling, Realms, and transport layers.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NetherNetError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("WebSocket operation failed: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),

    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),

    #[error("URL is invalid: {0}")]
    Url(#[from] url::ParseError),

    #[error("configuration is invalid: {0}")]
    InvalidConfig(String),

    #[error("authentication failed: {0}")]
    Authentication(String),

    #[error("Realms API request failed: {0}")]
    Realms(String),

    #[error("signaling failed: {0}")]
    Signaling(String),

    #[error("WebRTC transport failed: {0}")]
    Transport(String),

    #[error("protocol violation: {0}")]
    Protocol(String),

    #[error("operation timed out after {0:?}")]
    Timeout(Duration),

    #[error("session is closed")]
    SessionClosed,

    #[error("background task ended before producing a result")]
    TaskEnded,
}
