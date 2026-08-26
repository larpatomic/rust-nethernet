#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

pub mod auth;
pub mod client;
pub mod config;
pub mod error;
pub mod listener;
pub mod realms;
pub mod session;
pub mod signaling;
pub mod transport;
pub mod utils;

pub use auth::{AuthConfig, AuthFlow, DeviceCodePrompt, PrismarineAuth, XboxAuthorization};
pub use client::NetherNetClient;
pub use config::{BedrockCompatibility, IceServer, NetherNetConfig};
pub use error::{NetherNetError, Result};
pub use listener::NetherNetListener;
pub use realms::{RealmConnection, RealmWorld, RealmsClient};
pub use session::{NetherNetSession, SessionSnapshot, SessionState};
pub use signaling::{Message as SignalingMessage, SignalingChannel};

/// Commonly used rust-nethernet types.
pub mod prelude {
    pub use crate::auth::{
        AuthConfig, AuthFlow, DeviceCodePrompt, PrismarineAuth, XboxAuthorization,
    };
    pub use crate::client::NetherNetClient;
    pub use crate::config::{BedrockCompatibility, IceServer, NetherNetConfig};
    pub use crate::error::{NetherNetError, Result};
    pub use crate::listener::NetherNetListener;
    pub use crate::realms::{RealmConnection, RealmWorld, RealmsClient};
    pub use crate::session::{NetherNetSession, SessionSnapshot, SessionState};
    pub use crate::signaling::{Message as SignalingMessage, SignalingChannel};
    pub use crate::transport::framing::{BedrockFragmenter, BedrockReassembler};
}
