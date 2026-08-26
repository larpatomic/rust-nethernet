#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

pub mod config;
pub mod error;

pub use config::{BedrockCompatibility, IceServer, NetherNetConfig};
pub use error::{NetherNetError, Result};

/// Commonly used rust-nethernet types.
pub mod prelude {
    pub use crate::config::{BedrockCompatibility, IceServer, NetherNetConfig};
    pub use crate::error::{NetherNetError, Result};
}
