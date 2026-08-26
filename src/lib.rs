#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

pub mod config;
pub mod error;
pub mod transport;
pub mod utils;

pub use config::{BedrockCompatibility, IceServer, NetherNetConfig};
pub use error::{NetherNetError, Result};

/// Commonly used rust-nethernet types.
pub mod prelude {
    pub use crate::config::{BedrockCompatibility, IceServer, NetherNetConfig};
    pub use crate::error::{NetherNetError, Result};
    pub use crate::transport::framing::{BedrockFragmenter, BedrockReassembler};
}
