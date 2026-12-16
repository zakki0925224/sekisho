#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod auth;
mod cipher;
mod connection;
mod decoder;
mod encoder;
mod error;
mod io;
mod kex;
mod keys;
mod message;
mod trace;
mod transport;

pub use auth::authenticate;
pub use connection::{Connection, Event};
pub use ed25519_dalek::SigningKey;
pub use error::{Result, SshError};
pub use io::{Io, IoError};
pub use kex::{Algorithms, key_exchange};
pub use message::Message;
pub use rand_core;
pub use trace::{NoTrace, Trace};
pub use transport::Transport;

pub const SERVER_VERSION: &str = "SSH-2.0-sekisho_0.1";
