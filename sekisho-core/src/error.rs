use crate::{decoder::DecodeError, io::IoError};
use alloc::string::String;
use core::fmt;

#[derive(Debug)]
pub enum SshError {
    Io(IoError),
    Decode(DecodeError),
    InvalidVersion,
    InvalidDecodeLength(usize),
    InvalidPadding,
    UnexpectedMessage(u8),
    UnknownMessage(u8),
    UnknownChannel(u32),
    Protocol(&'static str),
    /// the peer closed the connection
    Disconnected,
    PeerDisconnected {
        reason: u32,
        description: String,
    },
    KexFailed,
    NoMatchingAlgorithm(&'static str),
    MacMismatch,
}

pub type Result<T> = core::result::Result<T, SshError>;

impl From<IoError> for SshError {
    fn from(e: IoError) -> Self {
        Self::Io(e)
    }
}

impl From<DecodeError> for SshError {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl fmt::Display for SshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Decode(e) => write!(f, "decode: {e}"),
            Self::InvalidVersion => write!(f, "invalid version string"),
            Self::InvalidDecodeLength(n) => write!(f, "invalid decode length: {n}"),
            Self::InvalidPadding => write!(f, "invalid padding length"),
            Self::UnexpectedMessage(n) => write!(f, "unexpected message: {n}"),
            Self::UnknownMessage(n) => write!(f, "unknown message: {n}"),
            Self::UnknownChannel(id) => write!(f, "unknown channel: {id}"),
            Self::Protocol(s) => write!(f, "protocol error: {s}"),
            Self::Disconnected => write!(f, "disconnected"),
            Self::PeerDisconnected {
                reason,
                description,
            } => write!(f, "peer disconnected (reason {reason}): {description}"),
            Self::KexFailed => write!(f, "kex failed"),
            Self::NoMatchingAlgorithm(a) => write!(f, "no match algorithm: {}", a),
            Self::MacMismatch => write!(f, "MAC mismatch"),
        }
    }
}

impl core::error::Error for SshError {}
