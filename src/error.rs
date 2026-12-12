use crate::decoder::DecodeError;
use std::fmt;

#[derive(Debug)]
pub enum SshError {
    Io(std::io::Error),
    Decode(DecodeError),
    InvalidVersion,
    InvalidDecodeLength(usize),
    InvalidPadding,
    UnexpectedMessage(u8),
    UnknownMessage(u8),
    UnknownChannel(u32),
    Protocol(&'static str),
    Disconnected,
    PeerDisconnected { reason: u32, description: String },
    KexFailed,
    NoMatchingAlgorithm(&'static str),
    MacMismatch,
}

pub type Result<T> = std::result::Result<T, SshError>;

impl From<std::io::Error> for SshError {
    fn from(e: std::io::Error) -> Self {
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
            Self::Io(e) => write!(f, "io: {e}"),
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

impl std::error::Error for SshError {}
