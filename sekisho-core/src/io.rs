use core::fmt;

// byte stream to the peer
pub trait Io {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError>;
    fn write_all(&mut self, buf: &[u8]) -> Result<(), IoError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoError {
    ConnectionReset,
    Other,
}

impl fmt::Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectionReset => write!(f, "I/O error: connection reset"),
            Self::Other => write!(f, "I/O error: other"),
        }
    }
}
