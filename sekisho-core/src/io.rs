use core::fmt;

/// byte stream to the peer
pub trait Io {
    /// read up to `buf.len()` bytes; `Ok(0)` means the peer closed the connection
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError>;

    /// write all of `buf`
    fn write_all(&mut self, buf: &[u8]) -> Result<(), IoError>;
}

/// an I/O failure other than the peer closing the connection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoError {
    /// the connection was reset by the peer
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
