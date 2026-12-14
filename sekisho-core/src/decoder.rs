// data types based on RFC 4251

use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    UnexpectedEof,
    InvalidUtf8,
    TrailingData,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::UnexpectedEof => "unexpected end of data",
            Self::InvalidUtf8 => "invalid UTF-8",
            Self::TrailingData => "trailing data",
        })
    }
}

pub struct Decoder<'a> {
    buf: &'a [u8],
}

impl<'a> Decoder<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.buf)
    }

    pub fn finish(&self) -> Result<(), DecodeError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingData)
        }
    }

    pub fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], DecodeError> {
        let (head, rest) = self
            .buf
            .split_first_chunk::<N>()
            .ok_or(DecodeError::UnexpectedEof)?;
        self.buf = rest;
        Ok(head)
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let (head, rest) = self
            .buf
            .split_at_checked(n)
            .ok_or(DecodeError::UnexpectedEof)?;
        self.buf = rest;
        Ok(head)
    }

    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.array::<1>()?[0])
    }

    pub fn bool(&mut self) -> Result<bool, DecodeError> {
        Ok(self.u8()? != 0)
    }

    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(*self.array()?))
    }

    pub fn string(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = self.u32()? as usize;
        self.bytes(len)
    }

    pub fn utf8(&mut self) -> Result<&'a str, DecodeError> {
        str::from_utf8(self.string()?).map_err(|_| DecodeError::InvalidUtf8)
    }

    pub fn name_list(&mut self) -> Result<Vec<&'a str>, DecodeError> {
        let s = self.utf8()?;
        if s.is_empty() {
            return Ok(Vec::new());
        }

        Ok(s.split(',').collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic() {
        let data = [
            0x14, // u8
            0, 0, 0, 5, b'h', b'e', b'l', b'l', b'o', // string
            0, 0, 0, 7, b'a', b',', b'b', b'-', b'c', b',', b'd', // name-list
            0, 0, 0, 0, // empty name-list
            1, // bool
            0xde, 0xad, 0xbe, 0xef, // u32
        ];
        let mut d = Decoder::new(&data);
        assert_eq!(d.u8(), Ok(0x14));
        assert_eq!(d.string(), Ok(&b"hello"[..]));
        assert_eq!(d.name_list(), Ok(vec!["a", "b-c", "d"]));
        assert_eq!(d.name_list(), Ok(vec![]));
        assert_eq!(d.bool(), Ok(true));
        assert_eq!(d.u32(), Ok(0xdeadbeef));
        assert_eq!(d.finish(), Ok(()));
        assert_eq!(d.u8(), Err(DecodeError::UnexpectedEof));
    }

    #[test]
    fn truncated_string() {
        let data = [0, 0, 0, 10, b'x'];
        assert_eq!(
            Decoder::new(&data).string(),
            Err(DecodeError::UnexpectedEof)
        );
    }
}
