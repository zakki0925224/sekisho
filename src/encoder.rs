// data types based on RFC 4251

#[derive(Default)]
pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.buf
    }

    pub fn finish(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.buf)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u8(v as u8)
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.raw(&v.to_be_bytes())
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.raw(&v.to_be_bytes())
    }

    pub fn string(&mut self, v: &[u8]) -> &mut Self {
        self.u32(v.len() as u32).raw(v)
    }

    pub fn utf8(&mut self, v: &str) -> &mut Self {
        self.string(v.as_bytes())
    }

    pub fn name_list(&mut self, names: &[&str]) -> &mut Self {
        let len: usize =
            names.iter().map(|n| n.len()).sum::<usize>() + names.len().saturating_sub(1);
        self.u32(len as u32);
        for (i, n) in names.iter().enumerate() {
            if i > 0 {
                self.u8(b',');
            }
            self.raw(n.as_bytes());
        }
        self
    }

    pub fn mpint(&mut self, v: &[u8]) -> &mut Self {
        let start = v.iter().position(|&b| b != 0).unwrap_or(v.len());
        let v = &v[start..];

        if v.first().is_some_and(|&b| b & 0x80 != 0) {
            self.u32(v.len() as u32 + 1).u8(0).raw(v)
        } else {
            self.string(v)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::Decoder;

    #[test]
    fn roundtrip() {
        let mut e = Encoder::new();
        e.u8(20)
            .string(b"hello")
            .name_list(&["a", "b-c", "d"])
            .name_list(&[])
            .bool(true)
            .u32(0xdeadbeef);
        let bytes = e.into_inner();
        let mut d = Decoder::new(&bytes);
        assert_eq!(d.u8(), Ok(20));
        assert_eq!(d.string(), Ok(&b"hello"[..]));
        assert_eq!(d.name_list(), Ok(vec!["a", "b-c", "d"]));
        assert_eq!(d.name_list(), Ok(vec![]));
        assert_eq!(d.bool(), Ok(true));
        assert_eq!(d.u32(), Ok(0xdeadbeef));
        assert!(d.is_empty());
    }

    #[test]
    fn mpint() {
        let enc = |v: &[u8]| {
            let mut e = Encoder::new();
            e.mpint(v);
            e.into_inner()
        };
        assert_eq!(enc(&[0x00]), [0, 0, 0, 0]);
        assert_eq!(enc(&[0x00, 0x00, 0x80]), [0, 0, 0, 2, 0x00, 0x80]);
        assert_eq!(
            enc(&[0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]),
            [0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]
        );
        assert_eq!(enc(&[0x00, 0x7f]), [0, 0, 0, 1, 0x7f]);
    }
}
