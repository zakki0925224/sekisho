use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use rand_core::CryptoRng;

use crate::{
    cipher::{BLOCK_SIZE, CipherState, MAC_SIZE},
    decoder::Decoder,
    encoder::Encoder,
    error::{Result, SshError},
    io::Io,
    message::Message,
    trace::{NoTrace, Trace},
};

const PROTO_VERSION: &str = "SSH-2.0-";
const MAX_PACKET_LENGTH: u32 = 35000;
const MAX_VERSION_LINE: usize = 255;
/// block size before NEWKEYS (RFC 4253 6)
const PLAIN_BLOCK_SIZE: usize = 8;
/// bytes requested from `Io` per read
const READ_CHUNK: usize = 4096;

pub struct Transport {
    io: Box<dyn Io>,
    /// bytes received but not consumed yet
    recv_buf: Vec<u8>,
    trace: Box<dyn Trace>,
    rng: Box<dyn CryptoRng>,
    seq_recv: u32,
    seq_send: u32,
    last_recv_seq: u32,
    session_id: Option<[u8; 32]>,
    recv_cipher: Option<CipherState>,
    send_cipher: Option<CipherState>,
}

impl Transport {
    pub fn new(io: Box<dyn Io>, rng: Box<dyn CryptoRng>) -> Self {
        Self {
            io,
            recv_buf: Vec::new(),
            trace: Box::new(NoTrace),
            rng,
            seq_recv: 0,
            seq_send: 0,
            last_recv_seq: 0,
            session_id: None,
            recv_cipher: None,
            send_cipher: None,
        }
    }

    /// true if received bytes are waiting to be parsed (polling the socket would miss them)
    pub fn has_buffered(&self) -> bool {
        !self.recv_buf.is_empty()
    }

    pub fn exchange_versions(&mut self, server_version: &str) -> Result<String> {
        self.io
            .write_all(format!("{server_version}\r\n").as_bytes())?;

        // bytes after the line stay in recv_buf for the first packet
        let line = loop {
            let limit = self.recv_buf.len().min(MAX_VERSION_LINE);
            if let Some(i) = self.recv_buf[..limit].iter().position(|&b| b == b'\n') {
                break self.recv_buf.drain(..=i).collect::<Vec<u8>>();
            }
            if self.recv_buf.len() >= MAX_VERSION_LINE {
                return Err(SshError::InvalidVersion);
            }
            if read_more(&mut *self.io, &mut self.recv_buf)? == 0 {
                return Err(if self.recv_buf.is_empty() {
                    SshError::Disconnected
                } else {
                    SshError::InvalidVersion
                });
            }
        };
        let line = str::from_utf8(&line).map_err(|_| SshError::InvalidVersion)?;

        let client_version = line.trim_end_matches(['\r', '\n']);
        if !client_version.starts_with(PROTO_VERSION) {
            return Err(SshError::InvalidVersion);
        }

        Ok(client_version.to_string())
    }

    pub fn set_trace(&mut self, trace: Box<dyn Trace>) {
        self.trace = trace;
    }

    pub(crate) fn rng(&mut self) -> &mut dyn CryptoRng {
        &mut *self.rng
    }

    pub fn set_session_id(&mut self, h: [u8; 32]) -> [u8; 32] {
        *self.session_id.get_or_insert(h)
    }

    pub fn set_send_cipher(&mut self, cipher: CipherState) {
        self.send_cipher = Some(cipher);
    }

    pub fn set_recv_cipher(&mut self, cipher: CipherState) {
        self.recv_cipher = Some(cipher);
    }

    pub fn send(&mut self, msg: &Message) -> Result<()> {
        self.write_payload(&msg.encode())?;
        self.trace.send(msg);
        Ok(())
    }

    pub fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            let payload = self.read_payload()?;
            let msg = match Message::decode(&payload) {
                Ok(msg) => msg,
                Err(SshError::UnknownMessage(n)) => {
                    self.trace.recv_unknown(n);
                    self.send_unimplemented()?;
                    continue;
                }
                Err(e) => return Err(e),
            };
            self.trace.recv(&msg);

            match msg {
                Message::Ignore | Message::Debug { .. } | Message::Unimplemented { .. } => continue,
                Message::Disconnect {
                    reason,
                    description,
                } => {
                    return Err(SshError::PeerDisconnected {
                        reason,
                        description: description.to_string(),
                    });
                }
                _ => return Ok(payload),
            }
        }
    }

    fn send_unimplemented(&mut self) -> Result<()> {
        self.send(&Message::Unimplemented {
            seq: self.last_recv_seq,
        })
    }

    fn read_payload(&mut self) -> Result<Vec<u8>> {
        let packet = match &mut self.recv_cipher {
            Some(cipher) => {
                read_encrypted_packet(&mut *self.io, &mut self.recv_buf, cipher, self.seq_recv)
            }
            None => read_plain_packet(&mut *self.io, &mut self.recv_buf),
        }?;

        let mut d = Decoder::new(&packet);
        let padding_length = d.u8()? as usize;
        if padding_length < 4 {
            return Err(SshError::InvalidPadding);
        }

        let payload_length = packet
            .len()
            .checked_sub(padding_length + 1)
            .ok_or(SshError::InvalidPadding)?;

        let payload = d.bytes(payload_length)?.to_vec();

        self.last_recv_seq = self.seq_recv;
        self.seq_recv = self.seq_recv.wrapping_add(1);
        Ok(payload)
    }

    pub fn write_payload(&mut self, payload: &[u8]) -> Result<()> {
        let block_size = if self.send_cipher.is_some() {
            BLOCK_SIZE
        } else {
            PLAIN_BLOCK_SIZE
        };

        let mut padding_length = block_size - (5 + payload.len()) % block_size;
        if padding_length < 4 {
            padding_length += block_size;
        }
        let mut padding = vec![0; padding_length];
        self.rng().fill_bytes(&mut padding);

        let packet_length = 1 + payload.len() + padding_length;

        let mut packet = Encoder::new()
            .u32(packet_length as u32)
            .u8(padding_length as u8)
            .raw(payload)
            .raw(&padding)
            .finish();

        if let Some(send_cipher) = &mut self.send_cipher {
            let mac = send_cipher.mac(self.seq_send, &packet);
            send_cipher.apply(&mut packet);
            packet.extend(mac);
        }

        self.io.write_all(&packet)?;
        self.seq_send = self.seq_send.wrapping_add(1);
        Ok(())
    }
}

fn check_packet_length(packet_length: u32, block_size: usize) -> Result<usize> {
    let total = packet_length as usize + 4;
    if packet_length > MAX_PACKET_LENGTH || total < block_size || !total.is_multiple_of(block_size)
    {
        return Err(SshError::InvalidDecodeLength(packet_length as usize));
    }
    Ok(packet_length as usize)
}

/// append whatever `io` returns to `buf`; returns the number of bytes read (0 on EOF)
fn read_more(io: &mut dyn Io, buf: &mut Vec<u8>) -> Result<usize> {
    let mut chunk = [0u8; READ_CHUNK];
    let n = io.read(&mut chunk)?;
    buf.extend_from_slice(&chunk[..n]);
    Ok(n)
}

/// fill `out` from `buf`, reading from `io` until enough bytes are buffered
fn read_exact(io: &mut dyn Io, buf: &mut Vec<u8>, out: &mut [u8]) -> Result<()> {
    while buf.len() < out.len() {
        if read_more(io, buf)? == 0 {
            return Err(SshError::Disconnected);
        }
    }
    out.copy_from_slice(&buf[..out.len()]);
    buf.drain(..out.len());
    Ok(())
}

fn read_plain_packet(io: &mut dyn Io, buf: &mut Vec<u8>) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    read_exact(io, buf, &mut len_buf)?;
    let packet_length = check_packet_length(u32::from_be_bytes(len_buf), PLAIN_BLOCK_SIZE)?;

    let mut packet = vec![0u8; packet_length];
    read_exact(io, buf, &mut packet)?;
    Ok(packet)
}

fn read_encrypted_packet(
    io: &mut dyn Io,
    buf: &mut Vec<u8>,
    cipher: &mut CipherState,
    seq: u32,
) -> Result<Vec<u8>> {
    let mut packet = vec![0u8; BLOCK_SIZE];
    read_exact(io, buf, &mut packet)?;
    cipher.apply(&mut packet);

    let len_bytes: [u8; 4] = packet[..4]
        .try_into()
        .expect("block is longer than 4 bytes");
    let packet_length = check_packet_length(u32::from_be_bytes(len_bytes), BLOCK_SIZE)?;

    packet.resize(packet_length + 4, 0);
    read_exact(io, buf, &mut packet[BLOCK_SIZE..])?;
    cipher.apply(&mut packet[BLOCK_SIZE..]);

    let mut tag = [0u8; MAC_SIZE];
    read_exact(io, buf, &mut tag)?;
    if !cipher.verify(seq, &packet, &tag) {
        return Err(SshError::MacMismatch);
    }

    packet.drain(..4);
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::IoError;

    /// returns at most one byte per read, like a socket delivering tiny segments
    struct OneByteIo {
        input: Vec<u8>,
        pos: usize,
    }

    impl Io for OneByteIo {
        fn read(&mut self, buf: &mut [u8]) -> std::result::Result<usize, IoError> {
            let Some(&b) = self.input.get(self.pos) else {
                return Ok(0);
            };
            buf[0] = b;
            self.pos += 1;
            Ok(1)
        }

        fn write_all(&mut self, _buf: &[u8]) -> std::result::Result<(), IoError> {
            Ok(())
        }
    }

    struct ZeroRng;

    impl rand_core::TryRng for ZeroRng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
            Ok(0)
        }

        fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
            Ok(0)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
            dst.fill(0);
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for ZeroRng {}

    fn transport(input: &[u8]) -> Transport {
        let io = OneByteIo {
            input: input.to_vec(),
            pos: 0,
        };
        Transport::new(Box::new(io), Box::new(ZeroRng))
    }

    #[test]
    fn bytes_after_version_line_are_kept_for_first_packet() {
        let mut input = b"SSH-2.0-test\r\n".to_vec();
        // packet_length = 12, padding_length = 4, payload = 7 bytes
        input.extend([0, 0, 0, 12, 4]);
        input.extend(b"payload");
        input.extend([0; 4]);

        let mut t = transport(&input);
        assert_eq!(
            t.exchange_versions("SSH-2.0-sekisho").unwrap(),
            "SSH-2.0-test"
        );
        assert_eq!(t.read_payload().unwrap(), b"payload");
    }

    #[test]
    fn eof_is_disconnect() {
        let mut t = transport(b"");
        assert!(matches!(
            t.exchange_versions("SSH-2.0-sekisho"),
            Err(SshError::Disconnected)
        ));

        let mut t = transport(b"SSH-2.0-test\r\n\0\0");
        t.exchange_versions("SSH-2.0-sekisho").unwrap();
        assert!(matches!(t.read_payload(), Err(SshError::Disconnected)));
    }

    #[test]
    fn version_line_cut_off_by_eof_is_invalid() {
        let mut t = transport(b"SSH-2.0-te");
        assert!(matches!(
            t.exchange_versions("SSH-2.0-sekisho"),
            Err(SshError::InvalidVersion)
        ));
    }

    #[test]
    fn packet_length_must_fill_whole_blocks() {
        // 4 + 12 = 16: one AES block
        assert_eq!(check_packet_length(12, BLOCK_SIZE).ok(), Some(12));
        assert!(check_packet_length(13, BLOCK_SIZE).is_err());
        // 4 + 4 = 8: one plaintext block
        assert_eq!(check_packet_length(4, PLAIN_BLOCK_SIZE).ok(), Some(4));
        assert!(check_packet_length(4, BLOCK_SIZE).is_err());
        assert!(check_packet_length(MAX_PACKET_LENGTH + 4, PLAIN_BLOCK_SIZE).is_err());
    }
}
