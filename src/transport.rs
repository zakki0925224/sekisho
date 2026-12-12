use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
};

use crate::{
    cipher::{BLOCK_SIZE, CipherState, MAC_SIZE},
    decoder::Decoder,
    encoder::Encoder,
    error::{Result, SshError},
    message::Message,
};

const PROTO_VERSION: &str = "SSH-2.0-";
const MAX_PACKET_LENGTH: u32 = 35000;
const MAX_VERSION_LINE: usize = 255;
/// block size before NEWKEYS (RFC 4253 6)
const PLAIN_BLOCK_SIZE: usize = 8;

pub struct Transport {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    peer_addr: SocketAddr,
    seq_recv: u32,
    seq_send: u32,
    last_recv_seq: u32,
    session_id: Option<[u8; 32]>,
    recv_cipher: Option<CipherState>,
    send_cipher: Option<CipherState>,
}

impl Transport {
    pub fn new(stream: TcpStream) -> Result<Self> {
        let writer = stream.try_clone()?;
        let peer_addr = stream.peer_addr()?;

        Ok(Self {
            reader: BufReader::new(stream),
            writer,
            peer_addr,
            seq_recv: 0,
            seq_send: 0,
            last_recv_seq: 0,
            session_id: None,
            recv_cipher: None,
            send_cipher: None,
        })
    }

    pub fn exchange_versions(&mut self, server_version: &str) -> Result<String> {
        self.writer
            .write_all(format!("{server_version}\r\n").as_bytes())?;

        let mut line = String::new();
        let n = (&mut self.reader)
            .take(MAX_VERSION_LINE as u64)
            .read_line(&mut line)?;
        if n == 0 {
            return Err(SshError::Disconnected);
        }
        if !line.ends_with('\n') {
            return Err(SshError::InvalidVersion);
        }

        let client_version = line.trim_end_matches(['\r', '\n']);
        if !client_version.starts_with(PROTO_VERSION) {
            return Err(SshError::InvalidVersion);
        }

        Ok(client_version.to_string())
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
        self.write_payload(&msg.encode())
    }

    pub fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            let payload = self.read_payload()?;
            let msg = match Message::decode(&payload) {
                Ok(msg) => msg,
                Err(SshError::UnknownMessage(n)) => {
                    println!("[{}] recv: unknown message {n}", self.peer_addr);
                    self.send_unimplemented()?;
                    continue;
                }
                Err(e) => return Err(e),
            };
            println!("[{}] recv: {msg:?}", self.peer_addr);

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
            Some(cipher) => read_encrypted_packet(&mut self.reader, cipher, self.seq_recv),
            None => read_plain_packet(&mut self.reader),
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
        getrandom::fill(&mut padding).map_err(io::Error::other)?;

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

        self.writer.write_all(&packet)?;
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

fn read_plain_packet(r: &mut impl Read) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let packet_length = check_packet_length(u32::from_be_bytes(len_buf), PLAIN_BLOCK_SIZE)?;

    let mut packet = vec![0u8; packet_length];
    r.read_exact(&mut packet)?;
    Ok(packet)
}

fn read_encrypted_packet(r: &mut impl Read, cipher: &mut CipherState, seq: u32) -> Result<Vec<u8>> {
    let mut packet = vec![0u8; BLOCK_SIZE];
    r.read_exact(&mut packet)?;
    cipher.apply(&mut packet);

    let len_bytes: [u8; 4] = packet[..4]
        .try_into()
        .expect("block is longer than 4 bytes");
    let packet_length = check_packet_length(u32::from_be_bytes(len_bytes), BLOCK_SIZE)?;

    packet.resize(packet_length + 4, 0);
    r.read_exact(&mut packet[BLOCK_SIZE..])?;
    cipher.apply(&mut packet[BLOCK_SIZE..]);

    let mut tag = [0u8; MAC_SIZE];
    r.read_exact(&mut tag)?;
    if !cipher.verify(seq, &packet, &tag) {
        return Err(SshError::MacMismatch);
    }

    packet.drain(..4);
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;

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
