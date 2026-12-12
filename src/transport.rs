use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::TcpStream,
};

use crate::{
    cipher::CipherState,
    decoder::Decoder,
    encoder::Encoder,
    error::{Result, SshError},
};

const PROTO_VERSION: &str = "SSH-2.0-";
const MAX_PACKET_LENGTH: u32 = 35000;
const MAX_VERSION_LINE: usize = 255;
const BLOCK_SIZE: usize = 16;
const MAC_SIZE: usize = 32;

pub struct Transport {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    seq_recv: u32,
    seq_send: u32,
    pub session_id: Option<[u8; 32]>,
    pub recv_cipher: Option<CipherState>,
    pub send_cipher: Option<CipherState>,
}

impl Transport {
    pub fn new(stream: TcpStream) -> Result<Self> {
        let writer = stream.try_clone()?;

        Ok(Self {
            reader: BufReader::new(stream),
            writer,
            seq_recv: 0,
            seq_send: 0,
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

    pub fn read_payload(&mut self) -> Result<Vec<u8>> {
        let packet = if self.recv_cipher.is_some() {
            self.read_encrypted_packet()
        } else {
            self.read_plain_packet()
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

        self.seq_recv = self.seq_recv.wrapping_add(1);
        Ok(payload)
    }

    pub fn write_payload(&mut self, payload: &[u8]) -> Result<()> {
        let block_size = if self.send_cipher.is_some() {
            BLOCK_SIZE
        } else {
            8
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

    fn read_plain_packet(&mut self) -> Result<Vec<u8>> {
        let mut len_buf = [0u8; 4];
        self.reader.read_exact(&mut len_buf)?;
        let packet_length = u32::from_be_bytes(len_buf);
        if packet_length > MAX_PACKET_LENGTH {
            return Err(SshError::InvalidDecodeLength(packet_length as usize));
        }

        let mut packet = vec![0u8; packet_length as usize];
        self.reader.read_exact(&mut packet)?;
        return Ok(packet);
    }

    fn read_encrypted_packet(&mut self) -> Result<Vec<u8>> {
        let recv_cipher_mut = self.recv_cipher.as_mut().unwrap();

        let mut block = [0u8; BLOCK_SIZE];
        self.reader.read_exact(&mut block)?;

        // decryption
        recv_cipher_mut.apply(&mut block);
        let packet_length = u32::from_be_bytes(block[..4].try_into().unwrap());
        if packet_length > MAX_PACKET_LENGTH || packet_length as usize + 4 < BLOCK_SIZE {
            return Err(SshError::InvalidDecodeLength(packet_length as usize));
        }

        let mut remaining_packets = vec![0u8; packet_length as usize + 4 - BLOCK_SIZE];
        self.reader.read_exact(&mut remaining_packets)?;
        recv_cipher_mut.apply(&mut remaining_packets);

        let mut tag = [0u8; MAC_SIZE];
        self.reader.read_exact(&mut tag)?;

        let packet = [block.as_slice(), &remaining_packets].concat();
        // verify
        if !recv_cipher_mut.verify(self.seq_recv, &packet, &tag) {
            return Err(SshError::MacMismatch);
        }

        return Ok((&packet[4..]).to_vec());
    }
}
