use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
};

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey};

use crate::{
    decoder::Decoder,
    encoder::Encoder,
    error::{Result, SshError},
    message::{KexEcdhInit, KexEcdhReply, KexInit},
};

mod decoder;
mod encoder;
mod error;
mod message;

const PROTO_VERSION: &str = "SSH-2.0-";
const SERVER_VERSION: &str = "sekisho_0.1";

fn load_or_generate_host_key(path: &Path) -> io::Result<SigningKey> {
    let seed: [u8; 32] = match fs::read(path) {
        Ok(bytes) => bytes.try_into().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "host key seed must be 32 bytes")
        })?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).map_err(io::Error::other)?;
            fs::write(path, seed)?;
            seed
        }
        Err(e) => return Err(e),
    };
    Ok(SigningKey::from_bytes(&seed))
}

fn read_array<const N: usize>(r: &mut impl Read) -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn read_payload(r: &mut impl Read) -> Result<Vec<u8>> {
    let packet_length = u32::from_be_bytes(read_array(r)?);
    if packet_length > 35000 {
        return Err(SshError::InvalidDecodeLength(packet_length as usize));
    }

    let mut packet = vec![0u8; packet_length as usize];
    r.read_exact(&mut packet)?;
    let mut d = Decoder::new(&packet);
    let padding_length = d.u8()? as usize;
    let payload_length = packet
        .len()
        .checked_sub(padding_length + 1)
        .ok_or(SshError::InvalidPadding)?;

    if padding_length < 4 {
        return Err(SshError::InvalidPadding);
    }

    Ok(d.bytes(payload_length)?.to_vec())
}

fn write_payload(w: &mut impl Write, payload: &[u8]) -> Result<()> {
    let mut padding_length = 8 - (5 + payload.len()) % 8;
    if padding_length < 4 {
        padding_length += 8;
    }

    let packet_length = 1 + payload.len() + padding_length;

    let mut e = Encoder::new();
    e.u32(packet_length as u32);
    e.u8(padding_length as u8);
    e.raw(payload);
    e.raw(&vec![0; padding_length]);
    w.write_all(&e.into_inner())?;

    Ok(())
}

fn handle(stream: TcpStream, host_key: &SigningKey) -> Result<()> {
    let peer_addr = stream.peer_addr()?;
    println!("[{}] connected", peer_addr);

    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);

    // 1. version exchange
    // 1.1. send server version strings
    let server_version = format!("{PROTO_VERSION}{SERVER_VERSION}");
    writer.write_all(format!("{server_version}\r\n").as_bytes())?;

    // 1.2. receive client version strings
    let mut buf = String::new();
    let read_len = reader.read_line(&mut buf)?;
    if read_len == 0 {
        return Err(SshError::Disconnected);
    }

    let client_version = buf.trim_end_matches(['\r', '\n']);
    if !client_version.starts_with(PROTO_VERSION) {
        return Err(SshError::InvalidVersion);
    }

    // 2. key exchange
    // 2.1. receive client KEXINIT
    let i_c = read_payload(&mut reader)?;
    let _ = KexInit::decode(&i_c)?;

    // 2.2. send server KEXINIT
    let server_kex_init = KexInit {
        cookie: &[0; 16],
        kex_algorithms: ["curve25519-sha256"].to_vec(),
        server_host_key_algorithms: ["ssh-ed25519"].to_vec(),
        encryption_algorithms_c2s: ["aes128-ctr"].to_vec(),
        encryption_algorithms_s2c: ["aes128-ctr"].to_vec(),
        mac_algorithms_c2s: ["hmac-sha2-256"].to_vec(),
        mac_algorithms_s2c: ["hmac-sha2-256"].to_vec(),
        compression_algorithms_c2s: ["none"].to_vec(),
        compression_algorithms_s2c: ["none"].to_vec(),
        languages_c2s: Vec::new(),
        languages_s2c: Vec::new(),
        first_kex_packet_follows: false,
        reserved: 0,
    };
    let i_s = server_kex_init.encode();

    write_payload(&mut writer, &i_s)?;

    // 2.3. receive client ECDH_INIT
    let payload = read_payload(&mut reader)?;
    let client_ecdh_init = KexEcdhInit::decode(&payload)?;
    let q_c = client_ecdh_init.q_c;

    // 2.4. send server ECDH_REPLY
    let secret = EphemeralSecret::random();
    let q_s = PublicKey::from(&secret);
    let k = secret.diffie_hellman(&PublicKey::from(*q_c));
    if !k.was_contributory() {
        return Err(SshError::KexFailed);
    }

    let k_s = Encoder::new()
        .utf8("ssh-ed25519")
        .string(host_key.verifying_key().as_bytes())
        .finish();

    let h = Sha256::digest(
        Encoder::new()
            .utf8(client_version) // V_C
            .utf8(&server_version) // V_S
            .string(&i_c)
            .string(&i_s)
            .string(&k_s)
            .string(q_c)
            .string(q_s.as_bytes())
            .mpint(k.as_bytes())
            .as_slice(),
    );

    let sig_blob = Encoder::new()
        .utf8("ssh-ed25519")
        .string(&host_key.sign(&h).to_bytes())
        .finish();
    let server_ecdh_reply = KexEcdhReply {
        k_s: &k_s,
        q_s: q_s.as_bytes(),
        sig_blob: &sig_blob,
    };
    write_payload(&mut writer, &server_ecdh_reply.encode())?;

    // 2.5. receive client NEWKEYS

    // 2.6. send server NEWKEYS

    // 3. encrypted

    // 4. user authentication

    // 5. session

    Ok(())
}

fn main() -> Result<()> {
    let host_key = load_or_generate_host_key(Path::new("host_key.seed"))?;

    let listener = TcpListener::bind("127.0.0.1:2222")?;
    for stream in listener.incoming() {
        if let Err(e) = handle(stream?, &host_key) {
            eprintln!("{}", e);
        }
    }

    Ok(())
}
