use alloc::vec::Vec;
use core::fmt;

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey};

use crate::{
    cipher::CipherState,
    encoder::Encoder,
    error::{Result, SshError},
    keys::DirectionKeys,
    message::{Bytes, KexInit, Message},
    transport::Transport,
};

const KEX: &[&str] = &["curve25519-sha256", "curve25519-sha256@libssh.org"];
const HOST_KEY: &[&str] = &["ssh-ed25519"];
const CIPHER: &[&str] = &["aes128-ctr"];
const MAC: &[&str] = &["hmac-sha2-256"];
const COMPRESSION: &[&str] = &["none"];

#[derive(Debug, Clone, Copy)]
pub struct Algorithms {
    pub kex: &'static str,
    pub host_key: &'static str,
    pub cipher_c2s: &'static str,
    pub cipher_s2c: &'static str,
    pub mac_c2s: &'static str,
    pub mac_s2c: &'static str,
    pub compression_c2s: &'static str,
    pub compression_s2c: &'static str,
}

impl fmt::Display for Algorithms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "kex={} host_key={} cipher={}/{} mac={}/{} compression={}/{}",
            self.kex,
            self.host_key,
            self.cipher_c2s,
            self.cipher_s2c,
            self.mac_c2s,
            self.mac_s2c,
            self.compression_c2s,
            self.compression_s2c,
        )
    }
}

fn negotiate(client: &[&str], server: &[&'static str]) -> Option<&'static str> {
    client
        .iter()
        .find_map(|c| server.iter().find(|s| *s == c).copied())
}

fn pick(kind: &'static str, client: &[&str], server: &[&'static str]) -> Result<&'static str> {
    negotiate(client, server).ok_or(SshError::NoMatchingAlgorithm(kind))
}

pub fn key_exchange(
    t: &mut Transport,
    host_key: &SigningKey,
    v_c: &str,
    v_s: &str,
) -> Result<Algorithms> {
    // send server KEXINIT
    let mut cookie = [0u8; 16];
    t.rng().fill_bytes(&mut cookie);
    let server_kex_init = KexInit {
        cookie: Bytes(&cookie),
        kex_algorithms: KEX.to_vec(),
        server_host_key_algorithms: HOST_KEY.to_vec(),
        encryption_algorithms_c2s: CIPHER.to_vec(),
        encryption_algorithms_s2c: CIPHER.to_vec(),
        mac_algorithms_c2s: MAC.to_vec(),
        mac_algorithms_s2c: MAC.to_vec(),
        compression_algorithms_c2s: COMPRESSION.to_vec(),
        compression_algorithms_s2c: COMPRESSION.to_vec(),
        languages_c2s: Vec::new(),
        languages_s2c: Vec::new(),
        first_kex_packet_follows: false,
        reserved: 0,
    };
    // I_S must be the exact bytes we sent, so encode once and keep them
    let i_s = Message::KexInit(server_kex_init).encode();
    t.write_payload(&i_s)?;

    // receive client KEXINIT
    let i_c = t.recv()?;
    let Message::KexInit(c) = Message::decode(&i_c)? else {
        return Err(SshError::UnexpectedMessage(i_c[0]));
    };
    if c.first_kex_packet_follows {
        return Err(SshError::KexFailed);
    }
    let algorithms = Algorithms {
        kex: pick("kex", &c.kex_algorithms, KEX)?,
        host_key: pick("host key", &c.server_host_key_algorithms, HOST_KEY)?,
        cipher_c2s: pick("cipher c2s", &c.encryption_algorithms_c2s, CIPHER)?,
        cipher_s2c: pick("cipher s2c", &c.encryption_algorithms_s2c, CIPHER)?,
        mac_c2s: pick("mac c2s", &c.mac_algorithms_c2s, MAC)?,
        mac_s2c: pick("mac s2c", &c.mac_algorithms_s2c, MAC)?,
        compression_c2s: pick(
            "compression c2s",
            &c.compression_algorithms_c2s,
            COMPRESSION,
        )?,
        compression_s2c: pick(
            "compression s2c",
            &c.compression_algorithms_s2c,
            COMPRESSION,
        )?,
    };

    // receive client ECDH_INIT
    let payload = t.recv()?;
    let Message::KexEcdhInit { q_c } = Message::decode(&payload)? else {
        return Err(SshError::UnexpectedMessage(payload[0]));
    };

    // send server ECDH_REPLY
    let secret = EphemeralSecret::random_from_rng(t.rng());
    let q_s = PublicKey::from(&secret);
    let k = secret.diffie_hellman(&PublicKey::from(*q_c.0));
    if !k.was_contributory() {
        return Err(SshError::KexFailed);
    }

    let k_s = Encoder::new()
        .utf8(algorithms.host_key)
        .string(host_key.verifying_key().as_bytes())
        .finish();

    let h_input = Encoder::new()
        .utf8(v_c)
        .utf8(v_s)
        .string(&i_c)
        .string(&i_s)
        .string(&k_s)
        .string(q_c.0)
        .string(q_s.as_bytes())
        .mpint(k.as_bytes())
        .finish();
    let h: [u8; 32] = Sha256::digest(&h_input).into();
    let session_id = t.set_session_id(h);

    let sig_blob = Encoder::new()
        .utf8(algorithms.host_key)
        .string(&host_key.sign(&h).to_bytes())
        .finish();

    t.send(&Message::KexEcdhReply {
        k_s: Bytes(&k_s),
        q_s: Bytes(q_s.as_bytes()),
        sig_blob: Bytes(&sig_blob),
    })?;

    // NEWKEYS
    let (c2s, s2c) = derive_keys(k.as_bytes(), &h, &session_id);

    t.send(&Message::NewKeys)?;
    t.set_send_cipher(CipherState::new(
        algorithms.cipher_s2c,
        algorithms.mac_s2c,
        &s2c,
    )?);

    let payload = t.recv()?;
    let Message::NewKeys = Message::decode(&payload)? else {
        return Err(SshError::UnexpectedMessage(payload[0]));
    };

    t.set_recv_cipher(CipherState::new(
        algorithms.cipher_c2s,
        algorithms.mac_c2s,
        &c2s,
    )?);
    Ok(algorithms)
}

fn derive_keys(k: &[u8], h: &[u8; 32], session_id: &[u8; 32]) -> (DirectionKeys, DirectionKeys) {
    let hash = |letter: u8| -> [u8; 32] {
        let input = Encoder::new()
            .mpint(k)
            .raw(h)
            .u8(letter)
            .raw(session_id)
            .finish();
        Sha256::digest(&input).into()
    };

    let c2s_keys = DirectionKeys {
        iv: hash(b'A')[..16].try_into().unwrap(),
        enc: hash(b'C')[..16].try_into().unwrap(),
        mac: hash(b'E'),
    };
    let s2c_keys = DirectionKeys {
        iv: hash(b'B')[..16].try_into().unwrap(),
        enc: hash(b'D')[..16].try_into().unwrap(),
        mac: hash(b'F'),
    };

    (c2s_keys, s2c_keys)
}

#[cfg(test)]
mod tests {
    use super::negotiate;

    #[test]
    fn negotiate_prefers_client_order() {
        let server = &["b", "a"];
        assert_eq!(negotiate(&["a", "b"], server), Some("a"));
        assert_eq!(negotiate(&["x", "b"], server), Some("b"));
        assert_eq!(negotiate(&["x", "y"], server), None);
    }
}
