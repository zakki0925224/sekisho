use aes::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::{
    error::{Result, SshError},
    keys::DirectionKeys,
};

type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;
type HmacSha256 = Hmac<Sha256>;

pub const BLOCK_SIZE: usize = 16;
pub const MAC_SIZE: usize = 32;

pub struct CipherState {
    ctr: Aes128Ctr,
    mac_key: [u8; 32],
}

impl CipherState {
    pub fn new(cipher: &str, mac: &str, keys: &DirectionKeys) -> Result<Self> {
        match (cipher, mac) {
            ("aes128-ctr", "hmac-sha2-256") => Ok(Self {
                ctr: Aes128Ctr::new(&keys.enc.into(), &keys.iv.into()),
                mac_key: keys.mac,
            }),
            _ => Err(SshError::NoMatchingAlgorithm("cipher/mac")),
        }
    }

    pub fn apply(&mut self, buf: &mut [u8]) {
        self.ctr.apply_keystream(buf);
    }

    fn hmac(&self, seq: u32, packet: &[u8]) -> HmacSha256 {
        let mut m = <HmacSha256 as KeyInit>::new_from_slice(&self.mac_key)
            .expect("HMAC accepts any key length");
        m.update(&seq.to_be_bytes());
        m.update(packet);
        m
    }

    pub fn mac(&self, seq: u32, packet: &[u8]) -> [u8; MAC_SIZE] {
        self.hmac(seq, packet).finalize().into_bytes().into()
    }

    pub fn verify(&self, seq: u32, packet: &[u8], tag: &[u8]) -> bool {
        self.hmac(seq, packet).verify_slice(tag).is_ok()
    }
}
