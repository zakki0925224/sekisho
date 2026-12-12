use crate::{
    decoder::Decoder,
    encoder::Encoder,
    error::{Result, SshError},
};

pub const MSG_DISCONNECT: u8 = 1;
pub const MSG_IGNORE: u8 = 2;
pub const MSG_UNIMPLEMENTED: u8 = 3;
pub const MSG_DEBUG: u8 = 4;
pub const MSG_SERVICE_REQUEST: u8 = 5;
pub const MSG_SERVICE_ACCEPT: u8 = 6;
pub const MSG_KEXINIT: u8 = 20;
pub const MSG_NEWKEYS: u8 = 21;
pub const MSG_KEX_ECDH_INIT: u8 = 30;
pub const MSG_KEX_ECDH_REPLY: u8 = 31;

#[derive(Debug, Clone)]
pub struct KexInit<'a> {
    pub cookie: &'a [u8; 16],
    pub kex_algorithms: Vec<&'a str>,
    pub server_host_key_algorithms: Vec<&'a str>,
    pub encryption_algorithms_c2s: Vec<&'a str>,
    pub encryption_algorithms_s2c: Vec<&'a str>,
    pub mac_algorithms_c2s: Vec<&'a str>,
    pub mac_algorithms_s2c: Vec<&'a str>,
    pub compression_algorithms_c2s: Vec<&'a str>,
    pub compression_algorithms_s2c: Vec<&'a str>,
    pub languages_c2s: Vec<&'a str>,
    pub languages_s2c: Vec<&'a str>,
    pub first_kex_packet_follows: bool,
    pub reserved: u32,
}

impl<'a> KexInit<'a> {
    pub fn decode(payload: &'a [u8]) -> Result<Self> {
        let mut d = Decoder::new(payload);

        let msg = d.u8()?;
        if msg != MSG_KEXINIT {
            return Err(SshError::UnexpectedMessage(msg));
        }

        let cookie = d.array()?;
        let kex_algorithms = d.name_list()?;
        let server_host_key_algorithms = d.name_list()?;
        let encryption_algorithms_c2s = d.name_list()?;
        let encryption_algorithms_s2c = d.name_list()?;
        let mac_algorithms_c2s = d.name_list()?;
        let mac_algorithms_s2c = d.name_list()?;
        let compression_algorithms_c2s = d.name_list()?;
        let compression_algorithms_s2c = d.name_list()?;
        let languages_c2s = d.name_list()?;
        let languages_s2c = d.name_list()?;
        let first_kex_packet_follows = d.bool()?;
        let reserved = d.u32()?;

        Ok(Self {
            cookie,
            kex_algorithms,
            server_host_key_algorithms,
            encryption_algorithms_c2s,
            encryption_algorithms_s2c,
            mac_algorithms_c2s,
            mac_algorithms_s2c,
            compression_algorithms_c2s,
            compression_algorithms_s2c,
            languages_c2s,
            languages_s2c,
            first_kex_packet_follows,
            reserved,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.u8(MSG_KEXINIT);
        e.raw(self.cookie);
        e.name_list(&self.kex_algorithms);
        e.name_list(&self.server_host_key_algorithms);
        e.name_list(&self.encryption_algorithms_c2s);
        e.name_list(&self.encryption_algorithms_s2c);
        e.name_list(&self.mac_algorithms_c2s);
        e.name_list(&self.mac_algorithms_s2c);
        e.name_list(&self.compression_algorithms_c2s);
        e.name_list(&self.compression_algorithms_s2c);
        e.name_list(&self.languages_c2s);
        e.name_list(&self.languages_s2c);
        e.bool(self.first_kex_packet_follows);
        e.u32(self.reserved);

        e.into_inner()
    }
}

#[derive(Debug)]
pub struct KexEcdhInit<'a> {
    pub q_c: &'a [u8; 32],
}

impl<'a> KexEcdhInit<'a> {
    pub fn decode(payload: &'a [u8]) -> Result<Self> {
        let mut d = Decoder::new(payload);

        let msg = d.u8()?;
        if msg != MSG_KEX_ECDH_INIT {
            return Err(SshError::UnexpectedMessage(msg));
        }

        let q_c = d
            .string()?
            .try_into()
            .map_err(|_| SshError::InvalidDecodeLength(payload.len()))?;
        Ok(Self { q_c })
    }
}

#[derive(Debug)]
pub struct KexEcdhReply<'a> {
    pub k_s: &'a [u8],
    pub q_s: &'a [u8; 32],
    pub sig_blob: &'a [u8],
}

impl KexEcdhReply<'_> {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.u8(MSG_KEX_ECDH_REPLY)
            .string(self.k_s)
            .string(self.q_s)
            .string(self.sig_blob);
        e.into_inner()
    }
}

#[derive(Debug)]
pub struct ServiceRequest<'a> {
    pub service_name: &'a str,
}

impl<'a> ServiceRequest<'a> {
    pub fn decode(payload: &'a [u8]) -> Result<Self> {
        let mut d = Decoder::new(payload);

        let msg = d.u8()?;
        if msg != MSG_SERVICE_REQUEST {
            return Err(SshError::UnexpectedMessage(msg));
        }

        let service_name = d.utf8()?;
        Ok(Self { service_name })
    }
}

#[derive(Debug)]
pub struct ServiceAccept<'a> {
    pub service_name: &'a str,
}

impl ServiceAccept<'_> {
    pub fn encode(&self) -> Vec<u8> {
        Encoder::new()
            .u8(MSG_SERVICE_ACCEPT)
            .utf8(self.service_name)
            .finish()
    }
}
