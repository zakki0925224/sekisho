use alloc::vec::Vec;
use core::{fmt, ops::Deref};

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
pub const MSG_USERAUTH_REQUEST: u8 = 50;
pub const MSG_USERAUTH_FAILURE: u8 = 51;
pub const MSG_USERAUTH_SUCCESS: u8 = 52;
pub const MSG_GLOBAL_REQUEST: u8 = 80;
pub const MSG_CHANNEL_OPEN: u8 = 90;
pub const MSG_REQUEST_SUCCESS: u8 = 81;
pub const MSG_REQUEST_FAILURE: u8 = 82;
pub const MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
pub const MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
pub const MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
pub const MSG_CHANNEL_DATA: u8 = 94;
pub const MSG_CHANNEL_EXTENDED_DATA: u8 = 95;
pub const MSG_CHANNEL_EOF: u8 = 96;
pub const MSG_CHANNEL_CLOSE: u8 = 97;
pub const MSG_CHANNEL_REQUEST: u8 = 98;
pub const MSG_CHANNEL_SUCCESS: u8 = 99;
pub const MSG_CHANNEL_FAILURE: u8 = 100;

pub struct Bytes<'a, T: ?Sized = [u8]>(pub &'a T);

impl<T: ?Sized + AsRef<[u8]>> fmt::Debug for Bytes<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "b\"{}\"", self.0.as_ref().escape_ascii())
    }
}

impl<T: ?Sized> Deref for Bytes<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0
    }
}

impl<T: ?Sized> Clone for Bytes<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: ?Sized> Copy for Bytes<'_, T> {}

impl<T: ?Sized + PartialEq> PartialEq for Bytes<'_, T> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

#[derive(Debug, Clone)]
pub struct KexInit<'a> {
    pub cookie: Bytes<'a, [u8; 16]>,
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
    fn decode_body(d: &mut Decoder<'a>) -> Result<Self> {
        Ok(Self {
            cookie: Bytes(d.array()?),
            kex_algorithms: d.name_list()?,
            server_host_key_algorithms: d.name_list()?,
            encryption_algorithms_c2s: d.name_list()?,
            encryption_algorithms_s2c: d.name_list()?,
            mac_algorithms_c2s: d.name_list()?,
            mac_algorithms_s2c: d.name_list()?,
            compression_algorithms_c2s: d.name_list()?,
            compression_algorithms_s2c: d.name_list()?,
            languages_c2s: d.name_list()?,
            languages_s2c: d.name_list()?,
            first_kex_packet_follows: d.bool()?,
            reserved: d.u32()?,
        })
    }

    fn encode_body<'e>(&self, e: &'e mut Encoder) -> &'e mut Encoder {
        e.raw(self.cookie.0)
            .name_list(&self.kex_algorithms)
            .name_list(&self.server_host_key_algorithms)
            .name_list(&self.encryption_algorithms_c2s)
            .name_list(&self.encryption_algorithms_s2c)
            .name_list(&self.mac_algorithms_c2s)
            .name_list(&self.mac_algorithms_s2c)
            .name_list(&self.compression_algorithms_c2s)
            .name_list(&self.compression_algorithms_s2c)
            .name_list(&self.languages_c2s)
            .name_list(&self.languages_s2c)
            .bool(self.first_kex_packet_follows)
            .u32(self.reserved)
    }
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<&[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| SshError::InvalidDecodeLength(bytes.len()))
}

#[derive(Debug)]
pub enum Message<'a> {
    // ---- transport (RFC 4253) ----
    Disconnect {
        reason: u32,
        description: &'a str,
    },
    Ignore,
    Unimplemented {
        seq: u32,
    },
    Debug {
        always_display: bool,
        message: &'a str,
    },
    ServiceRequest {
        service_name: &'a str,
    },
    ServiceAccept {
        service_name: &'a str,
    },
    KexInit(KexInit<'a>),
    NewKeys,

    // ---- ECDH key exchange (RFC 5656 / RFC 8731) ----
    // message numbers 30-49 are kex-method specific; we only support curve25519
    KexEcdhInit {
        q_c: Bytes<'a, [u8; 32]>,
    },
    KexEcdhReply {
        k_s: Bytes<'a>,
        q_s: Bytes<'a, [u8; 32]>,
        sig_blob: Bytes<'a>,
    },

    // ---- userauth (RFC 4252) ----
    UserauthRequest {
        user: &'a str,
        service: &'a str,
        method: &'a str,
        method_data: Bytes<'a>,
    },
    UserauthFailure {
        methods: Vec<&'a str>,
        partial_success: bool,
    },
    UserauthSuccess,

    // ---- connection (RFC 4254) ----
    GlobalRequest {
        request_name: &'a str,
        want_reply: bool,
        request_data: Bytes<'a>,
    },
    RequestSuccess,
    RequestFailure,
    ChannelOpen {
        channel_type: &'a str,
        sender_channel: u32,
        initial_window_size: u32,
        maximum_packet_size: u32,
        type_data: Bytes<'a>,
    },
    ChannelOpenConfirmation {
        recipient_channel: u32,
        sender_channel: u32,
        initial_window_size: u32,
        maximum_packet_size: u32,
    },
    ChannelOpenFailure {
        recipient_channel: u32,
        reason_code: u32,
        description: &'a str,
    },
    ChannelWindowAdjust {
        recipient_channel: u32,
        bytes_to_add: u32,
    },
    ChannelData {
        recipient_channel: u32,
        data: Bytes<'a>,
    },
    /// data_type_code 1 = stderr
    ChannelExtendedData {
        recipient_channel: u32,
        data_type_code: u32,
        data: Bytes<'a>,
    },
    ChannelEof {
        recipient_channel: u32,
    },
    ChannelClose {
        recipient_channel: u32,
    },
    ChannelRequest {
        recipient_channel: u32,
        request_type: &'a str,
        want_reply: bool,
        request_data: Bytes<'a>,
    },
    ChannelSuccess {
        recipient_channel: u32,
    },
    ChannelFailure {
        recipient_channel: u32,
    },
}

impl<'a> Message<'a> {
    pub fn decode(payload: &'a [u8]) -> Result<Self> {
        let mut d = Decoder::new(payload);
        let msg = match d.u8()? {
            MSG_DISCONNECT => {
                let reason = d.u32()?;
                let description = d.utf8()?;
                let _language = d.string()?;
                Self::Disconnect {
                    reason,
                    description,
                }
            }
            MSG_IGNORE => {
                let _data = d.string()?;
                Self::Ignore
            }
            MSG_UNIMPLEMENTED => Self::Unimplemented { seq: d.u32()? },
            MSG_DEBUG => {
                let always_display = d.bool()?;
                let message = d.utf8()?;
                let _language = d.string()?;
                Self::Debug {
                    always_display,
                    message,
                }
            }
            MSG_SERVICE_REQUEST => Self::ServiceRequest {
                service_name: d.utf8()?,
            },
            MSG_SERVICE_ACCEPT => Self::ServiceAccept {
                service_name: d.utf8()?,
            },
            MSG_KEXINIT => Self::KexInit(KexInit::decode_body(&mut d)?),
            MSG_NEWKEYS => Self::NewKeys,
            MSG_KEX_ECDH_INIT => Self::KexEcdhInit {
                q_c: Bytes(fixed(d.string()?)?),
            },
            MSG_KEX_ECDH_REPLY => Self::KexEcdhReply {
                k_s: Bytes(d.string()?),
                q_s: Bytes(fixed(d.string()?)?),
                sig_blob: Bytes(d.string()?),
            },

            MSG_USERAUTH_REQUEST => Self::UserauthRequest {
                user: d.utf8()?,
                service: d.utf8()?,
                method: d.utf8()?,
                method_data: Bytes(d.rest()),
            },
            MSG_USERAUTH_FAILURE => Self::UserauthFailure {
                methods: d.name_list()?,
                partial_success: d.bool()?,
            },
            MSG_USERAUTH_SUCCESS => Self::UserauthSuccess,

            MSG_GLOBAL_REQUEST => Self::GlobalRequest {
                request_name: d.utf8()?,
                want_reply: d.bool()?,
                request_data: Bytes(d.rest()),
            },
            MSG_REQUEST_SUCCESS => Self::RequestSuccess,
            MSG_REQUEST_FAILURE => Self::RequestFailure,
            MSG_CHANNEL_OPEN => Self::ChannelOpen {
                channel_type: d.utf8()?,
                sender_channel: d.u32()?,
                initial_window_size: d.u32()?,
                maximum_packet_size: d.u32()?,
                type_data: Bytes(d.rest()),
            },
            MSG_CHANNEL_OPEN_CONFIRMATION => Self::ChannelOpenConfirmation {
                recipient_channel: d.u32()?,
                sender_channel: d.u32()?,
                initial_window_size: d.u32()?,
                maximum_packet_size: d.u32()?,
            },
            MSG_CHANNEL_OPEN_FAILURE => {
                let recipient_channel = d.u32()?;
                let reason_code = d.u32()?;
                let description = d.utf8()?;
                let _language = d.string()?;
                Self::ChannelOpenFailure {
                    recipient_channel,
                    reason_code,
                    description,
                }
            }
            MSG_CHANNEL_WINDOW_ADJUST => Self::ChannelWindowAdjust {
                recipient_channel: d.u32()?,
                bytes_to_add: d.u32()?,
            },
            MSG_CHANNEL_DATA => Self::ChannelData {
                recipient_channel: d.u32()?,
                data: Bytes(d.string()?),
            },
            MSG_CHANNEL_EXTENDED_DATA => Self::ChannelExtendedData {
                recipient_channel: d.u32()?,
                data_type_code: d.u32()?,
                data: Bytes(d.string()?),
            },
            MSG_CHANNEL_EOF => Self::ChannelEof {
                recipient_channel: d.u32()?,
            },
            MSG_CHANNEL_CLOSE => Self::ChannelClose {
                recipient_channel: d.u32()?,
            },
            MSG_CHANNEL_REQUEST => Self::ChannelRequest {
                recipient_channel: d.u32()?,
                request_type: d.utf8()?,
                want_reply: d.bool()?,
                request_data: Bytes(d.rest()),
            },
            MSG_CHANNEL_SUCCESS => Self::ChannelSuccess {
                recipient_channel: d.u32()?,
            },
            MSG_CHANNEL_FAILURE => Self::ChannelFailure {
                recipient_channel: d.u32()?,
            },

            n => return Err(SshError::UnknownMessage(n)),
        };
        d.finish()?;
        Ok(msg)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        match self {
            Self::Disconnect {
                reason,
                description,
            } => e.u8(MSG_DISCONNECT).u32(*reason).utf8(description).utf8(""),
            Self::Ignore => e.u8(MSG_IGNORE).string(&[]),
            Self::Unimplemented { seq } => e.u8(MSG_UNIMPLEMENTED).u32(*seq),
            Self::Debug {
                always_display,
                message,
            } => e.u8(MSG_DEBUG).bool(*always_display).utf8(message).utf8(""),
            Self::ServiceRequest { service_name } => e.u8(MSG_SERVICE_REQUEST).utf8(service_name),
            Self::ServiceAccept { service_name } => e.u8(MSG_SERVICE_ACCEPT).utf8(service_name),
            Self::KexInit(k) => k.encode_body(e.u8(MSG_KEXINIT)),
            Self::NewKeys => e.u8(MSG_NEWKEYS),
            Self::KexEcdhInit { q_c } => e.u8(MSG_KEX_ECDH_INIT).string(q_c.0),
            Self::KexEcdhReply { k_s, q_s, sig_blob } => e
                .u8(MSG_KEX_ECDH_REPLY)
                .string(k_s)
                .string(q_s.0)
                .string(sig_blob),

            Self::UserauthRequest {
                user,
                service,
                method,
                method_data,
            } => e
                .u8(MSG_USERAUTH_REQUEST)
                .utf8(user)
                .utf8(service)
                .utf8(method)
                .raw(method_data),
            Self::UserauthFailure {
                methods,
                partial_success,
            } => e
                .u8(MSG_USERAUTH_FAILURE)
                .name_list(methods)
                .bool(*partial_success),
            Self::UserauthSuccess => e.u8(MSG_USERAUTH_SUCCESS),

            Self::GlobalRequest {
                request_name,
                want_reply,
                request_data,
            } => e
                .u8(MSG_GLOBAL_REQUEST)
                .utf8(request_name)
                .bool(*want_reply)
                .raw(request_data),
            Self::RequestSuccess => e.u8(MSG_REQUEST_SUCCESS),
            Self::RequestFailure => e.u8(MSG_REQUEST_FAILURE),
            Self::ChannelOpen {
                channel_type,
                sender_channel,
                initial_window_size,
                maximum_packet_size,
                type_data,
            } => e
                .u8(MSG_CHANNEL_OPEN)
                .utf8(channel_type)
                .u32(*sender_channel)
                .u32(*initial_window_size)
                .u32(*maximum_packet_size)
                .raw(type_data),
            Self::ChannelOpenConfirmation {
                recipient_channel,
                sender_channel,
                initial_window_size,
                maximum_packet_size,
            } => e
                .u8(MSG_CHANNEL_OPEN_CONFIRMATION)
                .u32(*recipient_channel)
                .u32(*sender_channel)
                .u32(*initial_window_size)
                .u32(*maximum_packet_size),
            Self::ChannelOpenFailure {
                recipient_channel,
                reason_code,
                description,
            } => e
                .u8(MSG_CHANNEL_OPEN_FAILURE)
                .u32(*recipient_channel)
                .u32(*reason_code)
                .utf8(description)
                .utf8(""),
            Self::ChannelWindowAdjust {
                recipient_channel,
                bytes_to_add,
            } => e
                .u8(MSG_CHANNEL_WINDOW_ADJUST)
                .u32(*recipient_channel)
                .u32(*bytes_to_add),
            Self::ChannelData {
                recipient_channel,
                data,
            } => e.u8(MSG_CHANNEL_DATA).u32(*recipient_channel).string(data),
            Self::ChannelExtendedData {
                recipient_channel,
                data_type_code,
                data,
            } => e
                .u8(MSG_CHANNEL_EXTENDED_DATA)
                .u32(*recipient_channel)
                .u32(*data_type_code)
                .string(data),
            Self::ChannelEof { recipient_channel } => e.u8(MSG_CHANNEL_EOF).u32(*recipient_channel),
            Self::ChannelClose { recipient_channel } => {
                e.u8(MSG_CHANNEL_CLOSE).u32(*recipient_channel)
            }
            Self::ChannelRequest {
                recipient_channel,
                request_type,
                want_reply,
                request_data,
            } => e
                .u8(MSG_CHANNEL_REQUEST)
                .u32(*recipient_channel)
                .utf8(request_type)
                .bool(*want_reply)
                .raw(request_data),
            Self::ChannelSuccess { recipient_channel } => {
                e.u8(MSG_CHANNEL_SUCCESS).u32(*recipient_channel)
            }
            Self::ChannelFailure { recipient_channel } => {
                e.u8(MSG_CHANNEL_FAILURE).u32(*recipient_channel)
            }
        };
        e.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kexinit_roundtrip() {
        let cookie = [7u8; 16];
        let k = KexInit {
            cookie: Bytes(&cookie),
            kex_algorithms: vec!["curve25519-sha256"],
            server_host_key_algorithms: vec!["ssh-ed25519"],
            encryption_algorithms_c2s: vec!["aes128-ctr"],
            encryption_algorithms_s2c: vec!["aes128-ctr"],
            mac_algorithms_c2s: vec!["hmac-sha2-256"],
            mac_algorithms_s2c: vec!["hmac-sha2-256"],
            compression_algorithms_c2s: vec!["none"],
            compression_algorithms_s2c: vec!["none"],
            languages_c2s: vec![],
            languages_s2c: vec![],
            first_kex_packet_follows: false,
            reserved: 0,
        };
        let bytes = Message::KexInit(k.clone()).encode();
        assert_eq!(bytes[0], MSG_KEXINIT);
        let Message::KexInit(d) = Message::decode(&bytes).unwrap() else {
            panic!("not KexInit");
        };
        assert_eq!(d.cookie, k.cookie);
        assert_eq!(d.kex_algorithms, k.kex_algorithms);
        assert_eq!(d.languages_s2c, k.languages_s2c);
        assert!(!d.first_kex_packet_follows);
    }

    #[test]
    fn kex_ecdh_roundtrip() {
        let q = [1u8; 32];
        let bytes = Message::KexEcdhReply {
            k_s: Bytes(b"key"),
            q_s: Bytes(&q),
            sig_blob: Bytes(b"sig"),
        }
        .encode();
        let Message::KexEcdhReply { k_s, q_s, sig_blob } = Message::decode(&bytes).unwrap() else {
            panic!("not KexEcdhReply");
        };
        assert_eq!((k_s.0, q_s.0, sig_blob.0), (&b"key"[..], &q, &b"sig"[..]));

        assert!(matches!(
            Message::decode(&Message::NewKeys.encode()),
            Ok(Message::NewKeys)
        ));
    }

    #[test]
    fn ecdh_init_rejects_wrong_length() {
        let bytes = [MSG_KEX_ECDH_INIT, 0, 0, 0, 3, 1, 2, 3];
        assert!(matches!(
            Message::decode(&bytes),
            Err(SshError::InvalidDecodeLength(3))
        ));
    }

    #[test]
    fn trailing_data_is_error() {
        let mut bytes = Message::NewKeys.encode();
        bytes.push(0);
        assert!(matches!(
            Message::decode(&bytes),
            Err(SshError::Decode(crate::decoder::DecodeError::TrailingData))
        ));
    }

    #[test]
    fn ignore_with_data_decodes() {
        let bytes = Message::Ignore.encode();
        assert!(matches!(Message::decode(&bytes), Ok(Message::Ignore)));
        let bytes = [MSG_IGNORE, 0, 0, 0, 2, 0xaa, 0xbb];
        assert!(matches!(Message::decode(&bytes), Ok(Message::Ignore)));
    }

    #[test]
    fn bytes_debug_is_escaped() {
        let msg = Message::ChannelData {
            recipient_channel: 0,
            data: Bytes(b"hi \"x\"\n\x00\xff"),
        };
        assert_eq!(
            format!("{msg:?}"),
            r#"ChannelData { recipient_channel: 0, data: b"hi \"x\"\n\x00\xff" }"#
        );
    }

    #[test]
    fn unknown_message_is_error() {
        assert!(matches!(
            Message::decode(&[200]),
            Err(SshError::UnknownMessage(200))
        ));
    }
}
