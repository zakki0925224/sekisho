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
    KexInit,

    // ---- userauth (RFC 4252) ----
    UserauthRequest {
        user: &'a str,
        service: &'a str,
        method: &'a str,
        method_data: &'a [u8],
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
        request_data: &'a [u8],
    },
    RequestSuccess,
    RequestFailure,
    ChannelOpen {
        channel_type: &'a str,
        sender_channel: u32,
        initial_window_size: u32,
        maximum_packet_size: u32,
        type_data: &'a [u8],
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
        data: &'a [u8],
    },
    /// data_type_code 1 = stderr
    ChannelExtendedData {
        recipient_channel: u32,
        data_type_code: u32,
        data: &'a [u8],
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
        request_data: &'a [u8],
    },
    ChannelSuccess {
        recipient_channel: u32,
    },
    ChannelFailure {
        recipient_channel: u32,
    },

    Unknown(u8),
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
            MSG_IGNORE => Self::Ignore,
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
            MSG_KEXINIT => Self::KexInit,

            MSG_USERAUTH_REQUEST => Self::UserauthRequest {
                user: d.utf8()?,
                service: d.utf8()?,
                method: d.utf8()?,
                method_data: d.remaining(),
            },
            MSG_USERAUTH_FAILURE => Self::UserauthFailure {
                methods: d.name_list()?,
                partial_success: d.bool()?,
            },
            MSG_USERAUTH_SUCCESS => Self::UserauthSuccess,

            MSG_GLOBAL_REQUEST => Self::GlobalRequest {
                request_name: d.utf8()?,
                want_reply: d.bool()?,
                request_data: d.remaining(),
            },
            MSG_REQUEST_SUCCESS => Self::RequestSuccess,
            MSG_REQUEST_FAILURE => Self::RequestFailure,
            MSG_CHANNEL_OPEN => Self::ChannelOpen {
                channel_type: d.utf8()?,
                sender_channel: d.u32()?,
                initial_window_size: d.u32()?,
                maximum_packet_size: d.u32()?,
                type_data: d.remaining(),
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
                data: d.string()?,
            },
            MSG_CHANNEL_EXTENDED_DATA => Self::ChannelExtendedData {
                recipient_channel: d.u32()?,
                data_type_code: d.u32()?,
                data: d.string()?,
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
                request_data: d.remaining(),
            },
            MSG_CHANNEL_SUCCESS => Self::ChannelSuccess {
                recipient_channel: d.u32()?,
            },
            MSG_CHANNEL_FAILURE => Self::ChannelFailure {
                recipient_channel: d.u32()?,
            },

            n => Self::Unknown(n),
        };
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

            Self::KexInit | Self::Unknown(_) => unreachable!("not encoded"),
        };
        e.finish()
    }
}
