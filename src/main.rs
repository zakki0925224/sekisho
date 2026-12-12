use std::{
    fs, io,
    net::{TcpListener, TcpStream},
    path::Path,
};

use ed25519_dalek::SigningKey;

use crate::{
    error::{Result, SshError},
    kex::key_exchange,
    message::Message,
    transport::Transport,
};

mod cipher;
mod decoder;
mod encoder;
mod error;
mod kex;
mod keys;
mod message;
mod transport;

const SERVER_VERSION: &str = "SSH-2.0-sekisho_0.1";

#[derive(Clone, Copy)]
enum State {
    WaitService,
    Userauth,
    Connected,
    Channel(u32),
}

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

fn handle(stream: TcpStream, host_key: &SigningKey) -> Result<()> {
    let peer_addr = stream.peer_addr()?;
    println!("[{peer_addr}] connected");

    let mut t = Transport::new(stream)?;

    // 1. version exchange
    let client_version = t.exchange_versions(SERVER_VERSION)?;

    // 2. key exchange
    let kex_algo = key_exchange(&mut t, host_key, &client_version, SERVER_VERSION)?;
    println!("[{peer_addr}] kex done: {:?}", kex_algo);

    // 3. encrypted
    // 4. user authentication
    // 5. session
    let mut state = State::WaitService;
    loop {
        let payload = t.read_payload()?;
        let msg = Message::decode(&payload)?;
        println!("[{peer_addr}] recv: {msg:?}");

        match (state, msg) {
            (
                State::WaitService,
                Message::ServiceRequest {
                    service_name: "ssh-userauth",
                },
            ) => {
                t.write_payload(
                    &Message::ServiceAccept {
                        service_name: "ssh-userauth",
                    }
                    .encode(),
                )?;
                state = State::Userauth;
            }
            (
                State::Userauth,
                Message::UserauthRequest {
                    service: "ssh-connection",
                    method,
                    ..
                },
            ) => {
                if method != "none" {
                    t.write_payload(
                        &Message::UserauthFailure {
                            methods: vec!["none"],
                            partial_success: false,
                        }
                        .encode(),
                    )?;
                    continue;
                }

                t.write_payload(&Message::UserauthSuccess.encode())?;
                state = State::Connected;
            }
            (
                State::Connected,
                Message::ChannelOpen {
                    channel_type,
                    sender_channel,
                    ..
                },
            ) => {
                if channel_type != "session" {
                    t.write_payload(
                        &Message::ChannelOpenFailure {
                            recipient_channel: sender_channel,
                            reason_code: 3,
                            description: "",
                        }
                        .encode(),
                    )?;
                    continue;
                }

                t.write_payload(
                    &Message::ChannelOpenConfirmation {
                        recipient_channel: sender_channel,
                        sender_channel: 0,
                        initial_window_size: 2000000,
                        maximum_packet_size: 32768,
                    }
                    .encode(),
                )?;
                state = State::Channel(sender_channel)
            }
            (
                State::Channel(ch),
                Message::ChannelRequest {
                    request_type,
                    want_reply,
                    ..
                },
            ) => {
                let ok = match request_type {
                    "shell" => true,
                    _ => false,
                };

                if want_reply {
                    let msg = if ok {
                        Message::ChannelSuccess {
                            recipient_channel: ch,
                        }
                    } else {
                        Message::ChannelFailure {
                            recipient_channel: ch,
                        }
                    };
                    t.write_payload(&msg.encode())?;
                }

                if request_type == "shell" {
                    t.write_payload(
                        &Message::ChannelData {
                            recipient_channel: ch,
                            data: b"hello from sekisho\n",
                        }
                        .encode(),
                    )?;
                }
            }
            (State::Channel(ch), Message::ChannelData { data, .. }) => {
                let data = format!("you said: {}\n", data.escape_ascii());
                let msg = Message::ChannelData {
                    recipient_channel: ch,
                    data: data.as_bytes(),
                };
                t.write_payload(&msg.encode())?;
            }
            (State::Channel(ch), Message::ChannelEof { .. }) => {
                t.write_payload(
                    &Message::ChannelRequest {
                        recipient_channel: ch,
                        request_type: "exit-status",
                        want_reply: false,
                        request_data: &0u32.to_be_bytes(),
                    }
                    .encode(),
                )?;
                t.write_payload(
                    &Message::ChannelEof {
                        recipient_channel: ch,
                    }
                    .encode(),
                )?;
                t.write_payload(
                    &Message::ChannelClose {
                        recipient_channel: ch,
                    }
                    .encode(),
                )?;
            }
            (State::Channel(_), Message::ChannelClose { .. }) => return Ok(()),
            (_, Message::Ignore | Message::Debug { .. }) => (),
            (_, Message::Disconnect { .. }) => return Ok(()),
            (_, _) => return Err(SshError::UnexpectedMessage(payload[0])),
        }
    }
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
