// connection protocol (RFC 4254)

use alloc::{collections::BTreeMap, vec::Vec};

use crate::{
    error::{Result, SshError},
    message::{Bytes, Message},
    transport::Transport,
};

const SSH_OPEN_UNKNOWN_CHANNEL_TYPE: u32 = 3;
const LOCAL_WINDOW_SIZE: u32 = 2 * 1024 * 1024;
const LOCAL_MAX_PACKET: u32 = 32 * 1024;

struct Channel {
    remote_id: u32,
    remote_window: u32,
    remote_max_packet: u32,
    local_window: u32,
    pending: Vec<u8>,
    exit_status: Option<u32>,
    close_sent: bool,
}

impl Channel {
    fn new(remote_id: u32, remote_window: u32, remote_max_packet: u32) -> Self {
        Self {
            remote_id,
            remote_window,
            remote_max_packet,
            local_window: LOCAL_WINDOW_SIZE,
            pending: Vec::new(),
            exit_status: None,
            close_sent: false,
        }
    }

    fn write(&mut self, t: &mut Transport, data: &[u8]) -> Result<()> {
        if self.exit_status.is_some() {
            return Ok(());
        }
        self.pending.extend_from_slice(data);
        self.flush(t)
    }

    fn finish(&mut self, t: &mut Transport, exit_status: u32) -> Result<()> {
        self.exit_status.get_or_insert(exit_status);
        self.flush(t)
    }

    fn flush(&mut self, t: &mut Transport) -> Result<()> {
        loop {
            let n = self
                .pending
                .len()
                .min(self.remote_window as usize)
                .min(self.remote_max_packet as usize);
            if n == 0 {
                break;
            }

            t.send(&Message::ChannelData {
                recipient_channel: self.remote_id,
                data: Bytes(&self.pending[..n]),
            })?;
            self.pending.drain(..n);
            self.remote_window -= n as u32;
        }

        if let Some(status) = self.exit_status
            && self.pending.is_empty()
            && !self.close_sent
        {
            t.send(&Message::ChannelRequest {
                recipient_channel: self.remote_id,
                request_type: "exit-status",
                want_reply: false,
                request_data: Bytes(&status.to_be_bytes()),
            })?;
            t.send(&Message::ChannelEof {
                recipient_channel: self.remote_id,
            })?;
            t.send(&Message::ChannelClose {
                recipient_channel: self.remote_id,
            })?;
            self.close_sent = true;
        }
        Ok(())
    }

    fn consume_window(&mut self, t: &mut Transport, len: usize) -> Result<()> {
        let len = u32::try_from(len)
            .ok()
            .filter(|&len| len <= self.local_window)
            .ok_or(SshError::Protocol("peer exceeded channel window"))?;
        self.local_window -= len;

        if self.local_window < LOCAL_WINDOW_SIZE / 2 {
            t.send(&Message::ChannelWindowAdjust {
                recipient_channel: self.remote_id,
                bytes_to_add: LOCAL_WINDOW_SIZE - self.local_window,
            })?;
            self.local_window = LOCAL_WINDOW_SIZE;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum Event<'a> {
    Shell { ch: u32 },
    Data { ch: u32, data: &'a [u8] },
    Eof { ch: u32 },
    Closed,
}

#[derive(Default)]
pub struct Connection {
    channels: BTreeMap<u32, Channel>,
    next_id: u32,
}

impl Connection {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn write(&mut self, t: &mut Transport, ch: u32, data: &[u8]) -> Result<()> {
        self.channel(ch)?.write(t, data)
    }

    pub fn finish(&mut self, t: &mut Transport, ch: u32, exit_status: u32) -> Result<()> {
        self.channel(ch)?.finish(t, exit_status)
    }

    fn channel(&mut self, id: u32) -> Result<&mut Channel> {
        self.channels
            .get_mut(&id)
            .ok_or(SshError::UnknownChannel(id))
    }

    pub fn handle<'a>(
        &mut self,
        t: &mut Transport,
        payload: &'a [u8],
    ) -> Result<Option<Event<'a>>> {
        match Message::decode(payload)? {
            Message::GlobalRequest { want_reply, .. } => {
                if want_reply {
                    t.send(&Message::RequestFailure)?;
                }
            }
            Message::ChannelOpen {
                channel_type,
                sender_channel,
                initial_window_size,
                maximum_packet_size,
                ..
            } => {
                if channel_type != "session" {
                    t.send(&Message::ChannelOpenFailure {
                        recipient_channel: sender_channel,
                        reason_code: SSH_OPEN_UNKNOWN_CHANNEL_TYPE,
                        description: "only session channels are supported",
                    })?;
                    return Ok(None);
                }

                let id = self.next_id;
                self.next_id += 1;
                self.channels.insert(
                    id,
                    Channel::new(sender_channel, initial_window_size, maximum_packet_size),
                );
                t.send(&Message::ChannelOpenConfirmation {
                    recipient_channel: sender_channel,
                    sender_channel: id,
                    initial_window_size: LOCAL_WINDOW_SIZE,
                    maximum_packet_size: LOCAL_MAX_PACKET,
                })?;
            }
            Message::ChannelWindowAdjust {
                recipient_channel,
                bytes_to_add,
            } => {
                let ch = self.channel(recipient_channel)?;
                ch.remote_window = ch.remote_window.saturating_add(bytes_to_add);
                ch.flush(t)?;
            }
            Message::ChannelRequest {
                recipient_channel,
                request_type,
                want_reply,
                ..
            } => {
                let ch = self.channel(recipient_channel)?;
                let ok = request_type == "shell";

                if want_reply {
                    t.send(&if ok {
                        Message::ChannelSuccess {
                            recipient_channel: ch.remote_id,
                        }
                    } else {
                        Message::ChannelFailure {
                            recipient_channel: ch.remote_id,
                        }
                    })?;
                }
                if ok {
                    return Ok(Some(Event::Shell {
                        ch: recipient_channel,
                    }));
                }
            }
            Message::ChannelData {
                recipient_channel,
                data,
            } => {
                self.channel(recipient_channel)?
                    .consume_window(t, data.len())?;
                return Ok(Some(Event::Data {
                    ch: recipient_channel,
                    data: data.0,
                }));
            }
            Message::ChannelExtendedData {
                recipient_channel,
                data,
                ..
            } => {
                self.channel(recipient_channel)?
                    .consume_window(t, data.len())?;
            }
            Message::ChannelEof { recipient_channel } => {
                self.channel(recipient_channel)?;
                return Ok(Some(Event::Eof {
                    ch: recipient_channel,
                }));
            }
            Message::ChannelClose { recipient_channel } => {
                let ch = self
                    .channels
                    .remove(&recipient_channel)
                    .ok_or(SshError::UnknownChannel(recipient_channel))?;
                if !ch.close_sent {
                    t.send(&Message::ChannelClose {
                        recipient_channel: ch.remote_id,
                    })?;
                }
                if self.channels.is_empty() {
                    return Ok(Some(Event::Closed));
                }
            }
            _ => return Err(SshError::UnexpectedMessage(payload[0])),
        }
        Ok(None)
    }
}
