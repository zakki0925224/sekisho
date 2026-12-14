use crate::message::Message;

/// observes messages passing through a `Transport`
pub trait Trace {
    /// a message was received and decoded
    fn recv(&mut self, _msg: &Message<'_>) {}

    /// a message with an unknown message number was received
    fn recv_unknown(&mut self, _msg_number: u8) {}

    /// a message was sent
    fn send(&mut self, _msg: &Message<'_>) {}
}

/// a `Trace` that does nothing
pub struct NoTrace;

impl Trace for NoTrace {}
