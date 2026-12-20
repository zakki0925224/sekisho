use crate::message::Message;

pub trait Trace {
    fn recv(&mut self, _msg: &Message<'_>) {}
    fn recv_unknown(&mut self, _msg_number: u8) {}
    fn send(&mut self, _msg: &Message<'_>) {}
}

pub struct NoTrace;

impl Trace for NoTrace {}
