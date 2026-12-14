// user authentication (RFC 4252)

use alloc::string::{String, ToString};

use crate::{
    error::{Result, SshError},
    message::Message,
    transport::Transport,
};

/// authentication methods we accept
const METHODS: &[&str] = &["none"];

pub fn authenticate(t: &mut Transport) -> Result<String> {
    let payload = t.recv()?;
    match Message::decode(&payload)? {
        Message::ServiceRequest {
            service_name: "ssh-userauth",
        } => t.send(&Message::ServiceAccept {
            service_name: "ssh-userauth",
        })?,
        Message::ServiceRequest { .. } => return Err(SshError::Protocol("unsupported service")),
        _ => return Err(SshError::UnexpectedMessage(payload[0])),
    }

    loop {
        let payload = t.recv()?;
        let Message::UserauthRequest {
            user,
            service,
            method,
            ..
        } = Message::decode(&payload)?
        else {
            return Err(SshError::UnexpectedMessage(payload[0]));
        };

        if service != "ssh-connection" {
            return Err(SshError::Protocol("unsupported service"));
        }

        match method {
            "none" => {
                t.send(&Message::UserauthSuccess)?;
                return Ok(user.to_string());
            }
            _ => t.send(&Message::UserauthFailure {
                methods: METHODS.to_vec(),
                partial_success: false,
            })?,
        }
    }
}
