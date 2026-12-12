use std::{
    fs, io,
    net::{TcpListener, TcpStream},
    path::Path,
};

use ed25519_dalek::SigningKey;

use crate::{
    error::Result,
    kex::key_exchange,
    message::{ServiceAccept, ServiceRequest},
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
    let p = t.read_payload()?;
    let req = ServiceRequest::decode(&p)?;
    let acc = ServiceAccept {
        service_name: req.service_name,
    };

    t.write_payload(&acc.encode())?;

    // 4. user authentication

    // 5. session

    Ok(())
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
