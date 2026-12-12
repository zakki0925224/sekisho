use std::{
    fs, io,
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::Arc,
    thread,
};

use ed25519_dalek::SigningKey;

use crate::{
    auth::authenticate,
    connection::Connection,
    error::{Result, SshError},
    kex::key_exchange,
    transport::Transport,
};

mod auth;
mod cipher;
mod connection;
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

fn handle(stream: TcpStream, host_key: &SigningKey) {
    let peer_addr = match stream.peer_addr() {
        Ok(addr) => addr,
        Err(e) => return eprintln!("peer_addr: {e}"),
    };
    println!("[{peer_addr}] connected");

    match serve(stream, peer_addr, host_key) {
        Ok(()) => println!("[{peer_addr}] closed"),
        Err(e @ SshError::PeerDisconnected { .. }) => println!("[{peer_addr}] {e}"),
        Err(e) => eprintln!("[{peer_addr}] error: {e}"),
    }
}

fn serve(stream: TcpStream, peer_addr: SocketAddr, host_key: &SigningKey) -> Result<()> {
    let mut t = Transport::new(stream)?;

    // 1. version exchange
    let client_version = t.exchange_versions(SERVER_VERSION)?;

    // 2. key exchange
    let algorithms = key_exchange(&mut t, host_key, &client_version, SERVER_VERSION)?;
    println!("[{peer_addr}] kex done: {algorithms}");

    // 3. user authentication
    let user = authenticate(&mut t)?;
    println!("[{peer_addr}] authenticated as {user:?}");

    // 4. connection
    Connection::run(&mut t)
}

fn main() -> Result<()> {
    let host_key = Arc::new(load_or_generate_host_key(Path::new("host_key.seed"))?);

    let listener = TcpListener::bind("127.0.0.1:2222")?;
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                eprintln!("accept: {e}");
                continue;
            }
        };
        let host_key = Arc::clone(&host_key);
        thread::spawn(move || handle(stream, &host_key));
    }

    Ok(())
}
