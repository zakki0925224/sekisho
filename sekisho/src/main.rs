use std::{
    env, fs,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::Arc,
    thread,
};

use sekisho_core::{
    Connection, Event, Io, IoError, Message, Result, SERVER_VERSION, SigningKey, SshError, Trace,
    Transport, authenticate, key_exchange, rand_core::UnwrapErr,
};

/// `Io` over a TCP connection (a newtype, since neither `Io` nor `TcpStream` is ours)
struct TcpIo(TcpStream);

fn to_io_error(e: io::Error) -> IoError {
    match e.kind() {
        io::ErrorKind::ConnectionReset => IoError::ConnectionReset,
        _ => IoError::Other,
    }
}

impl Io for TcpIo {
    fn read(&mut self, buf: &mut [u8]) -> std::result::Result<usize, IoError> {
        loop {
            match self.0.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => return r.map_err(to_io_error),
            }
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> std::result::Result<(), IoError> {
        self.0.write_all(buf).map_err(to_io_error)
    }
}

/// returns at most 1 byte per read, for testing short reads (SEKISHO_SHORT_READ=1)
struct ShortRead<T>(T);

impl<T: Io> Io for ShortRead<T> {
    fn read(&mut self, buf: &mut [u8]) -> std::result::Result<usize, IoError> {
        let n = buf.len().min(1);
        self.0.read(&mut buf[..n])
    }

    fn write_all(&mut self, buf: &[u8]) -> std::result::Result<(), IoError> {
        self.0.write_all(buf)
    }
}

struct PeerTrace {
    peer_addr: SocketAddr,
}

impl Trace for PeerTrace {
    fn recv(&mut self, msg: &Message<'_>) {
        println!("[{}] recv: {msg:?}", self.peer_addr);
    }

    fn recv_unknown(&mut self, msg_number: u8) {
        println!("[{}] recv: unknown message {msg_number}", self.peer_addr);
    }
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

fn handle(stream: TcpStream, host_key: &SigningKey, short_read: bool) {
    let peer_addr = match stream.peer_addr() {
        Ok(addr) => addr,
        Err(e) => return eprintln!("peer_addr: {e}"),
    };
    println!("[{peer_addr}] connected");

    match serve(stream, peer_addr, host_key, short_read) {
        Ok(()) => println!("[{peer_addr}] closed"),
        Err(e @ SshError::PeerDisconnected { .. }) => println!("[{peer_addr}] {e}"),
        Err(e) => eprintln!("[{peer_addr}] error: {e}"),
    }
}

fn serve(
    stream: TcpStream,
    peer_addr: SocketAddr,
    host_key: &SigningKey,
    short_read: bool,
) -> Result<()> {
    let io: Box<dyn Io> = if short_read {
        Box::new(ShortRead(TcpIo(stream)))
    } else {
        Box::new(TcpIo(stream))
    };
    let mut t = Transport::new(io, Box::new(UnwrapErr(getrandom::SysRng)));
    t.set_trace(Box::new(PeerTrace { peer_addr }));

    // 1. version exchange
    let client_version = t.exchange_versions(SERVER_VERSION)?;

    // 2. key exchange
    let algorithms = key_exchange(&mut t, host_key, &client_version, SERVER_VERSION)?;
    println!("[{peer_addr}] kex done: {algorithms}");

    // 3. user authentication
    let user = authenticate(&mut t)?;
    println!("[{peer_addr}] authenticated as {user:?}");

    // 4. connection
    let mut conn = Connection::new();
    loop {
        let payload = t.recv()?;
        match conn.handle(&mut t, &payload)? {
            Some(Event::Shell { ch }) => conn.write(&mut t, ch, b"hello from sekisho\n")?,
            Some(Event::Data { ch, data }) => {
                let reply = format!("you said: {}\n", data.escape_ascii());
                conn.write(&mut t, ch, reply.as_bytes())?;
            }
            Some(Event::Eof { ch }) => conn.finish(&mut t, ch, 0)?,
            Some(Event::Closed) => return Ok(()),
            None => {}
        }
    }
}

fn main() -> io::Result<()> {
    let short_read = env::var("SEKISHO_SHORT_READ").is_ok_and(|v| v == "1");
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
        thread::spawn(move || handle(stream, &host_key, short_read));
    }

    Ok(())
}
