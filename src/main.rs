use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
};

const SERVER_VERSION: &str = "SSH-2.0-sekisho_0.1";

fn handle(stream: TcpStream) -> std::io::Result<()> {
    let peer_addr = stream.peer_addr()?;
    println!("[{}] connected", peer_addr);

    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);

    // 1. send server version strings
    writer.write_all(format!("{SERVER_VERSION}\r\n").as_bytes())?;

    // 2. receive client version strings
    let mut buf = String::new();
    let read_len = reader.read_line(&mut buf)?;
    if read_len == 0 {
        println!("[{}] disconnected", peer_addr);
        return Ok(());
    }

    let client_version = buf.trim_end_matches(['\r', '\n']);
    println!("{:?}", client_version);

    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf)?;
    let packet_length = u32::from_be_bytes(buf);
    println!("packet length: {}", packet_length);

    Ok(())
}

fn main() -> std::io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:2222")?;
    for stream in listener.incoming() {
        if let Err(e) = handle(stream?) {
            eprintln!("{}", e);
        }
    }

    Ok(())
}
