use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::config::Credentials;
use crate::target::Target;

pub fn connect_socks5(
    upstream: SocketAddr,
    auth: Option<&Credentials>,
    target: &Target,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect_timeout(&upstream, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let methods: &[u8] = if auth.is_some() {
        &[5, 1, 2]
    } else {
        &[5, 1, 0]
    };
    stream.write_all(methods)?;

    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice)?;
    if choice[0] != 5 {
        return Err(protocol_error("upstream is not SOCKS5"));
    }
    match choice[1] {
        0x00 => {}
        0x02 => {
            let creds = auth.ok_or_else(|| protocol_error("upstream asked for a password"))?;
            write_userpass(&mut stream, creds)?;
            let mut status = [0u8; 2];
            stream.read_exact(&mut status)?;
            if status[1] != 0 {
                return Err(protocol_error("upstream rejected the credentials"));
            }
        }
        other => {
            return Err(protocol_error(format!(
                "upstream selected method {other:#x}"
            )));
        }
    }

    let request = encode_request(target)?;
    stream.write_all(&request)?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    if head[0] != 5 {
        return Err(protocol_error("bad upstream reply version"));
    }
    if head[1] != 0 {
        return Err(io::Error::new(
            ErrorKind::ConnectionRefused,
            format!("upstream reply code {:#x}", head[1]),
        ));
    }
    skip_bound_address(&mut stream, head[3])?;

    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    Ok(stream)
}

fn write_userpass(stream: &mut TcpStream, creds: &Credentials) -> io::Result<()> {
    let user = creds.user.as_bytes();
    let pass = creds.pass.as_bytes();
    if user.is_empty() || user.len() > 255 || pass.is_empty() || pass.len() > 255 {
        return Err(protocol_error("upstream credentials must be 1..=255 bytes"));
    }
    let mut msg = Vec::with_capacity(3 + user.len() + pass.len());
    msg.push(0x01);
    msg.push(user.len() as u8);
    msg.extend_from_slice(user);
    msg.push(pass.len() as u8);
    msg.extend_from_slice(pass);
    stream.write_all(&msg)
}

fn encode_request(target: &Target) -> io::Result<Vec<u8>> {
    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[5, 1, 0]);
    match target {
        Target::Addr(SocketAddr::V4(a)) => {
            req.push(0x01);
            req.extend_from_slice(&a.ip().octets());
            req.extend_from_slice(&a.port().to_be_bytes());
        }
        Target::Addr(SocketAddr::V6(a)) => {
            req.push(0x04);
            req.extend_from_slice(&a.ip().octets());
            req.extend_from_slice(&a.port().to_be_bytes());
        }
        Target::Domain(host, port) => {
            let host = host.as_bytes();
            if host.is_empty() || host.len() > 255 {
                return Err(protocol_error("domain must be 1..=255 bytes"));
            }
            req.push(0x03);
            req.push(host.len() as u8);
            req.extend_from_slice(host);
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(req)
}

fn skip_bound_address(stream: &mut TcpStream, atyp: u8) -> io::Result<()> {
    match atyp {
        0x01 => skip(stream, 4 + 2),
        0x04 => skip(stream, 16 + 2),
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            skip(stream, len[0] as usize + 2)
        }
        other => Err(protocol_error(format!("bad bound address type {other:#x}"))),
    }
}

fn skip(stream: &mut TcpStream, n: usize) -> io::Result<()> {
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf)
}

fn protocol_error(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.into())
}
