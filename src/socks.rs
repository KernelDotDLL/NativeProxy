use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};

use crate::auth::ct_eq;
use crate::config::{Config, Credentials};
use crate::relay;
use crate::target::{Target, connect_target};

const SOCKS_VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USERPASS: u8 = 0x02;
const METHOD_NO_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_NETWORK_UNREACHABLE: u8 = 0x03;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONNECTION_REFUSED: u8 = 0x05;
const REP_TTL_EXPIRED: u8 = 0x06;
const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
const REP_ADDR_NOT_SUPPORTED: u8 = 0x08;

pub fn handle(mut client: TcpStream, cfg: &Config) -> io::Result<()> {
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting)?;
    if greeting[0] != SOCKS_VERSION {
        return Err(protocol_error(format!(
            "bad SOCKS version {:#x}",
            greeting[0]
        )));
    }

    let mut methods = vec![0u8; greeting[1] as usize];
    client.read_exact(&mut methods)?;

    let wanted = if cfg.auth.is_some() {
        METHOD_USERPASS
    } else {
        METHOD_NO_AUTH
    };
    if !methods.contains(&wanted) {
        client.write_all(&[SOCKS_VERSION, METHOD_NO_ACCEPTABLE])?;
        return Ok(());
    }
    client.write_all(&[SOCKS_VERSION, wanted])?;

    if let Some(creds) = &cfg.auth
        && !authenticate(&mut client, creds)?
    {
        return Ok(());
    }

    let mut req = [0u8; 4];
    client.read_exact(&mut req)?;
    if req[0] != SOCKS_VERSION {
        return Err(protocol_error("bad request version"));
    }
    let (cmd, atyp) = (req[1], req[3]);
    if cmd != CMD_CONNECT {
        send_reply(&mut client, REP_CMD_NOT_SUPPORTED, None)?;
        // The request still carries a destination address. Consume it before
        // closing: a socket closed with unread data resets the connection, and
        // the reset can discard a reply the client has not read yet.
        let _ = skip_address(&mut client, atyp);
        return Ok(());
    }

    let target = match parse_target(&mut client, atyp) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::Unsupported => {
            send_reply(&mut client, REP_ADDR_NOT_SUPPORTED, None)?;
            return Ok(());
        }
        Err(e) => {
            send_reply(&mut client, rep_for_io_error(&e), None)?;
            return Err(e);
        }
    };

    let outbound = match connect_target(&target, cfg) {
        Ok(stream) => stream,
        Err(e) => {
            eprintln!("socks connect {}: {e}", target.authority());
            send_reply(&mut client, rep_for_io_error(&e), None)?;
            return Ok(());
        }
    };

    let _ = outbound.set_nodelay(true);
    let bound = outbound.local_addr().ok();
    send_reply(&mut client, REP_SUCCEEDED, bound)?;

    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = outbound.set_read_timeout(None);
    let _ = outbound.set_write_timeout(None);

    relay::run(client, outbound);
    Ok(())
}

fn authenticate(client: &mut TcpStream, creds: &Credentials) -> io::Result<bool> {
    let mut version = [0u8; 1];
    client.read_exact(&mut version)?;
    if version[0] != 0x01 {
        client.write_all(&[0x01, 0x01])?;
        return Ok(false);
    }

    let user = match read_credential_field(client)? {
        Some(v) => v,
        None => return fail_auth(client),
    };
    let pass = match read_credential_field(client)? {
        Some(v) => v,
        None => return fail_auth(client),
    };

    if ct_eq(&user, creds.user.as_bytes()) && ct_eq(&pass, creds.pass.as_bytes()) {
        client.write_all(&[0x01, 0x00])?;
        Ok(true)
    } else {
        fail_auth(client)
    }
}

fn fail_auth(client: &mut TcpStream) -> io::Result<bool> {
    client.write_all(&[0x01, 0x01])?;
    Ok(false)
}

fn read_credential_field(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 1];
    stream.read_exact(&mut len)?;
    if len[0] == 0 {
        return Ok(None);
    }
    let mut value = vec![0u8; len[0] as usize];
    stream.read_exact(&mut value)?;
    Ok(Some(value))
}

/// Consume a destination address without resolving it.
///
/// Used when the command is refused: the client already sent the address, and
/// leaving it unread makes `close()` reset the connection instead of sending FIN.
fn skip_address<R: Read>(reader: &mut R, atyp: u8) -> io::Result<()> {
    let bytes = match atyp {
        ATYP_IPV4 => 4 + 2,
        ATYP_IPV6 => 16 + 2,
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len)?;
            len[0] as usize + 2
        }
        _ => {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                format!("unsupported ATYP {atyp:#x}"),
            ));
        }
    };
    let mut rest = vec![0u8; bytes];
    reader.read_exact(&mut rest)?;
    Ok(())
}

fn parse_target<R: Read>(reader: &mut R, atyp: u8) -> io::Result<Target> {
    match atyp {
        ATYP_IPV4 => {
            let mut addr = [0u8; 4];
            let mut port = [0u8; 2];
            reader.read_exact(&mut addr)?;
            reader.read_exact(&mut port)?;
            Ok(Target::Addr(SocketAddr::from((
                Ipv4Addr::from(addr),
                u16::from_be_bytes(port),
            ))))
        }
        ATYP_IPV6 => {
            let mut addr = [0u8; 16];
            let mut port = [0u8; 2];
            reader.read_exact(&mut addr)?;
            reader.read_exact(&mut port)?;
            Ok(Target::Addr(SocketAddr::from((
                Ipv6Addr::from(addr),
                u16::from_be_bytes(port),
            ))))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len)?;
            if len[0] == 0 {
                return Err(io::Error::new(ErrorKind::Unsupported, "empty domain"));
            }
            let mut domain = vec![0u8; len[0] as usize];
            reader.read_exact(&mut domain)?;

            let mut port = [0u8; 2];
            reader.read_exact(&mut port)?;
            let port = u16::from_be_bytes(port);

            let host = std::str::from_utf8(&domain)
                .map_err(|_| io::Error::new(ErrorKind::InvalidData, "domain is not UTF-8"))?;
            let host = host.strip_suffix('.').unwrap_or(host);
            Ok(Target::Domain(host.to_owned(), port))
        }
        _ => Err(io::Error::new(
            ErrorKind::Unsupported,
            format!("unsupported ATYP {atyp:#x}"),
        )),
    }
}

fn rep_for_io_error(e: &io::Error) -> u8 {
    match e.kind() {
        ErrorKind::NetworkUnreachable => REP_NETWORK_UNREACHABLE,
        ErrorKind::HostUnreachable | ErrorKind::NotFound => REP_HOST_UNREACHABLE,
        ErrorKind::ConnectionRefused => REP_CONNECTION_REFUSED,
        ErrorKind::TimedOut => REP_TTL_EXPIRED,
        ErrorKind::AddrNotAvailable | ErrorKind::Unsupported | ErrorKind::InvalidData => {
            REP_ADDR_NOT_SUPPORTED
        }
        _ => REP_GENERAL_FAILURE,
    }
}

fn encode_reply(rep: u8, bound: Option<SocketAddr>) -> Vec<u8> {
    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[SOCKS_VERSION, rep, 0x00]);
    match bound {
        Some(SocketAddr::V4(a)) => {
            reply.push(ATYP_IPV4);
            reply.extend_from_slice(&a.ip().octets());
            reply.extend_from_slice(&a.port().to_be_bytes());
        }
        Some(SocketAddr::V6(a)) => {
            reply.push(ATYP_IPV6);
            reply.extend_from_slice(&a.ip().octets());
            reply.extend_from_slice(&a.port().to_be_bytes());
        }
        None => {
            reply.push(ATYP_IPV4);
            reply.extend_from_slice(&[0u8; 6]);
        }
    }
    reply
}

fn send_reply(client: &mut TcpStream, rep: u8, bound: Option<SocketAddr>) -> io::Result<()> {
    client.write_all(&encode_reply(rep, bound))
}

fn protocol_error(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_ipv4() {
        let mut r = Cursor::new(vec![127, 0, 0, 1, 0x1F, 0x90]);
        assert_eq!(
            parse_target(&mut r, ATYP_IPV4).unwrap(),
            Target::Addr("127.0.0.1:8080".parse().unwrap())
        );
    }

    #[test]
    fn parses_ipv6() {
        let mut bytes = vec![0u8; 16];
        bytes.extend_from_slice(&[0, 80]);
        let mut r = Cursor::new(bytes);
        assert_eq!(
            parse_target(&mut r, ATYP_IPV6).unwrap(),
            Target::Addr("[::]:80".parse().unwrap())
        );
    }

    #[test]
    fn parses_domain_without_resolving() {
        let mut bytes = vec![11];
        bytes.extend_from_slice(b"example.com");
        bytes.extend_from_slice(&[0, 80]);
        let mut r = Cursor::new(bytes);
        assert_eq!(
            parse_target(&mut r, ATYP_DOMAIN).unwrap(),
            Target::Domain("example.com".into(), 80)
        );
    }

    #[test]
    fn rejects_unknown_atyp() {
        let mut r = Cursor::new(Vec::<u8>::new());
        assert_eq!(
            parse_target(&mut r, 0x09).unwrap_err().kind(),
            ErrorKind::Unsupported
        );
    }

    #[test]
    fn skip_address_consumes_a_domain_name() {
        let mut bytes = vec![11];
        bytes.extend_from_slice(b"example.com");
        bytes.extend_from_slice(&[0x1F, 0x90]);
        let total = bytes.len();
        let mut r = Cursor::new(bytes);
        skip_address(&mut r, ATYP_DOMAIN).unwrap();
        assert_eq!(r.position() as usize, total);
    }

    #[test]
    fn encodes_bound_ipv4_reply() {
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(
            encode_reply(REP_SUCCEEDED, Some(addr)),
            vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90]
        );
    }
}
