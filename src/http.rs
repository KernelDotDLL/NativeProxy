use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream};

use crate::auth;
use crate::config::Config;
use crate::relay;
use crate::target::{connect_target, Target};

const MAX_HEAD: usize = 16 * 1024;
const DEFAULT_HTTP_PORT: u16 = 80;

pub fn handle(mut client: TcpStream, cfg: &Config) -> io::Result<()> {
    let head = match read_head(&mut client) {
        Ok(head) => head,
        Err(e) => {
            let _ = respond(&mut client, "400 Bad Request");
            return Err(e);
        }
    };

    let Ok(text) = std::str::from_utf8(&head) else {
        let _ = respond(&mut client, "400 Bad Request");
        return Ok(());
    };

    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let (method, request_target, version) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    );

    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        let _ = respond(&mut client, "400 Bad Request");
        return Ok(());
    }

    if let Some(creds) = &cfg.auth {
        let mut authorized = false;
        for line in text.split("\r\n").skip(1) {
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("proxy-authorization")
                && auth::check_basic(value.trim(), creds)
            {
                authorized = true;
            }
        }
        if !authorized {
            let _ = respond(&mut client, "407 Proxy Authentication Required");
            return Ok(());
        }
    }

    if method == "CONNECT" {
        let Some(target) = parse_authority(request_target, None) else {
            let _ = respond(&mut client, "400 Bad Request");
            return Ok(());
        };
        return tunnel(client, cfg, target);
    }

    let Some((target, path)) = parse_absolute_uri(request_target) else {
        let _ = respond(&mut client, "400 Bad Request");
        return Ok(());
    };
    forward(client, cfg, text, method, version, &target, &path)
}

fn tunnel(mut client: TcpStream, cfg: &Config, target: Target) -> io::Result<()> {
    let outbound = match connect_target(&target, cfg) {
        Ok(stream) => stream,
        Err(e) => {
            eprintln!("http connect {}: {e}", target.authority());
            let _ = respond(&mut client, "502 Bad Gateway");
            return Ok(());
        }
    };
    let _ = outbound.set_nodelay(true);
    let _ = respond(&mut client, "200 Connection Established");

    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = outbound.set_read_timeout(None);
    let _ = outbound.set_write_timeout(None);

    relay::run(client, outbound);
    Ok(())
}

fn forward(
    mut client: TcpStream,
    cfg: &Config,
    text: &str,
    method: &str,
    version: &str,
    target: &Target,
    path: &str,
) -> io::Result<()> {
    let mut outbound = match connect_target(target, cfg) {
        Ok(stream) => stream,
        Err(e) => {
            eprintln!("http forward {}: {e}", target.authority());
            let _ = respond(&mut client, "502 Bad Gateway");
            return Ok(());
        }
    };
    let _ = outbound.set_nodelay(true);

    let mut request = Vec::with_capacity(text.len());
    request.extend_from_slice(format!("{method} {path} {version}\r\n").as_bytes());
    let mut has_host = false;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        let Some((name, _)) = line.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "proxy-authorization" | "proxy-connection" | "connection" => {}
            "host" => {
                has_host = true;
                request.extend_from_slice(format!("{line}\r\n").as_bytes());
            }
            _ => request.extend_from_slice(format!("{line}\r\n").as_bytes()),
        }
    }
    if !has_host {
        request.extend_from_slice(format!("Host: {}\r\n", target.authority()).as_bytes());
    }
    request.extend_from_slice(b"Connection: close\r\n\r\n");
    outbound.write_all(&request)?;

    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = outbound.set_read_timeout(None);
    let _ = outbound.set_write_timeout(None);

    relay::run(client, outbound);
    Ok(())
}

fn read_head(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while head.len() < MAX_HEAD {
        match stream.read(&mut byte) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "client closed during HTTP head",
                ));
            }
            Ok(_) => {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    return Ok(head);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        ErrorKind::InvalidData,
        "HTTP head exceeds 16 KiB",
    ))
}

fn parse_absolute_uri(uri: &str) -> Option<(Target, String)> {
    let rest = uri.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let target = parse_authority(authority, Some(DEFAULT_HTTP_PORT))?;
    Some((target, path.to_owned()))
}

fn parse_authority(authority: &str, default_port: Option<u16>) -> Option<Target> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        let port = match rest.strip_prefix(':') {
            Some(port) => port.parse().ok()?,
            None => default_port?,
        };
        let ip: Ipv6Addr = host.parse().ok()?;
        return Some(Target::Addr(SocketAddr::new(IpAddr::V6(ip), port)));
    }
    if authority.matches(':').count() > 1 {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().ok()?),
        None => (authority, default_port?),
    };
    if host.is_empty() {
        return None;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => Some(Target::Addr(SocketAddr::new(ip, port))),
        Err(_) => Some(Target::Domain(
            host.strip_suffix('.').unwrap_or(host).to_owned(),
            port,
        )),
    }
}

fn respond(stream: &mut TcpStream, status: &str) -> io::Result<()> {
    let head = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n");
    if status.starts_with("407") {
        stream.write_all(
            format!("{head}Proxy-Authenticate: Basic realm=\"NativeRoxy\"\r\n\r\n").as_bytes(),
        )
    } else {
        stream.write_all(format!("{head}\r\n").as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv6_authority() {
        assert_eq!(
            parse_authority("[2001:db8::1]:443", None),
            Some(Target::Addr("[2001:db8::1]:443".parse().unwrap()))
        );
    }

    #[test]
    fn parses_domain_authority_with_default_port() {
        assert_eq!(
            parse_authority("example.com", Some(80)),
            Some(Target::Domain("example.com".into(), 80))
        );
    }

    #[test]
    fn rejects_missing_port_without_default() {
        assert_eq!(parse_authority("example.com", None), None);
    }

    #[test]
    fn splits_absolute_uri() {
        assert_eq!(
            parse_absolute_uri("http://example.com/a/b?q=1"),
            Some((Target::Domain("example.com".into(), 80), "/a/b?q=1".into()))
        );
    }

    #[test]
    fn absolute_uri_without_path_gets_root() {
        assert_eq!(
            parse_absolute_uri("http://127.0.0.1:8080"),
            Some((
                Target::Addr("127.0.0.1:8080".parse().unwrap()),
                "/".into()
            ))
        );
    }
}
