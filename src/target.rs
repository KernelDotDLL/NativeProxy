use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::config::{Config, Upstream};
use crate::upstream;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Addr(SocketAddr),
    Domain(String, u16),
}

impl Target {
    pub fn authority(&self) -> String {
        match self {
            Target::Addr(SocketAddr::V4(a)) => format!("{}:{}", a.ip(), a.port()),
            Target::Addr(SocketAddr::V6(a)) => format!("[{}]:{}", a.ip(), a.port()),
            Target::Domain(h, p) => format!("{h}:{p}"),
        }
    }
}

pub fn connect_target(target: &Target, cfg: &Config) -> io::Result<TcpStream> {
    if let Some(Upstream::Socks5 { addr, auth }) = &cfg.upstream {
        return upstream::connect_socks5(*addr, auth.as_ref(), target, cfg.connect_timeout);
    }
    match target {
        Target::Addr(addr) => TcpStream::connect_timeout(addr, cfg.connect_timeout),
        Target::Domain(host, port) => {
            let addrs: Vec<SocketAddr> = (host.as_str(), *port)
                .to_socket_addrs()
                .map_err(|e| io::Error::new(ErrorKind::NotFound, e))?
                .collect();
            if addrs.is_empty() {
                return Err(io::Error::new(
                    ErrorKind::NotFound,
                    "domain resolved to nothing",
                ));
            }
            connect_first(&addrs, cfg.connect_timeout)
        }
    }
}

pub fn connect_first(addrs: &[SocketAddr], timeout: Duration) -> io::Result<TcpStream> {
    let mut last = io::Error::new(ErrorKind::AddrNotAvailable, "no target addresses");
    for addr in addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = e,
        }
    }
    Err(last)
}
