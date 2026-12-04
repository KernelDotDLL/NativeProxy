mod auth;
mod config;
mod http;
mod relay;
mod socks;
mod target;
mod upstream;

use std::io::{self, ErrorKind};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use config::Config;

const USAGE: &str = "\
NativeRoxy - mixed HTTP/SOCKS5 proxy

Usage: NativeRoxy [options]

  --listen ADDR            listen address (default 127.0.0.1:25567)
  --config FILE            read key = value settings from FILE
  --user NAME --pass WORD  require login (SOCKS user/pass, HTTP Basic)
  --upstream URL           chain through socks5://[user:pass@]host:port
  --handshake-timeout SEC  handshake deadline (default 10)
  --connect-timeout SEC    connect deadline (default 10)
  --max-connections N      concurrent connection cap (default 512)
  --no-http                serve SOCKS5 only
  -h, --help               show this text

Precedence: defaults < config file < NR_* environment < arguments
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        return;
    }

    let cfg = match config::load(&args) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("config error: {e}");
            std::process::exit(2);
        }
    };

    let listener = match TcpListener::bind(cfg.listen) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("cannot listen on {}: {e}", cfg.listen);
            std::process::exit(1);
        }
    };
    if let Err(e) = run(listener, cfg) {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    }
}

fn run(listener: TcpListener, cfg: Config) -> io::Result<()> {
    let local = listener
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| cfg.listen.to_string());
    println!(
        "NativeRoxy listening on {local} (http {}, auth {}, upstream {}, max {})",
        cfg.http,
        cfg.auth.is_some(),
        cfg.upstream.is_some(),
        cfg.max_connections
    );

    let active = Arc::new(AtomicUsize::new(0));

    loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                if active.load(Ordering::Relaxed) >= cfg.max_connections {
                    eprintln!("connection limit reached, dropping {peer}");
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                active.fetch_add(1, Ordering::Relaxed);
                let cfg = cfg.clone();
                let active = Arc::clone(&active);
                thread::spawn(move || {
                    let _guard = ActiveGuard(active);
                    if let Err(e) = serve(stream, &cfg) {
                        eprintln!("client {peer}: {e}");
                    }
                });
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionAborted | ErrorKind::Interrupted
                ) => {}
            Err(e) => {
                eprintln!("accept failed: {e}");
                thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
}

struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn serve(stream: TcpStream, cfg: &Config) -> io::Result<()> {
    stream.set_read_timeout(Some(cfg.handshake_timeout))?;
    stream.set_write_timeout(Some(cfg.handshake_timeout))?;
    let _ = stream.set_nodelay(true);

    let mut first = [0u8; 1];
    loop {
        match stream.peek(&mut first) {
            Ok(0) => return Ok(()),
            Ok(_) => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    match first[0] {
        0x05 => socks::handle(stream, cfg),
        b if b.is_ascii_alphabetic() && cfg.http => http::handle(stream, cfg),
        _ => Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("unknown protocol (first byte {:#x})", first[0]),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn spawn_proxy(cfg: Config) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let _ = run(listener, cfg);
        });
        addr
    }

    fn echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut buf = [0u8; 1024];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        addr
    }

    fn origin_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while stream.read_exact(&mut byte).is_ok() {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let first = String::from_utf8_lossy(&head)
                .lines()
                .next()
                .unwrap_or("")
                .to_owned();
            let body = first.as_bytes();
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.shutdown(Shutdown::Write);
        });
        addr
    }

    fn read_to(stream: &mut TcpStream, needle: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            stream.read_exact(&mut byte).unwrap();
            out.push(byte[0]);
            if out.ends_with(needle) {
                return out;
            }
        }
    }

    #[test]
    fn socks_rejects_bind_with_0x07() {
        let addr = spawn_proxy(Config::default());
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        let mut greeting = [0u8; 2];
        s.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 0]);

        s.write_all(&[5, 2, 0, 1, 127, 0, 0, 1, 0, 80]).unwrap();
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).unwrap();
        assert_eq!(reply[1], 0x07);

        // The request carried an address. If the server closes without
        // consuming it, Windows resets the connection instead of sending FIN.
        let mut closed = [0u8; 1];
        assert_eq!(
            s.read(&mut closed).unwrap(),
            0,
            "the proxy should close cleanly after refusing the command"
        );
    }

    #[test]
    fn socks_connect_echoes_bytes() {
        let echo = echo_server();
        let proxy = spawn_proxy(Config::default());
        let mut s = TcpStream::connect(proxy).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        let mut greeting = [0u8; 2];
        s.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 0]);

        let mut req = vec![5, 1, 0, 1];
        req.extend_from_slice(&[127, 0, 0, 1]);
        req.extend_from_slice(&echo.port().to_be_bytes());
        s.write_all(&req).unwrap();

        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).unwrap();
        assert_eq!(reply[1], 0x00);

        s.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
    }

    #[test]
    fn http_connect_works_on_the_same_port() {
        let echo = echo_server();
        let proxy = spawn_proxy(Config::default());
        let mut s = TcpStream::connect(proxy).unwrap();
        let head = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: x\r\n\r\n",
            echo.port()
        );
        s.write_all(head.as_bytes()).unwrap();
        let response = read_to(&mut s, b"\r\n\r\n");
        assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"));

        s.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
    }

    #[test]
    fn http_get_is_rewritten_to_origin_form() {
        let origin = origin_server();
        let proxy = spawn_proxy(Config::default());
        let mut s = TcpStream::connect(proxy).unwrap();
        let request = format!(
            "GET http://127.0.0.1:{}/x?q=1 HTTP/1.1\r\nHost: example\r\n\r\n",
            origin.port()
        );
        s.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        s.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("GET /x?q=1 HTTP/1.1"), "{response}");
    }

    #[test]
    fn http_requires_basic_auth_when_configured() {
        let echo = echo_server();
        let cfg = Config {
            auth: Some(config::Credentials {
                user: "ann".into(),
                pass: "secret".into(),
            }),
            ..Config::default()
        };
        let proxy = spawn_proxy(cfg);

        let mut s = TcpStream::connect(proxy).unwrap();
        let head = format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n", echo.port());
        s.write_all(head.as_bytes()).unwrap();
        let response = read_to(&mut s, b"\r\n\r\n");
        assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 407"));

        let mut s = TcpStream::connect(proxy).unwrap();
        let head = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nProxy-Authorization: Basic YW5uOnNlY3JldA==\r\n\r\n",
            echo.port()
        );
        s.write_all(head.as_bytes()).unwrap();
        let response = read_to(&mut s, b"\r\n\r\n");
        assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"));
    }

    #[test]
    fn socks_requires_login_when_configured() {
        let cfg = Config {
            auth: Some(config::Credentials {
                user: "ann".into(),
                pass: "secret".into(),
            }),
            ..Config::default()
        };
        let proxy = spawn_proxy(cfg);

        let mut s = TcpStream::connect(proxy).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        let mut greeting = [0u8; 2];
        s.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 0xFF]);

        let mut s = TcpStream::connect(proxy).unwrap();
        s.write_all(&[5, 1, 2]).unwrap();
        s.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 2]);

        s.write_all(&[1, 3]).unwrap();
        s.write_all(b"ann").unwrap();
        s.write_all(&[6]).unwrap();
        s.write_all(b"secret").unwrap();
        let mut status = [0u8; 2];
        s.read_exact(&mut status).unwrap();
        assert_eq!(status, [1, 0]);
    }
}
