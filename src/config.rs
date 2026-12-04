use std::fs;
use std::net::SocketAddr;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credentials {
    pub user: String,
    pub pass: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Upstream {
    Socks5 {
        addr: SocketAddr,
        auth: Option<Credentials>,
    },
}

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: SocketAddr,
    pub handshake_timeout: Duration,
    pub connect_timeout: Duration,
    pub max_connections: usize,
    pub http: bool,
    pub auth: Option<Credentials>,
    pub upstream: Option<Upstream>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:25567"
                .parse()
                .expect("valid default listen address"),
            handshake_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            max_connections: 512,
            http: true,
            auth: None,
            upstream: None,
        }
    }
}

pub fn load(args: &[String]) -> Result<Config, String> {
    let mut cfg = Config::default();

    if let Some(path) = value_of(args, "--config") {
        cfg.apply_file(path)?;
    }
    cfg.apply_env()?;
    cfg.apply_args(args)?;

    if cfg.max_connections == 0 {
        return Err("max_connections must be greater than zero".into());
    }
    if let Some(creds) = &cfg.auth {
        if creds.user.is_empty() || creds.pass.is_empty() {
            return Err("user and pass must both be non-empty".into());
        }
        if creds.user.len() > 255 || creds.pass.len() > 255 {
            return Err("user and pass must be at most 255 bytes".into());
        }
    }
    Ok(cfg)
}

impl Config {
    fn apply_file(&mut self, path: &str) -> Result<(), String> {
        let text = fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("{path}:{}: expected key = value", n + 1))?;
            self.set(key.trim(), value.trim())
                .map_err(|e| format!("{path}:{}: {e}", n + 1))?;
        }
        Ok(())
    }

    fn apply_env(&mut self) -> Result<(), String> {
        let vars = [
            ("NR_LISTEN", "listen"),
            ("NR_HANDSHAKE_TIMEOUT", "handshake_timeout"),
            ("NR_CONNECT_TIMEOUT", "connect_timeout"),
            ("NR_MAX_CONNECTIONS", "max_connections"),
            ("NR_HTTP", "http"),
            ("NR_USER", "user"),
            ("NR_PASS", "pass"),
            ("NR_UPSTREAM", "upstream"),
        ];
        for (var, key) in vars {
            if let Ok(value) = std::env::var(var) {
                self.set(key, &value).map_err(|e| format!("{var}: {e}"))?;
            }
        }
        Ok(())
    }

    fn apply_args(&mut self, args: &[String]) -> Result<(), String> {
        let mut i = 0;
        while i < args.len() {
            let flag = args[i].as_str();
            if flag == "--config" {
                i += 2;
                continue;
            }
            let key = match flag {
                "--listen" => "listen",
                "--handshake-timeout" => "handshake_timeout",
                "--connect-timeout" => "connect_timeout",
                "--max-connections" => "max_connections",
                "--user" => "user",
                "--pass" => "pass",
                "--upstream" => "upstream",
                "--http" => {
                    self.set("http", "true")?;
                    i += 1;
                    continue;
                }
                "--no-http" => {
                    self.set("http", "false")?;
                    i += 1;
                    continue;
                }
                other => return Err(format!("unknown argument {other}")),
            };
            let value = args
                .get(i + 1)
                .ok_or_else(|| format!("{flag} needs a value"))?;
            self.set(key, value)?;
            i += 2;
        }
        Ok(())
    }

    fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        match key {
            "listen" => self.listen = value.parse().map_err(|_| format!("bad address {value}"))?,
            "handshake_timeout" => self.handshake_timeout = seconds(value)?,
            "connect_timeout" => self.connect_timeout = seconds(value)?,
            "max_connections" => {
                self.max_connections = value
                    .parse()
                    .map_err(|_| format!("bad connection limit {value}"))?
            }
            "http" => self.http = parse_bool(value)?,
            "user" => {
                let user = value.to_owned();
                let pass = self.auth.take().map(|c| c.pass).unwrap_or_default();
                self.auth = Some(Credentials { user, pass });
            }
            "pass" => {
                let pass = value.to_owned();
                let user = self.auth.take().map(|c| c.user).unwrap_or_default();
                self.auth = Some(Credentials { user, pass });
            }
            "upstream" => self.upstream = Some(parse_upstream(value)?),
            other => return Err(format!("unknown setting {other}")),
        }
        Ok(())
    }
}

fn seconds(value: &str) -> Result<Duration, String> {
    let secs: u64 = value.parse().map_err(|_| format!("bad timeout {value}"))?;
    if secs == 0 {
        return Err("timeout must be greater than zero".into());
    }
    Ok(Duration::from_secs(secs))
}

fn parse_bool(value: &str) -> Result<bool, String> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!("bad switch {other}")),
    }
}

fn parse_upstream(value: &str) -> Result<Upstream, String> {
    let rest = value
        .strip_prefix("socks5://")
        .ok_or_else(|| "upstream must start with socks5://".to_string())?;
    let (auth, host_port) = match rest.rsplit_once('@') {
        Some((userinfo, host_port)) => {
            let (user, pass) = userinfo
                .split_once(':')
                .ok_or_else(|| "upstream credentials need user:pass".to_string())?;
            (
                Some(Credentials {
                    user: user.to_owned(),
                    pass: pass.to_owned(),
                }),
                host_port,
            )
        }
        None => (None, rest),
    };
    let addr = host_port
        .parse()
        .map_err(|_| format!("bad upstream address {host_port}"))?;
    Ok(Upstream::Socks5 { addr, auth })
}

fn value_of<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let i = args.iter().position(|a| a == flag)?;
    args.get(i + 1).map(String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_upstream_with_credentials() {
        let up = parse_upstream("socks5://ann:secret@127.0.0.1:1080").unwrap();
        match up {
            Upstream::Socks5 { addr, auth } => {
                assert_eq!(addr, "127.0.0.1:1080".parse().unwrap());
                assert_eq!(auth.unwrap().user, "ann");
            }
        }
    }

    #[test]
    fn arguments_beat_defaults() {
        let cfg = load(&args(&["--listen", "127.0.0.1:9", "--no-http"])).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:9".parse().unwrap());
        assert!(!cfg.http);
    }

    #[test]
    fn rejects_unknown_flag() {
        assert!(load(&args(&["--nope", "x"])).is_err());
    }
}
