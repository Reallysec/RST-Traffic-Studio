//! Syslog emitter (QRadar): UDP or TCP. Newline-terminated on TCP.
//! Connectivity test uses the QRadar REST API when a console url+token is given
//! (`Version: 20.0`), otherwise falls back to a transport-level check.

use super::{require_host, Emitter, Proto, TargetConfig};
use crate::render::Rendered;
use anyhow::{anyhow, bail, Result};
use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

pub struct SyslogEmitter {
    proto: Proto,
    addr: String,
    udp: Option<UdpSocket>,
    tcp: Option<TcpStream>,
    // REST console for connectivity test (optional).
    console_url: Option<String>,
    token: Option<String>,
    insecure: bool,
}

impl SyslogEmitter {
    pub fn new(cfg: &TargetConfig) -> Result<Self> {
        let host = require_host(cfg)?;
        let port = cfg.port.unwrap_or(514);
        let addr = format!("{host}:{port}");
        let (udp, tcp) = match cfg.proto {
            Proto::Udp => {
                let sock = UdpSocket::bind("0.0.0.0:0")?;
                sock.connect(&addr)
                    .map_err(|e| anyhow!("udp connect {addr}: {e}"))?;
                (Some(sock), None)
            }
            Proto::Tcp => {
                let sa = addr
                    .to_socket_addrs()?
                    .next()
                    .ok_or_else(|| anyhow!("cannot resolve {addr}"))?;
                let stream = TcpStream::connect_timeout(&sa, Duration::from_secs(10))
                    .map_err(|e| anyhow!("tcp connect {addr}: {e}"))?;
                (None, Some(stream))
            }
        };
        Ok(SyslogEmitter {
            proto: cfg.proto,
            addr,
            udp,
            tcp,
            console_url: cfg.url.clone(),
            token: cfg.token.clone(),
            insecure: cfg.insecure,
        })
    }
}

impl Emitter for SyslogEmitter {
    fn deliver(&mut self, r: &Rendered) -> Result<()> {
        let line = match r {
            Rendered::Line(l) => l,
            Rendered::Skip => return Ok(()),
            _ => bail!("qradar syslog expects a rendered Line"),
        };
        match self.proto {
            Proto::Udp => {
                self.udp.as_ref().unwrap().send(line.as_bytes())?;
            }
            Proto::Tcp => {
                let s = self.tcp.as_mut().unwrap();
                s.write_all(line.as_bytes())?;
                s.write_all(b"\n")?;
            }
        }
        Ok(())
    }
    fn test(&self) -> Result<String> {
        // Prefer QRadar REST API when console credentials are provided.
        if let (Some(url), Some(token)) = (&self.console_url, &self.token) {
            let client = reqwest::blocking::Client::builder()
                .danger_accept_invalid_certs(self.insecure)
                .timeout(Duration::from_secs(10))
                .build()?;
            let endpoint = format!("{}/api/system/about", url.trim_end_matches('/'));
            let resp = client
                .get(&endpoint)
                .header("SEC", token)
                .header("Version", "20.0")
                .header("Accept", "application/json")
                .send()
                .map_err(|e| anyhow!("QRadar REST 连接失败: {e}"))?;
            if resp.status().is_success() {
                let body: serde_json::Value = resp.json().unwrap_or_default();
                let ver = body["build_version"].as_str().unwrap_or("?");
                let name = body["release_name"].as_str().unwrap_or("QRadar");
                return Ok(format!("QRadar REST OK: {name} build {ver}"));
            }
            bail!("QRadar REST HTTP {}", resp.status());
        }
        // Transport-level fallback.
        match self.proto {
            Proto::Tcp => {
                let sa = self
                    .addr
                    .to_socket_addrs()?
                    .next()
                    .ok_or_else(|| anyhow!("cannot resolve {}", self.addr))?;
                TcpStream::connect_timeout(&sa, Duration::from_secs(10))?;
                Ok(format!("TCP reachable: {}", self.addr))
            }
            Proto::Udp => Ok(format!(
                "UDP socket bound to {} (UDP is fire-and-forget; no handshake — \
                 pass --url/--token for a QRadar REST check)",
                self.addr
            )),
        }
    }
}
