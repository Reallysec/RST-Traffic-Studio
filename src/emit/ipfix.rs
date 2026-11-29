//! IPFIX emitter: fire-and-forget UDP to a flow collector (nfcapd, etc).
//! Same shape as netflow.rs, different default port (IANA 4739).

use super::{require_host, Emitter, TargetConfig};
use crate::render::Rendered;
use anyhow::{anyhow, Result};
use std::net::UdpSocket;

pub struct IpfixEmitter {
    sock: UdpSocket,
    addr: String,
}

impl IpfixEmitter {
    pub fn new(cfg: &TargetConfig) -> Result<Self> {
        let host = require_host(cfg)?;
        let port = cfg.port.unwrap_or(4739);
        let addr = format!("{host}:{port}");
        let sock = UdpSocket::bind("0.0.0.0:0")?;
        sock.connect(&addr)
            .map_err(|e| anyhow!("udp connect {addr}: {e}"))?;
        Ok(IpfixEmitter { sock, addr })
    }
}

impl Emitter for IpfixEmitter {
    fn deliver(&mut self, r: &Rendered) -> Result<()> {
        super::ensure_shape(super::TargetKind::Ipfix, r)?;
        if let Rendered::Flow(bytes) = r {
            self.sock.send(bytes)?;
        }
        Ok(())
    }
    fn test(&self) -> Result<String> {
        Ok(format!(
            "UDP socket bound to {} (UDP is fire-and-forget; no handshake)",
            self.addr
        ))
    }
}
