//! NetFlow v5 emitter: fire-and-forget UDP to a flow collector (nfcapd, etc).
//! Copies the connect-then-send pattern from syslog.rs.

use super::{require_host, Emitter, TargetConfig};
use crate::render::Rendered;
use anyhow::{anyhow, Result};
use std::net::UdpSocket;

pub struct NetflowEmitter {
    sock: UdpSocket,
    addr: String,
}

impl NetflowEmitter {
    pub fn new(cfg: &TargetConfig) -> Result<Self> {
        let host = require_host(cfg)?;
        let port = cfg.port.unwrap_or(2055);
        let addr = format!("{host}:{port}");
        let sock = UdpSocket::bind("0.0.0.0:0")?;
        sock.connect(&addr)
            .map_err(|e| anyhow!("udp connect {addr}: {e}"))?;
        Ok(NetflowEmitter { sock, addr })
    }
}

impl Emitter for NetflowEmitter {
    fn deliver(&mut self, r: &Rendered) -> Result<()> {
        match r {
            Rendered::Flow(bytes) => {
                self.sock.send(bytes)?;
                Ok(())
            }
            Rendered::Skip => Ok(()),
            _ => Ok(()), // ponytail: non-flow payload on a flow target, no-op rather than bail.
        }
    }
    fn test(&self) -> Result<String> {
        Ok(format!(
            "UDP socket bound to {} (UDP is fire-and-forget; no handshake)",
            self.addr
        ))
    }
}
