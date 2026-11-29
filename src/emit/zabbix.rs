//! Zabbix trapper emitter. Sends metric samples to a Zabbix server/proxy on the
//! trapper port (default 10051) using the ZBXD protocol:
//!   "ZBXD" \x01 <8-byte LE length> <JSON: {"request":"sender data","data":[...]}>
//! The server replies with the same framing and a JSON info string.
//!
//! Trapper items must already exist on the Zabbix host with a matching key.
//! The metric's `instance` label becomes the Zabbix host; the metric name
//! becomes the item key.

use super::{require_host, Emitter, TargetConfig};
use crate::render::Rendered;
use anyhow::{anyhow, bail, Result};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

pub struct ZabbixEmitter {
    addr: String,
    /// Fallback host when a metric carries no `instance` label.
    default_host: String,
    buf: Vec<serde_json::Value>,
}

const BATCH: usize = 250;

impl ZabbixEmitter {
    pub fn new(cfg: &TargetConfig) -> Result<Self> {
        let host = require_host(cfg)?;
        let port = cfg.port.unwrap_or(10051);
        Ok(ZabbixEmitter {
            addr: format!("{host}:{port}"),
            default_host: host,
            buf: Vec::new(),
        })
    }

    fn send_payload(&self, data: &[serde_json::Value]) -> Result<String> {
        let body = serde_json::json!({
            "request": "sender data",
            "data": data,
            "clock": now_secs(),
        })
        .to_string();

        let sa = self
            .addr
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| anyhow!("cannot resolve {}", self.addr))?;
        let mut stream = TcpStream::connect_timeout(&sa, Duration::from_secs(10))
            .map_err(|e| anyhow!("zabbix connect {}: {e}", self.addr))?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;

        // ZBXD header: "ZBXD" + flags(0x01) + 8-byte LE payload length.
        stream.write_all(&frame(body.as_bytes()))?;

        // Read reply: 5-byte header ("ZBXD"+flags) + 8-byte length + JSON.
        let mut hdr = [0u8; 13];
        stream.read_exact(&mut hdr)?;
        if &hdr[0..4] != b"ZBXD" {
            bail!("zabbix: bad response header");
        }
        let len = u64::from_le_bytes(hdr[5..13].try_into().unwrap()) as usize;
        let mut resp = vec![0u8; len];
        stream.read_exact(&mut resp)?;
        let v: serde_json::Value = serde_json::from_slice(&resp).unwrap_or_default();
        if v["response"].as_str() == Some("success") {
            Ok(v["info"].as_str().unwrap_or("").to_string())
        } else {
            bail!("zabbix rejected: {}", String::from_utf8_lossy(&resp))
        }
    }
}

impl Emitter for ZabbixEmitter {
    fn deliver(&mut self, r: &Rendered) -> Result<()> {
        super::ensure_shape(super::TargetKind::Zabbix, r)?;
        if let Rendered::Metric(samples) = r {
            for (name, labels, value) in samples {
                let host = labels
                    .iter()
                    .find(|(k, _)| k == "instance")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_else(|| self.default_host.clone());
                self.buf.push(serde_json::json!({
                    "host": host,
                    "key": name,
                    "value": value.to_string(),
                    "clock": now_secs(),
                }));
            }
            if self.buf.len() >= BATCH {
                self.flush()?;
            }
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let data = self.buf.clone();
        self.send_payload(&data)?;
        self.buf.clear();
        Ok(())
    }
    fn test(&self) -> Result<String> {
        // A trapper has no ping; send an empty sender-data batch and read the reply.
        match self.send_payload(&[]) {
            Ok(info) => Ok(format!(
                "Zabbix trapper OK: {}",
                if info.is_empty() {
                    "(empty batch accepted)"
                } else {
                    &info
                }
            )),
            Err(e) => Err(e),
        }
    }
}

fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Build a ZBXD packet: "ZBXD" + flags(0x01) + 8-byte LE length + payload.
fn frame(payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(13 + payload.len());
    pkt.extend_from_slice(b"ZBXD");
    pkt.push(0x01);
    pkt.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_header() {
        let f = frame(b"hi");
        assert_eq!(&f[0..4], b"ZBXD");
        assert_eq!(f[4], 0x01);
        assert_eq!(u64::from_le_bytes(f[5..13].try_into().unwrap()), 2);
        assert_eq!(&f[13..], b"hi");
    }
}
