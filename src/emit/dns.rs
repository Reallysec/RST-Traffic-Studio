//! DNS emitter: sends synthetic DNS queries over UDP to a lab resolver.
//! Fire-and-forget (no response is read), for exercising DNS-based detection
//! content against traffic aimed only at hosts the operator controls.

use super::{require_host, Emitter, TargetConfig};
use crate::render::Rendered;
use anyhow::{anyhow, bail, Result};
use std::net::UdpSocket;

pub struct DnsEmitter {
    sock: UdpSocket,
    addr: String,
}

impl DnsEmitter {
    pub fn new(cfg: &TargetConfig) -> Result<Self> {
        let host = require_host(cfg)?;
        let port = cfg.port.unwrap_or(53);
        let addr = format!("{host}:{port}");
        let sock = UdpSocket::bind("0.0.0.0:0")?;
        sock.connect(&addr)
            .map_err(|e| anyhow!("udp connect {addr}: {e}"))?;
        Ok(DnsEmitter { sock, addr })
    }
}

/// Build a minimal DNS query packet: 12-byte header + one question.
fn build_query(id: u16, qname: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(32);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1, standard query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    pkt.extend_from_slice(&[0, 0]); // ancount
    pkt.extend_from_slice(&[0, 0]); // nscount
    pkt.extend_from_slice(&[0, 0]); // arcount
    for label in qname.split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        pkt.push(bytes.len().min(63) as u8);
        pkt.extend_from_slice(&bytes[..bytes.len().min(63)]);
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // class IN
    pkt
}

fn qtype_code(qtype: &str) -> Result<u16> {
    match qtype {
        "A" | "a" => Ok(1),
        "AAAA" | "aaaa" => Ok(28),
        "TXT" | "txt" => Ok(16),
        other => bail!(
            "dns query type '{other}' is not sent (expected A, AAAA or TXT). The dns pack emits lines like \"A name.example\"."
        ),
    }
}

impl Emitter for DnsEmitter {
    fn deliver(&mut self, r: &Rendered) -> Result<()> {
        super::ensure_shape(super::TargetKind::Dns, r)?;
        let Rendered::Line(line) = r else {
            return Ok(());
        };
        let (qtype, qname) = line
            .split_once(' ')
            .ok_or_else(|| anyhow!("dns emitter expects \"QTYPE qname\", got {line}"))?;
        if qname.is_empty() || qname.contains(char::is_whitespace) {
            bail!("dns qname must be a single domain name, got {qname}");
        }
        // ponytail: query id is the low bits of the counter, not a CSPRNG — fine for lab traffic.
        let id = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)) as u16;
        let pkt = build_query(id, qname, qtype_code(qtype)?);
        self.sock.send(&pkt)?;
        Ok(())
    }
    fn test(&self) -> Result<String> {
        let pkt = build_query(1, "example.com", 1);
        self.sock.send(&pkt)?;
        Ok(format!("DNS query sent to {}", self.addr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_minimal_query() {
        let pkt = build_query(0x1234, "example.com", 1);
        assert_eq!(&pkt[0..2], &[0x12, 0x34]);
        assert_eq!(&pkt[2..4], &[0x01, 0x00]);
        assert_eq!(&pkt[4..6], &[0x00, 0x01]);
        // labels: 7"example" 3"com" 0
        assert_eq!(pkt[12], 7);
        assert_eq!(&pkt[13..20], b"example");
        assert_eq!(pkt[20], 3);
        assert_eq!(&pkt[21..24], b"com");
        assert_eq!(pkt[24], 0);
        let qtype = u16::from_be_bytes([pkt[25], pkt[26]]);
        let qclass = u16::from_be_bytes([pkt[27], pkt[28]]);
        assert_eq!(qtype, 1);
        assert_eq!(qclass, 1);
    }

    #[test]
    fn qtype_codes() {
        assert_eq!(qtype_code("A").unwrap(), 1);
        assert_eq!(qtype_code("TXT").unwrap(), 16);
        assert!(qtype_code("<166>Nov").is_err());
    }
}
