//! SNMPv2c trap emitter: hand-rolled BER encoding, fire-and-forget UDP.
//! No SNMP crate here — csnmp only does get/walk, not trap PDUs — so this is
//! the minimal BER TLV kit needed for one SNMPv2-Trap message. Mirrors the
//! connect-then-send shape of netflow.rs.
//!
//! The varbind OIDs/values (sysDescr.0, sysName.0, ifInOctets) and their
//! plausible values are ported from etingof/snmpsim (BSD), specifically the
//! Linux device profile in `data/recorded/linux-full-walk.snmprec`; see
//! THIRD-PARTY-NOTICES.md. The BER encoding itself is our own.

use super::{require_host, Emitter, TargetConfig};
use crate::render::Rendered;
use anyhow::Result;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicU32, Ordering};

// --- minimal BER encoder -------------------------------------------------

/// BER length octets: short form (<128) is one byte, long form is
/// 0x80|nbytes followed by the big-endian length bytes.
fn encode_length(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else {
        let bytes = len.to_be_bytes();
        let trimmed: Vec<u8> = bytes.iter().skip_while(|&&b| b == 0).copied().collect();
        let mut out = vec![0x80 | trimmed.len() as u8];
        out.extend(trimmed);
        out
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(encode_length(content.len()));
    out.extend_from_slice(content);
    out
}

fn ber_integer(tag: u8, v: i64) -> Vec<u8> {
    // Minimal-length two's complement encoding.
    let mut bytes = v.to_be_bytes().to_vec();
    while bytes.len() > 1
        && ((bytes[0] == 0x00 && bytes[1] & 0x80 == 0)
            || (bytes[0] == 0xFF && bytes[1] & 0x80 != 0))
    {
        bytes.remove(0);
    }
    tlv(tag, &bytes)
}

fn integer(v: i64) -> Vec<u8> {
    ber_integer(0x02, v)
}

/// TimeTicks [APPLICATION 3] — SNMP application type, unsigned.
fn timeticks(v: u32) -> Vec<u8> {
    let mut bytes = v.to_be_bytes().to_vec();
    while bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
        bytes.remove(0);
    }
    tlv(0x43, &bytes)
}

fn octet_string(s: &[u8]) -> Vec<u8> {
    tlv(0x04, s)
}

/// Counter32 [APPLICATION 1] — SNMP application type, unsigned, wraps at 2^32.
fn counter32(v: u32) -> Vec<u8> {
    let mut bytes = v.to_be_bytes().to_vec();
    while bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
        bytes.remove(0);
    }
    tlv(0x41, &bytes)
}

fn oid(arcs: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    // First two arcs combine as 40*X + Y.
    body.push((arcs[0] * 40 + arcs[1]) as u8);
    for &arc in &arcs[2..] {
        if arc < 0x80 {
            body.push(arc as u8);
        } else {
            // Base-128, MSB-first, all but the last byte have the high bit set.
            let mut stack = Vec::new();
            let mut v = arc;
            stack.push((v & 0x7F) as u8);
            v >>= 7;
            while v > 0 {
                stack.push((v & 0x7F) as u8 | 0x80);
                v >>= 7;
            }
            stack.reverse();
            body.extend(stack);
        }
    }
    tlv(0x06, &body)
}

fn sequence(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for i in items {
        body.extend(i);
    }
    tlv(0x30, &body)
}

// ponytail: fixed enterprise trap type, single simulated device. Real
// deployments would want per-scenario trap OIDs/device profiles; add when the
// roadmap asks for more than one.
const SYS_UPTIME_OID: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 3, 0];
const SNMP_TRAP_OID: &[u32] = &[1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0];
const ENTERPRISE_TRAP_OID: &[u32] = &[1, 3, 6, 1, 4, 1, 99999, 1];
const ENTERPRISE_MSG_OID: &[u32] = &[1, 3, 6, 1, 4, 1, 99999, 2];
// Standard MIB-II system group + ifTable, so a trap decodes like a real
// device instead of only carrying our own enterprise varbind. OIDs and the
// device profile below are ported from snmpsim's Linux device recording
// (data/recorded/linux-full-walk.snmprec).
const SYS_DESCR_OID: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
const SYS_NAME_OID: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 5, 0];
/// ifInOctets.2 — ifIndex 2 is eth0 in the ported snmpsim walk.
const IF_IN_OCTETS_ETH0_OID: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 10, 2];

const SYS_DESCR: &str = "Linux rst-traffic-lab 5.15.0-92-generic #102-Ubuntu SMP x86_64";
const SYS_NAME: &str = "rst-traffic-lab";

/// ifInOctets counter, seeded from snmpsim's recorded eth0 value and
/// incremented (by roughly one Ethernet frame) on every trap so it behaves
/// like a real, always-growing interface counter.
static IF_IN_OCTETS: AtomicU32 = AtomicU32::new(762_888_510);

fn varbind(oid_arcs: &[u32], value: Vec<u8>) -> Vec<u8> {
    sequence(&[oid(oid_arcs), value])
}

/// Build a full SNMPv2c trap datagram (Message SEQUENCE) for `msg`.
fn build_trap(community: &str, request_id: i64, uptime: u32, msg: &str) -> Vec<u8> {
    let if_in_octets = IF_IN_OCTETS.fetch_add(1500, Ordering::Relaxed);
    let varbinds = sequence(&[
        varbind(SYS_UPTIME_OID, timeticks(uptime)),
        // snmpTrapOID.0's value is itself an OID.
        varbind(SNMP_TRAP_OID, oid(ENTERPRISE_TRAP_OID)),
        varbind(SYS_DESCR_OID, octet_string(SYS_DESCR.as_bytes())),
        varbind(SYS_NAME_OID, octet_string(SYS_NAME.as_bytes())),
        varbind(IF_IN_OCTETS_ETH0_OID, counter32(if_in_octets)),
        varbind(ENTERPRISE_MSG_OID, octet_string(msg.as_bytes())),
    ]);
    // PDU is SNMPv2-Trap [0xA7], not a plain SEQUENCE, so tag it directly
    // rather than going through `sequence()` (which always tags 0x30).
    let mut pdu_body = Vec::new();
    pdu_body.extend(integer(request_id));
    pdu_body.extend(integer(0)); // error-status
    pdu_body.extend(integer(0)); // error-index
    pdu_body.extend(varbinds);
    let pdu = tlv(0xA7, &pdu_body);

    sequence(&[
        integer(1), // version: SNMPv2c = 1
        octet_string(community.as_bytes()),
        pdu,
    ])
}

static REQUEST_ID: AtomicU32 = AtomicU32::new(1);

pub struct SnmpTrapEmitter {
    sock: UdpSocket,
    addr: String,
    community: String,
}

impl SnmpTrapEmitter {
    pub fn new(cfg: &TargetConfig) -> Result<Self> {
        let host = require_host(cfg)?;
        let port = cfg.port.unwrap_or(162);
        let addr = format!("{host}:{port}");
        let sock = UdpSocket::bind("0.0.0.0:0")?;
        sock.connect(&addr)?;
        let community = cfg.token.clone().unwrap_or_else(|| "public".to_string());
        Ok(SnmpTrapEmitter {
            sock,
            addr,
            community,
        })
    }

    fn send_text(&self, text: &str) -> Result<()> {
        let request_id = REQUEST_ID.fetch_add(1, Ordering::Relaxed) as i64;
        let datagram = build_trap(&self.community, request_id, 0, text);
        self.sock.send(&datagram)?;
        Ok(())
    }
}

impl Emitter for SnmpTrapEmitter {
    fn deliver(&mut self, r: &Rendered) -> Result<()> {
        super::ensure_shape(super::TargetKind::Snmp, r)?;
        let text = match r {
            Rendered::Line(l) => l.clone(),
            Rendered::Hec { event, .. } => event.clone(),
            Rendered::Json(v) => v.to_string(),
            Rendered::Metric(samples) => samples
                .iter()
                .map(|(n, _, v)| format!("{n} {v}"))
                .collect::<Vec<_>>()
                .join("\n"),
            Rendered::Flow(_) | Rendered::Skip => return Ok(()),
        };
        self.send_text(&text)
    }
    fn test(&self) -> Result<String> {
        self.send_text("rst-traffic canary trap")?;
        Ok(format!(
            "UDP socket bound to {} (SNMP trap is fire-and-forget; no handshake — canary trap sent)",
            self.addr
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_short_form() {
        assert_eq!(encode_length(0), vec![0x00]);
        assert_eq!(encode_length(127), vec![0x7F]);
    }

    #[test]
    fn length_long_form() {
        // 200 = 0xC8, needs long form: 0x81 (1 length byte follows), 0xC8.
        assert_eq!(encode_length(200), vec![0x81, 0xC8]);
    }

    #[test]
    fn oid_sys_uptime() {
        // 1.3.6.1.2.1.1.3.0 -> first two arcs combine 40*1+3=43=0x2B,
        // remaining arcs 6,1,2,1,1,3,0 are all <128, one byte each.
        let encoded = oid(SYS_UPTIME_OID);
        assert_eq!(
            encoded,
            vec![0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x03, 0x00]
        );
    }

    #[test]
    fn oid_multibyte_arc() {
        // 1.3.6.1.4.1.99999.1 — 99999 needs base-128 multibyte encoding:
        // 99999 = 6*128^2 + 13*128 + 31 -> [0x86, 0x8D, 0x1F].
        let encoded = oid(ENTERPRISE_TRAP_OID);
        assert_eq!(
            encoded,
            vec![
                0x06, 0x09, // tag, length
                0x2B, // 1.3
                0x06, 0x01, 0x04, 0x01, // 6.1.4.1
                0x86, 0x8D, 0x1F, // 99999
                0x01, // 1
            ]
        );
    }

    #[test]
    fn oid_sys_descr() {
        // 1.3.6.1.2.1.1.1.0 -> same prefix shape as sysUpTime, arc 1 instead of 3.
        let encoded = oid(SYS_DESCR_OID);
        assert_eq!(
            encoded,
            vec![0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00]
        );
    }

    #[test]
    fn counter32_minimal_encoding() {
        assert_eq!(counter32(0), vec![0x41, 0x01, 0x00]);
        assert_eq!(
            counter32(762_888_510),
            vec![0x41, 0x04, 0x2D, 0x78, 0xC1, 0x3E]
        );
    }

    #[test]
    fn if_in_octets_counter_is_monotonic() {
        let a = IF_IN_OCTETS.fetch_add(1500, Ordering::Relaxed);
        let b = IF_IN_OCTETS.fetch_add(1500, Ordering::Relaxed);
        assert!(b > a, "ifInOctets must strictly increase: {a} -> {b}");
    }

    #[test]
    fn trap_contains_system_group_and_iftable_varbinds() {
        let dgram = build_trap("public", 1, 1000, "hello");
        assert!(dgram
            .windows(SYS_DESCR.len())
            .any(|w| w == SYS_DESCR.as_bytes()));
        assert!(dgram
            .windows(SYS_NAME.len())
            .any(|w| w == SYS_NAME.as_bytes()));
        // sysDescr/sysName/ifInOctets OIDs must each appear encoded in the datagram.
        for expected in [SYS_DESCR_OID, SYS_NAME_OID, IF_IN_OCTETS_ETH0_OID] {
            let needle = oid(expected);
            assert!(
                dgram.windows(needle.len()).any(|w| w == needle.as_slice()),
                "missing OID {expected:?}"
            );
        }
    }

    #[test]
    fn integer_minimal_encoding() {
        assert_eq!(integer(0), vec![0x02, 0x01, 0x00]);
        assert_eq!(integer(1), vec![0x02, 0x01, 0x01]);
    }

    #[test]
    fn trap_datagram_shape() {
        let dgram = build_trap("public", 42, 1000, "hello");
        assert_eq!(dgram[0], 0x30, "message must be a SEQUENCE");
        let community_needle = b"public";
        assert!(
            dgram
                .windows(community_needle.len())
                .any(|w| w == community_needle),
            "datagram must contain the community string bytes"
        );
        let event_needle = b"hello";
        assert!(
            dgram.windows(event_needle.len()).any(|w| w == event_needle),
            "datagram must contain the event text"
        );
        // PDU tag SNMPv2-Trap = 0xA7 must appear.
        assert!(dgram.contains(&0xA7));
    }
}
