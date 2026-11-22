//! NetFlow v5 format-pack: hand-rolled flow modality. Renders `NetTraffic` /
//! `FirewallBuilt` into a single-flow export packet (24B header + 48B record).
//! All multi-byte fields are big-endian per the v5 spec. Non-flow ops -> Skip.

use super::{FormatPack, Rendered, RenderCtx};
use crate::model::Op;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Netflow;

/// Dotted-quad -> u32 (big-endian network order). Falls back to 0 on garbage
/// input (e.g. non-IPv4 strings in test scenarios) rather than erroring the
/// whole render pass.
// ponytail: naive parse, no IPv6/CIDR support — v5 flow records are v4-only anyway.
fn parse_ipv4(s: &str) -> u32 {
    let mut octets = [0u8; 4];
    for (i, part) in s.split('.').take(4).enumerate() {
        octets[i] = part.parse().unwrap_or(0);
    }
    u32::from_be_bytes(octets)
}

fn build_packet(srcaddr: u32, dstaddr: u32, dport: u16, octets: u64) -> Vec<u8> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let unix_secs = now.as_secs() as u32;
    let unix_nsecs = now.subsec_nanos();
    // ponytail: sys_uptime as ms-since-process-start proxy; nfdump only uses
    // it for first/last-seen deltas, and this is a single-flow synthetic packet.
    let sys_uptime: u32 = 0;

    let mut pkt = Vec::with_capacity(24 + 48);
    // ── header (24B) ──
    pkt.extend_from_slice(&5u16.to_be_bytes()); // version
    pkt.extend_from_slice(&1u16.to_be_bytes()); // count = 1 flow record
    pkt.extend_from_slice(&sys_uptime.to_be_bytes());
    pkt.extend_from_slice(&unix_secs.to_be_bytes());
    pkt.extend_from_slice(&unix_nsecs.to_be_bytes());
    pkt.extend_from_slice(&1u32.to_be_bytes()); // flow_sequence
    pkt.push(0); // engine_type
    pkt.push(0); // engine_id
    pkt.extend_from_slice(&0u16.to_be_bytes()); // sampling_interval

    // ── flow record (48B) ──
    pkt.extend_from_slice(&srcaddr.to_be_bytes());
    pkt.extend_from_slice(&dstaddr.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes()); // nexthop
    pkt.extend_from_slice(&0u16.to_be_bytes()); // input snmp idx
    // ponytail: hardcoded snmp idx — no interface model in this sim.
    pkt.extend_from_slice(&0u16.to_be_bytes()); // output snmp idx
    pkt.extend_from_slice(&1u32.to_be_bytes()); // dPkts
    pkt.extend_from_slice(&(octets as u32).to_be_bytes()); // dOctets
    pkt.extend_from_slice(&sys_uptime.to_be_bytes()); // first
    pkt.extend_from_slice(&sys_uptime.to_be_bytes()); // last
    pkt.extend_from_slice(&0u16.to_be_bytes()); // srcport
    pkt.extend_from_slice(&dport.to_be_bytes()); // dstport
    pkt.push(0); // pad1
    pkt.push(0); // tcp_flags
    pkt.push(6); // prot = tcp
    pkt.push(0); // tos
    pkt.extend_from_slice(&0u16.to_be_bytes()); // src_as
    pkt.extend_from_slice(&0u16.to_be_bytes()); // dst_as
    pkt.push(0); // src_mask
    pkt.push(0); // dst_mask
    pkt.extend_from_slice(&0u16.to_be_bytes()); // pad2

    pkt
}

impl FormatPack for Netflow {
    fn render(&self, op: &Op, _ctx: &mut RenderCtx) -> Rendered {
        match op {
            Op::NetTraffic { src, dst, dport, sent, recv, .. } => {
                let pkt = build_packet(parse_ipv4(src), parse_ipv4(dst), *dport, sent + recv);
                Rendered::Flow(pkt)
            }
            Op::FirewallBuilt { inside_ip, inside_port, outside_ip, .. } => {
                let pkt = build_packet(parse_ipv4(inside_ip), parse_ipv4(outside_ip), *inside_port, 0);
                Rendered::Flow(pkt)
            }
            _ => Rendered::Skip,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nettraffic_encodes_header_and_fields() {
        let pack = Netflow;
        let mut ctx = RenderCtx::new(1);
        let op = Op::NetTraffic {
            src: "10.0.0.1".into(),
            dst: "8.8.8.8".into(),
            dport: 443,
            user: "alice".into(),
            app: "https".into(),
            sent: 1000,
            recv: 2000,
        };
        let bytes = match pack.render(&op, &mut ctx) {
            Rendered::Flow(b) => b,
            other => panic!("expected Flow, got {other:?}"),
        };
        assert_eq!(bytes.len(), 24 + 48);
        assert_eq!(&bytes[0..2], &0x0005u16.to_be_bytes());
        assert_eq!(&bytes[2..4], &1u16.to_be_bytes()); // count

        let record = &bytes[24..];
        assert_eq!(&record[0..4], &parse_ipv4("10.0.0.1").to_be_bytes());
        assert_eq!(&record[4..8], &parse_ipv4("8.8.8.8").to_be_bytes());
        assert_eq!(&record[34..36], &443u16.to_be_bytes()); // dstport
        let doctets = u32::from_be_bytes(record[20..24].try_into().unwrap());
        assert_eq!(doctets, 3000);
        assert_eq!(record[38], 6); // prot = tcp
    }

    #[test]
    fn non_flow_op_is_skipped() {
        let pack = Netflow;
        let mut ctx = RenderCtx::new(1);
        let op = Op::HttpAccess {
            src: "1.2.3.4".into(),
            user: "-".into(),
            method: "GET".into(),
            uri: "/".into(),
            proto: "HTTP/1.1".into(),
            status: 200,
            bytes: 100,
            referer: "-".into(),
            agent: "curl".into(),
        };
        assert!(matches!(pack.render(&op, &mut ctx), Rendered::Skip));
    }
}
