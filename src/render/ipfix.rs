//! IPFIX (RFC 7011) format-pack: hand-rolled flow modality. Renders
//! `NetTraffic` / `FirewallBuilt` into one IPFIX message = 16B Message Header
//! + Template Set (id 2) + Data Set (id 256), all in one datagram.
//! All multi-byte fields are big-endian per RFC 7011. Non-flow ops -> Skip.

use super::{FormatPack, Rendered, RenderCtx};
use crate::model::Op;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Ipfix;

const TEMPLATE_ID: u16 = 256;
// ponytail: hardcoded observation domain id — single-exporter simulator, no need for config.
const OBSERVATION_DOMAIN_ID: u32 = 1;

/// Dotted-quad -> u32 (big-endian network order). Copied from netflow.rs;
/// v5/IPFIX both only need naive IPv4 parsing for this simulator.
// ponytail: naive parse, no IPv6/CIDR support.
fn parse_ipv4(s: &str) -> u32 {
    let mut octets = [0u8; 4];
    for (i, part) in s.split('.').take(4).enumerate() {
        octets[i] = part.parse().unwrap_or(0);
    }
    u32::from_be_bytes(octets)
}

// Template fields: (information element id, length).
const TEMPLATE_FIELDS: [(u16, u16); 7] = [
    (8, 4),   // sourceIPv4Address
    (12, 4),  // destinationIPv4Address
    (7, 2),   // sourceTransportPort
    (11, 2),  // destinationTransportPort
    (4, 1),   // protocolIdentifier
    (1, 4),   // octetDeltaCount
    (2, 4),   // packetDeltaCount
];

fn build_message(srcaddr: u32, dstaddr: u32, srcport: u16, dstport: u16, octets: u32) -> Vec<u8> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let export_time = now.as_secs() as u32;

    // ── Template Set ──
    // set header (4B) + field specifiers (4B each) + template header (4B: template id + field count)
    let template_set_len = 4 + 4 + TEMPLATE_FIELDS.len() * 4;
    let mut template_set = Vec::with_capacity(template_set_len);
    template_set.extend_from_slice(&2u16.to_be_bytes()); // set id = 2 (Template Set)
    template_set.extend_from_slice(&(template_set_len as u16).to_be_bytes());
    template_set.extend_from_slice(&TEMPLATE_ID.to_be_bytes());
    template_set.extend_from_slice(&(TEMPLATE_FIELDS.len() as u16).to_be_bytes());
    for (ie_id, len) in TEMPLATE_FIELDS {
        template_set.extend_from_slice(&ie_id.to_be_bytes());
        template_set.extend_from_slice(&len.to_be_bytes());
    }

    // ── Data Set ──
    let record_len: usize = TEMPLATE_FIELDS.iter().map(|(_, l)| *l as usize).sum();
    let data_set_len = 4 + record_len;
    let mut data_set = Vec::with_capacity(data_set_len);
    data_set.extend_from_slice(&TEMPLATE_ID.to_be_bytes()); // set id = template id (256)
    data_set.extend_from_slice(&(data_set_len as u16).to_be_bytes());
    data_set.extend_from_slice(&srcaddr.to_be_bytes());
    data_set.extend_from_slice(&dstaddr.to_be_bytes());
    data_set.extend_from_slice(&srcport.to_be_bytes());
    data_set.extend_from_slice(&dstport.to_be_bytes());
    data_set.push(6); // protocolIdentifier = tcp
    data_set.extend_from_slice(&octets.to_be_bytes()); // octetDeltaCount
    data_set.extend_from_slice(&1u32.to_be_bytes()); // packetDeltaCount

    // ── Message Header (16B) ──
    let total_len = 16 + template_set.len() + data_set.len();
    let mut msg = Vec::with_capacity(total_len);
    msg.extend_from_slice(&10u16.to_be_bytes()); // version = 10 (IPFIX)
    msg.extend_from_slice(&(total_len as u16).to_be_bytes());
    msg.extend_from_slice(&export_time.to_be_bytes());
    msg.extend_from_slice(&1u32.to_be_bytes()); // sequence number
    msg.extend_from_slice(&OBSERVATION_DOMAIN_ID.to_be_bytes());

    msg.extend_from_slice(&template_set);
    msg.extend_from_slice(&data_set);
    msg
}

impl FormatPack for Ipfix {
    // ponytail: template sent with every data packet (no caching); a real
    // exporter would send the template once and cache it at the collector.
    fn render(&self, op: &Op, _ctx: &mut RenderCtx) -> Rendered {
        match op {
            Op::NetTraffic { src, dst, dport, sent, recv, .. } => {
                let msg = build_message(parse_ipv4(src), parse_ipv4(dst), 0, *dport, (sent + recv) as u32);
                Rendered::Flow(msg)
            }
            Op::FirewallBuilt { inside_ip, inside_port, outside_ip, .. } => {
                let msg = build_message(parse_ipv4(inside_ip), parse_ipv4(outside_ip), 0, *inside_port, 0);
                Rendered::Flow(msg)
            }
            _ => Rendered::Skip,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nettraffic_encodes_header_template_and_data() {
        let pack = Ipfix;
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

        // Message Header
        assert_eq!(&bytes[0..2], &0x000Au16.to_be_bytes()); // version = 10
        let hdr_len = u16::from_be_bytes(bytes[2..4].try_into().unwrap());
        assert_eq!(hdr_len as usize, bytes.len());

        // Template Set (starts right after the 16B header)
        let template_set_id = u16::from_be_bytes(bytes[16..18].try_into().unwrap());
        assert_eq!(template_set_id, 2);
        let template_set_len = u16::from_be_bytes(bytes[18..20].try_into().unwrap()) as usize;
        assert_eq!(&bytes[20..22], &TEMPLATE_ID.to_be_bytes());

        // Data Set follows the template set
        let data_set_off = 16 + template_set_len;
        let data_set_id = u16::from_be_bytes(bytes[data_set_off..data_set_off + 2].try_into().unwrap());
        assert_eq!(data_set_id, 256);

        let rec = &bytes[data_set_off + 4..];
        assert_eq!(&rec[0..4], &parse_ipv4("10.0.0.1").to_be_bytes());
        assert_eq!(&rec[4..8], &parse_ipv4("8.8.8.8").to_be_bytes());
        assert_eq!(&rec[10..12], &443u16.to_be_bytes()); // dstport
        assert_eq!(rec[12], 6); // protocol = tcp
        let octet_delta = u32::from_be_bytes(rec[13..17].try_into().unwrap());
        assert_eq!(octet_delta, 3000);
    }

    #[test]
    fn non_flow_op_is_skipped() {
        let pack = Ipfix;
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
