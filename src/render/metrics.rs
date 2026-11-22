//! Metrics modality (Prometheus/Zabbix/StatsD/InfluxDB). SIEM events don't map
//! 1:1 to metrics, so an attack scenario shows up here as *synthetic anomalies*:
//! a scan becomes a connection-attempt surge, bulk exfil becomes a network-egress
//! spike. `samples()` is the shared mapping used by every metric format-pack.
//!
//! Counter/gauge *behavior* (monotonic counters, bounded gauge random walk,
//! node/process/http-style names and labels) is ported from
//! prometheus-community/avalanche (Apache-2.0) — see `RenderCtx::counter_add`
//! / `gauge_walk` in `render/mod.rs` and `THIRD-PARTY-NOTICES.md`. The op→metric
//! mapping itself is our own.
//! ponytail: one counter + one gauge per op family, extend as more signals are needed.

use super::{FormatPack, RenderCtx, Rendered};
use crate::model::Op;

/// A metric sample kind, so text protocols (StatsD) can pick c/g.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Counter,
    Gauge,
}

pub struct Sample {
    pub name: String,
    pub labels: Vec<(String, String)>,
    pub value: f64,
    pub kind: Kind,
}

/// Shared op → metric samples mapping. Empty = no metric representation.
/// Counters are cumulative totals (never reset per call) and gauges are a
/// bounded random walk, both backed by state on `ctx` so repeated renders of
/// the same op look like a real scraped time series instead of a flat spike.
pub fn samples(op: &Op, ctx: &mut RenderCtx) -> Vec<Sample> {
    match op {
        // A denied connection attempt: bump the target's active-opens counter
        // (real node_exporter metric) and jitter its current in-use sockets.
        Op::FirewallDeny { dst, dport, .. } => {
            let opens = ctx.counter_add(&format!("active_opens:{dst}:{dport}"), 1.0);
            let inuse = ctx.gauge_walk(&format!("tcp_inuse:{dst}"), 40.0, 0.0, 2000.0, 25.0);
            vec![
                Sample {
                    name: "node_netstat_Tcp_ActiveOpens".into(),
                    labels: vec![("instance".into(), dst.clone()), ("port".into(), dport.to_string())],
                    value: opens,
                    kind: Kind::Counter,
                },
                Sample {
                    name: "node_sockstat_TCP_inuse".into(),
                    labels: vec![("instance".into(), dst.clone())],
                    value: inuse,
                    kind: Kind::Gauge,
                },
            ]
        }
        // Bulk transfer: cumulative network egress bytes, an http_requests_total
        // counter for the app doing the transfer, and a random-walking RSS gauge
        // for the process on the source host.
        Op::NetTraffic { src, app, sent, .. } => {
            let bytes = ctx.counter_add(&format!("tx_bytes:{src}"), *sent as f64);
            let reqs = ctx.counter_add(&format!("http_reqs:{app}:{src}"), 1.0);
            let rss = ctx.gauge_walk(
                &format!("rss:{src}"),
                120_000_000.0,
                40_000_000.0,
                800_000_000.0,
                6_000_000.0,
            );
            vec![
                Sample {
                    name: "node_network_transmit_bytes_total".into(),
                    labels: vec![("instance".into(), src.clone()), ("device".into(), "eth0".into())],
                    value: bytes,
                    kind: Kind::Counter,
                },
                Sample {
                    name: "http_requests_total".into(),
                    labels: vec![
                        ("method".into(), "POST".into()),
                        ("status".into(), "200".into()),
                        ("handler".into(), app.clone()),
                    ],
                    value: reqs,
                    kind: Kind::Counter,
                },
                Sample {
                    name: "process_resident_memory_bytes".into(),
                    labels: vec![("instance".into(), src.clone())],
                    value: rss,
                    kind: Kind::Gauge,
                },
            ]
        }
        _ => vec![],
    }
}

pub struct MetricsPack;

impl FormatPack for MetricsPack {
    fn render(&self, op: &Op, ctx: &mut RenderCtx) -> Rendered {
        let s = samples(op, ctx);
        if s.is_empty() {
            return Rendered::Skip;
        }
        Rendered::Metric(
            s.into_iter().map(|m| (m.name, m.labels, m.value)).collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_opens_counter_is_monotonic() {
        let mut ctx = RenderCtx::new(1);
        let op = Op::FirewallDeny {
            src: "10.0.0.1".into(),
            sport: None,
            dst: "10.0.0.2".into(),
            dport: 443,
            proto: "tcp".into(),
        };
        let first = samples(&op, &mut ctx);
        let second = samples(&op, &mut ctx);
        let v1 = first.iter().find(|s| s.kind == Kind::Counter).unwrap().value;
        let v2 = second.iter().find(|s| s.kind == Kind::Counter).unwrap().value;
        assert!(v2 > v1, "counter must strictly increase: {v1} -> {v2}");
    }

    #[test]
    fn tcp_inuse_gauge_stays_in_bounds() {
        let mut ctx = RenderCtx::new(2);
        let op = Op::FirewallDeny {
            src: "10.0.0.1".into(),
            sport: None,
            dst: "10.0.0.2".into(),
            dport: 22,
            proto: "tcp".into(),
        };
        for _ in 0..200 {
            let s = samples(&op, &mut ctx);
            let gauge = s.iter().find(|s| s.kind == Kind::Gauge).unwrap();
            assert!((0.0..=2000.0).contains(&gauge.value));
        }
    }
}
