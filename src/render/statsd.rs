//! StatsD / DogStatsD text line protocol (UDP). One line per metric sample:
//!   name:value|c|#tag:v,tag:v      (counter)
//!   name:value|g|#tag:v            (gauge)
//! Tags use the DogStatsD extension (Datadog, Telegraf, InfluxDB accept it).
//! Pair with `--target syslog --proto udp` (raw UDP) or stdout/file.
//! Samples come from `render::metrics::samples`, whose counter/gauge behavior
//! is ported from prometheus-community/avalanche (Apache-2.0); see
//! THIRD-PARTY-NOTICES.md.

use super::metrics::{samples, Kind};
use super::{FormatPack, RenderCtx, Rendered};
use crate::model::Op;

pub struct Statsd;

impl FormatPack for Statsd {
    fn render(&self, op: &Op, ctx: &mut RenderCtx) -> Rendered {
        let s = samples(op, ctx);
        if s.is_empty() {
            return Rendered::Skip;
        }
        let lines: Vec<String> = s
            .iter()
            .map(|m| {
                let t = if m.kind == Kind::Counter { "c" } else { "g" };
                let tags = if m.labels.is_empty() {
                    String::new()
                } else {
                    let kv = m
                        .labels
                        .iter()
                        .map(|(k, v)| format!("{k}:{v}"))
                        .collect::<Vec<_>>()
                        .join(",");
                    format!("|#{kv}")
                };
                format!("{}:{}|{t}{tags}", m.name, m.value)
            })
            .collect();
        Rendered::Line(lines.join("\n"))
    }
}
