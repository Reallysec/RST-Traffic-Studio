//! InfluxDB line protocol: `measurement,tag=v,tag=v field=value timestamp_ns`.
//! Pair with `--target http --url http://influx:8086/write?db=<db>` (raw body)
//! or stdout/file. Also accepted by Telegraf's influx input.
//! Samples come from `render::metrics::samples`, whose counter/gauge behavior
//! is ported from prometheus-community/avalanche (Apache-2.0); see
//! THIRD-PARTY-NOTICES.md.

use super::metrics::samples;
use super::{FormatPack, RenderCtx, Rendered};
use crate::model::Op;

pub struct Influx;

impl FormatPack for Influx {
    fn render(&self, op: &Op, ctx: &mut RenderCtx) -> Rendered {
        let s = samples(op, ctx);
        if s.is_empty() {
            return Rendered::Skip;
        }
        let ts = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let lines: Vec<String> = s
            .iter()
            .map(|m| {
                let tags = m
                    .labels
                    .iter()
                    .map(|(k, v)| format!(",{}={}", esc(k), esc(v)))
                    .collect::<String>();
                format!("{}{tags} value={} {ts}", esc(&m.name), m.value)
            })
            .collect();
        Rendered::Line(lines.join("\n"))
    }
}

/// Escape spaces, commas and equals in influx tag/measurement tokens.
fn esc(s: &str) -> String {
    s.replace(' ', "\\ ").replace(',', "\\,").replace('=', "\\=")
}
