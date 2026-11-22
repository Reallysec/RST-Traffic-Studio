//! GELF 1.1 (Graylog Extended Log Format): JSON with reserved fields plus
//! `_custom` extras. Reuses the CEF field extraction. Pair with:
//!   `--target http --url http://graylog:12201/gelf`   (GELF HTTP input)
//!   `--target syslog --proto udp --port 12201`        (GELF UDP, uncompressed)
//! GELF TCP (null-delimited) is not covered by the syslog emitter.

use super::{cef, FormatPack, RenderCtx, Rendered};
use crate::model::Op;
use serde_json::{Map, Value};

pub struct Gelf;

impl FormatPack for Gelf {
    fn render(&self, op: &Op, _ctx: &mut RenderCtx) -> Rendered {
        let Some((host, sig, name, sev, ext)) = cef::fields(op) else {
            return Rendered::Skip;
        };
        let mut m = Map::new();
        m.insert("version".into(), "1.1".into());
        m.insert("host".into(), host.into());
        m.insert("short_message".into(), name.into());
        m.insert("level".into(), Value::from(gelf_level(sev)));
        m.insert(
            "timestamp".into(),
            Value::from(chrono::Utc::now().timestamp_millis() as f64 / 1000.0),
        );
        m.insert("_signature_id".into(), sig.into());
        for (k, v) in ext {
            m.insert(format!("_{k}"), v.into());
        }
        Rendered::Line(Value::Object(m).to_string())
    }
}

/// CEF severity (0-10) → GELF/syslog level (0-7, lower = more severe).
fn gelf_level(cef_sev: u8) -> u8 {
    match cef_sev {
        0..=2 => 6,  // info
        3..=5 => 5,  // notice
        6..=7 => 4,  // warning
        8..=9 => 3,  // error
        _ => 2,      // critical
    }
}
