//! LEEF 2.0 (IBM Log Event Extended Format) — QRadar's universal format, also
//! accepted by other IBM/partner platforms. Reuses the CEF field extraction;
//! LEEF permits arbitrary attribute keys, so the same key/value pairs carry over.
//!
//! `LEEF:2.0|Vendor|Product|Version|EventID|<delim>|key=val<delim>key=val...`
//! (delimiter here = tab, 0x09, declared in the header).

use super::{cef, ts_syslog, FormatPack, RenderCtx, Rendered};
use crate::model::Op;

pub struct Leef;

impl FormatPack for Leef {
    fn render(&self, op: &Op, _ctx: &mut RenderCtx) -> Rendered {
        let Some((host, sig, _name, _sev, ext)) = cef::fields(op) else {
            return Rendered::Skip;
        };
        let attrs = ext
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| format!("{k}={}", v.replace('\t', " ").replace('\n', " ")))
            .collect::<Vec<_>>()
            .join("\t");
        // LEEF 2.0 header declares the delimiter (tab) as the 6th field.
        let header = format!("LEEF:2.0|RST|RST Traffic Studio|0.1|{sig}|\t|{attrs}");
        Rendered::Line(format!("<134>{ts} {host} {header}", ts = ts_syslog()))
    }
}
