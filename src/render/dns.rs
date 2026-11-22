//! DNS query format-pack: renders `Op::DnsQuery` as a plain "<qtype> <qname>"
//! line for the `dns` emitter to parse into a wire query. Everything else is
//! out of modality for this pack.

use super::{FormatPack, RenderCtx, Rendered};
use crate::model::Op;

pub struct Dns;

impl FormatPack for Dns {
    fn render(&self, op: &Op, _ctx: &mut RenderCtx) -> Rendered {
        match op {
            Op::DnsQuery { qname, qtype, .. } => Rendered::Line(format!("{qtype} {qname}")),
            _ => Rendered::Skip,
        }
    }
}
