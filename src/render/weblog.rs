//! Web-server access/error log format-pack.
//!
//! Line templates translated from mingrammer/flog `format.go` (MIT,
//! Copyright (c) 2018 mingrammer). Field generation is our own. See
//! THIRD-PARTY-NOTICES.md and licenses/flog-MIT.txt.

use super::{FormatPack, RenderCtx, Rendered};
use crate::model::Op;
use chrono::Local;

pub struct Weblog;

impl FormatPack for Weblog {
    fn render(&self, op: &Op, _ctx: &mut RenderCtx) -> Rendered {
        match op {
            // Apache combined log format (flog: ApacheCombinedLog).
            Op::HttpAccess { src, user, method, uri, proto, status, bytes, referer, agent } => {
                let t = Local::now().format("%d/%b/%Y:%H:%M:%S %z");
                Rendered::Line(format!(
                    "{src} - {user} [{t}] \"{method} {uri} {proto}\" {status} {bytes} \"{referer}\" \"{agent}\""
                ))
            }
            // Apache error log format (flog: ApacheErrorLog).
            Op::HttpError { client, module, level, msg } => {
                let t = Local::now().format("%a %b %d %H:%M:%S%.6f %Y");
                Rendered::Line(format!(
                    "[{t}] [{module}:{level}] [pid 0:tid 0] [client {client}:0] {msg}"
                ))
            }
            _ => Rendered::Skip,
        }
    }
}
