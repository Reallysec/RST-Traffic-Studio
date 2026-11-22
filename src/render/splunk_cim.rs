//! Splunk CIM format-pack. Reuses the DSM line bodies (same raw wire formats
//! Splunk's cisco:asa / pan:traffic / WinEventLog:Security / linux_secure
//! sourcetypes parse), strips the syslog `<pri>` prefix, and wraps each as a
//! Splunk HEC document with the right index/sourcetype/host.

use super::{qradar_dsm::QRadarDsm, FormatPack, RenderCtx, Rendered};
use crate::model::Op;

pub struct SplunkCim;

impl FormatPack for SplunkCim {
    fn render(&self, op: &Op, ctx: &mut RenderCtx) -> Rendered {
        let (index, sourcetype, host) = match op {
            Op::FirewallDeny { .. } | Op::FirewallBuilt { .. } | Op::FirewallTeardown { .. } => {
                ("network", "cisco:asa", "fw-edge")
            }
            Op::NetTraffic { .. } => ("network", "pan:traffic", "fw-pan"),
            Op::WinLogonSuccess { host, .. }
            | Op::WinLogonFail { host, .. }
            | Op::WinProcCreate { host, .. }
            | Op::WinSpecialLogon { host, .. }
            | Op::WinServiceInstall { host, .. }
            | Op::WinFileAccess { host, .. }
            | Op::WinLogClear { host, .. }
            | Op::WinAuditPolicyChange { host, .. } => ("windows", "WinEventLog:Security", host.as_str()),
            Op::SshFail { host, .. }
            | Op::SshAcceptPubkey { host, .. }
            | Op::SshAcceptPassword { host, .. }
            | Op::LinuxLog { host, .. } => ("linux", "linux_secure", host.as_str()),
            _ => return Rendered::Skip,
        };

        // Reuse the exact DSM wire format; drop the leading syslog priority.
        let event = match QRadarDsm.render(op, ctx) {
            Rendered::Line(l) => strip_pri(&l),
            _ => return Rendered::Skip,
        };

        Rendered::Hec {
            index: index.to_string(),
            sourcetype: sourcetype.to_string(),
            host: host.to_string(),
            source: "rst-traffic".to_string(),
            event,
        }
    }
}

/// Strip a leading `<NNN>` syslog priority, if present.
fn strip_pri(line: &str) -> String {
    if let Some(rest) = line.strip_prefix('<') {
        if let Some(idx) = rest.find('>') {
            return rest[idx + 1..].to_string();
        }
    }
    line.to_string()
}
