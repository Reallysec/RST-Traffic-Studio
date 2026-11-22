//! CEF (ArcSight Common Event Format) — the closest thing to a universal SIEM
//! wire format: ArcSight, QRadar, Splunk, Microsoft Sentinel, Chronicle and most
//! others parse it. Emitted with a syslog header so it rides the syslog emitter
//! or any HTTP/file sink unchanged.
//!
//! `CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension`
//!
//! `fields()` is shared with the LEEF pack.

use super::{ts_syslog, FormatPack, RenderCtx, Rendered};
use crate::model::Op;

pub struct Cef;

impl FormatPack for Cef {
    fn render(&self, op: &Op, _ctx: &mut RenderCtx) -> Rendered {
        let Some((host, sig, name, sev, ext)) = fields(op) else {
            return Rendered::Skip;
        };
        let extension = ext
            .iter()
            .map(|(k, v)| format!("{k}={}", esc_ext(v)))
            .collect::<Vec<_>>()
            .join(" ");
        let header = format!(
            "CEF:0|RST|RST Traffic Studio|0.1|{sig}|{}|{sev}|{extension}",
            esc_hdr(&name)
        );
        Rendered::Line(format!("<134>{ts} {host} {header}", ts = ts_syslog()))
    }
}

/// Shared field extraction: (host, signatureId, name, severity, extension pairs).
pub fn fields(op: &Op) -> Option<(String, String, String, u8, Vec<(&'static str, String)>)> {
    let f = |host: &str, sig: &str, name: &str, sev: u8, ext: Vec<(&'static str, String)>| {
        Some((host.to_string(), sig.to_string(), name.to_string(), sev, ext))
    };
    match op {
        Op::FirewallDeny { src, sport, dst, dport, proto } => f(
            "fw-edge", "106023", "Firewall Deny", 5,
            vec![
                ("src", src.clone()),
                ("spt", sport.map(|p| p.to_string()).unwrap_or_default()),
                ("dst", dst.clone()),
                ("dpt", dport.to_string()),
                ("proto", proto.clone()),
                ("act", "deny".into()),
            ],
        ),
        Op::FirewallBuilt { inside_ip, outside_ip, outside_port, conn, .. } => f(
            "fw-edge", "302013", "Connection Built", 3,
            vec![
                ("src", inside_ip.clone()),
                ("dst", outside_ip.clone()),
                ("dpt", outside_port.to_string()),
                ("proto", "tcp".into()),
                ("act", "built".into()),
                ("cn1", conn.to_string()),
                ("cn1Label", "connectionId".into()),
            ],
        ),
        Op::FirewallTeardown { inside_ip, outside_ip, outside_port, bytes, conn, .. } => f(
            "fw-edge", "302014", "Connection Teardown", 3,
            vec![
                ("src", inside_ip.clone()),
                ("dst", outside_ip.clone()),
                ("dpt", outside_port.to_string()),
                ("proto", "tcp".into()),
                ("act", "teardown".into()),
                ("out", bytes.to_string()),
                ("cn1", conn.to_string()),
                ("cn1Label", "connectionId".into()),
            ],
        ),
        Op::NetTraffic { src, dst, dport, user, app, sent, recv } => f(
            "fw-pan", "traffic", "Traffic Allowed", 2,
            vec![
                ("src", src.clone()),
                ("dst", dst.clone()),
                ("dpt", dport.to_string()),
                ("suser", user.clone()),
                ("app", app.clone()),
                ("out", sent.to_string()),
                ("in", recv.to_string()),
                ("act", "allow".into()),
            ],
        ),
        Op::WinLogonSuccess { host, user, src_ip, logon_type, .. } => f(
            host, "4624", "An account was successfully logged on", 3,
            vec![
                ("duser", user.clone()),
                ("src", src_ip.clone()),
                ("cs1", logon_type.to_string()),
                ("cs1Label", "LogonType".into()),
                ("outcome", "success".into()),
            ],
        ),
        Op::WinLogonFail { host, user, src_ip, .. } => f(
            host, "4625", "An account failed to log on", 6,
            vec![
                ("duser", user.clone()),
                ("src", src_ip.clone()),
                ("outcome", "failure".into()),
            ],
        ),
        Op::WinSpecialLogon { host, user } => f(
            host, "4672", "Special privileges assigned to new logon", 4,
            vec![("duser", user.clone()), ("outcome", "success".into())],
        ),
        Op::WinProcCreate { host, user, proc, parent, cmdline } => f(
            host, "4688", "A new process has been created", 4,
            vec![
                ("duser", user.clone()),
                ("deviceProcessName", proc.clone()),
                ("sproc", parent.clone()),
                ("cs1", cmdline.clone()),
                ("cs1Label", "CommandLine".into()),
            ],
        ),
        Op::WinServiceInstall { host, svc, path } => f(
            host, "7045", "A service was installed in the system", 5,
            vec![("cs1", svc.clone()), ("cs1Label", "ServiceName".into()), ("filePath", path.clone())],
        ),
        Op::WinFileAccess { host, user, path, proc } => f(
            host, "4663", "An attempt was made to access an object", 4,
            vec![("duser", user.clone()), ("fname", path.clone()), ("deviceProcessName", proc.clone())],
        ),
        Op::WinLogClear { host, user } => f(
            host, "1102", "The audit log was cleared", 8,
            vec![("duser", user.clone())],
        ),
        Op::WinAuditPolicyChange { host, user } => f(
            host, "4719", "System audit policy was changed", 7,
            vec![("duser", user.clone())],
        ),
        Op::SshFail { host, user, src_ip, port } => f(
            host, "sshd-fail", "SSH authentication failure", 6,
            vec![
                ("duser", user.clone()),
                ("src", src_ip.clone()),
                ("spt", port.to_string()),
                ("app", "ssh".into()),
                ("outcome", "failure".into()),
            ],
        ),
        Op::SshAcceptPubkey { host, user, src_ip, port, .. }
        | Op::SshAcceptPassword { host, user, src_ip, port } => f(
            host, "sshd-accept", "SSH authentication success", 3,
            vec![
                ("duser", user.clone()),
                ("src", src_ip.clone()),
                ("spt", port.to_string()),
                ("app", "ssh".into()),
                ("outcome", "success".into()),
            ],
        ),
        Op::LinuxLog { host, prog, msg, .. } => f(
            host, "linux", &prog_base(prog), 4,
            vec![("deviceProcessName", prog.clone()), ("msg", msg.clone())],
        ),
        _ => None,
    }
}

fn prog_base(prog: &str) -> String {
    prog.split('[').next().unwrap_or(prog).to_string()
}

/// Escape CEF header field (name): `\` `|` and newlines.
fn esc_hdr(s: &str) -> String {
    s.replace('\\', "\\\\").replace('|', "\\|").replace('\n', " ")
}

/// Escape CEF extension value: `\` `=` and newlines.
fn esc_ext(s: &str) -> String {
    s.replace('\\', "\\\\").replace('=', "\\=").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::{FormatPack, RenderCtx, Rendered};
    #[test]
    fn cef_deny() {
        let mut c = RenderCtx::new(1);
        let r = Cef.render(&Op::FirewallDeny {
            src: "1.1.1.1".into(),
            sport: Some(5),
            dst: "2.2.2.2".into(),
            dport: 80,
            proto: "tcp".into(),
        }, &mut c);
        let Rendered::Line(l) = r else { panic!("expected Line") };
        assert!(l.contains("CEF:0|RST|RST Traffic Studio|0.1|106023|Firewall Deny|5|"), "{l}");
        assert!(l.contains("src=1.1.1.1"));
        assert!(l.contains("dpt=80"));
        assert!(l.contains("act=deny"));
    }
}
