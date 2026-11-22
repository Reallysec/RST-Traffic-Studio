//! Elastic Common Schema (ECS) format-pack. Maps each logical op to an ECS
//! document (JSON) for the Elastic _bulk API. Field choices follow ECS 8.x:
//! event.category/action/outcome, source/destination, user, process, file.

use super::{FormatPack, RenderCtx, Rendered};
use crate::model::Op;
use serde_json::{json, Value};

pub struct Ecs;

impl FormatPack for Ecs {
    fn render(&self, op: &Op, _ctx: &mut RenderCtx) -> Rendered {
        let ts = chrono::Utc::now().to_rfc3339();
        let mut doc = base(&ts);
        match op {
            Op::FirewallDeny {
                src, sport, dst, dport, proto,
            } => {
                merge(&mut doc, json!({
                    "event": {"category": ["network"], "action": "denied", "outcome": "failure", "kind": "event"},
                    "network": {"transport": proto},
                    "source": {"ip": src, "port": sport},
                    "destination": {"ip": dst, "port": dport},
                    "observer": {"type": "firewall", "vendor": "Cisco", "product": "ASA"}
                }));
            }
            Op::FirewallBuilt {
                inside_ip, inside_port, outside_ip, outside_port, conn,
            } => {
                merge(&mut doc, json!({
                    "event": {"category": ["network"], "action": "connection-built", "outcome": "success", "kind": "event"},
                    "network": {"direction": "outbound", "transport": "tcp"},
                    "source": {"ip": inside_ip, "port": inside_port},
                    "destination": {"ip": outside_ip, "port": outside_port},
                    "observer": {"type": "firewall", "vendor": "Cisco", "product": "ASA"},
                    "cisco": {"asa": {"connection_id": conn}}
                }));
            }
            Op::FirewallTeardown {
                inside_ip, inside_port, outside_ip, outside_port, conn, bytes, duration,
            } => {
                merge(&mut doc, json!({
                    "event": {"category": ["network"], "action": "connection-finished", "outcome": "success", "kind": "event"},
                    "network": {"transport": "tcp", "bytes": bytes},
                    "source": {"ip": inside_ip, "port": inside_port},
                    "destination": {"ip": outside_ip, "port": outside_port},
                    "observer": {"type": "firewall", "vendor": "Cisco", "product": "ASA"},
                    "cisco": {"asa": {"connection_id": conn, "duration": duration}}
                }));
            }
            Op::NetTraffic {
                src, dst, dport, user, app, sent, recv,
            } => {
                merge(&mut doc, json!({
                    "event": {"category": ["network"], "action": "flow", "kind": "event"},
                    "network": {"protocol": app, "transport": "tcp"},
                    "source": {"ip": src, "bytes": sent},
                    "destination": {"ip": dst, "port": dport, "bytes": recv},
                    "user": {"name": user},
                    "observer": {"type": "firewall", "vendor": "Palo Alto Networks", "product": "PAN-OS"}
                }));
            }
            Op::WinLogonSuccess { host, user, src_ip, logon_type, .. } => {
                win_auth(&mut doc, host, user, Some(src_ip), 4624, "logged-in", "success");
                merge(&mut doc, json!({"winlog": {"logon": {"type": logon_type}}}));
            }
            Op::WinLogonFail { host, user, src_ip, .. } => {
                win_auth(&mut doc, host, user, Some(src_ip), 4625, "logon-failed", "failure");
            }
            Op::WinSpecialLogon { host, user } => {
                win_auth(&mut doc, host, user, None, 4672, "special-logon", "success");
            }
            Op::WinProcCreate { host, user, proc, parent, cmdline } => {
                merge(&mut doc, json!({
                    "event": {"category": ["process"], "action": "process-created", "type": ["start"], "kind": "event"},
                    "host": {"name": host, "os": {"family": "windows"}},
                    "user": {"name": user},
                    "process": {"name": basename(proc), "executable": proc, "command_line": cmdline,
                                "parent": {"name": basename(parent), "executable": parent}},
                    "winlog": {"event_id": 4688}
                }));
            }
            Op::WinServiceInstall { host, svc, path } => {
                merge(&mut doc, json!({
                    "event": {"category": ["configuration"], "action": "service-installed", "kind": "event"},
                    "host": {"name": host, "os": {"family": "windows"}},
                    "service": {"name": svc, "type": "user mode service"},
                    "process": {"executable": path},
                    "winlog": {"event_id": 7045}
                }));
            }
            Op::WinFileAccess { host, user, path, proc } => {
                merge(&mut doc, json!({
                    "event": {"category": ["file"], "action": "file-access", "kind": "event"},
                    "host": {"name": host, "os": {"family": "windows"}},
                    "user": {"name": user},
                    "file": {"path": path},
                    "process": {"name": basename(proc), "executable": proc},
                    "winlog": {"event_id": 4663}
                }));
            }
            Op::WinLogClear { host, user } => {
                merge(&mut doc, json!({
                    "event": {"category": ["iam"], "action": "audit-log-cleared", "kind": "event"},
                    "host": {"name": host, "os": {"family": "windows"}},
                    "user": {"name": user},
                    "winlog": {"event_id": 1102}
                }));
            }
            Op::WinAuditPolicyChange { host, user } => {
                merge(&mut doc, json!({
                    "event": {"category": ["configuration"], "action": "audit-policy-changed", "kind": "event"},
                    "host": {"name": host, "os": {"family": "windows"}},
                    "user": {"name": user},
                    "winlog": {"event_id": 4719}
                }));
            }
            Op::SshFail { host, user, src_ip, port } => {
                ssh(&mut doc, host, user, src_ip, *port, "failure");
            }
            Op::SshAcceptPubkey { host, user, src_ip, port, .. }
            | Op::SshAcceptPassword { host, user, src_ip, port } => {
                ssh(&mut doc, host, user, src_ip, *port, "success");
            }
            Op::LinuxLog { host, prog, msg, .. } => {
                merge(&mut doc, json!({
                    "event": {"category": ["process"], "kind": "event"},
                    "host": {"name": host, "os": {"family": "linux"}},
                    "process": {"name": prog_name(prog)},
                    "message": msg
                }));
            }
            _ => return Rendered::Skip,
        }
        Rendered::Json(doc)
    }
}

fn base(ts: &str) -> Value {
    json!({"@timestamp": ts, "ecs": {"version": "8.11.0"}, "labels": {"generator": "rst-traffic"}})
}

fn win_auth(doc: &mut Value, host: &str, user: &str, src_ip: Option<&str>, eid: u32, action: &str, outcome: &str) {
    merge(doc, json!({
        "event": {"category": ["authentication"], "action": action, "outcome": outcome, "kind": "event"},
        "host": {"name": host, "os": {"family": "windows"}},
        "user": {"name": user, "domain": "CORP"},
        "winlog": {"event_id": eid}
    }));
    if let Some(ip) = src_ip {
        merge(doc, json!({"source": {"ip": ip}}));
    }
}

fn ssh(doc: &mut Value, host: &str, user: &str, src_ip: &str, port: u16, outcome: &str) {
    let action = if outcome == "success" { "logged-in" } else { "logon-failed" };
    merge(doc, json!({
        "event": {"category": ["authentication"], "action": action, "outcome": outcome, "kind": "event"},
        "host": {"name": host, "os": {"family": "linux"}},
        "user": {"name": user},
        "source": {"ip": src_ip, "port": port},
        "process": {"name": "sshd"},
        "network": {"protocol": "ssh"}
    }));
}

/// Shallow-merge object `b` into `a`, recursing into nested objects.
fn merge(a: &mut Value, b: Value) {
    if let (Value::Object(am), Value::Object(bm)) = (a, &b) {
        for (k, v) in bm {
            match am.get_mut(k) {
                Some(existing) if existing.is_object() && v.is_object() => merge(existing, v.clone()),
                _ => {
                    am.insert(k.clone(), v.clone());
                }
            }
        }
    }
}

fn basename(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

/// "useradd[4021]" -> "useradd", "sudo" -> "sudo".
fn prog_name(prog: &str) -> String {
    prog.split('[').next().unwrap_or(prog).to_string()
}
