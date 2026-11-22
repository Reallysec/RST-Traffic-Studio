//! QRadar-native DSM formats, ported verbatim from rst-attack-sim/attack_sim.py.
//! Verified to parse on QRadar 7.6 CE (2026-09-19). Do not "improve" the strings:
//! the DSM auto-discovery and QID mapping depend on exact wording/spacing.

use super::{ts_snare, ts_syslog, FormatPack, RenderCtx, Rendered};
use crate::model::Op;

const FW_PUBLIC: &str = "203.0.113.5";

pub struct QRadarDsm;

impl FormatPack for QRadarDsm {
    fn render(&self, op: &Op, ctx: &mut RenderCtx) -> Rendered {
        let line = match op {
            Op::FirewallDeny {
                src,
                sport,
                dst,
                dport,
                proto,
            } => {
                let sp = sport.unwrap_or_else(|| ctx.rand_range(40000, 65535) as u16);
                asa_deny(src, sp, dst, *dport, proto)
            }
            Op::FirewallBuilt {
                inside_ip,
                inside_port,
                outside_ip,
                outside_port,
                conn,
            } => asa_built(inside_ip, *inside_port, outside_ip, *outside_port, *conn),
            Op::FirewallTeardown {
                inside_ip,
                inside_port,
                outside_ip,
                outside_port,
                conn,
                bytes,
                duration,
            } => asa_teardown(
                inside_ip,
                *inside_port,
                outside_ip,
                *outside_port,
                *conn,
                *bytes,
                duration,
            ),
            Op::NetTraffic {
                src,
                dst,
                dport,
                user,
                app,
                sent,
                recv,
            } => pan_traffic(ctx, src, dst, *dport, user, app, *sent, *recv),
            Op::WinLogonSuccess {
                host,
                user,
                src_ip,
                logon_type,
                ws,
                sid,
            } => w4624(ctx, host, user, src_ip, *logon_type, ws, sid),
            Op::WinLogonFail {
                host,
                user,
                src_ip,
                ws,
            } => w4625(ctx, host, user, src_ip, ws),
            Op::WinProcCreate {
                host,
                user,
                proc,
                parent,
                cmdline,
            } => w4688(ctx, host, user, proc, parent, cmdline),
            Op::WinSpecialLogon { host, user } => w4672(ctx, host, user),
            Op::WinServiceInstall { host, svc, path } => w7045(ctx, host, svc, path),
            Op::WinFileAccess {
                host,
                user,
                path,
                proc,
            } => w4663(ctx, host, user, path, proc),
            Op::WinLogClear { host, user } => w1102(ctx, host, user),
            Op::WinAuditPolicyChange { host, user } => w4719(ctx, host, user),
            Op::SshFail {
                host,
                user,
                src_ip,
                port,
            } => sshd(
                ctx,
                host,
                &format!("Failed password for {user} from {src_ip} port {port} ssh2"),
            ),
            Op::SshAcceptPubkey {
                host,
                user,
                src_ip,
                port,
                keyhash,
            } => sshd(
                ctx,
                host,
                &format!("Accepted publickey for {user} from {src_ip} port {port} ssh2: {keyhash}"),
            ),
            Op::SshAcceptPassword {
                host,
                user,
                src_ip,
                port,
            } => sshd(
                ctx,
                host,
                &format!("Accepted password for {user} from {src_ip} port {port} ssh2"),
            ),
            Op::LinuxLog {
                host,
                pri,
                prog,
                msg,
            } => linux(host, *pri, prog, msg),
            // macros never reach a renderer
            _ => return Rendered::Skip,
        };
        Rendered::Line(line)
    }
}

// ── formatters (verbatim ports) ─────────────────────────────────────────────

fn asa_deny(src: &str, sport: u16, dst: &str, dport: u16, proto: &str) -> String {
    format!(
        "<166>{ts} fw-edge %ASA-4-106023: Deny {proto} src outside:{src}/{sport} \
         dst inside:{dst}/{dport} by access-group \"outside_in\" [0x0, 0x0]",
        ts = ts_syslog()
    )
}

fn asa_built(inside_ip: &str, inside_port: u16, outside_ip: &str, outside_port: u16, conn: u64) -> String {
    format!(
        "<166>{ts} fw-edge %ASA-6-302013: Built outbound TCP connection {conn} for \
         outside:{outside_ip}/{outside_port} ({outside_ip}/{outside_port}) to \
         inside:{inside_ip}/{inside_port} ({FW_PUBLIC}/{inside_port})",
        ts = ts_syslog()
    )
}

fn asa_teardown(
    inside_ip: &str,
    inside_port: u16,
    outside_ip: &str,
    outside_port: u16,
    conn: u64,
    nbytes: u64,
    duration: &str,
) -> String {
    format!(
        "<166>{ts} fw-edge %ASA-6-302014: Teardown TCP connection {conn} for \
         outside:{outside_ip}/{outside_port} to inside:{inside_ip}/{inside_port} \
         duration {duration} bytes {nbytes} TCP FINs",
        ts = ts_syslog()
    )
}

#[allow(clippy::too_many_arguments)]
fn pan_traffic(
    ctx: &mut RenderCtx,
    src: &str,
    dst: &str,
    dport: u16,
    user: &str,
    app: &str,
    sent: u64,
    recv: u64,
) -> String {
    let now = chrono::Local::now().format("%Y/%m/%d %H:%M:%S").to_string();
    let c = ctx.next_counter();
    let total = sent + recv;
    let pkts = std::cmp::max(3, total / 1400);
    let pkts_sent = std::cmp::max(2, sent / 1400);
    let pkts_recv = std::cmp::max(1, recv / 1400);
    let sp1 = ctx.rand_range(49152, 65535);
    let sp2 = ctx.rand_range(1024, 65535);
    let elapsed = ctx.rand_range(1, 120);
    format!(
        "<14>{ts} fw-pan 1,{now},001901000123,TRAFFIC,end,2049,{now},{src},{dst},{FW_PUBLIC},{dst},\
         allow-out,corp\\{user},,{app},vsys1,trust,untrust,ethernet1/2,ethernet1/1,default,{now},\
         {c},1,{sp1},{dport},{sp2},{dport},0x400053,tcp,allow,\
         {total},{sent},{recv},{pkts},{now},{elapsed},any,0,{c},\
         0x0,10.0.0.0-10.255.255.255,Netherlands,0,{pkts_sent},{pkts_recv},tcp-fin,0,0,0,0,,fw-pan,\
         from-policy,,,0,,0,,N/A,0,0,0,0",
        ts = ts_syslog()
    )
}

fn win(ctx: &mut RenderCtx, host: &str, eid: u32, audit: &str, category: &str, desc: &str) -> String {
    let n = ctx.next_counter();
    format!(
        "<13>{ts} {host} MSWinEventLog\t1\tSecurity\t{n}\t{snare}\t{eid}\t\
         Microsoft-Windows-Security-Auditing\tN/A\tN/A\t{audit}\t{host}\t{category}\t\t{desc}\t{n}",
        ts = ts_syslog(),
        snare = ts_snare()
    )
}

fn w4624(ctx: &mut RenderCtx, host: &str, user: &str, src_ip: &str, logon_type: u32, ws: &str, sid: &str) -> String {
    let logon_id = ctx.rand_range(0x10000, 0xFFFFF);
    let src_port = ctx.rand_range(49152, 65535);
    let desc = format!(
        "An account was successfully logged on.    Subject:   Security ID:  S-1-0-0   Account Name:  -   \
         Account Domain:  -   Logon ID:  0x0    Logon Type:   {logon_type}    New Logon:   Security ID:  {sid}   \
         Account Name:  {user}   Account Domain:  CORP   Logon ID:  0x{logon_id:X}   \
         Logon GUID:  {{00000000-0000-0000-0000-000000000000}}    Process Information:   Process ID:  0x0   \
         Process Name:  -    Network Information:   Workstation Name: {ws}   Source Network Address: {src_ip}   \
         Source Port:  {src_port}    Detailed Authentication Information:   Logon Process:  NtLmSsp    \
         Authentication Package: NTLM   Transited Services: -   Package Name (NTLM only): NTLM V2   Key Length:  128"
    );
    win(ctx, host, 4624, "Success Audit", "Logon", &desc)
}

fn w4625(ctx: &mut RenderCtx, host: &str, user: &str, src_ip: &str, ws: &str) -> String {
    let src_port = ctx.rand_range(49152, 65535);
    let desc = format!(
        "An account failed to log on.    Subject:   Security ID:  S-1-0-0   Account Name:  -   Account Domain:  -   \
         Logon ID:  0x0    Logon Type:   3    Account For Which Logon Failed:   Security ID:  S-1-0-0   \
         Account Name:  {user}   Account Domain:  CORP    Failure Information:   Failure Reason:  Unknown user name or bad password.   \
         Status:   0xC000006D   Sub Status:  0xC000006A    Process Information:   Caller Process ID: 0x0   Caller Process Name: -    \
         Network Information:   Workstation Name: {ws}   Source Network Address: {src_ip}   Source Port:  {src_port}    \
         Detailed Authentication Information:   Logon Process:  NtLmSsp    Authentication Package: NTLM   Transited Services: -   \
         Package Name (NTLM only): -   Key Length:  0"
    );
    win(ctx, host, 4625, "Failure Audit", "Logon", &desc)
}

fn w4688(ctx: &mut RenderCtx, host: &str, user: &str, proc: &str, parent: &str, cmdline: &str) -> String {
    let new_pid = ctx.rand_range(0x1000, 0x9FFF);
    let creator_pid = ctx.rand_range(0x100, 0xFFF);
    let desc = format!(
        "A new process has been created.    Creator Subject:   Security ID:  S-1-5-21-1-2-3-1201   Account Name:  {user}   \
         Account Domain:  CORP   Logon ID:  0x5A2F1    Target Subject:   Security ID:  S-1-0-0   Account Name:  -   \
         Account Domain:  -   Logon ID:  0x0    Process Information:   New Process ID:  0x{new_pid:x}   \
         New Process Name:  {proc}   Token Elevation Type:  %%1938   Mandatory Label:  S-1-16-8192   \
         Creator Process ID:  0x{creator_pid:x}   Creator Process Name:  {parent}   Process Command Line:  {cmdline}"
    );
    win(ctx, host, 4688, "Success Audit", "Process Creation", &desc)
}

fn w4672(ctx: &mut RenderCtx, host: &str, user: &str) -> String {
    let desc = format!(
        "Special privileges assigned to new logon.    Subject:   Security ID:  S-1-5-21-1-2-3-1105   Account Name:  {user}   \
         Account Domain:  CORP   Logon ID:  0x3E7A1    Privileges:  SeSecurityPrivilege   SeBackupPrivilege   SeRestorePrivilege   \
         SeTakeOwnershipPrivilege   SeDebugPrivilege   SeSystemEnvironmentPrivilege   SeLoadDriverPrivilege   SeImpersonatePrivilege"
    );
    win(ctx, host, 4672, "Success Audit", "Special Logon", &desc)
}

fn w7045(ctx: &mut RenderCtx, host: &str, svc: &str, path: &str) -> String {
    let desc = format!(
        "A service was installed in the system.    Service Name:  {svc}   Service File Name:  {path}   \
         Service Type:  user mode service   Service Start Type:  demand start   Service Account:  LocalSystem"
    );
    win(ctx, host, 7045, "Success Audit", "Service Control Manager", &desc)
}

fn w4663(ctx: &mut RenderCtx, host: &str, user: &str, path: &str, proc: &str) -> String {
    let handle = ctx.rand_range(0x100, 0xFFF);
    let desc = format!(
        "An attempt was made to access an object.    Subject:   Security ID:  S-1-5-21-1-2-3-1105   Account Name:  {user}   \
         Account Domain:  CORP   Logon ID:  0x3E7A1    Object:   Object Server:  Security   Object Type:  File   \
         Object Name:  {path}   Handle ID:  0x{handle:x}   Resource Attributes:  -    \
         Process Information:   Process ID:  0x2a0   Process Name:  {proc}    Access Request Information:   \
         Accesses:  ReadData (or ListDirectory)   Access Mask:  0x1"
    );
    win(ctx, host, 4663, "Success Audit", "File System", &desc)
}

fn w1102(ctx: &mut RenderCtx, host: &str, user: &str) -> String {
    let desc = format!(
        "The audit log was cleared.    Subject:   Security ID:  S-1-5-21-1-2-3-1105   Account Name:  {user}   \
         Domain Name:  CORP   Logon ID:  0x3E7A1"
    );
    win(ctx, host, 1102, "Success Audit", "Log clear", &desc)
}

fn w4719(ctx: &mut RenderCtx, host: &str, user: &str) -> String {
    let desc = format!(
        "System audit policy was changed.    Subject:   Security ID:  S-1-5-21-1-2-3-1105   Account Name:  {user}   \
         Account Domain:  CORP   Logon ID:  0x3E7A1    Audit Policy Change:   Category:  Logon/Logoff   Subcategory:  Logon   \
         Subcategory GUID:  {{0cce9215-69ae-11d9-bed3-505054503030}}   Changes:  Success removed, Failure removed"
    );
    win(ctx, host, 4719, "Success Audit", "Audit Policy Change", &desc)
}

fn linux(host: &str, pri: u32, prog: &str, msg: &str) -> String {
    format!("<{pri}>{ts} {host} {prog}: {msg}", ts = ts_syslog())
}

fn sshd(ctx: &mut RenderCtx, host: &str, msg: &str) -> String {
    let pid = ctx.rand_range(3000, 9999);
    linux(host, 38, &format!("sshd[{pid}]"), msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::{FormatPack, RenderCtx, Rendered};
    fn line(op: Op) -> String {
        let mut c = RenderCtx::new(7);
        match QRadarDsm.render(&op, &mut c) {
            Rendered::Line(l) => l,
            _ => panic!("expected Line"),
        }
    }
    #[test]
    fn asa_deny_verbatim() {
        let l = line(Op::FirewallDeny {
            src: "1.2.3.4".into(),
            sport: Some(40000),
            dst: "10.0.0.1".into(),
            dport: 22,
            proto: "tcp".into(),
        });
        assert!(l.contains("%ASA-4-106023: Deny tcp src outside:1.2.3.4/40000 dst inside:10.0.0.1/22 by access-group \"outside_in\" [0x0, 0x0]"), "{l}");
        assert!(l.starts_with("<166>"));
    }
    #[test]
    fn win_fail_snare_tabs() {
        let l = line(Op::WinLogonFail {
            host: "DC01".into(),
            user: "bob".into(),
            src_ip: "1.1.1.1".into(),
            ws: "WS".into(),
        });
        assert!(l.starts_with("<13>"));
        assert!(l.contains("MSWinEventLog\t1\tSecurity\t"));
        assert!(l.contains("4625"));
        assert!(l.contains("Account Name:  bob"));
    }
}
