//! Platform-independent scenario model: scenarios × stages × steps.
//! An `Op` is either an atomic logical event (rendered by a format-pack into a
//! target platform's bytes) or a macro that the engine expands into many atomic
//! ops. Renderers only ever see atomic ops.

use serde::{Deserialize, Serialize};

/// A full scenario: an ordered list of MITRE-tagged stages.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scenario {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Emitted modality hint for UI; the format-pack has the final say.
    #[serde(default)]
    pub modality: Option<String>,
    pub stages: Vec<Stage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stage {
    pub id: u32,
    pub name: String,
    #[serde(default)]
    pub mitre: Vec<String>,
    #[serde(default)]
    pub note: String,
    /// Real seconds to wait after this stage (before `--speed` scaling).
    #[serde(default)]
    pub gap_after: f64,
    pub steps: Vec<Step>,
}

fn def_repeat() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Step {
    /// Real seconds to pause after each emitted atomic event (before `--speed`).
    #[serde(default)]
    pub pause: f64,
    /// How many times to repeat an atomic op (ignored for macros).
    #[serde(default = "def_repeat")]
    pub repeat: u32,
    #[serde(flatten)]
    pub op: Op,
}

/// Every step is one of these. Atomic variants map 1:1 to renderable events;
/// macro variants (the last group) are expanded by the engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum Op {
    // ── firewall / network (Cisco ASA + PAN-OS) ──────────────────────────
    FirewallDeny {
        src: String,
        #[serde(default)]
        sport: Option<u16>,
        dst: String,
        dport: u16,
        #[serde(default = "proto_tcp")]
        proto: String,
    },
    FirewallBuilt {
        inside_ip: String,
        inside_port: u16,
        outside_ip: String,
        outside_port: u16,
        conn: u64,
    },
    FirewallTeardown {
        inside_ip: String,
        inside_port: u16,
        outside_ip: String,
        outside_port: u16,
        conn: u64,
        bytes: u64,
        #[serde(default = "dur_short")]
        duration: String,
    },
    NetTraffic {
        src: String,
        dst: String,
        dport: u16,
        user: String,
        app: String,
        sent: u64,
        recv: u64,
    },
    // ── Windows Security (Snare) ─────────────────────────────────────────
    WinLogonSuccess {
        host: String,
        user: String,
        src_ip: String,
        logon_type: u32,
        ws: String,
        #[serde(default = "default_sid")]
        sid: String,
    },
    WinLogonFail {
        host: String,
        user: String,
        src_ip: String,
        ws: String,
    },
    WinProcCreate {
        host: String,
        user: String,
        proc: String,
        parent: String,
        cmdline: String,
    },
    WinSpecialLogon {
        host: String,
        user: String,
    },
    WinServiceInstall {
        host: String,
        svc: String,
        path: String,
    },
    WinFileAccess {
        host: String,
        user: String,
        path: String,
        proc: String,
    },
    WinLogClear {
        host: String,
        user: String,
    },
    WinAuditPolicyChange {
        host: String,
        user: String,
    },
    // ── Linux (sshd / sudo / syslog) ─────────────────────────────────────
    SshFail {
        host: String,
        user: String,
        src_ip: String,
        port: u16,
    },
    SshAcceptPubkey {
        host: String,
        user: String,
        src_ip: String,
        port: u16,
        #[serde(default = "default_key")]
        keyhash: String,
    },
    SshAcceptPassword {
        host: String,
        user: String,
        src_ip: String,
        port: u16,
    },
    /// Generic Linux syslog line (sudo / useradd / usermod / passwd / cron).
    LinuxLog {
        host: String,
        pri: u32,
        prog: String,
        msg: String,
    },
    // ── web server access/error (rendered by the `weblog` pack) ──────────
    HttpAccess {
        #[serde(default = "web_ip")]
        src: String,
        #[serde(default = "dash")]
        user: String,
        #[serde(default = "http_get")]
        method: String,
        #[serde(default = "web_uri")]
        uri: String,
        #[serde(default = "http11")]
        proto: String,
        #[serde(default = "status_ok")]
        status: u16,
        #[serde(default)]
        bytes: u64,
        #[serde(default = "dash")]
        referer: String,
        #[serde(default = "ua_default")]
        agent: String,
    },
    HttpError {
        #[serde(default = "web_ip")]
        client: String,
        #[serde(default = "err_module")]
        module: String,
        #[serde(default = "err_level")]
        level: String,
        #[serde(default = "err_msg")]
        msg: String,
    },

    // ── macros (expanded by the engine, never reach a renderer) ──────────
    /// nmap-style perimeter scan → many FirewallDeny lines.
    PortSweep {
        src: String,
        dst: String,
        #[serde(default)]
        ports: Vec<u16>,
        #[serde(default = "sweeps_default")]
        sweeps: u32,
        #[serde(default = "sweep_pause")]
        step_pause: f64,
        #[serde(default = "sweep_gap")]
        sweep_gap: f64,
    },
    /// Windows 4625 spray → many WinLogonFail, repeated in rounds.
    PasswordSpray {
        dst: String,
        src_ip: String,
        ws: String,
        users: Vec<String>,
        #[serde(default = "sweeps_default")]
        rounds: u32,
        #[serde(default = "spray_pause")]
        step_pause: f64,
        #[serde(default = "sweep_gap")]
        round_gap: f64,
    },
    /// SSH brute-force → many SshFail from one source.
    SshBrute {
        host: String,
        user: String,
        src_ip: String,
        base_port: u16,
        #[serde(default = "brute_count")]
        count: u32,
        #[serde(default = "brute_pause")]
        step_pause: f64,
    },
    /// Steady background noise: N random benign events across common sourcetypes.
    Noise {
        #[serde(default = "noise_count")]
        count: u32,
        #[serde(default = "noise_pause")]
        step_pause: f64,
    },
    /// Steady background web-server traffic: N random HTTP access/error lines.
    WebNoise {
        #[serde(default = "noise_count")]
        count: u32,
        #[serde(default = "noise_pause")]
        step_pause: f64,
    },

    // ── DNS (clean-room; see src/scenario/flightsim-dns.yaml header) ─────
    /// A single DNS query, rendered as "<qtype> <qname>" for the `dns` pack.
    DnsQuery {
        qname: String,
        /// "A" or "TXT".
        #[serde(default = "qtype_a")]
        qtype: String,
        /// Informational only; the `dns` emitter's --host is the actual resolver.
        #[serde(default)]
        resolver: Option<String>,
    },
    /// DGA beacon macro -> `count` DnsQuery A lookups of algorithmically
    /// generated pseudo-random domains under `tld` (clean-room seeded LCG).
    DgaBeacon {
        seed: u64,
        tld: String,
        #[serde(default = "dga_count")]
        count: u32,
        #[serde(default = "dns_pause")]
        step_pause: f64,
    },
    /// DNS tunneling macro -> `messages` DnsQuery TXT lookups, each qname a
    /// chunk of encoded bytes under a label of `domain` (clean-room encoding).
    DnsTunnel {
        domain: String,
        #[serde(default = "tunnel_messages")]
        messages: u32,
        #[serde(default = "dns_pause")]
        step_pause: f64,
    },
}

fn proto_tcp() -> String {
    "tcp".into()
}
fn dur_short() -> String {
    "0:00:02".into()
}
fn default_sid() -> String {
    "S-1-5-21-1-2-3-1105".into()
}
fn default_key() -> String {
    "RSA SHA256:q7Fz0m3k9pXvR2wLbT8nYc4sHd6jKe1aGf5oUi0Zx3A".into()
}
fn sweeps_default() -> u32 {
    4
}
fn sweep_pause() -> f64 {
    0.35
}
fn sweep_gap() -> f64 {
    5.0
}
fn spray_pause() -> f64 {
    0.8
}
fn brute_count() -> u32 {
    8
}
fn brute_pause() -> f64 {
    2.5
}
fn noise_count() -> u32 {
    30
}
fn noise_pause() -> f64 {
    0.5
}
fn web_ip() -> String {
    "203.0.113.10".into()
}
fn dash() -> String {
    "-".into()
}
fn http_get() -> String {
    "GET".into()
}
fn web_uri() -> String {
    "/".into()
}
fn http11() -> String {
    "HTTP/1.1".into()
}
fn status_ok() -> u16 {
    200
}
fn ua_default() -> String {
    "Mozilla/5.0".into()
}
fn err_module() -> String {
    "core".into()
}
fn err_level() -> String {
    "error".into()
}
fn err_msg() -> String {
    "AH00124: Request exceeded the limit".into()
}
fn qtype_a() -> String {
    "A".into()
}
fn dga_count() -> u32 {
    12
}
fn tunnel_messages() -> u32 {
    10
}
fn dns_pause() -> f64 {
    0.4
}

impl Op {
    /// True for macro variants that must be expanded before rendering.
    pub fn is_macro(&self) -> bool {
        matches!(
            self,
            Op::PortSweep { .. }
                | Op::PasswordSpray { .. }
                | Op::SshBrute { .. }
                | Op::Noise { .. }
                | Op::WebNoise { .. }
                | Op::DgaBeacon { .. }
                | Op::DnsTunnel { .. }
        )
    }
}
