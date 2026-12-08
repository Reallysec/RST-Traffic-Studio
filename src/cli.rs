//! Command-line interface (clap derive).

use crate::emit::{Proto, TargetKind};
use crate::ot::OtProtocol;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "rst-traffic",
    version,
    about = "RST Traffic Studio — multi-platform security data & attack-chain traffic generator",
    long_about = "Generate steady-state security noise or replay MITRE-tagged attack chains \
                  into a SIEM or metrics target (Splunk HEC, QRadar syslog, Elastic, Prometheus, \
                  Zabbix, and generic sinks).\n\
                  LAB/DEV USE ONLY — synthetic traffic to authorized test systems only."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Interactive menu: browse scenarios/targets/packs/OT by category (also the default with no subcommand).
    Menu,
    /// List built-in scenarios, targets and format-packs.
    List,
    /// Replay a scenario into a target (or preview it with --dry-run).
    Run(RunArgs),
    /// Test connectivity to a target.
    #[command(alias = "test")]
    TestConnection(TargetArgs),
    /// Stand up an OT/ICS protocol endpoint with drifting process state.
    Ot(OtArgs),
}

#[derive(clap::Args)]
pub struct OtArgs {
    /// OT protocol to emulate.
    #[arg(short, long, value_enum, default_value_t = OtProtocol::Modbus)]
    pub protocol: OtProtocol,

    /// Address to bind the endpoint on (LAB networks only).
    #[arg(long, default_value = "0.0.0.0")]
    pub bind: String,

    /// Listen port (default: the protocol's own — Modbus 502).
    #[arg(long)]
    pub port: Option<u16>,

    /// Real seconds between process-state updates.
    #[arg(long, default_value_t = 2.0)]
    pub tick: f64,

    /// Stop after this many seconds (default: run until Ctrl-C).
    #[arg(long)]
    pub duration: Option<u64>,

    /// RNG seed (deterministic drift).
    #[arg(long, default_value_t = 7)]
    pub seed: u64,

    /// Print a register snapshot each tick.
    #[arg(long)]
    pub verbose: bool,

    /// Show the live TUI panel (per-endpoint values + drift) instead of plain output.
    #[arg(long)]
    pub tui: bool,
}

#[derive(clap::Args)]
pub struct RunArgs {
    /// Built-in scenario name or path to a YAML/JSON scenario file.
    #[arg(short, long, default_value = "apt-intrusion")]
    pub scenario: String,

    #[command(flatten)]
    pub target: TargetArgs,

    /// Override the format-pack (default: the target's own).
    #[arg(long)]
    pub pack: Option<String>,

    /// Run only this stage id.
    #[arg(long)]
    pub stage: Option<u32>,

    /// Divide every real pause by this factor (higher = faster).
    #[arg(long, default_value_t = 1.0)]
    pub speed: f64,

    /// Render and print events without sending anything.
    #[arg(long)]
    pub dry_run: bool,

    /// Load and check the scenario schema without sending; report any issues and exit.
    #[arg(long)]
    pub validate: bool,

    /// Show the live TUI (stage progress + MITRE) instead of plain output.
    #[arg(long)]
    pub tui: bool,

    /// RNG seed (deterministic output).
    #[arg(long, default_value_t = 7)]
    pub seed: u64,
}

#[derive(clap::Args, Clone)]
pub struct TargetArgs {
    /// Target platform.
    #[arg(short, long, value_enum, default_value_t = TargetKind::Qradar)]
    pub target: TargetKind,

    /// Host/IP for syslog & REST checks (e.g. 172.19.170.10).
    #[arg(long)]
    pub host: Option<String>,

    /// Port (syslog default 514; ignored for HTTP targets).
    #[arg(long)]
    pub port: Option<u16>,

    /// Syslog transport.
    #[arg(long, value_enum, default_value_t = Proto::Udp)]
    pub proto: Proto,

    /// HTTP endpoint: Splunk HEC url, Elastic bulk url, or QRadar console for the REST check.
    #[arg(long)]
    pub url: Option<String>,

    /// Auth token (Splunk HEC / QRadar SEC / etc.).
    #[arg(long)]
    pub token: Option<String>,

    /// Accept self-signed TLS certificates.
    #[arg(long)]
    pub insecure: bool,
}

impl TargetArgs {
    pub fn to_config(&self) -> crate::emit::TargetConfig {
        crate::emit::TargetConfig {
            kind: self.target,
            host: self.host.clone(),
            port: self.port,
            proto: self.proto,
            url: self.url.clone(),
            token: self.token.clone(),
            insecure: self.insecure,
        }
    }
}
