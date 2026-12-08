//! Emitters: deliver rendered events over a wire. Each target declares which
//! format-pack it wants and which modality it accepts. Non-HTTP transports
//! (syslog UDP/TCP, Zabbix trapper) use std::net directly — no webview UDP
//! limitation exists in a native CLI, which is the whole reason this is a CLI.

pub mod dns;
pub mod elastic;
pub mod generic;
pub mod hec;
pub mod ipfix;
pub mod kafka;
pub mod mqtt;
pub mod netflow;
pub mod prometheus;
pub mod snmp;
pub mod stubs;
pub mod syslog;
pub mod zabbix;

use crate::render::Rendered;
use anyhow::{bail, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum TargetKind {
    /// QRadar syslog (UDP/TCP), DSM format.
    Qradar,
    /// Splunk HTTP Event Collector, CIM sourcetypes.
    Splunk,
    /// Elastic bulk API, ECS (v1 stub).
    Elastic,
    /// Prometheus remote-write, metrics (v1 stub).
    Prometheus,
    /// Zabbix trapper (TCP), metrics (v1 stub).
    Zabbix,
    /// Generic plain syslog (any SIEM / collector), UDP/TCP.
    Syslog,
    /// Write wire text to stdout (pipe into any shipper).
    Stdout,
    /// Append wire text to a file (--url = path).
    File,
    /// POST newline-JSON to any HTTP log intake (--url = endpoint).
    Http,
    /// MQTT publish (--url = topic, default rst/traffic).
    Mqtt,
    /// NetFlow v5 export (UDP, default port 2055).
    Netflow,
    /// IPFIX (RFC 7011) export (UDP, default port 4739).
    Ipfix,
    /// Kafka producer (--url = topic, default rst-traffic).
    Kafka,
    /// SNMPv2c trap (UDP, default port 162).
    Snmp,
    /// DNS queries (UDP, --host = resolver, default port 53).
    Dns,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Proto {
    Udp,
    Tcp,
}

#[derive(Clone, Debug)]
pub struct TargetConfig {
    pub kind: TargetKind,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub proto: Proto,
    /// HTTP endpoint (HEC / Elastic / remote-write) or REST console base.
    pub url: Option<String>,
    pub token: Option<String>,
    pub insecure: bool,
}

pub trait Emitter: Send {
    /// Deliver one rendered event.
    fn deliver(&mut self, r: &Rendered) -> Result<()>;
    /// Flush any buffered events (HTTP batches).
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
    /// Connectivity test; returns a human-readable status on success.
    fn test(&self) -> Result<String>;
}

/// Build the emitter for a target configuration.
pub fn build(cfg: &TargetConfig) -> Result<Box<dyn Emitter>> {
    match cfg.kind {
        TargetKind::Qradar => Ok(Box::new(syslog::SyslogEmitter::new(cfg)?)),
        TargetKind::Splunk => Ok(Box::new(hec::HecEmitter::new(cfg)?)),
        TargetKind::Elastic => Ok(Box::new(elastic::ElasticEmitter::new(cfg)?)),
        TargetKind::Prometheus => Ok(Box::new(prometheus::PrometheusEmitter::new(cfg)?)),
        TargetKind::Zabbix => Ok(Box::new(zabbix::ZabbixEmitter::new(cfg)?)),
        TargetKind::Syslog => Ok(Box::new(syslog::SyslogEmitter::new(cfg)?)),
        TargetKind::Stdout => Ok(Box::new(generic::StreamEmitter::stdout())),
        TargetKind::File => Ok(Box::new(generic::StreamEmitter::file(cfg)?)),
        TargetKind::Http => Ok(Box::new(generic::HttpJsonEmitter::new(cfg)?)),
        TargetKind::Mqtt => Ok(Box::new(mqtt::MqttEmitter::new(cfg)?)),
        TargetKind::Netflow => Ok(Box::new(netflow::NetflowEmitter::new(cfg)?)),
        TargetKind::Ipfix => Ok(Box::new(ipfix::IpfixEmitter::new(cfg)?)),
        TargetKind::Kafka => Ok(Box::new(kafka::KafkaEmitter::new(cfg)?)),
        TargetKind::Snmp => Ok(Box::new(snmp::SnmpTrapEmitter::new(cfg)?)),
        TargetKind::Dns => Ok(Box::new(dns::DnsEmitter::new(cfg)?)),
    }
}

/// Shape of a rendered event. `Skip` has none: the pack declined the op.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireShape {
    Line,
    Hec,
    Json,
    Metric,
    Flow,
}

impl WireShape {
    fn label(self) -> &'static str {
        match self {
            Self::Line => "a text line",
            Self::Hec => "a Splunk HEC document",
            Self::Json => "a JSON document",
            Self::Metric => "metric samples",
            Self::Flow => "a binary flow packet",
        }
    }
}

pub fn shape_of(rendered: &Rendered) -> Option<WireShape> {
    match rendered {
        Rendered::Line(_) => Some(WireShape::Line),
        Rendered::Hec { .. } => Some(WireShape::Hec),
        Rendered::Json(_) => Some(WireShape::Json),
        Rendered::Metric(_) => Some(WireShape::Metric),
        Rendered::Flow(_) => Some(WireShape::Flow),
        Rendered::Skip => None,
    }
}

/// What `pack` emits when it has a representation. Unknown packs return None.
pub fn pack_shape(pack: &str) -> Option<WireShape> {
    match pack {
        "splunk_cim" => Some(WireShape::Hec),
        "ecs" => Some(WireShape::Json),
        "metrics" => Some(WireShape::Metric),
        "netflow" | "ipfix" => Some(WireShape::Flow),
        "qradar_dsm" | "cef" | "leef" | "gelf" | "weblog" | "statsd" | "influx" | "dns" => {
            Some(WireShape::Line)
        }
        _ => None,
    }
}

pub fn kind_label(kind: TargetKind) -> &'static str {
    match kind {
        TargetKind::Qradar => "qradar",
        TargetKind::Splunk => "splunk",
        TargetKind::Elastic => "elastic",
        TargetKind::Prometheus => "prometheus",
        TargetKind::Zabbix => "zabbix",
        TargetKind::Syslog => "syslog",
        TargetKind::Stdout => "stdout",
        TargetKind::File => "file",
        TargetKind::Http => "http",
        TargetKind::Mqtt => "mqtt",
        TargetKind::Netflow => "netflow",
        TargetKind::Ipfix => "ipfix",
        TargetKind::Kafka => "kafka",
        TargetKind::Snmp => "snmp",
        TargetKind::Dns => "dns",
    }
}

/// Whether this target can actually deliver that shape. Text sinks accept
/// every text shape; flow sinks accept only flow packets.
pub fn target_accepts(kind: TargetKind, shape: WireShape) -> bool {
    match kind {
        TargetKind::Qradar | TargetKind::Syslog => shape == WireShape::Line,
        TargetKind::Splunk => shape == WireShape::Hec,
        TargetKind::Elastic => shape == WireShape::Json,
        TargetKind::Prometheus | TargetKind::Zabbix => shape == WireShape::Metric,
        TargetKind::Netflow | TargetKind::Ipfix => shape == WireShape::Flow,
        TargetKind::Dns => shape == WireShape::Line,
        TargetKind::Stdout
        | TargetKind::File
        | TargetKind::Http
        | TargetKind::Mqtt
        | TargetKind::Kafka
        | TargetKind::Snmp => shape != WireShape::Flow,
    }
}

/// `Some(reason)` when a live run of this pair would count events without
/// delivering them. DNS is stricter than "any text line": other line packs
/// are not queries and must not be sent to a resolver.
pub fn mismatch_reason(kind: TargetKind, pack: &str) -> Option<String> {
    let shape = pack_shape(pack)?;
    if kind == TargetKind::Dns && pack != "dns" {
        return Some(format!(
            "target dns only accepts the dns format-pack (got '{pack}'). Other packs are text, but they are not DNS queries."
        ));
    }
    if target_accepts(kind, shape) {
        return None;
    }
    Some(format!(
        "format-pack '{pack}' produces {}, which {} cannot deliver. This target's default pack is '{}'.",
        shape.label(),
        kind_label(kind),
        default_pack(kind)
    ))
}

/// Reject a rendered event this target cannot send. `Skip` is allowed (the
/// engine does not count it). A wrong shape is an error, not a silent no-op.
pub fn ensure_shape(kind: TargetKind, rendered: &Rendered) -> Result<()> {
    let Some(shape) = shape_of(rendered) else {
        return Ok(());
    };
    if target_accepts(kind, shape) {
        return Ok(());
    }
    bail!(
        "{} cannot deliver {}. Use --pack {} or a target that accepts this format.",
        kind_label(kind),
        shape.label(),
        default_pack(kind)
    )
}

/// Default format-pack per target, used by `list` / help without building.
pub fn default_pack(kind: TargetKind) -> &'static str {
    match kind {
        TargetKind::Qradar => "qradar_dsm",
        TargetKind::Splunk => "splunk_cim",
        TargetKind::Elastic => "ecs",
        TargetKind::Prometheus | TargetKind::Zabbix => "metrics",
        TargetKind::Syslog | TargetKind::Stdout | TargetKind::File => "cef",
        TargetKind::Http => "ecs",
        TargetKind::Mqtt => "ecs",
        TargetKind::Netflow => "netflow",
        TargetKind::Ipfix => "ipfix",
        TargetKind::Kafka => "ecs",
        TargetKind::Snmp => "cef",
        TargetKind::Dns => "dns",
    }
}

pub(crate) fn require_host(cfg: &TargetConfig) -> Result<String> {
    match &cfg.host {
        Some(h) => Ok(h.clone()),
        None => bail!("target requires --host"),
    }
}
