//! Emitters: deliver rendered events over a wire. Each target declares which
//! format-pack it wants and which modality it accepts. Non-HTTP transports
//! (syslog UDP/TCP, Zabbix trapper) use std::net directly — no webview UDP
//! limitation exists in a native CLI, which is the whole reason this is a CLI.

pub mod dns;
pub mod elastic;
pub mod generic;
pub mod prometheus;
pub mod zabbix;
pub mod hec;
pub mod ipfix;
pub mod kafka;
pub mod mqtt;
pub mod netflow;
pub mod snmp;
pub mod stubs;
pub mod syslog;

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
