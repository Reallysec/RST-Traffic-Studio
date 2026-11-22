//! Format-packs: render a platform-independent `Op` into a target platform's
//! bytes. SIEMs consume events (`Line`/`Hec`/`Json`); monitoring platforms
//! consume metrics (`Metric`). An op with no representation in a modality
//! returns `Skip`.

pub mod cef;
pub mod dns;
pub mod ecs;
pub mod gelf;
pub mod influx;
pub mod ipfix;
pub mod leef;
pub mod netflow;
pub mod statsd;
pub mod weblog;
pub mod metrics;
pub mod qradar_dsm;
pub mod splunk_cim;

use crate::model::Op;
use chrono::Local;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::Value;

/// One rendered event, in whatever shape the emitter for this target wants.
#[derive(Debug, Clone)]
pub enum Rendered {
    /// Raw syslog line (QRadar DSM, generic syslog).
    Line(String),
    /// Splunk HEC document (index/sourcetype/host/source + raw event string).
    Hec {
        index: String,
        sourcetype: String,
        host: String,
        source: String,
        event: String,
    },
    /// Structured JSON (Elastic ECS).
    Json(Value),
    /// Metric samples (Prometheus/Zabbix): (name, labels, value).
    Metric(Vec<(String, Vec<(String, String)>, f64)>),
    /// Raw flow-record bytes (NetFlow v5 export packet).
    Flow(Vec<u8>),
    /// This op has no representation in the target's modality.
    Skip,
}

/// Mutable state shared across one render pass: rng + monotonic counter,
/// mirroring the Python simulator's module-level `_counter` and `random`.
pub struct RenderCtx {
    pub rng: StdRng,
    pub counter: u64,
    /// Cumulative totals for synthetic Prometheus-style counters, keyed by
    /// caller-chosen series key (name+labels). Ported behavior from
    /// prometheus-community/avalanche (Apache-2.0): counters only ever grow.
    pub metric_counters: std::collections::HashMap<String, f64>,
    /// Last value for synthetic Prometheus-style gauges, keyed the same way,
    /// so repeated calls produce a bounded random walk instead of a fresh
    /// unrelated value each time.
    pub metric_gauges: std::collections::HashMap<String, f64>,
}

impl RenderCtx {
    pub fn new(seed: u64) -> Self {
        RenderCtx {
            rng: StdRng::seed_from_u64(seed),
            counter: 10_000,
            metric_counters: std::collections::HashMap::new(),
            metric_gauges: std::collections::HashMap::new(),
        }
    }
    pub fn next_counter(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }
    pub fn rand_range(&mut self, lo: u32, hi: u32) -> u32 {
        self.rng.gen_range(lo..=hi)
    }
    /// Add `delta` to the named cumulative counter and return the new total.
    pub fn counter_add(&mut self, key: &str, delta: f64) -> f64 {
        let v = self.metric_counters.entry(key.to_string()).or_insert(0.0);
        *v += delta;
        *v
    }
    /// Random-walk the named gauge by up to `max_step` in either direction,
    /// clamped to [lo, hi]. `init` seeds the gauge on first use.
    pub fn gauge_walk(&mut self, key: &str, init: f64, lo: f64, hi: f64, max_step: f64) -> f64 {
        let delta = self.rng.gen_range(-max_step..=max_step);
        let v = self.metric_gauges.entry(key.to_string()).or_insert(init);
        *v = (*v + delta).clamp(lo, hi);
        *v
    }
}

/// Timestamp helpers, matching the DSM formats verified on QRadar 7.6 CE.
pub fn ts_syslog() -> String {
    Local::now().format("%b %d %H:%M:%S").to_string()
}
pub fn ts_snare() -> String {
    Local::now().format("%a %b %d %H:%M:%S %Y").to_string()
}

pub trait FormatPack: Send + Sync {
    fn render(&self, op: &Op, ctx: &mut RenderCtx) -> Rendered;
}

/// Resolve a format-pack id to an implementation.
pub fn get(id: &str) -> Option<Box<dyn FormatPack>> {
    match id {
        "qradar_dsm" => Some(Box::new(qradar_dsm::QRadarDsm)),
        "splunk_cim" => Some(Box::new(splunk_cim::SplunkCim)),
        "ecs" => Some(Box::new(ecs::Ecs)),
        "cef" => Some(Box::new(cef::Cef)),
        "leef" => Some(Box::new(leef::Leef)),
        "gelf" => Some(Box::new(gelf::Gelf)),
        "statsd" => Some(Box::new(statsd::Statsd)),
        "influx" => Some(Box::new(influx::Influx)),
        "weblog" => Some(Box::new(weblog::Weblog)),
        "metrics" => Some(Box::new(metrics::MetricsPack)),
        "netflow" => Some(Box::new(netflow::Netflow)),
        "ipfix" => Some(Box::new(ipfix::Ipfix)),
        "dns" => Some(Box::new(dns::Dns)),
        _ => None,
    }
}

pub const ALL: &[&str] = &["qradar_dsm", "splunk_cim", "cef", "leef", "gelf", "ecs", "weblog", "metrics", "statsd", "influx", "netflow", "ipfix", "dns"];
