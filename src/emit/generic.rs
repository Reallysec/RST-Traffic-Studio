//! Generic sinks that adapt rst-traffic to *anything*:
//!  - `stdout` / `file`: write the rendered wire text to a stream or file, so it
//!    can be piped into any shipper (Fluent Bit, Vector, Filebeat, logger(1)) or
//!    replayed later. This is the universal escape hatch for platforms without a
//!    dedicated emitter.
//!  - `http`: POST newline-delimited JSON to any HTTP log intake (Loki push,
//!    a custom collector, an ingest webhook).
//!  - generic `syslog` reuses the syslog emitter (see syslog.rs) with any
//!    format-pack — CEF/LEEF make it land in essentially any SIEM.

use super::{Emitter, TargetConfig};
use crate::render::Rendered;
use anyhow::{anyhow, bail, Result};
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::time::Duration;

/// Render any `Rendered` to a single wire line of text.
fn to_wire(r: &Rendered) -> Option<String> {
    match r {
        Rendered::Line(l) => Some(l.clone()),
        Rendered::Hec { index, sourcetype, host, source, event } => Some(
            json!({"index": index, "sourcetype": sourcetype, "host": host, "source": source, "event": event})
                .to_string(),
        ),
        Rendered::Json(v) => Some(v.to_string()),
        Rendered::Metric(samples) => Some(
            samples
                .iter()
                .map(|(n, labels, v)| {
                    let lbl = labels
                        .iter()
                        .map(|(k, val)| format!("{k}={val}"))
                        .collect::<Vec<_>>()
                        .join(",");
                    if lbl.is_empty() {
                        format!("{n} {v}")
                    } else {
                        format!("{n}{{{lbl}}} {v}")
                    }
                })
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        Rendered::Flow(_) => None, // ponytail: binary flow bytes have no wire-text form.
        Rendered::Skip => None,
    }
}

// ── stdout / file ───────────────────────────────────────────────────────────

pub struct StreamEmitter {
    writer: Box<dyn Write + Send>,
}

impl StreamEmitter {
    /// stdout sink.
    pub fn stdout() -> Self {
        StreamEmitter {
            writer: Box::new(std::io::stdout()),
        }
    }
    /// file sink (--url = path); appends.
    pub fn file(cfg: &TargetConfig) -> Result<Self> {
        let path = cfg
            .url
            .clone()
            .ok_or_else(|| anyhow!("file target requires --url <path>"))?;
        let f = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(StreamEmitter {
            writer: Box::new(f),
        })
    }
}

impl Emitter for StreamEmitter {
    fn deliver(&mut self, r: &Rendered) -> Result<()> {
        if let Some(line) = to_wire(r) {
            self.writer.write_all(line.as_bytes())?;
            self.writer.write_all(b"\n")?;
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        self.writer.flush()?;
        Ok(())
    }
    fn test(&self) -> Result<String> {
        Ok("stream sink ready".into())
    }
}

// ── generic HTTP JSON ─────────────────────────────────────────────────────────

pub struct HttpJsonEmitter {
    client: reqwest::blocking::Client,
    url: String,
    token: Option<String>,
    buf: Vec<String>,
    /// True once a line-based pack is seen: post the raw body (text/plain,
    /// e.g. InfluxDB line protocol, GELF) instead of JSON-wrapping.
    raw: bool,
}

const BATCH: usize = 300;

impl HttpJsonEmitter {
    pub fn new(cfg: &TargetConfig) -> Result<Self> {
        let url = cfg
            .url
            .clone()
            .ok_or_else(|| anyhow!("http target requires --url <endpoint>"))?;
        let client = reqwest::blocking::Client::builder()
            .danger_accept_invalid_certs(cfg.insecure)
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(HttpJsonEmitter {
            client,
            url,
            token: cfg.token.clone(),
            buf: Vec::new(),
            raw: false,
        })
    }
}

impl Emitter for HttpJsonEmitter {
    fn deliver(&mut self, r: &Rendered) -> Result<()> {
        // Line-based packs (CEF/GELF/Influx/StatsD/DSM) go out as their raw
        // wire text; structured packs (ECS, Splunk HEC) go out as JSON.
        let line = match r {
            Rendered::Line(l) => {
                self.raw = true;
                Some(l.clone())
            }
            Rendered::Hec { .. } | Rendered::Json(_) => to_wire(r),
            Rendered::Metric(_) => {
                self.raw = true;
                to_wire(r)
            }
            Rendered::Flow(_) | Rendered::Skip => None,
        };
        if let Some(line) = line {
            self.buf.push(line);
            if self.buf.len() >= BATCH {
                self.flush()?;
            }
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let body = self.buf.join("\n");
        self.buf.clear();
        let content_type = if self.raw {
            "text/plain"
        } else {
            "application/x-ndjson"
        };
        let mut rb = self
            .client
            .post(&self.url)
            .header("Content-Type", content_type)
            .body(body);
        if let Some(t) = &self.token {
            rb = rb.header("Authorization", format!("Bearer {t}"));
        }
        let resp = rb.send().map_err(|e| anyhow!("http 发送失败: {e}"))?;
        if resp.status().is_success() {
            Ok(())
        } else {
            bail!("http HTTP {}", resp.status())
        }
    }
    fn test(&self) -> Result<String> {
        let resp = self
            .client
            .post(&self.url)
            .header("Content-Type", "application/x-ndjson")
            .body(String::new())
            .send()
            .map_err(|e| anyhow!("http 连接失败: {e}"))?;
        Ok(format!("HTTP endpoint reachable ({})", resp.status()))
    }
}
