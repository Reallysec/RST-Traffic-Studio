//! Prometheus remote-write emitter. Encodes samples as a protobuf WriteRequest
//! (prometheus.WriteRequest), snappy-compresses it (raw block format), and POSTs
//! to the remote-write endpoint with the required headers. The remote-write
//! protobuf schema is tiny, so the four messages are declared inline via prost
//! rather than pulling in a .proto + build.rs.

use super::{Emitter, TargetConfig};
use crate::render::Rendered;
use anyhow::{anyhow, bail, Result};
use prost::Message;
use std::time::Duration;

#[derive(Clone, PartialEq, Message)]
struct WriteRequest {
    #[prost(message, repeated, tag = "1")]
    timeseries: Vec<TimeSeries>,
}

#[derive(Clone, PartialEq, Message)]
struct TimeSeries {
    #[prost(message, repeated, tag = "1")]
    labels: Vec<Label>,
    #[prost(message, repeated, tag = "2")]
    samples: Vec<Sample>,
}

#[derive(Clone, PartialEq, Message)]
struct Label {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    value: String,
}

#[derive(Clone, PartialEq, Message)]
struct Sample {
    #[prost(double, tag = "1")]
    value: f64,
    #[prost(int64, tag = "2")]
    timestamp: i64,
}

const BATCH: usize = 500;

pub struct PrometheusEmitter {
    client: reqwest::blocking::Client,
    url: String,
    token: Option<String>,
    buf: Vec<TimeSeries>,
}

impl PrometheusEmitter {
    pub fn new(cfg: &TargetConfig) -> Result<Self> {
        let url = cfg.url.clone().ok_or_else(|| {
            anyhow!("prometheus target requires --url (remote-write endpoint, e.g. http://prom:9090/api/v1/write)")
        })?;
        let client = reqwest::blocking::Client::builder()
            .danger_accept_invalid_certs(cfg.insecure)
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(PrometheusEmitter {
            client,
            url,
            token: cfg.token.clone(),
            buf: Vec::new(),
        })
    }

    fn post(&self, series: Vec<TimeSeries>) -> Result<reqwest::blocking::Response> {
        let req = WriteRequest { timeseries: series };
        let mut proto = Vec::new();
        req.encode(&mut proto)
            .map_err(|e| anyhow!("protobuf encode: {e}"))?;
        let compressed = snap::raw::Encoder::new()
            .compress_vec(&proto)
            .map_err(|e| anyhow!("snappy compress: {e}"))?;

        let mut rb = self
            .client
            .post(&self.url)
            .header("Content-Type", "application/x-protobuf")
            .header("Content-Encoding", "snappy")
            .header("X-Prometheus-Remote-Write-Version", "0.1.0")
            .body(compressed);
        if let Some(t) = &self.token {
            rb = rb.header("Authorization", format!("Bearer {t}"));
        }
        rb.send().map_err(|e| anyhow!("remote-write 发送失败: {e}"))
    }
}

fn build_series(name: &str, labels: &[(String, String)], value: f64) -> TimeSeries {
    let mut ls = vec![Label {
        name: "__name__".into(),
        value: name.into(),
    }];
    for (k, v) in labels {
        ls.push(Label {
            name: k.clone(),
            value: v.clone(),
        });
    }
    // Prometheus expects labels sorted by name.
    ls.sort_by(|a, b| a.name.cmp(&b.name));
    TimeSeries {
        labels: ls,
        samples: vec![Sample {
            value,
            timestamp: chrono::Utc::now().timestamp_millis(),
        }],
    }
}

impl Emitter for PrometheusEmitter {
    fn deliver(&mut self, r: &Rendered) -> Result<()> {
        super::ensure_shape(super::TargetKind::Prometheus, r)?;
        if let Rendered::Metric(samples) = r {
            for (name, labels, value) in samples {
                self.buf.push(build_series(name, labels, *value));
            }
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
        let series = self.buf.clone();
        let n = series.len();
        let resp = self.post(series)?;
        let status = resp.status();
        if status.is_success() || status.as_u16() == 204 {
            self.buf.clear();
            Ok(())
        } else {
            let text = resp.text().unwrap_or_default();
            bail!("remote-write HTTP {status}: {text} — {n} samples were not delivered")
        }
    }
    fn test(&self) -> Result<String> {
        // Write one probe sample; a 2xx/204 proves the endpoint accepts writes.
        let probe = build_series("up", &[("job".into(), "rst-traffic".into())], 1.0);
        let resp = self.post(vec![probe])?;
        let status = resp.status();
        if status.is_success() || status.as_u16() == 204 {
            Ok(format!("Prometheus remote-write OK ({status})"))
        } else {
            let text = resp.text().unwrap_or_default();
            bail!("remote-write HTTP {status}: {text}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encodes_and_compresses() {
        let ts = build_series("node_x", &[("instance".into(), "h1".into())], 3.0);
        // __name__ present and labels sorted.
        assert_eq!(ts.labels[0].name, "__name__");
        let req = WriteRequest {
            timeseries: vec![ts],
        };
        let mut b = Vec::new();
        req.encode(&mut b).unwrap();
        assert!(!b.is_empty());
        let c = snap::raw::Encoder::new().compress_vec(&b).unwrap();
        assert!(!c.is_empty());
    }
}
