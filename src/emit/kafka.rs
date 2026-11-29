//! Kafka producer emitter: publishes rendered events to a topic via
//! `rskafka`, a pure-Rust client (no librdkafka / C toolchain needed).
//! rskafka is async; we keep a small current-thread runtime and `block_on`
//! each produce, mirroring how mqtt.rs drives rumqttc's event loop.

use super::{require_host, Emitter, TargetConfig};
use crate::render::Rendered;
use anyhow::{anyhow, Result};
use chrono::Utc;
use rskafka::client::partition::{Compression, PartitionClient, UnknownTopicHandling};
use rskafka::client::ClientBuilder;
use rskafka::record::Record;
use tokio::runtime::Runtime;

pub struct KafkaEmitter {
    rt: Runtime,
    partition: PartitionClient,
    topic: String,
}

/// Render a `Rendered` to the Kafka payload string. `None` = no-op (Skip).
fn to_payload(r: &Rendered) -> Option<String> {
    match r {
        Rendered::Line(l) => Some(l.clone()),
        Rendered::Hec { event, .. } => Some(event.clone()),
        Rendered::Json(v) => Some(v.to_string()),
        Rendered::Metric(samples) => Some(
            samples
                .iter()
                .map(|(n, _, v)| format!("{n} {v}"))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        // ponytail: Kafka is a text/JSON sink; raw NetFlow binary has no place here.
        Rendered::Flow(_) => None,
        Rendered::Skip => None,
    }
}

fn record(payload: String) -> Record {
    Record {
        key: None,
        value: Some(payload.into_bytes()),
        headers: Default::default(),
        timestamp: Utc::now(),
    }
}

impl KafkaEmitter {
    pub fn new(cfg: &TargetConfig) -> Result<Self> {
        let host = require_host(cfg)?;
        let port = cfg.port.unwrap_or(9092);
        let topic = cfg.url.clone().unwrap_or_else(|| "rst-traffic".to_string());
        // enable_all: rskafka's async client needs IO (TCP) + time (timeouts).
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let partition = rt.block_on(async {
            let client = ClientBuilder::new(vec![format!("{host}:{port}")])
                .build()
                .await
                .map_err(|e| anyhow!("kafka connect: {e}"))?;
            client
                .partition_client(topic.clone(), 0, UnknownTopicHandling::Retry)
                .await
                .map_err(|e| anyhow!("kafka partition client: {e}"))
        })?;
        Ok(KafkaEmitter {
            rt,
            partition,
            topic,
        })
    }
}

impl Emitter for KafkaEmitter {
    fn deliver(&mut self, r: &Rendered) -> Result<()> {
        super::ensure_shape(super::TargetKind::Kafka, r)?;
        let Some(payload) = to_payload(r) else {
            return Ok(());
        };
        self.rt
            .block_on(
                self.partition
                    .produce(vec![record(payload)], Compression::NoCompression),
            )
            .map_err(|e| anyhow!("kafka produce: {e}"))?;
        Ok(())
    }
    fn test(&self) -> Result<String> {
        self.rt
            .block_on(self.partition.produce(
                vec![record("rst-traffic connectivity test".to_string())],
                Compression::NoCompression,
            ))
            .map_err(|e| anyhow!("kafka 连接失败: {e}"))?;
        Ok(format!("Kafka produce ok on topic {}", self.topic))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn payload_mapping() {
        assert_eq!(
            to_payload(&Rendered::Line("hello".into())),
            Some("hello".into())
        );
        assert_eq!(
            to_payload(&Rendered::Hec {
                index: "i".into(),
                sourcetype: "s".into(),
                host: "h".into(),
                source: "src".into(),
                event: "the-event".into(),
            }),
            Some("the-event".into())
        );
        assert_eq!(
            to_payload(&Rendered::Json(json!({"a": 1}))),
            Some("{\"a\":1}".into())
        );
        assert_eq!(
            to_payload(&Rendered::Metric(vec![("cpu".into(), vec![], 42.0)])),
            Some("cpu 42".into())
        );
        assert_eq!(to_payload(&Rendered::Skip), None);
    }
}
