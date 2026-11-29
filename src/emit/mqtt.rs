//! MQTT publish emitter: publishes rendered events to a topic via rumqttc's
//! blocking `Client`. The connection event loop runs on a background thread
//! (rumqttc requires draining `Connection::iter()` for anything to happen).

use super::{require_host, Emitter, TargetConfig};
use crate::render::Rendered;
use anyhow::{anyhow, Result};
use rumqttc::{Client, MqttOptions, QoS};
use std::time::Duration;

pub struct MqttEmitter {
    client: Client,
    topic: String,
}

/// Render a `Rendered` to the MQTT payload string. `None` = no-op (Skip).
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
        Rendered::Flow(_) => None, // ponytail: binary flow records have no text payload.
        Rendered::Skip => None,
    }
}

impl MqttEmitter {
    pub fn new(cfg: &TargetConfig) -> Result<Self> {
        let host = require_host(cfg)?;
        let port = cfg.port.unwrap_or(1883);
        let mut opts = MqttOptions::new("rst-traffic", host, port);
        opts.set_keep_alive(Duration::from_secs(30));
        let (client, mut connection) = Client::new(opts, 10);
        // Drain the event loop on a background thread; rumqttc does nothing
        // until Connection::iter() is polled.
        std::thread::spawn(move || {
            for notification in connection.iter() {
                if notification.is_err() {
                    break;
                }
            }
        });
        let topic = cfg.url.clone().unwrap_or_else(|| "rst/traffic".to_string());
        Ok(MqttEmitter { client, topic })
    }
}

impl Emitter for MqttEmitter {
    fn deliver(&mut self, r: &Rendered) -> Result<()> {
        super::ensure_shape(super::TargetKind::Mqtt, r)?;
        let Some(payload) = to_payload(r) else {
            return Ok(());
        };
        self.client
            .publish(&self.topic, QoS::AtLeastOnce, false, payload)
            .map_err(|e| anyhow!("mqtt publish: {e}"))?;
        Ok(())
    }
    fn test(&self) -> Result<String> {
        self.client
            .publish(
                &self.topic,
                QoS::AtLeastOnce,
                false,
                "rst-traffic connectivity test",
            )
            .map_err(|e| anyhow!("mqtt 连接失败: {e}"))?;
        Ok(format!("MQTT publish queued to topic {}", self.topic))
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
