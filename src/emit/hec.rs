//! Splunk HTTP Event Collector emitter. Buffers rendered HEC docs and POSTs
//! them as newline-delimited JSON (same wire format as the old Tauri
//! `send_hec_events`). Connectivity test hits the REST API on 8089.

use super::{Emitter, TargetConfig};
use crate::render::Rendered;
use anyhow::{anyhow, bail, Result};
use serde_json::json;
use std::time::Duration;

const BATCH: usize = 200;

pub struct HecEmitter {
    client: reqwest::blocking::Client,
    hec_url: String,
    hec_token: String,
    // Optional REST endpoint (8089) + token for the connectivity test.
    rest_url: Option<String>,
    rest_token: Option<String>,
    insecure: bool,
    buf: Vec<String>,
}

impl HecEmitter {
    pub fn new(cfg: &TargetConfig) -> Result<Self> {
        let hec_url = cfg
            .url
            .clone()
            .ok_or_else(|| anyhow!("splunk target requires --url (HEC endpoint, e.g. https://host:8088)"))?;
        let hec_token = cfg
            .token
            .clone()
            .ok_or_else(|| anyhow!("splunk target requires --token (HEC token)"))?;
        let client = reqwest::blocking::Client::builder()
            .danger_accept_invalid_certs(cfg.insecure)
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(HecEmitter {
            client,
            hec_url,
            hec_token,
            // Derive a REST base from --host if present (8089), else reuse HEC host.
            rest_url: cfg
                .host
                .as_ref()
                .map(|h| format!("https://{h}:8089")),
            rest_token: cfg.token.clone(),
            insecure: cfg.insecure,
            buf: Vec::new(),
        })
    }

    fn post(&self, body: String) -> Result<()> {
        let endpoint = format!("{}/services/collector/event", self.hec_url.trim_end_matches('/'));
        let resp = self
            .client
            .post(&endpoint)
            .header("Authorization", format!("Splunk {}", self.hec_token))
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .map_err(|e| anyhow!("HEC 发送失败: {e}"))?;
        if resp.status().is_success() {
            Ok(())
        } else {
            let status = resp.status();
            let text = resp.text().unwrap_or_default();
            bail!("HEC 错误 {status}: {text}")
        }
    }
}

impl Emitter for HecEmitter {
    fn deliver(&mut self, r: &Rendered) -> Result<()> {
        if let Rendered::Hec {
            index,
            sourcetype,
            host,
            source,
            event,
        } = r
        {
            let doc = json!({
                "index": index,
                "sourcetype": sourcetype,
                "host": host,
                "source": source,
                "event": event,
            });
            self.buf.push(doc.to_string());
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
        self.post(body)
    }
    fn test(&self) -> Result<String> {
        let url = self
            .rest_url
            .as_ref()
            .ok_or_else(|| anyhow!("no REST endpoint; pass --host for the 8089 check"))?;
        let token = self
            .rest_token
            .as_ref()
            .ok_or_else(|| anyhow!("no REST token"))?;
        let client = reqwest::blocking::Client::builder()
            .danger_accept_invalid_certs(self.insecure)
            .timeout(Duration::from_secs(10))
            .build()?;
        let endpoint = format!("{}/services/server/info?output_mode=json", url.trim_end_matches('/'));
        let resp = client
            .get(&endpoint)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .map_err(|e| anyhow!("Splunk REST 连接失败: {e}"))?;
        if resp.status().is_success() {
            let body: serde_json::Value = resp.json().unwrap_or_default();
            let name = body["entry"][0]["content"]["serverName"].as_str().unwrap_or("Splunk");
            let ver = body["entry"][0]["content"]["version"].as_str().unwrap_or("?");
            Ok(format!("Splunk REST OK: {name} {ver}"))
        } else {
            bail!("Splunk REST HTTP {}", resp.status())
        }
    }
}
