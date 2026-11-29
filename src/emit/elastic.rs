//! Elastic bulk-API emitter. Buffers ECS docs and POSTs them to `{url}/_bulk`
//! as newline-delimited action/source pairs. Connectivity test hits `GET {url}/`
//! for cluster name + version. Optional basic-auth via --token as "user:pass"
//! or an "ApiKey <key>" bearer.

use super::{Emitter, TargetConfig};
use crate::render::Rendered;
use anyhow::{anyhow, bail, Result};
use std::time::Duration;

const BATCH: usize = 500;

pub struct ElasticEmitter {
    client: reqwest::blocking::Client,
    url: String,
    index: String,
    auth: Option<Auth>,
    buf: Vec<String>,
}

enum Auth {
    Basic(String, String),
    ApiKey(String),
}

impl ElasticEmitter {
    pub fn new(cfg: &TargetConfig) -> Result<Self> {
        let url = cfg
            .url
            .clone()
            .ok_or_else(|| anyhow!("elastic target requires --url (e.g. https://es:9200)"))?;
        let client = reqwest::blocking::Client::builder()
            .danger_accept_invalid_certs(cfg.insecure)
            .timeout(Duration::from_secs(30))
            .build()?;
        // --token: "user:pass" -> basic auth, "ApiKey xxx" -> api key, else bearer api key.
        let auth = cfg.token.as_ref().map(|t| {
            if let Some((u, p)) = t.split_once(':') {
                Auth::Basic(u.to_string(), p.to_string())
            } else {
                Auth::ApiKey(t.trim_start_matches("ApiKey ").to_string())
            }
        });
        Ok(ElasticEmitter {
            client,
            url,
            index: "rst-traffic".to_string(),
            auth,
            buf: Vec::new(),
        })
    }

    fn auth_headers(
        &self,
        rb: reqwest::blocking::RequestBuilder,
    ) -> reqwest::blocking::RequestBuilder {
        match &self.auth {
            Some(Auth::Basic(u, p)) => rb.basic_auth(u, Some(p)),
            Some(Auth::ApiKey(k)) => rb.header("Authorization", format!("ApiKey {k}")),
            None => rb,
        }
    }
}

impl Emitter for ElasticEmitter {
    fn deliver(&mut self, r: &Rendered) -> Result<()> {
        super::ensure_shape(super::TargetKind::Elastic, r)?;
        if let Rendered::Json(doc) = r {
            // Bulk: action line then source line.
            self.buf
                .push(format!(r#"{{"index":{{"_index":"{}"}}}}"#, self.index));
            self.buf.push(doc.to_string());
            if self.buf.len() >= BATCH * 2 {
                self.flush()?;
            }
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let mut body = self.buf.join("\n");
        body.push('\n'); // _bulk requires a trailing newline
        let endpoint = format!("{}/_bulk", self.url.trim_end_matches('/'));
        let resp = self
            .auth_headers(self.client.post(&endpoint))
            .header("Content-Type", "application/x-ndjson")
            .body(body)
            .send()
            .map_err(|e| anyhow!("Elastic bulk 发送失败: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().unwrap_or_default();
            bail!(
                "Elastic bulk HTTP {status}: {text} — {} events were not delivered",
                self.buf.len() / 2
            );
        }
        // A 2xx that isn't the bulk JSON is not proof the documents landed.
        let body: serde_json::Value = resp.json().map_err(|e| {
            anyhow!("Elastic bulk response was not JSON ({e}); events were not confirmed")
        })?;
        if body["errors"].as_bool() == Some(true) {
            bail!("Elastic bulk reported item errors (check mappings); events were not confirmed");
        }
        self.buf.clear();
        Ok(())
    }
    fn test(&self) -> Result<String> {
        let endpoint = format!("{}/", self.url.trim_end_matches('/'));
        let resp = self
            .auth_headers(self.client.get(&endpoint))
            .send()
            .map_err(|e| anyhow!("Elastic 连接失败: {e}"))?;
        if resp.status().is_success() {
            let body: serde_json::Value = resp.json().unwrap_or_default();
            let name = body["cluster_name"].as_str().unwrap_or("elasticsearch");
            let ver = body["version"]["number"].as_str().unwrap_or("?");
            Ok(format!("Elastic OK: cluster {name} v{ver}"))
        } else {
            bail!("Elastic HTTP {}", resp.status())
        }
    }
}
