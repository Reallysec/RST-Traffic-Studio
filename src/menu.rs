//! Interactive TUI browser (`rst-traffic menu`, or run with no subcommand):
//! browse scenarios, targets, format-packs and OT endpoints by category with
//! up/down navigation, Enter to open, Esc to go back, and see a live sample +
//! generator info for each. Toggle the UI language (English / 中文) with `l`.
//!
//! This is an optional, lower-barrier front-end for non-CLI users. The plain
//! subcommands are unchanged; the menu just drives the same generators.

use crate::emit::{self, TargetKind};
use crate::engine::{self, RunOpts};
use crate::model::Op;
use crate::render::{self, RenderCtx};
use anyhow::Result;

// ── language ────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq)]
enum Lang {
    En,
    Zh,
}
impl Lang {
    fn toggle(self) -> Lang {
        match self {
            Lang::En => Lang::Zh,
            Lang::Zh => Lang::En,
        }
    }
    fn pick<'a>(self, en: &'a str, zh: &'a str) -> &'a str {
        match self {
            Lang::En => en,
            Lang::Zh => zh,
        }
    }
}

// ── categories & items ───────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq)]
enum Category {
    Scenarios,
    Targets,
    Packs,
    Ot,
}
const CATEGORIES: [Category; 4] = [
    Category::Scenarios,
    Category::Targets,
    Category::Packs,
    Category::Ot,
];

impl Category {
    fn name(self, l: Lang) -> &'static str {
        match self {
            Category::Scenarios => l.pick("Scenarios", "场景"),
            Category::Targets => l.pick("Targets (emitters)", "目标 (发送器)"),
            Category::Packs => l.pick("Format packs", "格式包"),
            Category::Ot => l.pick("OT / ICS endpoints", "OT/ICS 端点"),
        }
    }
    fn blurb(self, l: Lang) -> &'static str {
        match self {
            Category::Scenarios => l.pick("attack chains & steady-state noise", "攻击链与稳态噪声"),
            Category::Targets => l.pick("where generated traffic is sent", "生成流量发送到哪里"),
            Category::Packs => l.pick("how each event is encoded", "每条事件如何编码"),
            Category::Ot => l.pick("live drifting protocol endpoints", "实时漂移的协议端点"),
        }
    }
}

#[derive(Clone)]
struct Item {
    key: String,
    title: String,
    desc_en: String,
    desc_zh: String,
    example: String,
}

impl Item {
    fn desc(&self, l: Lang) -> &str {
        l.pick(&self.desc_en, &self.desc_zh)
    }
}

fn items_for(cat: Category) -> Vec<Item> {
    match cat {
        Category::Scenarios => scenario_items(),
        Category::Targets => target_items(),
        Category::Packs => pack_items(),
        Category::Ot => ot_items(),
    }
}

fn scenario_items() -> Vec<Item> {
    // English blurb comes from the built-in registry; Chinese is looked up here.
    crate::scenario::builtins()
        .into_iter()
        .map(|(name, desc)| {
            let zh = match name {
                "apt-intrusion" => "9 阶段 MITRE 标记的入侵链 (QRadar 验证)",
                "noise" => "稳态良性背景噪声",
                "weblog" => "稳态 Apache Web 访问/错误噪声",
                "atomic-red-team" => "按技术拆分的 Atomic Red Team 迷你场景 (MITRE 标记)",
                "security-content" => "8 阶段 splunk/security_content 检测对齐场景 (MITRE 标记)",
                "caldera" => "Caldera 'Ransack' 对手：发现→收集→暂存→外泄 (MITRE 标记)",
                "flightsim-dns" => "DNS 遥测：DGA 信标、DNS 隧道、周期查询 (MITRE 标记)",
                "steady-metrics" => "稳态指标：固定序列，计数器单调递增，仪表盘随机游走",
                _ => desc,
            };
            Item {
                key: name.to_string(),
                title: name.to_string(),
                desc_en: desc.to_string(),
                desc_zh: zh.to_string(),
                example: format!("run --scenario {name} --dry-run"),
            }
        })
        .collect()
}

fn target_items() -> Vec<Item> {
    // (key, en, zh, example)
    let rows: &[(&str, &str, &str, &str)] = &[
        (
            "qradar",
            "QRadar via syslog (Cisco ASA / Snare DSMs)",
            "QRadar，syslog 投递 (Cisco ASA / Snare DSM 格式)",
            "run --target qradar --host 10.0.0.1",
        ),
        (
            "splunk",
            "Splunk HEC (HTTP Event Collector)",
            "Splunk HEC (HTTP 事件采集器)",
            "run --target splunk --url https://splunk:8088 --token <hec>",
        ),
        (
            "elastic",
            "Elasticsearch bulk API",
            "Elasticsearch 批量 API",
            "run --target elastic --url https://es:9200 --token <key>",
        ),
        (
            "prometheus",
            "Prometheus remote-write",
            "Prometheus remote-write",
            "run --target prometheus --url http://prom:9090/api/v1/write --pack metrics",
        ),
        (
            "zabbix",
            "Zabbix trapper",
            "Zabbix trapper",
            "run --target zabbix --host zbx --port 10051 --pack metrics",
        ),
        (
            "mqtt",
            "MQTT publish (IoT broker)",
            "MQTT 发布 (IoT broker)",
            "run --target mqtt --host broker --port 1883",
        ),
        (
            "kafka",
            "Kafka produce",
            "Kafka 生产",
            "run --target kafka --host broker --port 9092",
        ),
        (
            "netflow",
            "NetFlow v5 over UDP",
            "NetFlow v5 (UDP)",
            "run --target netflow --host collector --port 2055 --pack netflow",
        ),
        (
            "ipfix",
            "IPFIX / NetFlow v10 over UDP",
            "IPFIX / NetFlow v10 (UDP)",
            "run --target ipfix --host collector --port 4739 --pack ipfix",
        ),
        (
            "snmp",
            "SNMP v2c trap over UDP",
            "SNMP v2c trap (UDP)",
            "run --target snmp --host nms --port 162",
        ),
        (
            "dns",
            "Real DNS A/TXT queries",
            "真实 DNS A/TXT 查询",
            "run --scenario flightsim-dns --target dns --host 10.0.0.53 --pack dns",
        ),
        (
            "syslog",
            "Generic syslog (any SIEM)",
            "通用 syslog (任意 SIEM)",
            "run --target syslog --host 10.0.0.9 --port 514",
        ),
        (
            "http",
            "Generic HTTP JSON intake",
            "通用 HTTP JSON 接收",
            "run --target http --url http://intake/api",
        ),
        (
            "stdout",
            "Print to stdout",
            "打印到 stdout",
            "run --target stdout --dry-run",
        ),
        (
            "file",
            "Write to a file",
            "写入文件",
            "run --target file --url out.log",
        ),
    ];
    rows.iter()
        .map(|(k, en, zh, ex)| Item {
            key: k.to_string(),
            title: k.to_string(),
            desc_en: en.to_string(),
            desc_zh: zh.to_string(),
            example: ex.to_string(),
        })
        .collect()
}

fn pack_items() -> Vec<Item> {
    render::ALL
        .iter()
        .map(|&id| {
            let (en, zh) = match id {
                "qradar_dsm" => (
                    "QRadar DSM (native syslog formats)",
                    "QRadar DSM (syslog 原生格式)",
                ),
                "splunk_cim" => ("Splunk CIM (HEC JSON)", "Splunk CIM (HEC JSON)"),
                "cef" => (
                    "CEF (ArcSight Common Event Format)",
                    "CEF (ArcSight 通用事件格式)",
                ),
                "leef" => (
                    "LEEF (QRadar Log Event Extended Format)",
                    "LEEF (QRadar 日志事件扩展格式)",
                ),
                "gelf" => (
                    "GELF (Graylog Extended Log Format)",
                    "GELF (Graylog 扩展日志格式)",
                ),
                "ecs" => (
                    "ECS (Elastic Common Schema JSON)",
                    "ECS (Elastic 通用架构 JSON)",
                ),
                "weblog" => ("Apache access/error log lines", "Apache 访问/错误日志行"),
                "metrics" => (
                    "Prometheus metrics (remote-write)",
                    "Prometheus 指标 (remote-write)",
                ),
                "statsd" => ("StatsD metric lines", "StatsD 指标行"),
                "influx" => ("InfluxDB line protocol", "InfluxDB 行协议"),
                "netflow" => ("NetFlow v5 flow records", "NetFlow v5 流记录"),
                "ipfix" => (
                    "IPFIX (NetFlow v10) flow records",
                    "IPFIX (NetFlow v10) 流记录",
                ),
                "dns" => ("DNS queries (A/TXT)", "DNS 查询 (A/TXT)"),
                _ => (id, id),
            };
            Item {
                key: id.to_string(),
                title: id.to_string(),
                desc_en: en.to_string(),
                desc_zh: zh.to_string(),
                example: format!("run --pack {id} --dry-run"),
            }
        })
        .collect()
}

fn ot_items() -> Vec<Item> {
    let rows: &[(&str, &str, &str)] = &[
        (
            "modbus",
            "Modbus TCP slave — Siemens S7-200, drifting registers",
            "Modbus TCP 从站 — Siemens S7-200，漂移寄存器",
        ),
        (
            "dnp3",
            "DNP3 outstation — Guardian AST tank gauge, drifting points",
            "DNP3 outstation — Guardian AST 油罐计，漂移点位",
        ),
        (
            "opc-ua",
            "OPC-UA server — Kamstrup 382 meter, drifting nodes",
            "OPC-UA 服务器 — Kamstrup 382 电表，漂移变量节点",
        ),
        (
            "iec104",
            "IEC-104 server — Siemens RTU, drifting measured values",
            "IEC-104 服务器 — Siemens RTU，漂移测量值",
        ),
    ];
    rows.iter()
        .map(|(k, en, zh)| Item {
            key: k.to_string(),
            title: k.to_string(),
            desc_en: en.to_string(),
            desc_zh: zh.to_string(),
            example: format!("ot --protocol {k} --tui"),
        })
        .collect()
}

// ── live samples / generator info ────────────────────────────────────────────

/// Representative ops so every pack finds something it renders (non-Skip).
fn sample_ops() -> Vec<Op> {
    vec![
        Op::FirewallDeny {
            src: "45.142.212.100".into(),
            sport: Some(40001),
            dst: "10.10.1.10".into(),
            dport: 445,
            proto: "tcp".into(),
        },
        Op::NetTraffic {
            src: "10.10.1.20".into(),
            dst: "203.0.113.9".into(),
            dport: 443,
            user: "alice".into(),
            app: "ssl".into(),
            sent: 4096,
            recv: 20480,
        },
        Op::WinLogonFail {
            host: "DC01".into(),
            user: "administrator".into(),
            src_ip: "10.10.1.55".into(),
            ws: "WS-042".into(),
        },
        Op::HttpAccess {
            src: "203.0.113.10".into(),
            user: "-".into(),
            method: "GET".into(),
            uri: "/login".into(),
            proto: "HTTP/1.1".into(),
            status: 200,
            bytes: 1234,
            referer: "-".into(),
            agent: "Mozilla/5.0".into(),
        },
        Op::DnsQuery {
            qname: "example.com".into(),
            qtype: "A".into(),
            resolver: None,
        },
    ]
}

/// The pack that best shows a given scenario's output.
fn sample_pack_for(scenario: &str) -> &'static str {
    match scenario {
        "weblog" => "weblog",
        "flightsim-dns" => "dns",
        _ => "qradar_dsm",
    }
}

fn render_with_pack(pack_id: &str, n: usize) -> Vec<String> {
    let Some(pack) = render::get(pack_id) else {
        return vec![];
    };
    let mut ctx = RenderCtx::new(7);
    let mut out = Vec::new();
    for op in sample_ops() {
        if out.len() >= n {
            break;
        }
        let s = engine::preview(&pack.render(&op, &mut ctx));
        if !s.is_empty() {
            out.push(s);
        }
    }
    out
}

fn scenario_sample(key: &str, pack_id: &str, n: usize) -> Vec<String> {
    let sc = match crate::scenario::load(key) {
        Ok(s) => s,
        Err(e) => return vec![format!("(load error: {e})")],
    };
    let Some(pack) = render::get(pack_id) else {
        return vec![];
    };
    let mut em = emit::stubs::NullEmitter;
    let opts = RunOpts {
        speed: 1e9,
        dry_run: true,
        seed: 7,
        stage: sc.stages.first().map(|s| s.id),
        cancel: None,
    };
    let mut out = Vec::new();
    let _ = engine::run(&sc, &mut em, pack.as_ref(), &opts, |p| {
        if let engine::Progress::Event { preview, .. } = p {
            if out.len() < n && !preview.is_empty() {
                out.push(preview);
            }
        }
    });
    out
}

fn ot_sample(key: &str) -> Vec<String> {
    use crate::ot;
    fn fmt(snap: ot::OtSnapshot) -> Vec<String> {
        snap.rows
            .iter()
            .map(|(n, v)| format!("{n} = {v:.1}"))
            .collect()
    }
    match key {
        "modbus" => {
            let mut p = ot::modbus::Plant::new(7);
            p.step();
            fmt(p.snapshot())
        }
        "dnp3" => {
            let mut p = ot::dnp3::Plant::new(7);
            p.step();
            fmt(p.snapshot())
        }
        "opc-ua" => {
            let mut p = ot::opcua::Plant::new(7);
            p.step();
            fmt(p.snapshot())
        }
        "iec104" => {
            let mut p = ot::iec104::Plant::new(7);
            p.step();
            fmt(p.snapshot())
        }
        _ => vec![],
    }
}

/// Sample lines + an extra generator-info line for the detail view.
fn detail_sample(cat: Category, item: &Item, lang: Lang, n: usize) -> (Vec<String>, String) {
    match cat {
        Category::Scenarios => {
            let info = format!(
                "{}: {}",
                lang.pick("rendered via pack", "渲染格式包"),
                sample_pack_for(&item.key)
            );
            (
                scenario_sample(&item.key, sample_pack_for(&item.key), n),
                info,
            )
        }
        Category::Packs => (
            render_with_pack(&item.key, n),
            lang.pick("rendered from representative events", "由代表性事件渲染")
                .to_string(),
        ),
        Category::Targets => {
            let pack = emit::default_pack(kind_of(&item.key));
            let info = format!("{}: {}", lang.pick("default pack", "默认格式包"), pack);
            (render_with_pack(pack, n), info)
        }
        Category::Ot => (
            ot_sample(&item.key),
            lang.pick(
                "live register/point values (drift each tick)",
                "实时寄存器/点位值 (每 tick 漂移)",
            )
            .to_string(),
        ),
    }
}

/// Map a target key back to its TargetKind for default_pack lookup.
fn kind_of(key: &str) -> TargetKind {
    match key {
        "splunk" => TargetKind::Splunk,
        "elastic" => TargetKind::Elastic,
        "prometheus" => TargetKind::Prometheus,
        "zabbix" => TargetKind::Zabbix,
        "mqtt" => TargetKind::Mqtt,
        "kafka" => TargetKind::Kafka,
        "netflow" => TargetKind::Netflow,
        "ipfix" => TargetKind::Ipfix,
        "snmp" => TargetKind::Snmp,
        "dns" => TargetKind::Dns,
        "syslog" => TargetKind::Syslog,
        "http" => TargetKind::Http,
        "stdout" => TargetKind::Stdout,
        "file" => TargetKind::File,
        _ => TargetKind::Qradar,
    }
}

// ── launch form ──────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Debug)]
enum Field {
    Scenario,
    Target,
    Host,
    Port,
    Url,
    Token,
    Insecure,
    Pack,
    Speed,
}

/// Connection fields a target actually reads (see each emitter's `new`).
fn fields_for(target: &str) -> &'static [Field] {
    use Field::*;
    match target {
        "stdout" => &[],
        "file" => &[Url],
        "splunk" | "elastic" | "prometheus" | "http" => &[Url, Token, Insecure],
        "mqtt" | "kafka" => &[Host, Port, Url],
        "snmp" => &[Host, Port, Token],
        // qradar, syslog, zabbix, netflow, ipfix, dns
        _ => &[Host, Port],
    }
}

/// Free-text rows (the rest are cycled with ←/→).
fn is_text(f: Field) -> bool {
    matches!(
        f,
        Field::Host | Field::Port | Field::Url | Field::Token | Field::Speed
    )
}

/// Example / default shown greyed next to an empty text field, so users know
/// the expected shape (scheme or not, full path or base URL, what blank means).
fn field_example(f: Field, target: &str, l: Lang) -> Option<&'static str> {
    Some(match (f, target) {
        (Field::Host, _) => l.pick(
            "e.g. 192.168.1.10 or siem.lab — IP/hostname only, no http://",
            "例: 192.168.1.10 或 siem.lab — 只填 IP/主机名，不加 http://",
        ),
        (Field::Port, "qradar" | "syslog") => l.pick("blank = 514", "留空 = 514"),
        (Field::Port, "zabbix") => l.pick("blank = 10051", "留空 = 10051"),
        (Field::Port, "netflow") => l.pick("blank = 2055", "留空 = 2055"),
        (Field::Port, "ipfix") => l.pick("blank = 4739", "留空 = 4739"),
        (Field::Port, "dns") => l.pick("blank = 53", "留空 = 53"),
        (Field::Port, "mqtt") => l.pick("blank = 1883", "留空 = 1883"),
        (Field::Port, "kafka") => l.pick("blank = 9092", "留空 = 9092"),
        (Field::Port, "snmp") => l.pick("blank = 162", "留空 = 162"),
        (Field::Url, "splunk") => l.pick(
            "e.g. https://splunk:8088 — base only, /services/collector is added",
            "例: https://splunk:8088 — 只到端口，自动拼 /services/collector",
        ),
        (Field::Url, "elastic") => l.pick(
            "e.g. https://es:9200 — base only, /_bulk is added",
            "例: https://es:9200 — 只到端口，自动拼 /_bulk",
        ),
        (Field::Url, "prometheus") => l.pick(
            "e.g. http://prom:9090/api/v1/write — full remote-write URL",
            "例: http://prom:9090/api/v1/write — 完整的 remote-write 地址",
        ),
        (Field::Url, "http") => l.pick(
            "e.g. http://loki:3100/loki/api/v1/push — full URL, POSTed as-is",
            "例: http://loki:3100/loki/api/v1/push — 完整地址，原样 POST",
        ),
        (Field::Url, "file") => l.pick("e.g. ./chain.log (appends)", "例: ./chain.log (追加写入)"),
        (Field::Url, "mqtt") => l.pick("blank = rst/traffic", "留空 = rst/traffic"),
        (Field::Url, "kafka") => l.pick("blank = rst-traffic", "留空 = rst-traffic"),
        (Field::Token, "splunk") => l.pick("HEC token (required)", "HEC token (必填)"),
        (Field::Token, "elastic") => l.pick(
            "user:pass, \"ApiKey xxx\", or blank = no auth",
            "user:pass、\"ApiKey xxx\"，留空 = 不认证",
        ),
        (Field::Token, "snmp") => l.pick("blank = public", "留空 = public"),
        (Field::Token, _) => l.pick(
            "bearer token, blank = no auth",
            "Bearer token，留空 = 不认证",
        ),
        _ => return None,
    })
}

fn field_label(f: Field, target: &str, l: Lang) -> &'static str {
    match (f, target) {
        (Field::Scenario, _) => l.pick("scenario", "场景"),
        (Field::Target, _) => l.pick("target", "目标"),
        (Field::Host, _) => l.pick("host", "主机"),
        (Field::Port, _) => l.pick("port", "端口"),
        (Field::Url, "file") => l.pick("file path", "文件路径"),
        (Field::Url, "mqtt" | "kafka") => l.pick("topic", "主题"),
        (Field::Url, _) => "url",
        (Field::Token, "snmp") => "community",
        (Field::Token, _) => "token",
        (Field::Insecure, _) => l.pick("insecure TLS", "忽略证书"),
        (Field::Pack, _) => l.pick("pack", "格式包"),
        (Field::Speed, _) => l.pick("speed", "速度"),
    }
}

/// Next/previous entry of `list` after `cur`, wrapping around.
fn cycle(list: &[&str], cur: &str, d: isize) -> String {
    let i = list.iter().position(|x| *x == cur).unwrap_or(0) as isize;
    list[(i + d).rem_euclid(list.len() as isize) as usize].to_string()
}

/// `r` in a detail view: pick a target, fill only what it needs, then run.
struct Form {
    /// OT protocol key: the form is just a port prompt for `ot --tui`.
    ot: Option<String>,
    scenario: String,
    target: String,
    /// Empty = the target's default pack.
    pack: String,
    host: String,
    port: String,
    url: String,
    token: String,
    insecure: bool,
    speed: String,
    row: usize,
    preview: Vec<String>,
}

impl Form {
    fn new() -> Form {
        Form {
            ot: None,
            scenario: "apt-intrusion".into(),
            // stdout first so a first try sends nothing over the network.
            target: "stdout".into(),
            pack: String::new(),
            host: String::new(),
            port: String::new(),
            url: String::new(),
            token: String::new(),
            insecure: false,
            // ponytail: 10x so a stdout first try doesn't sit through 35 s pauses
            speed: "10".into(),
            row: 0,
            preview: Vec::new(),
        }
    }
    fn rows(&self) -> Vec<Field> {
        if self.ot.is_some() {
            return vec![Field::Port];
        }
        let mut r = vec![Field::Scenario, Field::Target];
        r.extend_from_slice(fields_for(&self.target));
        r.extend([Field::Pack, Field::Speed]);
        r
    }
    fn field(&self) -> Field {
        let rows = self.rows();
        rows[self.row.min(rows.len() - 1)]
    }
    fn text_mut(&mut self, f: Field) -> Option<&mut String> {
        match f {
            Field::Host => Some(&mut self.host),
            Field::Port => Some(&mut self.port),
            Field::Url => Some(&mut self.url),
            Field::Token => Some(&mut self.token),
            Field::Speed => Some(&mut self.speed),
            _ => None,
        }
    }
    fn value(&self, f: Field, l: Lang) -> String {
        let or_default = |s: &str| {
            if s.is_empty() {
                l.pick("(default)", "(默认)").to_string()
            } else {
                s.to_string()
            }
        };
        match f {
            Field::Scenario => format!("‹ {} ›", self.scenario),
            Field::Target => format!("‹ {} ›", self.target),
            Field::Pack => format!("‹ {} ›", or_default(&self.pack)),
            Field::Insecure => format!("‹ {} ›", if self.insecure { "on" } else { "off" }),
            Field::Host => self.host.clone(),
            Field::Port => self.port.clone(),
            Field::Url => self.url.clone(),
            Field::Token => self.token.clone(),
            Field::Speed => self.speed.clone(),
        }
    }
    /// ←/→ on a choice row.
    fn cycle(&mut self, f: Field, d: isize) {
        match f {
            Field::Scenario => {
                let names: Vec<&str> = crate::scenario::builtins().iter().map(|s| s.0).collect();
                self.scenario = cycle(&names, &self.scenario, d);
            }
            Field::Target => {
                let keys: Vec<String> = target_items().into_iter().map(|i| i.key).collect();
                let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
                self.target = cycle(&keys, &self.target, d);
            }
            Field::Pack => {
                let packs: Vec<&str> = std::iter::once("")
                    .chain(render::ALL.iter().copied())
                    .collect();
                self.pack = cycle(&packs, &self.pack, d);
            }
            Field::Insecure => self.insecure = !self.insecure,
            _ => {}
        }
    }
    /// Why Enter must not start a run. `None` means the form is launchable.
    fn launch_issue(&self, l: Lang) -> Option<String> {
        if self.ot.is_some() {
            if !self.port.is_empty() && self.port.parse::<u16>().is_err() {
                return Some(l.pick("port must be 0-65535", "端口必须是 0-65535").into());
            }
            return None;
        }
        if !self.speed.is_empty() {
            match self.speed.parse::<f64>() {
                Ok(s) if s.is_finite() && s > 0.0 => {}
                _ => {
                    return Some(
                        l.pick(
                            "speed must be a number greater than 0",
                            "速度必须是大于 0 的数字",
                        )
                        .into(),
                    )
                }
            }
        }
        if !self.port.is_empty() && self.port.parse::<u16>().is_err() {
            return Some(l.pick("port must be 0-65535", "端口必须是 0-65535").into());
        }
        let missing = |en: &str, zh: &str| Some(l.pick(en, zh).to_string());
        if let Some(msg) = match self.target.as_str() {
            "stdout" => None,
            "file" if self.url.trim().is_empty() => missing("enter a file path", "填写文件路径"),
            "splunk" if self.url.trim().is_empty() || self.token.trim().is_empty() => missing(
                "splunk needs a HEC url and token",
                "Splunk 需要 HEC 地址和 token",
            ),
            "elastic" | "prometheus" | "http" if self.url.trim().is_empty() => {
                missing("enter a url", "填写 URL")
            }
            "mqtt" | "kafka" | "snmp" | "qradar" | "syslog" | "zabbix" | "netflow" | "ipfix"
            | "dns"
                if self.host.trim().is_empty() =>
            {
                missing("enter a host", "填写主机")
            }
            _ => None,
        } {
            return Some(msg);
        }
        let pack = if self.pack.is_empty() {
            emit::default_pack(kind_of(&self.target)).to_string()
        } else {
            self.pack.clone()
        };
        emit::mismatch_reason(kind_of(&self.target), &pack)
    }
    /// CLI arguments (without the program name) equivalent to this form.
    fn args(&self) -> Vec<String> {
        let mut a: Vec<String> = Vec::new();
        let opt = |a: &mut Vec<String>, flag: &str, v: &str| {
            if !v.is_empty() {
                a.extend([flag.to_string(), v.to_string()]);
            }
        };
        if let Some(proto) = &self.ot {
            a.extend(["ot".into(), "--protocol".into(), proto.clone()]);
            opt(&mut a, "--port", &self.port);
            a.push("--tui".into());
            return a;
        }
        a.extend(
            [
                "run",
                "--scenario",
                &self.scenario,
                "--target",
                &self.target,
            ]
            .map(String::from),
        );
        for &f in fields_for(&self.target) {
            match f {
                Field::Host => opt(&mut a, "--host", &self.host),
                Field::Port => opt(&mut a, "--port", &self.port),
                Field::Url => opt(&mut a, "--url", &self.url),
                Field::Token => opt(&mut a, "--token", &self.token),
                Field::Insecure if self.insecure => a.push("--insecure".into()),
                _ => {}
            }
        }
        opt(&mut a, "--pack", &self.pack);
        if self.speed != "1" {
            opt(&mut a, "--speed", &self.speed);
        }
        // stdout output would scribble over the TUI, so that target runs plain.
        if self.target != "stdout" {
            a.push("--tui".into());
        }
        a
    }
    /// `d`: render what would be sent, without sending.
    fn refresh_preview(&mut self, n: usize) {
        self.preview = match &self.ot {
            Some(proto) => ot_sample(proto),
            None => {
                let pack = if self.pack.is_empty() {
                    emit::default_pack(kind_of(&self.target))
                } else {
                    &self.pack
                };
                scenario_sample(&self.scenario, pack, n)
            }
        };
    }
}

/// Pipe `text` into the platform clipboard tool; false if none worked.
fn copy_to_clipboard(text: &str) -> bool {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let tools: &[&[&str]] = if cfg!(windows) {
        // ponytail: clip.exe reads the OEM codepage; fine for ASCII command lines
        &[&["clip"]]
    } else if cfg!(target_os = "macos") {
        &[&["pbcopy"]]
    } else {
        &[&["wl-copy"], &["xclip", "-selection", "clipboard"]]
    };
    tools.iter().any(|t| {
        let Ok(mut child) = Command::new(t[0])
            .args(&t[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        let wrote = child
            .stdin
            .take()
            .is_some_and(|mut i| i.write_all(text.as_bytes()).is_ok());
        child.wait().is_ok_and(|s| s.success()) && wrote
    })
}

fn copy_status(text: &str, l: Lang) -> String {
    if copy_to_clipboard(text) {
        format!("{}: {text}", l.pick("copied", "已复制"))
    } else {
        l.pick(
            "copy failed (no clipboard tool found)",
            "复制失败 (未找到剪贴板工具)",
        )
        .to_string()
    }
}

/// Shell-style display of a command line.
fn command_line(args: &[String]) -> String {
    let mut s = String::from("rst-traffic");
    for a in args {
        // ponytail: wraps in quotes, doesn't escape embedded quotes
        if a.is_empty() || a.contains(char::is_whitespace) || a.contains('"') || a.contains('\\') {
            let escaped = a.replace('\\', "\\\\").replace('"', "\\\"");
            s.push_str(&format!(" \"{escaped}\""));
        } else {
            s.push(' ');
            s.push_str(a);
        }
    }
    s
}

/// Parse form arguments through the real CLI, so the menu runs exactly the
/// command it shows.
fn parse_launch(args: &[String]) -> Result<crate::cli::Command> {
    use clap::Parser;
    let argv = std::iter::once("rst-traffic".to_string()).chain(args.iter().cloned());
    let cli = crate::cli::Cli::try_parse_from(argv)
        .map_err(|e| anyhow::anyhow!("{}", e.to_string().lines().next().unwrap_or("")))?;
    cli.command.ok_or_else(|| anyhow::anyhow!("no command"))
}

/// Run a parsed command on the normal screen (caller has left the menu's).
fn exec(cmd: crate::cli::Command, l: Lang) -> Result<()> {
    use crate::cli::Command;
    match cmd {
        Command::Run(a) => {
            let plain = !a.tui;
            let r = crate::run(a);
            if plain {
                // ponytail: plain runs can only be aborted with Ctrl-C (exits the app)
                eprint!(
                    "\n{}",
                    l.pick("press Enter to return to the menu", "按回车返回菜单")
                );
                let _ = std::io::stdin().read_line(&mut String::new());
            }
            r
        }
        Command::Ot(a) => crate::ot_run(a),
        _ => Ok(()),
    }
}

// ── app state & event loop ───────────────────────────────────────────────────

enum Level {
    Cats,
    Items,
    Detail,
}

struct App {
    lang: Lang,
    level: Level,
    cat_idx: usize,
    item_idx: usize,
    /// Full list of the open category; `items` is it filtered by `query`.
    all: Vec<Item>,
    items: Vec<Item>,
    query: String,
    /// `/` pressed: keys go into `query`.
    typing: bool,
    sample: Vec<String>,
    info: String,
    scroll: u16,
    /// Detail-view horizontal offset (sample lines never wrap).
    hscroll: u16,
    n: usize,
    form: Option<Form>,
    /// Set by the form's Enter; the event loop leaves the menu and runs it.
    launch: Option<Vec<String>>,
    /// One-shot message shown in the footer until the next key.
    status: String,
}

impl App {
    fn open_form(&mut self) {
        let Some(item) = self.items.get(self.item_idx) else {
            return;
        };
        let mut f = Form::new();
        match self.cat() {
            Category::Scenarios => f.scenario = item.key.clone(),
            Category::Targets => f.target = item.key.clone(),
            Category::Ot => {
                use clap::ValueEnum;
                if let Ok(p) = crate::ot::OtProtocol::from_str(&item.key, false) {
                    f.port = p.default_port().to_string();
                }
                f.ot = Some(item.key.clone());
            }
            Category::Packs => return,
        }
        self.form = Some(f);
    }
    fn form_key(&mut self, code: crossterm::event::KeyCode) {
        use crossterm::event::KeyCode;
        let Some(f) = self.form.as_mut() else { return };
        let field = f.field();
        let text = is_text(field);
        match code {
            KeyCode::Esc => self.form = None,
            KeyCode::Enter => {
                let issue = f.launch_issue(self.lang);
                let args = f.args();
                if let Some(msg) = issue {
                    self.status = msg;
                } else {
                    self.launch = Some(args);
                }
            }
            KeyCode::Up => f.row = step(f.row, f.rows().len(), -1),
            KeyCode::Down | KeyCode::Tab => f.row = step(f.row, f.rows().len(), 1),
            KeyCode::Left => f.cycle(field, -1),
            KeyCode::Right => f.cycle(field, 1),
            KeyCode::Backspace => {
                if let Some(s) = f.text_mut(field) {
                    s.pop();
                }
            }
            // ponytail: on a text row letters are typed, so d/c only act on choice rows
            KeyCode::Char(c) if text => f.text_mut(field).unwrap().push(c),
            KeyCode::Char(' ') => f.cycle(field, 1),
            KeyCode::Char('d') => f.refresh_preview(self.n),
            KeyCode::Char('c') => self.status = copy_status(&command_line(&f.args()), self.lang),
            _ => {}
        }
    }
    fn cat(&self) -> Category {
        CATEGORIES[self.cat_idx]
    }
    fn enter(&mut self) {
        match self.level {
            Level::Cats if self.cat_idx == CATEGORIES.len() => self.lang = self.lang.toggle(),
            Level::Cats => {
                self.all = items_for(self.cat());
                self.set_query(String::new());
                self.level = Level::Items;
            }
            Level::Items => {
                if let Some(item) = self.items.get(self.item_idx) {
                    let (s, i) = detail_sample(self.cat(), item, self.lang, self.n);
                    self.sample = s;
                    self.info = i;
                    self.scroll = 0;
                    self.hscroll = 0;
                    self.level = Level::Detail;
                }
            }
            Level::Detail => {}
        }
    }
    /// Returns false when the app should quit.
    fn back(&mut self) -> bool {
        match self.level {
            Level::Detail => {
                self.level = Level::Items;
                true
            }
            // first Esc clears an active search
            Level::Items if !self.query.is_empty() => {
                self.set_query(String::new());
                true
            }
            Level::Items => {
                self.level = Level::Cats;
                true
            }
            Level::Cats => false,
        }
    }
    fn set_query(&mut self, q: String) {
        self.items = filter_items(&self.all, &q);
        self.query = q;
        self.item_idx = 0;
    }
    /// Typing after `/` on the item list.
    fn search_key(&mut self, code: crossterm::event::KeyCode) {
        use crossterm::event::KeyCode;
        match code {
            KeyCode::Char(c) => self.set_query(format!("{}{c}", self.query)),
            KeyCode::Backspace => {
                let mut q = self.query.clone();
                q.pop();
                self.set_query(q);
            }
            KeyCode::Esc => {
                self.typing = false;
                self.set_query(String::new());
            }
            KeyCode::Enter => {
                self.typing = false;
                self.enter();
            }
            KeyCode::Up => self.move_by(-1),
            KeyCode::Down => self.move_by(1),
            _ => {}
        }
    }
    /// Mouse click on list row `i`: select it, or open it if already selected.
    fn click(&mut self, i: usize) {
        let (sel, len) = match self.level {
            Level::Cats => (&mut self.cat_idx, CATEGORIES.len() + 1),
            Level::Items => (&mut self.item_idx, self.items.len()),
            Level::Detail => return,
        };
        if i >= len {
            return;
        }
        if *sel == i {
            self.enter();
        } else {
            *sel = i;
        }
    }
    /// Move selection (or detail scroll) by `d` rows.
    fn move_by(&mut self, d: isize) {
        match self.level {
            // ponytail: one extra row after the categories is the Language entry
            Level::Cats => self.cat_idx = step(self.cat_idx, CATEGORIES.len() + 1, d),
            Level::Items => self.item_idx = step(self.item_idx, self.items.len(), d),
            Level::Detail => {
                self.scroll = self
                    .scroll
                    .saturating_add_signed(d.clamp(-9999, 9999) as i16)
            }
        }
    }
    fn resize_sample(&mut self, delta: isize) {
        self.n = clamp_n(self.n, delta);
        self.refresh_detail();
    }
    /// Rebuild language-dependent detail content in place on a toggle.
    fn refresh_detail(&mut self) {
        if let Level::Detail = self.level {
            if let Some(item) = self.items.get(self.item_idx) {
                let (s, i) = detail_sample(self.cat(), item, self.lang, self.n);
                self.sample = s;
                self.info = i;
            }
        }
    }
}

const DEFAULT_N: usize = 6;
const MAX_N: usize = 50;

/// Sample line count after `delta`, kept within 1..=MAX_N.
fn clamp_n(n: usize, delta: isize) -> usize {
    n.saturating_add_signed(delta).clamp(1, MAX_N)
}

/// Move `idx` by `d` within a list of `len`, clamped.
fn step(idx: usize, len: usize, d: isize) -> usize {
    idx.saturating_add_signed(d).min(len.saturating_sub(1))
}

/// First visible row so that `sel` stays inside a `height`-row window.
fn window_start(sel: usize, len: usize, height: usize) -> usize {
    if height == 0 || len <= height {
        return 0;
    }
    (sel + 1).saturating_sub(height).min(len - height)
}

/// Items whose title or description contains `q` (case-insensitive).
fn filter_items(all: &[Item], q: &str) -> Vec<Item> {
    let q = q.to_lowercase();
    all.iter()
        .filter(|it| {
            [&it.title, &it.desc_en, &it.desc_zh]
                .iter()
                .any(|s| s.to_lowercase().contains(&q))
        })
        .cloned()
        .collect()
}

/// List index under screen row `y` for a bordered list whose block starts at
/// `top`, shows `rows` rows and is scrolled to `start`.
fn click_index(y: u16, top: u16, rows: usize, start: usize) -> Option<usize> {
    let r = (y.checked_sub(top + 1)?) as usize;
    (r < rows).then_some(start + r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_have_no_control_chars() {
        // Tabs (Snare's tab-separated Windows events) left stale glyphs in the TUI.
        for (id, _) in crate::scenario::builtins() {
            for l in scenario_sample(id, sample_pack_for(id), 20) {
                assert!(!l.chars().any(char::is_control), "{id}: {l:?}");
            }
        }
    }

    #[test]
    fn form_shows_only_fields_the_target_reads() {
        assert!(fields_for("stdout").is_empty());
        assert_eq!(
            fields_for("splunk"),
            &[Field::Url, Field::Token, Field::Insecure]
        );
        assert_eq!(fields_for("qradar"), &[Field::Host, Field::Port]);
        // every target in the menu gets a field set
        for it in target_items() {
            let _ = fields_for(&it.key);
        }
    }

    #[test]
    fn every_connection_field_has_an_example() {
        for it in target_items() {
            for &f in fields_for(&it.key) {
                if f != Field::Insecure {
                    assert!(
                        field_example(f, &it.key, Lang::Zh).is_some(),
                        "{} {f:?}",
                        it.key
                    );
                }
            }
        }
    }

    #[test]
    fn form_args_parse_through_the_real_cli() {
        let mut f = Form::new();
        assert_eq!(
            command_line(&f.args()),
            "rst-traffic run --scenario apt-intrusion --target stdout --speed 10"
        );
        f.target = "splunk".into();
        f.host = "ignored".into(); // splunk doesn't read --host
        f.url = "https://s:8088".into();
        f.token = "a b".into();
        f.insecure = true;
        f.speed = "1".into();
        assert_eq!(
            command_line(&f.args()),
            "rst-traffic run --scenario apt-intrusion --target splunk --url https://s:8088 --token \"a b\" --insecure --tui"
        );
        f.token = "a\"b".into();
        assert!(
            command_line(&f.args()).contains("--token \"a\\\"b\""),
            "{}",
            command_line(&f.args())
        );
        f.token = "a b".into();
        assert_eq!(
            command_line(&f.args()),
            "rst-traffic run --scenario apt-intrusion --target splunk --url https://s:8088 --token \"a b\" --insecure --tui"
        );
        assert!(parse_launch(&f.args()).is_ok());
        f.speed = "fast".into();
        assert!(parse_launch(&f.args()).is_err());
        assert!(f.launch_issue(Lang::En).unwrap().contains("speed"));
        f.speed = "10".into();
        f.target = "qradar".into();
        f.host.clear();
        assert!(f.launch_issue(Lang::Zh).unwrap().contains("主机"));
        f.host = "10.0.0.1".into();
        f.pack = "netflow".into();
        assert!(f.launch_issue(Lang::En).unwrap().contains("cannot deliver"));
        f.pack.clear();
        assert!(
            f.launch_issue(Lang::En).is_none(),
            "default pack for qradar is usable"
        );

        let mut file = Form::new();
        file.target = "file".into();
        assert!(file.launch_issue(Lang::En).unwrap().contains("file path"));
        file.url = "out.log".into();
        file.pack = "ipfix".into();
        assert!(file.launch_issue(Lang::En).is_some());

        let mut o = Form::new();
        o.ot = Some("opc-ua".into());
        o.port = "4840".into();
        assert!(matches!(
            parse_launch(&o.args()),
            Ok(crate::cli::Command::Ot(_))
        ));
    }

    #[test]
    fn search_filters_by_substring() {
        let all = target_items();
        let hits = filter_items(&all, "KAFKA");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].key, "kafka");
        assert_eq!(filter_items(&all, "").len(), all.len());
        assert_eq!(filter_items(&all, "文件")[0].key, "file");
    }

    #[test]
    fn click_maps_rows_inside_the_border() {
        // block at y=3: border on row 3, items on rows 4..4+5
        assert_eq!(click_index(3, 3, 5, 0), None);
        assert_eq!(click_index(4, 3, 5, 0), Some(0));
        assert_eq!(click_index(8, 3, 5, 10), Some(14));
        assert_eq!(click_index(9, 3, 5, 0), None);
        assert_eq!(click_index(0, 3, 5, 0), None);
    }

    #[test]
    fn cycle_wraps() {
        assert_eq!(cycle(&["a", "b", "c"], "c", 1), "a");
        assert_eq!(cycle(&["a", "b", "c"], "a", -1), "c");
    }

    #[test]
    fn sample_count_is_bounded() {
        assert_eq!(clamp_n(1, -1), 1);
        assert_eq!(clamp_n(MAX_N, 1), MAX_N);
        assert_eq!(clamp_n(6, 1), 7);
    }

    #[test]
    fn step_clamps_both_ends() {
        assert_eq!(step(0, 5, -1), 0);
        assert_eq!(step(3, 5, 99), 4);
        assert_eq!(step(2, 5, isize::MIN / 2), 0);
        assert_eq!(step(2, 5, isize::MAX / 2), 4);
        assert_eq!(step(0, 0, 1), 0);
    }

    #[test]
    fn window_keeps_selection_visible() {
        assert_eq!(window_start(0, 3, 10), 0);
        assert_eq!(window_start(9, 30, 10), 0);
        assert_eq!(window_start(10, 30, 10), 1);
        assert_eq!(window_start(29, 30, 10), 20);
        assert_eq!(window_start(5, 30, 0), 0);
    }
}

/// `engine::preview` caps lines at 160 chars; + 2 indent + 2 borders + slack.
const WANT_COLS: u16 = 166;
/// Max horizontal scroll in the detail view.
const SAMPLE_COLS: u16 = 160;

pub fn run() -> Result<()> {
    use crossterm::event::{self, Event, KeyCode, KeyEventKind, MouseButton, MouseEventKind};
    use ratatui::prelude::*;
    use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
    use std::io::stdout;
    use std::time::Duration;

    let mut app = App {
        lang: Lang::En,
        level: Level::Cats,
        cat_idx: 0,
        item_idx: 0,
        all: Vec::new(),
        items: Vec::new(),
        query: String::new(),
        typing: false,
        sample: Vec::new(),
        info: String::new(),
        scroll: 0,
        hscroll: 0,
        n: DEFAULT_N,
        form: None,
        launch: None,
        status: String::new(),
    };

    // Widen the window so sample lines fit on one row; restored on exit.
    // ponytail: honoured by classic conhost only — Windows Terminal ignores
    // resize requests (set "initialCols" in its settings instead); ←/→ covers the rest.
    let orig = crossterm::terminal::size().ok();
    let resized = match orig {
        Some((c, r)) if c < WANT_COLS => {
            crossterm::execute!(stdout(), crossterm::terminal::SetSize(WANT_COLS, r.max(40)))
                .is_ok()
        }
        _ => false,
    };

    let mut out = stdout();
    term_enter(&mut out)?;
    let mut term = Terminal::new(CrosstermBackend::new(out))?;

    let res = (|| -> Result<()> {
        loop {
            let l = app.lang;
            let mut page = 10usize; // visible list rows, set while drawing Items
            let mut list_at = (0u16, 0usize, 0usize); // clickable list: (top, rows, start)
            term.draw(|f| {
                let area = f.area();
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([
                        Constraint::Length(3),
                        Constraint::Min(3),
                        Constraint::Length(3),
                    ])
                    .split(area);

                // header
                let lang_tag = l.pick("EN", "中文");
                let header = Paragraph::new(format!(
                    " RST Traffic Studio — {}      [{}]",
                    l.pick("interactive browser", "交互浏览"),
                    lang_tag
                ))
                .block(Block::default().borders(Borders::ALL))
                .style(
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                );
                f.render_widget(header, chunks[0]);

                // body depends on level
                match app.level {
                    Level::Cats => {
                        let mut lines: Vec<String> = CATEGORIES
                            .iter()
                            .map(|c| format!("{} — {}", c.name(l), c.blurb(l)))
                            .collect();
                        lines.push(format!(
                            "{} — {}",
                            l.pick("Language / 语言", "语言 / Language"),
                            l.pick("Enter to switch to 中文", "回车切换到 English")
                        ));
                        let items: Vec<ListItem> = lines
                            .into_iter()
                            .enumerate()
                            .map(|(i, t)| {
                                let sel = i == app.cat_idx;
                                ListItem::new(format!("{} {t}", mark(sel))).style(row_style(sel))
                            })
                            .collect();
                        let list = List::new(items).block(
                            Block::default()
                                .borders(Borders::ALL)
                                .title(format!(" {} ", l.pick("categories", "分类"))),
                        );
                        list_at = (chunks[1].y, chunks[1].height.saturating_sub(2) as usize, 0);
                        f.render_widget(list, chunks[1]);
                    }
                    Level::Items => {
                        let mut title = format!(
                            "{} {}/{}",
                            app.cat().name(l),
                            app.item_idx + 1,
                            app.items.len()
                        );
                        if app.typing || !app.query.is_empty() {
                            title.push_str(&format!("  /{}", app.query));
                            if app.typing {
                                title.push('_');
                            }
                        }
                        page = (chunks[1].height as usize).saturating_sub(2);
                        let start = window_start(app.item_idx, app.items.len(), page);
                        list_at = (chunks[1].y, page, start);
                        let items: Vec<ListItem> = app
                            .items
                            .iter()
                            .enumerate()
                            .skip(start)
                            .take(page)
                            .map(|(i, it)| {
                                let sel = i == app.item_idx;
                                let line = format!("{} {}", mark(sel), it.title);
                                ListItem::new(line).style(row_style(sel))
                            })
                            .collect();
                        let list = List::new(items).block(
                            Block::default()
                                .borders(Borders::ALL)
                                .title(format!(" {title} ")),
                        );
                        f.render_widget(list, chunks[1]);
                    }
                    Level::Detail if app.form.is_some() => {
                        let fm = app.form.as_ref().unwrap();
                        let what = fm.ot.as_deref().unwrap_or(&fm.scenario);
                        let mut lines: Vec<Line> = vec![Line::from("")];
                        for (i, fld) in fm.rows().into_iter().enumerate() {
                            let sel = i == fm.row;
                            let cursor = if sel && is_text(fld) { "_" } else { "" };
                            let value = fm.value(fld, l);
                            let mut spans = vec![Span::styled(
                                format!(
                                    "{} {:<14} {value}{cursor}",
                                    mark(sel),
                                    field_label(fld, &fm.target, l)
                                ),
                                row_style(sel),
                            )];
                            if value.is_empty() {
                                if let Some(ex) = field_example(fld, &fm.target, l) {
                                    spans.push(Span::styled(
                                        format!("  {ex}"),
                                        Style::default().fg(Color::DarkGray),
                                    ));
                                }
                            }
                            lines.push(Line::from(spans));
                        }
                        lines.push(Line::from(""));
                        lines.push(Line::from(format!("{}:", l.pick("command", "命令"))));
                        lines.push(Line::from(format!("  {}", command_line(&fm.args()))));
                        if !fm.preview.is_empty() {
                            lines.push(Line::from(""));
                            lines.push(Line::from(format!(
                                "{}:",
                                l.pick("preview (nothing sent)", "预览 (未发送)")
                            )));
                            lines.extend(fm.preview.iter().map(|s| Line::from(format!("  {s}"))));
                        }
                        let p = Paragraph::new(lines)
                            .block(
                                Block::default()
                                    .borders(Borders::ALL)
                                    .title(format!(" {} — {what} ", l.pick("run", "运行"))),
                            )
                            .wrap(Wrap { trim: false });
                        f.render_widget(p, chunks[1]);
                    }
                    Level::Detail => {
                        let it = &app.items[app.item_idx];
                        let mut body = String::new();
                        // Title is the id; the category is the screen we just left.
                        body.push_str(&format!("{}\n\n{}\n\n", it.title, it.desc(l)));
                        body.push_str(&format!(
                            "{}:\n  rst-traffic {}\n\n",
                            l.pick("command (c to copy)", "命令 (c 复制)"),
                            it.example
                        ));
                        body.push_str(&format!(
                            "{} ({}; {} {}):\n",
                            l.pick("sample output", "流量示例"),
                            app.info,
                            app.n,
                            l.pick("lines", "行")
                        ));
                        if app.sample.is_empty() {
                            body.push_str(&format!(
                                "  ({})\n",
                                l.pick("no preview for this item", "该项无预览")
                            ));
                        } else {
                            for line in &app.sample {
                                body.push_str(&format!("  {line}\n"));
                            }
                        }
                        let p = Paragraph::new(body)
                            .block(
                                Block::default()
                                    .borders(Borders::ALL)
                                    .title(format!(" {} ", l.pick("details", "详情"))),
                            )
                            // no wrap: one event per line; ←/→ scrolls sideways
                            .scroll((app.scroll, app.hscroll));
                        f.render_widget(p, chunks[1]);
                    }
                }

                // footer
                let (text, color) = if app.status.is_empty() {
                    (hint(&app), Color::Gray)
                } else {
                    (app.status.as_str(), Color::Yellow)
                };
                let footer = Paragraph::new(format!(" {text}"))
                    .block(Block::default().borders(Borders::ALL))
                    .style(Style::default().fg(color));
                f.render_widget(footer, chunks[2]);
            })?;

            if let Some(args) = app.launch.take() {
                app.status = match parse_launch(&args) {
                    Err(e) => format!("{e:#}"),
                    Ok(cmd) => {
                        term_leave(term.backend_mut())?;
                        let r = exec(cmd, l);
                        term_enter(term.backend_mut())?;
                        term.clear()?;
                        match r {
                            Ok(()) => l.pick("run finished", "运行结束").to_string(),
                            Err(e) => format!("error: {e:#}"),
                        }
                    }
                };
                continue;
            }

            if event::poll(Duration::from_millis(150))? {
                let k = match event::read()? {
                    Event::Key(k) => k,
                    Event::Mouse(m) if app.form.is_none() => {
                        match m.kind {
                            MouseEventKind::ScrollUp => app.move_by(-1),
                            MouseEventKind::ScrollDown => app.move_by(1),
                            MouseEventKind::Down(MouseButton::Left) => {
                                let (top, rows, start) = list_at;
                                if let Some(i) = click_index(m.row, top, rows, start) {
                                    app.click(i);
                                }
                            }
                            _ => {}
                        }
                        continue;
                    }
                    _ => continue,
                };
                // Windows reports Press and Release; act on Press only, or toggles fire twice.
                if k.kind != KeyEventKind::Press {
                    continue;
                }
                app.status.clear();
                if app.form.is_some() {
                    app.form_key(k.code);
                    continue;
                }
                if app.typing && matches!(app.level, Level::Items) {
                    app.search_key(k.code);
                    continue;
                }
                match k.code {
                    KeyCode::Char('/') if matches!(app.level, Level::Items) => app.typing = true,
                    KeyCode::Char(c @ '1'..='9') if matches!(app.level, Level::Cats) => {
                        let i = c as usize - '1' as usize;
                        if i < CATEGORIES.len() {
                            app.cat_idx = i;
                            app.enter();
                        }
                    }
                    KeyCode::Char('r') if matches!(app.level, Level::Detail) => app.open_form(),
                    KeyCode::Char('c') if matches!(app.level, Level::Detail) => {
                        let cmd = format!("rst-traffic {}", app.items[app.item_idx].example);
                        app.status = copy_status(&cmd, l);
                    }
                    KeyCode::Char('q') => break,
                    KeyCode::Char('l') => {
                        app.lang = app.lang.toggle();
                        app.refresh_detail();
                    }
                    KeyCode::Up | KeyCode::Char('k') => app.move_by(-1),
                    KeyCode::Down | KeyCode::Char('j') => app.move_by(1),
                    KeyCode::PageUp => app.move_by(-(page.max(1) as isize)),
                    KeyCode::PageDown => app.move_by(page.max(1) as isize),
                    KeyCode::Home => app.move_by(isize::MIN / 2),
                    KeyCode::End => app.move_by(isize::MAX / 2),
                    KeyCode::Left if matches!(app.level, Level::Detail) => {
                        app.hscroll = app.hscroll.saturating_sub(8)
                    }
                    KeyCode::Right if matches!(app.level, Level::Detail) => {
                        app.hscroll = app.hscroll.saturating_add(8).min(SAMPLE_COLS)
                    }
                    KeyCode::Char('+') | KeyCode::Char('=') => app.resize_sample(1),
                    KeyCode::Char('-') => app.resize_sample(-1),
                    KeyCode::Enter => app.enter(),
                    KeyCode::Esc | KeyCode::Backspace => {
                        if !app.back() {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    })();

    term_leave(term.backend_mut())?;
    if let (true, Some((c, r))) = (resized, orig) {
        let _ = crossterm::execute!(std::io::stdout(), crossterm::terminal::SetSize(c, r));
    }
    res
}

/// Raw mode + alternate screen + mouse capture for the menu (also re-entered after a launch).
fn term_enter(w: &mut impl std::io::Write) -> Result<()> {
    crossterm::terminal::enable_raw_mode()?;
    crossterm::execute!(
        w,
        crossterm::terminal::EnterAlternateScreen,
        crossterm::event::EnableMouseCapture
    )?;
    Ok(())
}

/// Undo [`term_enter`]; attempts every step even if one fails.
fn term_leave(w: &mut impl std::io::Write) -> Result<()> {
    use crossterm::{cursor::Show, event::DisableMouseCapture, terminal::LeaveAlternateScreen};
    let raw = crossterm::terminal::disable_raw_mode();
    crossterm::execute!(w, DisableMouseCapture, LeaveAlternateScreen, Show)?;
    Ok(raw?)
}

fn hint(app: &App) -> &'static str {
    let l = app.lang;
    match (&app.level, &app.form) {
        (_, Some(_)) => l.pick(
            "↑/↓ field  ←/→ change  type to edit  d preview  c copy  Enter start  Esc cancel",
            "↑/↓ 字段  ←/→ 切换  直接输入编辑  d 预览  c 复制  Enter 启动  Esc 取消",
        ),
        (Level::Detail, None) => l.pick(
            "↑/↓ scroll  ←/→ pan  +/- sample lines  r run  c copy  Esc back  l 中文  q quit",
            "↑/↓ 滚动  ←/→ 横移  +/- 示例行数  r 运行  c 复制  Esc 返回  l English  q 退出",
        ),
        (Level::Cats, None) => l.pick(
            "↑/↓ move  1-4 jump  Enter/click open  wheel scroll  l 中文  q quit",
            "↑/↓ 选择  1-4 直达  Enter/点击 进入  滚轮 滚动  l English  q 退出",
        ),
        (Level::Items, None) if app.typing => l.pick(
            "type to filter  ↑/↓ move  Enter open  Esc clear",
            "输入以过滤  ↑/↓ 选择  Enter 进入  Esc 清除",
        ),
        (Level::Items, None) => l.pick(
            "↑/↓ move  PgUp/PgDn/Home/End jump  / search  Enter/click open  Esc back  l 中文  q quit",
            "↑/↓ 选择  PgUp/PgDn/Home/End 跳转  / 搜索  Enter/点击 进入  Esc 返回  l English  q 退出",
        ),
    }
}

fn mark(selected: bool) -> &'static str {
    if selected {
        "▶"
    } else {
        " "
    }
}

fn row_style(selected: bool) -> ratatui::style::Style {
    use ratatui::style::{Color, Modifier, Style};
    if selected {
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Gray)
    }
}
