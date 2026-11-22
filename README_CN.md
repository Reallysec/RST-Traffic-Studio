# RST Traffic Studio (`rst-traffic`)

多平台安全数据 / 攻击链**流量生成器**，单个 Rust 命令行工具。既能打稳态噪声，
也能回放 MITRE 标注的多阶段攻击链，投递到 SIEM / 监控平台——用来产生真实感测试
数据、驱动检测规则、给研判/调查流程练手。

> ⚠️ **仅限实验/开发环境。** 本工具只向你**有授权测试**的平台发送合成流量，绝不碰
> 真实主机、凭据或生产系统。攻击链是虚构的：主机名、IP、用户都是实验室占位。不要
> 指向你不拥有、或未获明确授权的系统。
>
> `ot` 端点（Modbus / DNP3 / OPC-UA / IEC-104）会**监听**网络端口，并按设计接受无认证的
> 工控协议客户端。只在隔离的实验网络里运行，绝不要放在能被生产 OT/ICS 或互联网访问到的
> 主机上。使用本软件的风险与责任由使用者自负（GPL-3.0，无担保）。

[English →](./README.md)

## 架构

三层解耦（照搬 `rst-attack-sim` 模型）：

- **scenarios（剧情）** — 平台无关、数据驱动（YAML/JSON，可编辑可导入）。一个
  scenario 是有序的 MITRE 标注 **stage** 列表，每个 stage 是 **step** 列表。step
  要么是一个原子逻辑事件，要么是引擎展开的**宏**（`port_sweep` / `password_spray`
  / `ssh_brute` / `noise`）。
- **format-packs（格式包）** — 把逻辑事件渲染成目标平台字节：
  - `qradar_dsm` — QRadar 原生 DSM（Cisco ASA、PAN-OS、Windows Snare、Linux），
    从 `rst-attack-sim/attack_sim.py` **逐字移植**，QRadar 7.6 CE 实测可解析。
  - `splunk_cim` — Splunk CIM sourcetype（`cisco:asa`、`pan:traffic`、
    `WinEventLog:Security`、`linux_secure`），封装为 HEC 文档。
  - `metrics` — Prometheus/Zabbix 指标 modality：攻击步骤产出**合成指标异常**
    （扫描→连接数暴涨，外泄→出向流量尖峰）。
- **emitters（发射器）** — 投递通道。因为是原生 CLI（非 webview），UDP / 裸 TCP
  直接用 `std::net`，无需桥接。
  - **Splunk HEC**（HTTP）✅
  - **QRadar syslog** UDP/TCP ✅
  - **Elastic bulk API**（ECS）✅
  - **Prometheus remote-write**（protobuf + snappy）✅
  - **Zabbix trapper**（TCP，ZBXD）✅

**modality 差异**：SIEM 吃事件；Prometheus/Zabbix 吃指标。目标 modality 无法表达的
事件会被跳过。

## 内置 scenario

- `apt-intrusion` — 9 阶段入侵：外网扫描 → 钓鱼 → C2 → LSASS → 喷洒 → 横向 →
  持久化 → 外泄 → 清痕，外加一个独立的第二攻击者。每阶段带 MITRE 标注。
- `noise` — 稳态良性背景流量。

导入自定义：`--scenario ./my-scenario.yaml`（同一 schema）。

## 用法

```sh
cargo build --release            # target/release/rst-traffic

rst-traffic list                 # 列出 scenario / target / format-pack

# 预览（只渲染不发送）：
rst-traffic run --dry-run
rst-traffic run --dry-run --stage 1 --target splunk

# 投到实验室 QRadar（syslog UDP 514）：
rst-traffic run --target qradar --host 172.19.170.10 --tui
rst-traffic run --target qradar --host 172.19.170.10 --proto tcp --port 514

# 投到 Splunk HEC：
rst-traffic run --target splunk --url https://splunk:8088 --token <HEC> --insecure

# 连通性测试：
rst-traffic test --target qradar --url https://172.19.170.10 --token <SEC> --insecure
rst-traffic test --target splunk --host splunk --token <REST-bearer> --insecure
```

参数：`--speed <n>` 把所有真实停顿除以该系数（默认实时），`--stage <id>` 只跑单个
阶段，`--seed <n>` 确定性输出，`--tui` 实时阶段进度 + MITRE 面板。

### 实验室 QRadar

在 QRadar 7.6 CE 上端到端验证。Windows 日志源需在事件到达**之前**建好（Snare 自动
发现需要 25+ 行）。日志源预建说明与 CE 默认会触发的规则见
`rst-attack-sim/attack_sim.py` 文件头。

## 适配任意平台

加平台 = 加一个 **format-pack**（编码）和/或一个 **emitter**（传输），各约一个文件。

- **format-packs**（`--pack`）：`qradar_dsm`、`splunk_cim`、`cef`（通用 SIEM）、`leef`（IBM/QRadar）、`gelf`（Graylog）、`ecs`（Elastic/JSON）、`metrics`（Prometheus/Zabbix）、`statsd`、`influx`（line protocol）。
- **专用 emitter**：Splunk HEC、QRadar syslog、Elastic bulk、Prometheus remote-write、Zabbix trapper。
- **通用 emitter**（几乎不写新代码就能适配）：
  - `--target syslog` — 纯 RFC3164 syslog 打到*任意* SIEM/收集器。配 `--pack cef`/`leef`，基本任意 SIEM 都吃（ArcSight、Sentinel、Graylog、rsyslog……）。
  - `--target http` — newline-JSON POST 到任意 HTTP 日志入口（Loki push、自定义 webhook）。
  - `--target stdout` / `--target file` — 输出裸文本，管道接任意 shipper（Fluent Bit、Vector、Filebeat、`logger`）。

例——同一条攻击链投到三种平台：
```sh
rst-traffic run --target syslog --host graylog --pack cef      # 经 CEF 打任意 SIEM
rst-traffic run --target http   --url http://loki:3100/loki/api/v1/push
rst-traffic run --target file   --url ./chain.log --pack leef  # 存下来以后回放
```

### 尚未实现（已规划，欢迎补）
- **MQTT** 发布（`rumqttc`）、**Kafka**（`rdkafka`/`rskafka`）、**SNMP trap**（手写 v2c BER 或 `csnmp`）、**NetFlow v5/v9/IPFIX**（手写二进制）——各一个 emitter。
- GELF、StatsD、InfluxDB line 已完成（见上方 format-packs；配 `--target syslog`/`http`/`file`）。
- **OT / ICS**（Modbus、DNP3、OPC-UA、IEC-104）与老旧传感器协议——属于不同 *modality*：工业协议会话，不是日志行。工量较大（要加协议层 + `ot` modality），不在当前事件/指标模型内。

## 测试

`cargo test` — 单测覆盖 DSM 字节保真、scenario 加载 + `%%PSENC%%` 展开、CEF 输出、Zabbix ZBXD 帧、Prometheus protobuf/snappy 编码。传输层（syslog UDP、Zabbix trapper、Prometheus remote-write）另外用 loopback 监听器验过。
## 许可

**GPL-3.0-or-later**，见 [LICENSE](./LICENSE)。（从 MIT 改为 GPLv3，以便移植 Conpot/OpenPLC 等 GPL 源码。）第三方署名见 [THIRD-PARTY-NOTICES.md](./THIRD-PARTY-NOTICES.md)。
