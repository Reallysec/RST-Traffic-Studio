# RST Traffic Studio — Roadmap

Priority-ordered plan for every remaining target/protocol, the crate or approach
for each, what open-source project to port scenario content or device behaviour
from, and the tool to **validate** our wire output against. Build one vertical
slice at a time; each must pass its validation before moving on.

Legend — effort: **S** ≤1 day · **M** a few days · **L** week+ · **XL** multi-week.

---

## Done (Phase 0)

| Layer | Shipped |
|---|---|
| Emitters | Splunk HEC, QRadar syslog (UDP/TCP), Elastic bulk, Prometheus remote-write, Zabbix trapper, generic syslog / http / stdout / file |
| Format-packs | qradar_dsm, splunk_cim, cef, leef, gelf, ecs, metrics, statsd, influx |
| Scenarios | apt-intrusion (9-stage, QRadar-verified), noise |
| Verification | `cargo test` (9), loopback capture for syslog UDP / Zabbix / Prometheus |

---

## Phase 1 — remaining transports (quick, high-value)

Ordered by value ÷ effort. All reuse the existing `Emitter` trait + a format-pack.

| # | Target | Approach / crate | Validate with | Effort | License |
|---|---|---|---|---|---|
| 1 | **MQTT** publish | `rumqttc` (has a sync `Client`) | `mosquitto` broker + `mosquitto_sub -t '#' -v` | S | Apache-2.0/MIT |
| 2 | **NetFlow v5** | hand-roll (fixed 24B header + 48B records over UDP) | `nfcapd`/`nfdump`, or `softflowd`+`nfdump` | M | — |
| 3 | **SNMP v2c trap** | hand-roll BER PDU over UDP (Rust `csnmp` is get/walk only) | `snmptrapd -f -Lo` (net-snmp) | M | — |
| 4 | **Kafka** producer | **`rskafka`** (pure Rust — avoid `rdkafka`/librdkafka C toolchain on Windows) | `kafka-console-consumer.sh` | M | Apache-2.0 |
| 5 | **NetFlow v9 / IPFIX** | hand-roll templates (after v5) | `nfdump -o` / `YAF`+`SiLK` | M | — |

New modality note: NetFlow is a **flow** modality — add a `netflow` format-pack that
renders `Op::NetTraffic`/`FirewallBuilt` into flow records; drop non-flow ops.

---

## Phase 2 — scenario libraries (port content, not code)

Highest value per line: reuses existing emitters, just new YAML scenarios. Port the
*definitions* (techniques, destinations, patterns), not the source (language differs;
watch licenses).

| # | Port from | Into | Effort | License |
|---|---|---|---|---|
| 6 | **AlphaSOC flightsim** | new scenarios: DNS tunneling, DGA, C2 beacon, port-scan, crypto-mining callouts. Needs a small **`dns` emitter** (real A/TXT queries) for the tunneling ones | M | MIT ✅ |
| 7 | **Atomic Red Team** | technique catalog → per-technique mini-scenarios (map T-IDs to our ops) | M | MIT ✅ |
| 8 | **MITRE Caldera** | adversary profiles/abilities → multi-stage scenarios | M | Apache-2.0 ✅ |
| 9 | **Splunk security_content** (+ selective `attack_data`) | detection-aligned scenarios (each ships the detection it should trip) | M | Apache-2.0 ✅ |

`attack_data` is multi-GB (raw pcap/logs) — do **not** full-clone; pull single
datasets on demand and mine the log shapes.

---

## Phase 3 — OT / ICS modality (the big lift)

A different modality: not "send a log line" but **be a protocol endpoint** with live,
drifting state (registers, points). Needs an `ot` subcommand + emitters that own a
listening/polling endpoint and a small tick loop. Reuse mature crates — do **not**
hand-roll these stacks.

| # | Protocol | Crate | Role we play | Validate with | Effort | License |
|---|---|---|---|---|---|
| 10 | **DNP3** | **`dnp3`** (Step Function I/O, official) | outstation simulator, points drift into anomaly | dnp3 crate master example / `opendnp3` demo | L | Apache-2.0 ✅ |
| 11 | **Modbus** | **`tokio-modbus`** | TCP slave with anomalous holding/input registers | `mbpoll`, `modpoll`, ModbusPal | L | MIT/Apache ✅ |
| 12 | **OPC-UA** | **`opcua`** | server exposing nodes with changing values | **UaExpert** (free client), `open62541` | L | MPL-2.0 |
| 13 | **IEC-104** | hand-roll APCI/ASDU (Rust support weak; reference **`lib60870`** C) | QTester104, `lib60870` client | XL | ref: GPL/commercial |

Device-behaviour reference (values, register maps, realistic responses):
**Conpot** (ICS honeypot — **GPLv2, reference profiles only, do not copy code**),
**snmpsim** (BSD ✅), **OpenPLC** / **ModbusPal**.

---

## Phase 4 — hardening & CI validation

| Item | Detail |
|---|---|
| Validation harness | `docker-compose` of receivers (mosquitto, kafka, snmptrapd, nfdump, prometheus, graylog, opendnp3) + a script that runs each emitter and asserts the receiver saw valid data. Turns today's manual loopback checks into CI. |
| OT modality in TUI | live point/register panel alongside the stage timeline |
| Scenario import UX | schema doc + `--validate` for imported YAML |

---

## Validation tooling — quick reference (also for the parts already done)

| Wire format / target | Receiver / parser to verify against |
|---|---|
| syslog + CEF/LEEF | `rsyslog`/`syslog-ng`, **Vector** (`vector`), Logstash cef/leef codec |
| Splunk HEC | Splunk free (docker) — `services/collector` |
| QRadar DSM | QRadar 7.6 CE (already used) — Log Activity + Offenses |
| Elastic ECS | Elasticsearch + Kibana (docker), `_bulk` + index pattern |
| Prometheus | Prometheus / **Grafana Mimir** remote-write receiver |
| Zabbix | Zabbix server/proxy trapper (already framed-verified) |
| GELF | **Graylog** (docker) GELF UDP/HTTP input |
| StatsD / Influx | **Telegraf** (statsd + influxdb_listener inputs), InfluxDB `/write` |
| MQTT | `mosquitto` + `mosquitto_sub` |
| Kafka | `kafka-console-consumer` |
| NetFlow | `nfcapd`/`nfdump`, `YAF`+`SiLK` |
| SNMP trap | `snmptrapd` (net-snmp) |
| Modbus | `mbpoll`, `modpoll`, ModbusPal |
| DNP3 | `dnp3` master example, `opendnp3` |
| OPC-UA | **UaExpert**, `open62541` client |
| IEC-104 | QTester104, `lib60870` client |

---

## Principle

- Mature crate exists (Modbus/DNP3/OPC-UA/Kafka/MQTT) → **use it**.
- Simple fixed binary (NetFlow v5, SNMP v2c trap) → **hand-roll** (smaller than a heavy/immature dep).
- Scenario/format definitions → **port from** flightsim / ART / Caldera / security_content (mind licenses; Conpot is GPL — reference only).
- Every slice ships with its validator green before the next starts.
