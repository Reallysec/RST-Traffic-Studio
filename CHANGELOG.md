# Changelog

All notable changes to RST Traffic Studio (`rst-traffic`). Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[SemVer](https://semver.org/).

> LAB / DEV USE ONLY — send synthetic traffic only to systems you own or are
> explicitly authorized to test. See the notice at the top of the README.

## [0.1.0] — unreleased

First release.

### Scenarios (8)
- `apt-intrusion` — 9-stage MITRE-tagged intrusion chain (QRadar-verified).
- `noise`, `weblog` — steady-state benign background traffic.
- `steady-metrics` — fixed metric series: monotonic `*_total` counters, random-walk gauges.
- `atomic-red-team` (MIT), `caldera` (Apache-2.0), `security-content` (Apache-2.0) — ported technique scenarios.
- `flightsim-dns` — DNS telemetry (algorithmic domains, encoded labels, periodic queries), clean-room.
- `run --validate` checks a scenario without sending; schema in `docs/SCENARIO-SCHEMA.md`.

### Targets
- Dedicated: QRadar (syslog), Splunk (HEC), Elastic (bulk), Prometheus (remote-write),
  Zabbix (trapper), MQTT, Kafka, NetFlow v5, IPFIX, SNMP v2c trap, DNS.
- Generic: syslog, HTTP JSON, stdout, file.

### Format packs (13)
`qradar_dsm`, `splunk_cim`, `cef`, `leef`, `gelf`, `ecs`, `weblog`, `metrics`,
`statsd`, `influx`, `netflow`, `ipfix`, `dns`.

### OT / ICS endpoints
- Modbus TCP (Siemens S7-200 profile, 8 input + 8 holding registers).
- DNP3 outstation (Veeder-Root Guardian AST, 4 tanks, 16 analog + 16 alarm points).
- OPC-UA server (Kamstrup 382 meter, 11 channels incl. per-phase and energy totals).
- IEC 60870-5-104 (Siemens RTU profile; general interrogation, multi-object ASDUs, k/w window).
- `ot --tui` live process panel.

### Fixed
- Dry-run prints the full wire text (tabs included), not a 160-character preview.
- A missing `--stage`, a non-positive `--speed`, or a format-pack the target cannot deliver fails before anything is counted as sent.
- A run that renders zero events is an error. Buffered HTTP/HEC/Elastic/Prometheus/Zabbix batches are kept when the receiver rejects them, and the progress line says `queued` until the flush succeeds.
- The TUI `q` / Esc stops the emitter between events instead of sending the rest of the scenario.
- The interactive form refuses a launch that is missing a required host, URL or token, or that pairs a pack with a target that cannot send it.
- Opening a non-empty `--target file` warns that the run is appended.

### Tooling
- Interactive menu (`rst-traffic` with no args): browse scenarios, packs, targets and
  OT endpoints with live samples; English / 中文.
- CI: unit tests plus a docker-compose receiver harness (`ci/verify.sh`) that asserts
  10 targets reach a real receiver.
- Prebuilt binaries for Linux, Windows and macOS on tagged releases.

[0.1.0]: https://github.com/Reallysec/RST-Traffic-Studio/releases/tag/v0.1.0
