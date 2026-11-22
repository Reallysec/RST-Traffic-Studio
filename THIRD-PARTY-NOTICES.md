# Third-Party Notices

RST Traffic Studio ports and adapts code and definitions from the open-source
projects below. Each entry records the upstream project, its license, and what
was copied/translated and to where. Files containing ported code also carry an
attribution line in their header.

This product is **GPL-3.0-or-later**. Code under MIT / BSD / Apache-2.0 (and
other permissive terms) and under GPLv2-or-later / GPLv3 / LGPL / MPL may all
be copied in, since the combined work ships under GPLv3. Only No-Derivatives
terms (e.g. CC BY-ND) and proprietary/all-rights-reserved sources are **not**
copied — see `docs/PORTING.md` for why and how they are handled.

---

## Copied / translated in

### mingrammer/flog — MIT
- Upstream: https://github.com/mingrammer/flog
- License: MIT (Copyright (c) 2018 mingrammer)
- Used in: `src/render/weblog.rs` — the Apache Common/Combined, Apache Error,
  RFC3164, RFC5424, CLF and JSON web-log line templates are translated from
  flog's `format.go` into Rust format renderers. Field-generation is our own.
- License text: `licenses/flog-MIT.txt`

### redcanaryco/atomic-red-team — MIT
- Upstream: https://github.com/redcanaryco/atomic-red-team
- License: MIT (Copyright (c) 2018 Red Canary, Inc.)
- Used in: `src/scenario/atomic-red-team.yaml` — the atomic-test `executor.command`
  strings for T1059.001, T1003.001, T1053.005, T1136.001 and T1548.003 are
  translated into scenario steps (`#{input_argument}` placeholders resolved to
  lab defaults, mapped onto our `win_proc_create` / `linux_log` ops). Stage
  structure and field generation are our own.
- License text: `licenses/atomic-red-team-MIT.txt`

### splunk/security_content — Apache-2.0
- Upstream: https://github.com/splunk/security_content
- License: Apache-2.0 (Copyright Splunk Inc.); no upstream NOTICE file.
- Used in: `src/scenario/security-content.yaml` — eight stages, each hand-built
  to trip one detection's SPL `search` filter (process/service field values
  matched to the detection's conditions, e.g. `comsvcs.dll ... MiniDump`,
  `mimikatz.exe`, `whoami.exe`, `schtasks.exe /create ... /ru ... system`,
  `net.exe localgroup administrators .../add`, `useradd`, a service `ImagePath`
  outside standard system dirs, `rclone.exe ... --config --transfers`), mapped
  onto our `win_proc_create` / `win_service_install` / `linux_log` ops. No SPL
  is copied; only the field-value shapes the searches key on. Stage structure,
  hostnames and field generation are our own. Detections referenced:
  dump_lsass_via_comsvcs_dll, windows_mimikatz_binary_execution,
  system_user_discovery_with_whoami, windows_schtasks_create_run_as_system,
  windows_create_local_administrator_account_via_net, linux_add_user_account,
  windows_service_created_with_suspicious_service_path,
  detect_rclone_command_line_usage.
- License text: `licenses/security_content-Apache-2.0.txt`

### mitre/caldera — Apache-2.0
- Upstream: https://github.com/mitre/caldera, plugins/stockpile submodule
  (https://github.com/mitre/stockpile, commit 996ec41cd1c5d1c7cc09e620fc55dabe5aefd9cc)
- License: Apache-2.0 (Copyright 2026 The Apache Software Foundation)
- Used in: `src/scenario/caldera.yaml` — 8 abilities from the "Ransack" adversary
  (`data/adversaries/de07f52d-9928-4071-9142-cb1d3bd851e8.yml`: T1033, T1087.001,
  T1057, T1005, T1074.001 x2, T1560.001, T1041) are translated into scenario
  steps. Each step's `msg` is the ability's real `linux`/`sh` executor `command`
  (no `#{input}` placeholders left unresolved); modified to fit our `linux_log`
  (as sudo audit lines) and `net_traffic` ops. Stage structure, hostnames and
  field generation are our own.
- License text: `licenses/caldera-Apache-2.0.txt` (includes upstream NOTICE)

### prometheus-community/avalanche — Apache-2.0
- Upstream: https://github.com/prometheus-community/avalanche
- License: Apache-2.0 (Copyright 2018-2021 FreshTracks, Copyright 2022 The
  Prometheus Authors; upstream NOTICE included)
- Used in: `src/render/metrics.rs` (+ `RenderCtx::counter_add` / `gauge_walk`
  in `src/render/mod.rs`, consumed by `src/render/statsd.rs` and
  `src/render/influx.rs`) — avalanche's synthetic-series *behavior* is
  translated into Rust: counters are cumulative totals that only ever grow,
  gauges are a bounded random walk instead of a fresh unrelated value each
  render, and metric names/labels follow real node_exporter/http style
  (`node_netstat_Tcp_ActiveOpens`, `node_sockstat_TCP_inuse`,
  `node_network_transmit_bytes_total`, `http_requests_total`,
  `process_resident_memory_bytes`). No Go code is copied; the op→metric
  mapping and Rust implementation are our own.
- License text: `licenses/avalanche-Apache-2.0.txt` (includes upstream NOTICE)

### etingof/snmpsim — BSD
- Upstream: https://github.com/etingof/snmpsim
- License: BSD (Copyright (c) 2010-2019, Ilya Etingof)
- Used in: `src/emit/snmp.rs` — the SNMPv2c trap now carries a realistic
  MIB-II system group and ifTable counter (sysDescr.0, sysName.0,
  ifInOctets.2) alongside our enterprise varbind, instead of only placeholder
  OIDs. OIDs and device-profile values (Linux sysDescr string, eth0
  ifInOctets seed) are ported from snmpsim's recorded Linux device walk,
  `data/recorded/linux-full-walk.snmprec`. The hand-rolled BER encoding is
  our own.
- License text: `licenses/snmpsim-BSD.txt`

### mushorg/conpot — GPLv2-or-later
- Upstream: https://github.com/mushorg/conpot
- License: GPLv2-or-later (combined work ships under GPLv3, see `docs/PORTING.md`)
- Used in:
  - `src/ot/modbus.rs` — the Siemens SIMATIC S7-200 device profile (vendor/
    product) and register addressing (analog inputs 30001+ → S7-200
    AIW0-AIW8, holding registers 40001+ → S7 VW memory) ported from
    `conpot/templates/default/modbus.xml`. Nominal values and drift model
    are our own.
  - `src/ot/dnp3.rs` — the Veeder-Root Guardian AST fuel-tank-gauge point
    profile (tank volume/height/water/temperature names, units and nominal
    ranges) ported from `conpot/templates/guardian_ast/template.xml`
    (databus defaults) and `conpot/protocols/guardian_ast/
    guardian_ast_server.py` (in-tank inventory report fields). Conpot's own
    wire protocol for this device is a text command set, not DNP3; the point
    profile is carried onto our DNP3 outstation. Alarm points, drift model
    and DNP3 framing are our own.
  - `src/ot/opcua.rs` — the Kamstrup 382 electricity-meter register set
    (voltage p1/p2/p3, current p1, active power p1 — registers 1054, 1055,
    1056, 1076, 1080) ported from
    `conpot/templates/kamstrup_382/kamstrup_meter.xml`. Exposed as OPC-UA
    nodes named for the register they mirror; nominal values, drift model
    and OPC-UA server plumbing are our own.
  - `src/ot/iec104.rs` — the `<device_info>` (Siemens SIMATIC) and three real
    Information Object Addresses from the "MeasuredValueFloatingPoint"
    category, ported from `conpot/templates/IEC104/IEC104.xml` (IOAs decoded
    per `conpot/protocols/IEC104/DeviceDataController.py`'s `hi_lo` register
    naming). Relabelled here as substation analog telemetry since Conpot's
    template leaves these points unnamed; framing, drift model and point
    names are our own.
- License text: `licenses/conpot-GPL-2.0.txt`

### thiagoralves/OpenPLC_v3 — GPLv3
- Upstream: https://github.com/thiagoralves/OpenPLC_v3
- License: GPLv3
- Used in: `src/ot/dnp3.rs` — the DNP3 outstation/master link addresses
  (outstation 10, master 1) are OpenPLC's real runtime defaults from
  `webserver/dnp3.cfg` (`local_address = 10`, `remote_address = 1`), so a
  capture of this outstation's link layer matches a real OpenPLC DNP3
  outstation. Point database and drift model are our own.
- License text: `licenses/OpenPLC-GPL-3.0.txt`

---

## Cleared to copy — not used

| Project | License | GPLv3-compatible? | Status |
|---|---|---|---|
| lib60870 (IEC-104) | **GPLv3** / commercial | yes | Not copied. `src/ot/iec104.rs` (incl. general interrogation, multi-object ASDUs, k/w window) is written from the public IEC 60870-5-104 spec; no lib60870 code or tables are included. |

## Referenced only (still NOT copyable)

| Project | License | Why |
|---|---|---|
| alphasoc/flightsim | **CC BY-ND 3.0** | NoDerivs forbids distributing modified versions — unaffected by our relicense. Behaviours (DGA, DNS tunneling, C2) must be re-implemented clean-room from public technique descriptions, never from its code/text. |

Rules: Apache-2.0 sources — retain the file's license header and record
modifications here (Apache §4). MIT/BSD — retain the copyright + license notice.
GPL sources — retain notices; the combined work ships under GPLv3.
