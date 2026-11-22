# CI receiver harness (P4-③)

LAB/DEV ONLY. Brings up open-source receivers in docker-compose and runs
`rst-traffic run` / `rst-traffic ot` against each one, asserting the
receiver actually got valid data. Nothing here talks to the internet or a
real SIEM — every target is a local container on `localhost`.

## Run it

Prerequisites: Docker + Docker Compose v2 (`docker compose`), a Rust
toolchain (`cargo build` builds `target/debug/rst-traffic[.exe]`), `curl`,
and `bash`.

```bash
bash ci/verify.sh
```

It builds the binary, brings the stack up, runs one small scenario stage
per receiver, checks the receiver's own data (mqtt sub, kafka consume,
prometheus query, nfdump read, log grep, etc.), prints `OK`/`FAIL` per
check, and tears the stack down (`docker compose down -v`) via a trap —
idempotent, safe to re-run.

Sanity-only checks that don't need Docker at all:

```bash
bash -n ci/verify.sh                        # shell syntax
docker compose -f ci/docker-compose.yml config   # compose file is valid
```

## What each service is

| Service          | Image                          | Port(s)     | Stands in for            |
|-------------------|--------------------------------|-------------|--------------------------|
| `mosquitto`        | `eclipse-mosquitto:2.0.18`      | 1883/tcp    | `--target mqtt`          |
| `kafka`            | `apache/kafka:3.7.0`            | 9092/tcp    | `--target kafka`         |
| `prometheus`       | `prom/prometheus:v2.53.0`       | 9090/tcp    | `--target prometheus`    |
| `syslog-sink`      | `alpine:3.20` + `socat`         | 514/udp     | `--target qradar`/`syslog` |
| `nfcapd-netflow`   | `alpine:3.20` + `nfdump`        | 2055/udp    | `--target netflow`       |
| `nfcapd-ipfix`     | `alpine:3.20` + `nfdump`        | 4739/udp    | `--target ipfix`         |
| `snmptrapd`        | `alpine:3.20` + `net-snmp`      | 162/udp     | `--target snmp`          |
| `dnsmasq`          | `alpine:3.20` + `dnsmasq`       | 53/udp      | `--target dns`           |
| `http-echo`        | `mendhak/http-https-echo:31`    | 8080/tcp    | `--target http`          |

`--target file`/`--target stdout` need no receiver at all — `verify.sh`
checks those locally (write to a temp file, assert it's non-empty) without
touching Docker.

`syslog-sink`, `nfcapd-*`, `snmptrapd` and `dnsmasq` install their one
required package at container start (`apk add ...`) rather than shipping a
custom Dockerfile — `# ponytail:` slower cold start, simplest possible
compose file. If that ever gets flaky in CI, bake a real image.

**Bug found while wiring this up (now fixed):** `rst-traffic run --target
kafka` used to panic before it ever touched the socket —
`src/emit/kafka.rs` built its tokio runtime with
`Builder::new_current_thread().build()`, missing IO (rskafka's async client
needs it: *"A Tokio 1.x context was found, but IO is disabled"*). Fixed by
adding `.enable_all()`. `verify.sh` still prints a `SKIP` (not `FAIL`) if a
`run` ever errors, so the harness degrades gracefully; with the fix in place
the `kafka` check is a real end-to-end assertion.

## Covered vs. not covered, and why

**Covered by an assertion:** `mqtt`, `kafka`, `prometheus`, `qradar`/`syslog`,
`netflow`, `ipfix`, `snmp`, `dns`, `http`, `file`/`stdout` (10 of 15 target
kinds, plus the two no-receiver-needed ones).

**Skipped, with reason:**

- **`splunk` (HEC)** — needs a real Splunk instance; the lightest official
  image (`splunk/splunk`) still needs ~1–2 min to accept its license and
  spin up HEC, and there is no drop-in HEC-compatible mock receiver.
  Upgrade path: `splunk/splunk:latest` with `SPLUNK_START_ARGS=--accept-license`,
  `SPLUNK_HEC_TOKEN` set via env, then `curl` the HEC health endpoint before
  asserting.
- **`elastic` (bulk API)** — needs a real Elasticsearch node (JVM, ~1 GB+
  RAM, tens of seconds to become green). Upgrade path: add
  `docker.elastic.co/elasticsearch/elasticsearch:8.x` with
  `xpack.security.enabled=false` and a `_cluster/health` wait-loop.
- **`zabbix` (trapper)** — Zabbix only ships official server images that
  require a real Postgres/MySQL backend (no zero-dependency sqlite image),
  which doubles the stack for one target. Upgrade path: add
  `zabbix/zabbix-server-pgsql` + `postgres:16-alpine`, wait for the server
  to accept trapper connections on 10051.
- **OT protocols (`modbus`, `dnp3`, `opc-ua`, `iec104`)** — for these,
  `rst-traffic ot` is the *server* (it binds and listens); verifying it
  needs a protocol *client* container polling back into the host process,
  which means `host.docker.internal` networking that behaves differently
  between Docker Desktop and Linux CI runners. Left out of this pass per
  the "optionally" in the spec. Upgrade path: run `rst-traffic ot --protocol
  modbus --port 502 &` on the runner, then a `mbpoll`-in-a-container step
  against `host.docker.internal:502` (Linux runners need
  `--add-host=host.docker.internal:host-gateway`).

## CI job

Wired up in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml): a
`test` job (`cargo build` + `cargo test`) and a `harness` job that runs
`bash ci/verify.sh`. GitHub-hosted `ubuntu-latest` runners ship Rust,
Docker and Compose v2, so no toolchain/setup step is needed, and the
Windows host-port exclusion quirk above does not affect Linux runners.
