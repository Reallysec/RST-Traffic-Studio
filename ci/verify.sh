#!/usr/bin/env bash
# P4-③ CI harness: bring up the receivers, run rst-traffic against each one,
# and assert the receiver actually got valid data. LAB/DEV ONLY.
#
# Usage: bash ci/verify.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

COMPOSE=(docker compose -f ci/docker-compose.yml)
FAILS=0

# ponytail: teardown on any exit path, success or failure, so re-runs are clean.
cleanup() {
  echo "--- tearing down stack ---"
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

ok()   { echo "  OK   $1"; }
fail() { echo "  FAIL $1"; FAILS=$((FAILS + 1)); }

# ── build ────────────────────────────────────────────────────────────────
echo "--- cargo build ---"
cargo build --quiet
if [ -f target/debug/rst-traffic.exe ]; then
  BIN="$ROOT/target/debug/rst-traffic.exe"
else
  BIN="$ROOT/target/debug/rst-traffic"
fi
RUN_BASE=("$BIN" run --stage 1 --speed 1000)
RUN=("${RUN_BASE[@]}" --scenario noise)

# ── stack up ─────────────────────────────────────────────────────────────
echo "--- docker compose up ---"
"${COMPOSE[@]}" up -d

# ponytail: fixed settle time for services that apk-install a package on
# first start (snmptrapd/dnsmasq/nfcapd/syslog-sink); no readiness probe per
# service. Bump this if a run comes back flaky on a slower box.
echo "--- waiting for services to settle ---"
sleep 20

# =====================================================================
# 1. MQTT (mosquitto)
# =====================================================================
echo "--- mqtt ---"
SUBLOG="$(mktemp)"
"${COMPOSE[@]}" exec -T mosquitto mosquitto_sub -h localhost -t 'rst/#' -C 1 -W 10 >"$SUBLOG" 2>&1 &
SUBPID=$!
sleep 1
"${RUN[@]}" --target mqtt --host localhost --port 1883 >/dev/null 2>&1 || true
wait "$SUBPID" || true
if [ -s "$SUBLOG" ]; then ok "mqtt: mosquitto_sub received a message"; else fail "mqtt: no message received"; fi

# =====================================================================
# 2. Kafka (apache/kafka, KRaft, single node)
# =====================================================================
echo "--- kafka ---"
"${RUN[@]}" --target kafka --host localhost --port 9092 --url rst-traffic >/dev/null 2>&1 || true
KAFKA_OUT="$("${COMPOSE[@]}" exec -T kafka /opt/kafka/bin/kafka-console-consumer.sh \
    --bootstrap-server localhost:9092 --topic rst-traffic --from-beginning \
    --max-messages 1 --timeout-ms 15000 2>/dev/null || true)"
if [ -n "$KAFKA_OUT" ]; then ok "kafka: consumed 1 message from rst-traffic topic"; else fail "kafka: no message consumed"; fi

# =====================================================================
# 3. Prometheus remote-write
# =====================================================================
echo "--- prometheus ---"
"${RUN[@]}" --target prometheus --url http://localhost:9090/api/v1/write >/dev/null 2>&1 || true
sleep 2
PROM_OUT="$(curl -fsS 'http://localhost:9090/api/v1/query?query=node_network_transmit_bytes_total' || true)"
if grep -q '"result":\[{' <<<"$PROM_OUT"; then
  ok "prometheus: node_network_transmit_bytes_total has samples"
else
  fail "prometheus: query returned no samples ($PROM_OUT)"
fi

# =====================================================================
# 4. Syslog / QRadar (socat -> file sink, UDP 514)
# =====================================================================
echo "--- syslog/qradar ---"
"${RUN[@]}" --target qradar --host localhost --port 514 >/dev/null 2>&1 || true
sleep 1
SYSLOG_OUT="$("${COMPOSE[@]}" exec -T syslog-sink cat /data/syslog.log 2>/dev/null || true)"
if [ -n "$SYSLOG_OUT" ]; then ok "qradar/syslog: sink file has content"; else fail "qradar/syslog: sink file empty"; fi

# =====================================================================
# 5. NetFlow v5 (nfcapd)
# =====================================================================
echo "--- netflow ---"
"${RUN[@]}" --target netflow --host localhost --port 2055 >/dev/null 2>&1 || true
sleep 7  # nfcapd rotates every 5s (-t 5); give it one full cycle
NF_COUNT="$("${COMPOSE[@]}" exec -T nfcapd-netflow sh -c \
  'f=$(ls /data/nfcapd.2* 2>/dev/null | head -1); [ -n "$f" ] && nfdump -r "$f" -q -o line | wc -l || echo 0' 2>/dev/null || echo 0)"
if [ "${NF_COUNT:-0}" -gt 0 ] 2>/dev/null; then ok "netflow: nfdump read $NF_COUNT flow record(s)"; else fail "netflow: no flow records"; fi

# =====================================================================
# 6. IPFIX (nfcapd, same tooling, different port)
# =====================================================================
echo "--- ipfix ---"
"${RUN[@]}" --target ipfix --host localhost --port 4739 >/dev/null 2>&1 || true
sleep 7
IPFIX_COUNT="$("${COMPOSE[@]}" exec -T nfcapd-ipfix sh -c \
  'f=$(ls /data/nfcapd.2* 2>/dev/null | head -1); [ -n "$f" ] && nfdump -r "$f" -q -o line | wc -l || echo 0' 2>/dev/null || echo 0)"
if [ "${IPFIX_COUNT:-0}" -gt 0 ] 2>/dev/null; then ok "ipfix: nfdump read $IPFIX_COUNT flow record(s)"; else fail "ipfix: no flow records"; fi

# =====================================================================
# 7. SNMPv2c trap (snmptrapd)
# =====================================================================
echo "--- snmp ---"
"${RUN[@]}" --target snmp --host localhost --port 162 >/dev/null 2>&1 || true
sleep 5  # snmptrapd's stdout log line shows up in `docker logs` with a short lag
SNMP_OUT="$("${COMPOSE[@]}" logs snmptrapd 2>/dev/null || true)"
if grep -qi 'TRAP' <<<"$SNMP_OUT"; then ok "snmp: snmptrapd logged a trap"; else fail "snmp: no trap seen in snmptrapd log"; fi

# =====================================================================
# 8. DNS (dnsmasq --log-queries)
# =====================================================================
echo "--- dns ---"
"${RUN_BASE[@]}" --scenario flightsim-dns --target dns --host localhost --port 1053 >/dev/null 2>&1 || true
sleep 1
DNS_OUT="$("${COMPOSE[@]}" logs dnsmasq 2>/dev/null || true)"
if grep -qi 'query\[' <<<"$DNS_OUT"; then ok "dns: dnsmasq logged a query"; else fail "dns: no query seen in dnsmasq log"; fi

# =====================================================================
# 9. Generic HTTP intake (mendhak/http-https-echo)
# =====================================================================
echo "--- http ---"
"${RUN[@]}" --target http --url http://localhost:8080/rst-traffic >/dev/null 2>&1 || true
sleep 1
HTTP_OUT="$("${COMPOSE[@]}" logs http-echo 2>/dev/null || true)"
if grep -qi 'rst-traffic' <<<"$HTTP_OUT"; then ok "http: echo server logged the POST"; else fail "http: no POST seen in http-echo log"; fi

# =====================================================================
# 10. stdout / file — no receiver needed, verified locally without docker.
# =====================================================================
echo "--- stdout/file (local, no docker) ---"
TMPFILE="$(mktemp)"
"${RUN[@]}" --target file --url "$TMPFILE" >/dev/null 2>&1 || true
if [ -s "$TMPFILE" ]; then ok "file: local sink has content"; else fail "file: local sink empty"; fi
rm -f "$TMPFILE"

echo "---------------------------------------------"
if [ "$FAILS" -eq 0 ]; then
  echo "all checks passed"
  exit 0
else
  echo "$FAILS check(s) FAILED"
  exit 1
fi
