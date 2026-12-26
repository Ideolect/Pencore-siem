#!/usr/bin/env bash
# Ideolect · Pencore | pencore-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect)
# Start throwaway local engines and run every rule against every sample case.
#
# This is the "vendors' open query engines" test from BRIEF.md section 3:
#   Splunk Enterprise (SPL), Elasticsearch (EQL and ES|QL), Microsoft Kustainer (KQL).
#
# It creates no customer data and reads no customer endpoint. Everything runs in local
# containers on the machine that calls it. It requires Docker, Python 3 and curl.
#
# Usage:
#   tools/rules-engine.sh                 # start engines, run all rules, stop engines
#   tools/rules-engine.sh --keep          # leave the engines running afterwards
#   tools/rules-engine.sh --engine elastic|splunk|sentinel
#   tools/rules-engine.sh --skip-load     # reuse engines this script already started
#   tools/rules-engine.sh --down          # stop and remove the engines
#
# Images are pinned by digest. SPLUNK_PASSWORD is generated per run and exported only to
# the test process; it is never written to a file or printed.
set -euo pipefail
cd "$(dirname "$0")/.."

SPLUNK_IMAGE=splunk/splunk@sha256:7a74b769f3c2c740bc2ab9a712612770cf96df3288598cae514e9497420d498c
ELASTIC_IMAGE=docker.elastic.co/elasticsearch/elasticsearch@sha256:224c75e346bd745ce908f06a1cbad7bf10988961dcdcdfccb22556b3f856b3f0
KUSTO_IMAGE=mcr.microsoft.com/azuredataexplorer/kustainer-linux@sha256:8ee6cfdc24cc9f247f12018240e71fbac6887514e25933e31485fe703b4e1cfc
NAMES=(sn-siem-splunk sn-siem-es sn-siem-kusto)

keep=0
skip_load=0
engine=all
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) keep=1 ;;
    --skip-load) skip_load=1 ;;
    --down) docker rm -f "${NAMES[@]}" >/dev/null 2>&1 || true; echo "SOLUTION: rule test engines removed"; exit 0 ;;
    --engine) shift; engine=${1:-} ;;
    --engine=*) engine=${1#*=} ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
case "$engine" in all|splunk|elastic|sentinel) ;; *) echo "unknown engine $engine" >&2; exit 2 ;; esac

command -v docker >/dev/null || { echo "SOLUTION: install Docker to run the vendor engine tests" >&2; exit 1; }
command -v python3 >/dev/null || { echo "SOLUTION: install Python 3 to run the rule tests" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "SOLUTION: start Docker to run the vendor engine tests" >&2; exit 1; }

wait_http() {
  local url=$1 tries=${2:-60}
  for _ in $(seq 1 "$tries"); do
    if curl -fsS -s -m 5 -o /dev/null "$url"; then return 0; fi
    sleep 2
  done
  echo "SOLUTION: engine did not become ready: $url" >&2
  return 1
}

start_splunk() {
  if ! docker ps -a --format '{{.Names}}' | grep -qx sn-siem-splunk; then
    docker run -d --name sn-siem-splunk -p 18000:8000 -p 18089:8089 -p 18088:8088 \
      -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
      -e SPLUNK_START_ARGS=--accept-license \
      -e SPLUNK_PASSWORD="$SPLUNK_PASSWORD" \
      "$SPLUNK_IMAGE" >/dev/null
  else
    docker start sn-siem-splunk >/dev/null
  fi
  for _ in $(seq 1 90); do
    if curl -fsS -s -k -m 5 -u "admin:$SPLUNK_PASSWORD" -o /dev/null \
      https://127.0.0.1:18089/services/server/info; then return 0; fi
    sleep 2
  done
  echo "SOLUTION: Splunk did not become ready" >&2
  return 1
}

start_elastic() {
  if ! docker ps -a --format '{{.Names}}' | grep -qx sn-siem-es; then
    docker run -d --name sn-siem-es -p 19200:9200 \
      -e discovery.type=single-node -e xpack.security.enabled=false \
      -e ES_JAVA_OPTS='-Xms512m -Xmx512m' "$ELASTIC_IMAGE" >/dev/null
  else
    docker start sn-siem-es >/dev/null
  fi
  wait_http http://127.0.0.1:19200/
}

start_kusto() {
  if ! docker ps -a --format '{{.Names}}' | grep -qx sn-siem-kusto; then
    docker run -d --name sn-siem-kusto -p 18080:8080 -e ACCEPT_EULA=Y "$KUSTO_IMAGE" >/dev/null
  else
    docker start sn-siem-kusto >/dev/null
  fi
  for _ in $(seq 1 60); do
    if curl -fsS -s -m 5 -o /dev/null -X POST http://127.0.0.1:18080/v1/rest/query \
      -H 'Content-Type: application/json' -d '{"db":"NetDefaultDB","csl":"print x=1"}'; then return 0; fi
    sleep 2
  done
  echo "SOLUTION: Kusto did not become ready" >&2
  return 1
}

# SPLUNK_PASSWORD is generated only if the caller did not provide one; the wrapper never persists it.
if [ -z "${SPLUNK_PASSWORD:-}" ]; then
  SPLUNK_PASSWORD="SnSiem-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  export SPLUNK_PASSWORD
fi

if [ "$skip_load" -eq 0 ]; then
  if [ "$engine" = all ] || [ "$engine" = splunk ]; then start_splunk; fi
  if [ "$engine" = all ] || [ "$engine" = elastic ]; then start_elastic; fi
  if [ "$engine" = all ] || [ "$engine" = sentinel ]; then start_kusto; fi
fi

args=(--keep-going)
if [ "$engine" != all ]; then args+=(--engine "$engine"); fi
if [ "$skip_load" -eq 1 ]; then args+=(--skip-load); fi
set +e
python3 tools/rules_test.py "${args[@]}"
ec=$?
set -e

if [ "$keep" -eq 0 ]; then
  docker rm -f "${NAMES[@]}" >/dev/null 2>&1 || true
fi
exit "$ec"