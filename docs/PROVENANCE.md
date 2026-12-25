<!-- Ideolect · Pencore | pencore-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect) -->
# Sample-event provenance

The records in `testdata/ocsf-catalog.json`, and therefore every sample event in `testdata/cases`, come from
the real core exporter. No OCSF field or event is written by hand.

## Core snapshot

- Repository: `Ideolect/Pencore`, `origin/main`
- Commit used for this snapshot: `27d7dd39565ec53198298c214eccf140a31f1f71`
- OCSF version: 1.10.0 (`metadata.version` on every record)
- Inputs: `testdata/source/scan-findings.json` (a scan-result.v1 document) and
  `testdata/source/plane-events.json` (24 plane events)

`27d7dd39` is the core `main` commit that was available when this snapshot was generated; it is newer than
the `7312d13` named in `BRIEF.md`, and it already contains the runtime, monitor, data, surface and exercise
OCSF mappings used by these rules.

## Regenerate

Build the core binary from `main`, then point `PENCORE_BIN` at it. The script calls
`pencore siem export` twice, converts the plane-event JSON fixture to the JSON Lines format the exporter
reads, sorts the records, writes `testdata/ocsf-catalog.json`, and rebuilds the per-rule cases:

```
git -C /path/to/Pencore fetch origin
git -C /path/to/Pencore worktree add --detach /tmp/opencode/core-main-check origin/main
cd /tmp/opencode/core-main-check && go build -o /tmp/opencode/pencore-main ./cmd/pencore
cd /path/to/Pencore-siem
PENCORE_BIN=/tmp/opencode/pencore-main tools/export-catalog.sh
python3 tools/generate-cases.py   # already called by the script; safe to repeat
```

The exporter validates every record before writing it. Finding `time` and `finding_info.created_time` are the
export run's clock, so those fields change when a snapshot is regenerated; `metadata.uid` is stable for the
same fact. The generated cases select records by stable uid, so the case definitions do not need editing.

## What was run

On 25 December 2026, the snapshot was regenerated with the commands above, then:

```
python3 tools/generate-cases.py
# generated 9 cases: known-used-vulnerability, confirmed-way-in, runtime-credential-access,
# data-exposure, owner-takeover-reason, alert-sla-breach, detection-coverage-gap,
# newly-matched-cve, outside-surface-change

tools/rules-engine.sh
# 36 checks, 0 failure(s)
```

The 36 checks are the 9 rules on each of Splunk SPL, Elasticsearch EQL, Elasticsearch ES|QL and Kusto KQL.
The live company Splunk, Elastic and Sentinel services were NOT RUN: there is no customer endpoint or
credential in this repository, and none was used. The vendor engines used for the tests are the local
throwaway containers listed in `docs/RULES.md`.