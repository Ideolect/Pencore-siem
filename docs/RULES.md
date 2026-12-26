<!-- Ideolect · Pencore | pencore-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect) -->
# Detection rules

Nine read-only detections for the OCSF records Pencore exports. Each rule has sample events in
`testdata/cases/<id>.json` and the exact `metadata.uid` values it must return. The other events in a case are
negative samples: an extra match fails the test just as a missed event does.

The queries read only fields from the core exporter's OCSF 1.10.0 mapping. They do not read file contents, do
not change a customer's system and do not start a response action. Every query or rule template bounds its
output: KQL `take 100`, SPL `head 100`, ES|QL `LIMIT 100`, and Elastic `max_signals = 100`.

## What earns an alert

| Case | What it finds | OCSF fields the rules read |
|---|---|---|
| `confirmed-way-in` | A monitor path reached the confirmed state | Detection Finding 2004, `metadata.event_code == monitor.path_proven`, `finding_info.analytic.uid == monitor-path`, `activity_id == 2` |
| `owner-takeover-reason` | A compliance finding whose reason is owner takeover or a handed-out secret | Compliance Finding 2003, `unmapped.pencore.reasons[].code` in `SNB-TAKEOVER`, `SNB-HANDOVER` |
| `known-used-vulnerability` | A vulnerability used in the wild, used by ransomware, or with EPSS at least 0.9 | Vulnerability Finding 2002, `unmapped.pencore.exploited`, `ransomware`, `epss` |
| `runtime-credential-access` | A runtime signal for T1552 unsecured credentials | Detection Finding 2004, `metadata.event_code == runtime.signal`, `unmapped.pencore.technique` or `finding_info.attacks[].technique/sub_technique` |
| `newly-matched-cve` | The CVE index newly matched inventory, or an outside collector found a CVE | Vulnerability Finding 2002, `metadata.event_code` in `cve.new_match`, `discovery.found` |
| `data-exposure` | A data store is exposed; movement and newly seen stores stay context | Detection Finding 2004, `metadata.event_code == data.exposure`, `finding_info.analytic.uid == pencore-data`, `is_alert == true` |
| `alert-sla-breach` | A tenant alert is firing or a finding passed its SLA | Detection Finding 2004, `metadata.event_code` in `alert.firing`, `finding.sla_breached`, `is_alert == true` |
| `detection-coverage-gap` | A continuous exercise regressed or a monitor source went silent | Detection Finding 2004, `metadata.event_code` in `exercise.regressed`, `monitor.source_silent` |
| `outside-surface-change` | A certificate entered its expiry window or a new outside name appeared | Detection Finding 2004, `metadata.event_code` in `surface.certificate_expiry`, `surface.new_subdomain`, `is_alert == true` |

## Platform content

- **Microsoft Sentinel**: `sentinel/rules/<id>.kql` is the query; `sentinel/rules/<id>.yaml` is the scheduled
  analytics-rule template (five-minute frequency, incident creation, alert per result). The table is
  `PencoreOCSF_CL`, the custom table the core's Sentinel sink writes through its DCR.
- **Splunk**: `splunk/rules/<id>.spl` is the saved search; `splunk/rules/<id>.conf` is the matching
  `savedsearches.conf` stanza. The index is `pencore-siem`.
- **Elastic Security**: `elastic/rules/eql/<id>.eql` and `elastic/rules/esql/<id>.esql` are the two query
  forms; the `.toml` next to each is the rule template. The index is `pencore-ocsf`.

Change the index, table or schedule to match the deployment. Keep the field names: they are the contract with
the core exporter.

## Test command and real engine proof

The offline test needs only Python 3. It checks that every sample event is copied unchanged from the real
export, that every expected set matches an independent reading of the documented condition, that every
platform template carries its query file, and that every file has the mark and no secret-like value:

```
python3 tools/rules_static_test.py
# static checks passed: catalog, expected sets, templates, marks, no secret-like values
```

The engine test loads every sample event and runs all 36 checks (9 SPL, 9 EQL, 9 ES|QL, 9 KQL) against local
throwaway engines. It requires Docker, Python 3 and curl. The wrapper starts Splunk Enterprise, Elasticsearch
and Microsoft Kustainer from the pinned images below, then removes them:

```
tools/rules-engine.sh
# 36 checks, 0 failure(s)
```

Both run in `.github/workflows/rules.yml` (the engine matrix is Splunk, Elastic and Sentinel); `check.yml`
remains the fast mark gate. The engine workflow is NOT RUN on GitHub Actions in this branch's evidence: this
workspace's proof is the real local run recorded in `docs/PROVENANCE.md`.

Use `--engine splunk|elastic|sentinel` for one platform, `--keep` to leave the engines running and `--down` to
remove them. The wrapper generates a throwaway Splunk password when `SPLUNK_PASSWORD` is not set; it is not
stored. No customer endpoint is contacted and no customer event is read.

The pinned images are:

```
splunk/splunk@sha256:7a74b769f3c2c740bc2ab9a712612770cf96df3288598cae514e9497420d498c
docker.elastic.co/elasticsearch/elasticsearch@sha256:224c75e346bd745ce908f06a1cbad7bf10988961dcdcdfccb22556b3f856b3f0
mcr.microsoft.com/azuredataexplorer/kustainer-linux@sha256:8ee6cfdc24cc9f247f12018240e71fbac6887514e25933e31485fe703b4e1cfc
```

Each engine returns the matched set, and the harness compares it with `expected`. A rule passes only when the
sets are equal. See `docs/PROVENANCE.md` for how the sample events were produced by the real core exporter.