<!-- Ideolect · Pencore | pencore-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect) -->
# Splunk

SPL saved searches for the `pencore-siem` index. Every search in `splunk/rules/` has its
`savedsearches.conf` stanza beside it:

| File | Purpose |
|---|---|
| `<id>.spl` | The saved search, bounded with `head 100` |
| `<id>.conf` | The matching stanza: five-minute schedule, alert tracking and a five-minute suppression window |

Change the index, schedule or alert action to match the deployment. Keep the field names: they
are the contract with the core exporter.

## Check the rules

Every search has `testdata/cases/<id>.json` with sample events, negative events and the exact
`metadata.uid` values that must match. From the repository root:

```
python3 tools/rules_static_test.py
tools/rules-engine.sh --engine splunk
```

The engine command starts the local Splunk Enterprise container pinned in
`tools/rules-engine.sh`, loads the sample records and runs the nine searches. It needs Docker,
Python 3 and curl, removes the container afterwards, and contacts no customer endpoint. An extra
match fails just as a missed event does. Use `tools/rules-engine.sh` for all three platforms,
`--keep` to leave the engines running, or `--down` to remove them.

---
<sub>Ideolect · Pencore</sub>