<!-- Ideolect · Pencore | pencore-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect) -->
# Microsoft Sentinel

KQL analytics rules for `PencoreOCSF_CL`, the custom table written by the core's Sentinel sink
through its DCR. Every query in `sentinel/rules/` has a scheduled analytics-rule template beside
it:

| File | Purpose |
|---|---|
| `<id>.kql` | The query to run or import as the analytics rule query |
| `<id>.yaml` | The scheduled analytics-rule template: five-minute frequency, incident creation, one alert per result |

Change the table, schedule or severity to match the deployment. Keep the field names: they are
the contract with the core exporter.

## Check the rules

Every rule has `testdata/cases/<id>.json` with sample events, negative events and the exact
`metadata.uid` values that must match. From the repository root:

```
python3 tools/rules_static_test.py
tools/rules-engine.sh --engine sentinel
```

The engine command starts the local Kustainer container pinned in `tools/rules-engine.sh`, loads
the sample records and runs the nine KQL queries. It needs Docker, Python 3 and curl, removes the
container afterwards, and contacts no customer endpoint. An extra match fails just as a missed
event does. Use `tools/rules-engine.sh` for all three platforms, `--keep` to leave the engines
running, or `--down` to remove them.

---
<sub>Ideolect · Pencore</sub>