<!-- Ideolect · Pencore | pencore-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect) -->
# Elastic Security

EQL and ES|QL detection rules for the `pencore-ocsf` index. Each query has its rule template
beside it:

| Folder | Files | Purpose |
|---|---|---|
| `elastic/rules/eql/` | `<id>.eql`, `<id>.toml` | EQL query and Elastic Security rule template |
| `elastic/rules/esql/` | `<id>.esql`, `<id>.toml` | ES|QL query and Elastic Security rule template |

The templates bound each rule with `max_signals = 100`; every ES|QL query also carries
`LIMIT 100`. Change the index, schedule or severity to match the deployment. Keep the field names:
they are the contract with the core exporter.

## Check the rules

Every rule has `testdata/cases/<id>.json` with sample events, negative events and the exact
`metadata.uid` values that must match. From the repository root:

```
python3 tools/rules_static_test.py
tools/rules-engine.sh --engine elastic
```

The engine command starts the local Elasticsearch container pinned in
`tools/rules-engine.sh`, loads the sample records and runs the nine EQL and nine ES|QL rules. It
needs Docker, Python 3 and curl, removes the container afterwards, and contacts no customer
endpoint. An extra match fails just as a missed event does. Use `tools/rules-engine.sh` for all
three platforms, `--keep` to leave the engines running, or `--down` to remove them.

---
<sub>Ideolect · Pencore</sub>