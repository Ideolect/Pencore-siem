<!-- Ideolect · Securenetes | securenetes-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect) -->
<div align="center">

# securenetes-siem

**Securenetes in the SOC a company already runs: detections, dashboards and parsers for Microsoft Sentinel, Splunk and Elastic, built on the OCSF events the core emits.**

[![check](https://github.com/Ideolect/securenetes-siem/actions/workflows/check.yml/badge.svg)](https://github.com/Ideolect/securenetes-siem/actions/workflows/check.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-5fd0b4)](LICENSE)
[![Language: KQL · SPL · EQL](https://img.shields.io/badge/language-KQL_·_SPL_·_EQL-0b7a65)](#built-as)
[![Events: OCSF](https://img.shields.io/badge/events-OCSF-07090a)](https://schema.ocsf.io)

</div>

> [!TIP]
> **SOLUTION:** a security team should not have to leave its SIEM to act on Securenetes. The content here reads the
> OCSF events the core sends and shows what was proven, healed, jailed or is still open.

Securenetes is one product built to face every attack: it attacks the mirror, heals, defends live and proves its
defences fire. This repository carries that into the SOC, so analysts see every proven attack, heal and live block in
the tools they already use, and purple-team checks can confirm each detection really fires.

## Why it exists

Securenetes does what a SIEM cannot: it proves a hole on an isolated mirror and heals it. A SIEM does what
Securenetes should not rebuild: long retention, correlation with every other source, and the SOC's own workflow.
This repository joins the two, so every proven finding, heal, live block and quarantine lands where analysts already
work.

## How it works

```mermaid
flowchart LR
  C["Securenetes core<br/>securenetes siem send"] -->|"OCSF · CEF"| E["SIEM ingest"]
  E --> S["sentinel/<br/>analytics rules · workbooks"]
  E --> P["splunk/<br/>searches · dashboards"]
  E --> L["elastic/<br/>rules · dashboards"]
  S --> A["SOC: a live block, a heal that failed,<br/>a lock that broke, an approval waiting"]
  P --> A
  L --> A
```

The core's `securenetes siem` command exports findings and events as OCSF (CEF for legacy syslog) to Splunk,
Elastic, Microsoft Sentinel or syslog. Its field mapping is in the core's
[docs/SIEM.md](https://github.com/Ideolect/Securenetes/blob/main/docs/SIEM.md). The rules and dashboards here read
only those fields.

## Content rules

1. **Signal, not noise.** Alert on what needs a person: a live attack Securenetes contained, a heal that failed its
   gates, a locked hole that came back, a destructive response waiting for approval. Proven findings are context.
2. **Every field is real.** Content reads only fields the core emits; a rule that reads a field the core does not
   send is a broken rule.
3. **ATT&CK everywhere.** Every rule carries the technique ids the core attached, so the SOC sees the same mapping as
   the heal plan.
4. **Tested like the platform.** Each rule ships with a sample event and its expected match, checked in CI with the
   platform's own validator where one exists.

## Quick start

Send Securenetes events to your SIEM from the core, then install the content for your platform from its folder:

```sh
securenetes siem test --sink sentinel                  # one connection check and one marked test record
securenetes siem send --sink sentinel --findings s.json
bash tools/check-mark.sh                               # every file here carries the Ideolect mark (CI)
```

## Project layout

| Path | Platform | Format |
|---|---|---|
| [`sentinel/`](sentinel/README.md) | Microsoft Sentinel | analytics rules (KQL), workbooks |
| [`splunk/`](splunk/README.md) | Splunk | saved searches (SPL), dashboards |
| [`elastic/`](elastic/README.md) | Elastic Security | detection rules (EQL, ES\|QL), dashboards |
| `tools/check-mark.sh` | CI | every file carries the Ideolect mark |

## Built as

Each SIEM's own query language: KQL for Sentinel, SPL for Splunk, EQL and ES|QL for Elastic, with JSON or YAML sample
events for the tests. The OCSF export that feeds this content is Go, in the core binary.

## Contributing

1. Read the core's [`CLAUDE.md`](https://github.com/Ideolect/Securenetes/blob/main/CLAUDE.md), then
   [`CLAUDE.md`](CLAUDE.md) here.
2. One platform and one use case per pull request, with a sample event and the expected result.

## Licence and contact

Apache License 2.0, see [LICENSE](LICENSE). Part of [Securenetes](https://github.com/Ideolect/Securenetes) by
[Ideolect](https://github.com/Ideolect) · [mhdali@storive.in](mailto:mhdali@storive.in)

---
<sub>Ideolect · Securenetes</sub>
