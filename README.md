<!-- Ideolect · Securenetes | securenetes-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect) -->
<div align="center">

# securenetes-siem

**Securenetes in the SOC the company already runs: detections, dashboards and parsers for Sentinel, Splunk and Elastic.**

[![check](https://github.com/Ideolect/securenetes-siem/actions/workflows/check.yml/badge.svg)](https://github.com/Ideolect/securenetes-siem/actions/workflows/check.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-5fd0b4)](LICENSE)
[![Events: OCSF](https://img.shields.io/badge/events-OCSF-0b7a65)](https://schema.ocsf.io)

</div>

> **SOLUTION:** a security team should not have to leave its SIEM to act on Securenetes. Install the content for your
> platform; it reads the OCSF events the core emits and shows what was proven, healed, jailed or is still open.

## Why this repository exists

Securenetes does what a SIEM cannot: it proves a hole on the mirror and heals it. A SIEM does what Securenetes
should not rebuild: long retention, correlation with every other source, the SOC's own workflow. This repository
joins them, so every proven finding, heal, live block and quarantine lands where analysts already work.

```mermaid
flowchart LR
  C["Securenetes core<br/>events + audit chain (T04)"] -->|OCSF export (T46)| E["SIEM ingest"]
  E --> S["sentinel/<br/>analytics rules · workbooks"]
  E --> P["splunk/<br/>searches · dashboards"]
  E --> L["elastic/<br/>rules · dashboards"]
  S & P & L --> A["SOC: alert on a live block,<br/>a heal that failed, a lock that broke"]
```

## The content strategy (what makes it elite)

1. **Signal, not noise.** Alert on what needs a person: a live attack Securenetes contained, a heal that failed its
   gates, a locked hole that came back, a destructive response waiting for approval. Proven findings are context,
   not pages.
2. **Every field is real.** Content reads only fields the core emits (task T46 defines them); never invent a field.
   A rule that reads a field the core does not send is a broken rule.
3. **ATT&CK everywhere.** Every rule carries the technique ids the core's intel layer attached, so the SOC sees the
   same mapping as the heal plan.
4. **Same tests as the platform.** Each rule ships with a sample event and the expected match, checked in CI with
   the platform's own validator where one exists.

| Folder | Platform | Format |
|---|---|---|
| `sentinel/` | Microsoft Sentinel | analytics rules (KQL), workbooks |
| `splunk/` | Splunk | saved searches (SPL), dashboards |
| `elastic/` | Elastic Security | detection rules, dashboards |

## Build and check

```sh
bash tools/check-mark.sh       # every file carries the Ideolect mark (CI)
```

## For AI agents and contributors

- Read the core's `CLAUDE.md`, `docs/adr/`, and the OCSF mapping once T46 lands; write no rule before that.
- One platform and one use case per pull request, with a sample event and the expected result.

## Status

| Part | State |
|---|---|
| Repository, layout, CI (mark) | Built |
| Content for any platform | NOT BUILT: starts after core task T46 (OCSF export) |

---
<sub>Ideolect · Securenetes</sub>
