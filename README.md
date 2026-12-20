<!-- Ideolect · Securenetes | securenetes-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect) -->
<div align="center">

# securenetes-siem

**Securenetes in the SOC the company already runs: detections, dashboards and parsers for Microsoft Sentinel, Splunk and Elastic, built on the OCSF events the core emits.**

[![check](https://github.com/Ideolect/securenetes-siem/actions/workflows/check.yml/badge.svg)](https://github.com/Ideolect/securenetes-siem/actions/workflows/check.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-5fd0b4)](LICENSE)
[![Language: KQL · SPL · EQL](https://img.shields.io/badge/language-KQL_·_SPL_·_EQL-0b7a65)](#-language-locked)
[![Events: OCSF](https://img.shields.io/badge/events-OCSF-07090a)](https://schema.ocsf.io)

**[Where it sits](#-where-it-sits-in-the-nine-repositories)** · **[End state](#-end-state-from-the-master-roadmap)** · **[Master plan](#-every-task-the-master-roadmap-gives-this-repository)** · **[Why](#-why-this-repository-exists)** · **[Strategy](#-the-content-strategy-what-makes-it-elite)** · **[Build and check](#-build-and-check)** · **[For agents](#-for-ai-agents-and-contributors)** · **[Status](#-status)**

</div>

> [!TIP]
> **SOLUTION:** a security team should not have to leave its SIEM to act on Securenetes. Install the content for your
> platform; it reads the OCSF events the core emits and shows what was proven, healed, jailed or is still open.

## 🌐 Where it sits in the nine repositories

```mermaid
flowchart LR
  subgraph pub["Public"]
    CORE["<b>Securenetes</b> (core)<br/>one static Go binary · Apache-2.0"]
    PACKS["securenetes-packs<br/>YAML adapters + intel"]
    BENCH["securenetes-bench<br/>targets + answer keys"]
    SIEM["securenetes-siem<br/>KQL · SPL · EQL content"]
    GUARD["securenetes-guard<br/>browser data guard"]
    GH[".github<br/>org profile + policies"]
  end
  subgraph int["Internal"]
    ENT["securenetes-enterprise<br/>hosted server · Go"]
    OPS["securenetes-ops<br/>deploy config + runbooks"]
    STRAT["Ideolect-Starategy<br/>roadmap + handoff"]
  end
  PACKS -->|"loaded through the core's gates in CI"| CORE
  CORE -->|"CI pins a bench commit · N3 scores it"| BENCH
  CORE -->|"OCSF events · T46"| SIEM
  CORE -->|"recognisers as Wasm · policy over /v1"| GUARD
  ENT -->|"imports pkg/ at a pinned commit"| CORE
  OPS -->|"installs released binaries by checksum"| ENT
  STRAT -.->|"tasks · ADR proposals"| CORE
  GH -.->|"defaults for every repository"| CORE
  style SIEM stroke-width:4px
```

| Repository | Holds | Contract with the core |
|---|---|---|
| [**Securenetes**](https://github.com/Ideolect/Securenetes) | the binary, the loop, built-in packs, intel, `pkg/` | — |
| [securenetes-packs](https://github.com/Ideolect/securenetes-packs) | YAML tools, techniques, heals, adapters | CI builds the core and loads every pack through its gate |
| [securenetes-bench](https://github.com/Ideolect/securenetes-bench) | targets and proven answer keys | the core's CI pins a bench commit (N3) |
| **securenetes-siem** (this) | Sentinel, Splunk, Elastic content | reads only the OCSF fields the core emits (T46) |
| [securenetes-guard](https://github.com/Ideolect/securenetes-guard) | browser data guard, local only | recognisers from the core (T72); policy over `/v1` (T05) |
| [.github](https://github.com/Ideolect/.github) | org profile, security policy, templates | all repositories |
| securenetes-enterprise · securenetes-ops · Ideolect-Starategy | internal: hosted server, deploy config, strategy | see the core's [`docs/REPOS.md`](https://github.com/Ideolect/Securenetes/blob/main/docs/REPOS.md) |

## 🎯 End state (from the master roadmap)

When the plan is done, **a SOC acts on Securenetes without leaving its SIEM**: the core exports every event and
finding as OCSF with CEF for legacy syslog, through Splunk HEC, Elastic `_bulk`, the Sentinel Logs Ingestion API,
syslog over TLS and signed webhooks (T46), and reads alerts back so purple-team validation can check whether a
detection fired. This repository carries the content on top: Sentinel analytics rules in KQL (SIEM.2), Splunk
searches in SPL (SIEM.3) and Elastic rules in EQL / ES|QL (SIEM.4), each with sample events and expected matches,
written only after the OCSF mapping exists (SIEM.1). The Horizon 2 exit gate requires SIEM content to read OCSF.

## 📍 Every task the master roadmap gives this repository

From the master roadmap v1.0 (2026-12-20), with each step's real state on `main`. Related core tasks that this repository depends on are listed with it.

<!-- master:begin (generated from the master roadmap v1.0, 2026-12-20; regenerate, do not hand-edit) -->
**2 task groups · 8 steps:** ✅ 0 done · 🟡 0 partly built · ⬜ 8 to do · ⏸️ 0 later · ❓ 0 proposed

Legend: ✅ done on `main` · 🟡 partly built on `main` · ⬜ not started · ⏸️ later, needs the founder's yes first · ❓ proposed, needs the founder's yes. Nothing below 🟡 is shipped.

#### Horizon 2 — Product for paying companies

> Every common infrastructure a startup to a large company runs is covered with proof; the hosted plane is production-grade; data security reaches the depth of the leading data-security platforms, with exposures proven on the mirror instead of only listed.

<details><summary><b>2 task groups</b> · ✅ 0 · 🟡 0 · ⬜ 8 · ⏸️ 0 · ❓ 0</summary>

| ID | Task | Status | Language (locked) | Steps |
|---|---|---|---|---|
| `T46` | SIEM/SOAR export: Splunk, Elastic, Sentinel, syslog/CEF, OCSF | To do | Go (OCSF export) | ⬜ `T46.1` Map every Securenetes event and finding to OCSF classes (Vulnerability Finding, Detection Finding, …<br>⬜ `T46.2` Sinks (all with batching, retries, backpressure, and an on-disk spool bounded by size): Splunk HEC (token, …<br>⬜ `T46.3` Ingest (blue-team use, T55/T57): the same connectors can read alerts back by query (Splunk search, Elastic …<br>⬜ `T46.4` A test-connection button and API. Per-sink health in metrics (T15). |
| `SIEM` | securenetes-siem | To do | KQL (Sentinel), SPL (Splunk), EQL / ES\|QL (Elastic), with JSON/YAML test events | ⬜ `SIEM.1` OCSF mapping read from core T46<br>⬜ `SIEM.2` Sentinel analytics rules<br>⬜ `SIEM.3` Splunk searches<br>⬜ `SIEM.4` Elastic rules |

</details>

<!-- master:end -->

## 🎯 Why this repository exists

Securenetes does what a SIEM cannot: it proves a hole on the mirror and heals it. A SIEM does what Securenetes should
not rebuild: long retention, correlation with every other source, the SOC's own workflow. This repository joins them,
so every proven finding, heal, live block and quarantine lands where analysts already work.

```mermaid
flowchart LR
  C["Securenetes core<br/>events + hash-chained audit"] -->|"OCSF export (T46)"| E["SIEM ingest"]
  E --> S["sentinel/<br/>analytics rules · workbooks"]
  E --> P["splunk/<br/>searches · dashboards"]
  E --> L["elastic/<br/>rules · dashboards"]
  S --> A["SOC: a live block, a heal that failed,<br/>a lock that broke, an approval waiting"]
  P --> A
  L --> A
```

## 🏅 The content strategy (what makes it elite)

1. **Signal, not noise.** Alert on what needs a person: a live attack Securenetes contained, a heal that failed its
   gates, a locked hole that came back, a destructive response waiting for approval. Proven findings are context,
   not pages.
2. **Every field is real.** Content reads only fields the core emits (task T46 defines them); never invent a field.
   A rule that reads a field the core does not send is a broken rule.
3. **ATT&CK everywhere.** Every rule carries the technique ids the core's intel layer attached, so the SOC sees the
   same mapping as the heal plan.
4. **Same tests as the platform.** Each rule ships with a sample event and the expected match, checked in CI with
   the platform's own validator where one exists.

## 📁 Layout

| Path | Platform | Format |
|---|---|---|
| [`sentinel/`](sentinel/README.md) | Microsoft Sentinel | analytics rules (KQL), workbooks |
| [`splunk/`](splunk/README.md) | Splunk | saved searches (SPL), dashboards |
| [`elastic/`](elastic/README.md) | Elastic Security | detection rules (EQL / ES\|QL), dashboards |
| `tools/check-mark.sh` | CI | every file carries the Ideolect mark |

## 🔒 Language (locked)

Each SIEM's own query language, per core
[ADR 0005](https://github.com/Ideolect/Securenetes/blob/main/docs/adr/0005-language-per-job.md): **KQL** for
Sentinel, **SPL** for Splunk, **EQL / ES|QL** for Elastic, with **JSON / YAML** sample events for the tests. The OCSF
export that feeds this content is Go, in the core (T46).

From the founder's language table (the rows that touch this repository; Go is the binary):

| Language | Where | Never |
|---|---|---|
| **YAML / KQL / SPL / EQL** | rules, packs, SIEM content | — |
| **Go** | the binary, the `/v1` server, Enterprise, CI gates, the microVM tier | — |

## 🧪 Build and check

```sh
bash tools/check-mark.sh       # every file carries the Ideolect mark (the only CI job today; exits 0 on main)
```

## 🤖 For AI agents and contributors

1. Read the core's [`CLAUDE.md`](https://github.com/Ideolect/Securenetes/blob/main/CLAUDE.md) and
   [`docs/adr/`](https://github.com/Ideolect/Securenetes/tree/main/docs/adr), then [`CLAUDE.md`](CLAUDE.md) here.
2. **Write no rule before the core's OCSF mapping (T46) lands**: the fields must exist first.
3. One platform and one use case per pull request, with a sample event and the expected result.

## 📊 Status

| Part | State |
|---|---|
| Repository, layout, CI (mark) | Built |
| OCSF export in the core (T46) | NOT BUILT |
| Content for any platform | NOT BUILT: starts after T46 |

---
<sub>Ideolect · Securenetes</sub>
