<!-- Ideolect · Securenetes | securenetes-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect) -->
<div align="center">

# Pencore for your SIEM

**The SOC sees the attack that worked, and how far it goes, in the tool it already has open.**

[![check](https://github.com/Ideolect/securenetes-siem/actions/workflows/check.yml/badge.svg)](https://github.com/Ideolect/securenetes-siem/actions/workflows/check.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-5fd0b4)](LICENSE)
[![Built in: KQL SPL EQL](https://img.shields.io/badge/built_in-KQL_SPL_EQL-0b7a65)](#built-as)
[![Platform: Pencore](https://img.shields.io/badge/platform-Pencore-07090a)](https://github.com/Ideolect/Securenetes)

</div>

> [!TIP]
> **SOLUTION:** your analysts should not need one more screen. Pencore sends what it found, and why
> it matters, as OCSF events; the content for each platform is built on those fields, here.

[Pencore](https://github.com/Ideolect/Securenetes) is one cyber security platform against every attack. A SIEM remembers everything and proves nothing.
Pencore proves. Together, an alert arrives with the attack that worked and what an attacker does with it.

> [!NOTE]
> Pencore is the new name of Securenetes. Repositories, commands and environment variables are still called
> `securenetes`, so everything below works exactly as written.

## How it flows

```mermaid
flowchart LR
  C["Pencore<br/>bugs · reasons · ATT&CK"] -->|"OCSF · CEF"| E["your SIEM"]
  E --> S["sentinel/<br/>KQL"]
  E --> P["splunk/<br/>SPL"]
  E --> L["elastic/<br/>EQL · ES|QL"]
  S & P & L --> A["the analyst: what happened,<br/>how far it goes"]
  E -. "read back: did the alert fire?" .-> C
```

Every finding carries the attacker's reason (`SNB-TAKEOVER`, `SNB-HANDOVER`, ...), the ATT&CK technique and one line of advice.
The field mapping is in the core's [docs/SIEM.md](https://github.com/Ideolect/Securenetes/blob/main/docs/SIEM.md).

## Connect it

```sh
securenetes scan ./infra --json > found.json
securenetes siem test --sink sentinel                          # one connection check, one marked record
securenetes siem send --sink sentinel --findings found.json    # splunk, elastic and syslog work the same way
```

## What earns an alert

1. **It needs a person.** A critical bug, a bug attackers already use in the wild, a bug that hands over the company
   (`SNB-TAKEOVER`). Everything else is context.
2. **Every field is real.** A rule reads only what Pencore sends. An invented field is a broken rule.
3. **It names the technique.** The SOC and the attacker speak the same ATT&CK.
4. **It is tested.** Each rule ships with a sample event and the match it must give.

## Layout

| Folder | For | Language |
|---|---|---|
| [`sentinel/`](sentinel/README.md) | Microsoft Sentinel | KQL |
| [`splunk/`](splunk/README.md) | Splunk | SPL |
| [`elastic/`](elastic/README.md) | Elastic Security | EQL, ES\|QL |

The export runs in the core today. **No rule or dashboard has landed in these folders yet**; each one says what belongs
there and in which format. `bash tools/check-mark.sh` is the check CI runs.

## Built as

Each SIEM's own query language, with sample events in JSON or YAML. The export that feeds it is Go, in the core.

## For build agents

- Write the rule an analyst would thank you for at 3 a.m. If it fires on noise, it is worse than no rule.
- One platform and one use case per pull request, with the sample event and the expected match.
- Read the core's [`CLAUDE.md`](https://github.com/Ideolect/Securenetes/blob/main/CLAUDE.md), then [`CLAUDE.md`](CLAUDE.md) here.

## Licence and contact

Apache License 2.0: [LICENSE](LICENSE). Part of [Pencore](https://github.com/Ideolect/Securenetes) by
[Ideolect](https://github.com/Ideolect) · [mhdali@storive.in](mailto:mhdali@storive.in)

---
<sub>Ideolect · Securenetes</sub>
