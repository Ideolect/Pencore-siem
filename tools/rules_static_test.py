#!/usr/bin/env python3
# Ideolect · Pencore | pencore-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect)
"""Offline checks for the rule catalog, the templates and the expected matches.

This runs without Docker. It proves that:
  * every sample event is a record from testdata/ocsf-catalog.json, and no expected uid is invented;
  * the expected set of every case equals an independent reading of the catalog with the rule's
    documented condition (so a selector cannot silently bless a wrong expected set);
  * every platform template (Sentinel YAML, Splunk saved search, Elastic TOML) carries exactly the query
    file it belongs to;
  * the rule files and the test data carry the Ideolect mark and contain no private key or obvious token.

The engine test (tools/rules-engine.sh) is still the proof that the query languages return those sets.
"""
import configparser
import glob
import json
import os
import re
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MARK = "Ideolect · Pencore"
failures = []


def check(condition, message):
    if not condition:
        failures.append(message)
        print("FAIL", message)


def load(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return json.load(f)


def event_code(e):
    return e.get("metadata", {}).get("event_code")


def analytic(e):
    return (e.get("finding_info", {}).get("analytic") or {}).get("uid")


def pencore(e):
    return e.get("unmapped", {}).get("pencore", {})


def reasons(e):
    return [r.get("code") for r in pencore(e).get("reasons", []) if isinstance(r, dict)]


def techniques(e):
    out = []
    for attack in e.get("finding_info", {}).get("attacks", []) or []:
        for key in ("technique", "sub_technique"):
            obj = attack.get(key)
            if isinstance(obj, dict):
                out.append(obj.get("uid"))
    return out


def number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


# Independent readings of the nine documented rules. Keep these plain: if the selector and a rule
# disagree, a person should be able to see which side is wrong.
CONDITIONS = {
    "confirmed-way-in": lambda e: (
        e.get("class_uid") == 2004 and event_code(e) == "monitor.path_proven"
        and analytic(e) == "monitor-path" and e.get("activity_id") == 2),
    "owner-takeover-reason": lambda e: (
        e.get("class_uid") == 2003
        and any(r in ("SNB-TAKEOVER", "SNB-HANDOVER") for r in reasons(e))),
    "known-used-vulnerability": lambda e: (
        e.get("class_uid") == 2002
        and (pencore(e).get("exploited") is True
             or pencore(e).get("ransomware") is True
             or (number(pencore(e).get("epss")) and pencore(e).get("epss") >= 0.9))),
    "runtime-credential-access": lambda e: (
        e.get("class_uid") == 2004 and event_code(e) == "runtime.signal"
        and (str(pencore(e).get("technique", "")).startswith("T1552")
             or any(str(t).startswith("T1552") for t in techniques(e)))),
    "newly-matched-cve": lambda e: (
        e.get("class_uid") == 2002
        and event_code(e) in ("cve.new_match", "discovery.found")),
    "data-exposure": lambda e: (
        e.get("class_uid") == 2004 and event_code(e) == "data.exposure"
        and analytic(e) == "pencore-data" and e.get("is_alert") is True),
    "alert-sla-breach": lambda e: (
        e.get("class_uid") == 2004
        and event_code(e) in ("alert.firing", "finding.sla_breached")
        and e.get("is_alert") is True),
    "detection-coverage-gap": lambda e: (
        e.get("class_uid") == 2004
        and event_code(e) in ("exercise.regressed", "monitor.source_silent")),
    "outside-surface-change": lambda e: (
        e.get("class_uid") == 2004
        and event_code(e) in ("surface.certificate_expiry", "surface.new_subdomain")
        and e.get("is_alert") is True),
}


def norm(text):
    return "\n".join(line.strip() for line in text.splitlines()
                     if line.strip() and not line.lstrip().startswith("//"))


def yaml_query(path):
    """Read the literal `query: |` block without a YAML dependency."""
    lines = open(path, encoding="utf-8").read().splitlines()
    out = []
    inside = False
    for line in lines:
        if line == "query: |":
            inside = True
            continue
        if inside:
            if line.startswith("  "):
                out.append(line[2:])
                continue
            break
    return "\n".join(out) + "\n"


def main():
    catalog = load("testdata/ocsf-catalog.json")
    events = catalog["events"]
    by_uid = {}
    for e in events:
        uid = e.get("metadata", {}).get("uid")
        check(isinstance(uid, str) and uid, "catalog event has metadata.uid")
        check(uid not in by_uid, "duplicate catalog uid %s" % uid)
        by_uid[uid] = e
    check(events, "catalog is not empty")

    for path in sorted(glob.glob(os.path.join(ROOT, "testdata", "cases", "*.json"))):
        case = json.load(open(path, encoding="utf-8"))
        cid = case["id"]
        check(cid in CONDITIONS, "%s has an independent condition" % cid)
        if cid not in CONDITIONS:
            continue
        expected = set(case["expected"])
        sample = {e["metadata"]["uid"] for e in case["events"]}
        check(bool(expected), "%s expects at least one match" % cid)
        check(expected <= sample, "%s expected uid is in its sample" % cid)
        check(sample <= set(by_uid), "%s sample is copied from the catalog" % cid)
        for e in case["events"]:
            check(e == by_uid[e["metadata"]["uid"]], "%s sample %s was not edited" % (cid, e["metadata"]["uid"]))
        truth = {e["metadata"]["uid"] for e in events if CONDITIONS[cid](e)}
        check(expected == truth,
              "%s expected set matches the catalog condition (extra=%s missing=%s)"
              % (cid, sorted(truth - expected), sorted(expected - truth)))
        check(expected <= sample and not (truth - sample),
              "%s sample contains every catalog event that matches" % cid)

        kql = open(os.path.join(ROOT, "sentinel", "rules", cid + ".kql"), encoding="utf-8").read()
        check(norm(yaml_query(os.path.join(ROOT, "sentinel", "rules", cid + ".yaml"))) == norm(kql),
              "%s Sentinel YAML query equals the KQL file" % cid)
        check("PencoreOCSF_CL" in kql, "%s KQL reads the Sentinel table" % cid)

        spl = open(os.path.join(ROOT, "splunk", "rules", cid + ".spl"), encoding="utf-8").read()
        conf = configparser.ConfigParser(strict=False, interpolation=None)
        conf.optionxform = str
        conf.read(os.path.join(ROOT, "splunk", "rules", cid + ".conf"))
        check(conf.has_section(cid), "%s savedsearches stanza" % cid)
        if conf.has_section(cid):
            check(norm(conf[cid]["search"]) == norm(spl), "%s savedsearches query equals the SPL file" % cid)
            check(conf[cid].get("cron_schedule") == "*/5 * * * *", "%s schedule is bounded to five minutes" % cid)

        for kind in ("eql", "esql"):
            rule = tomllib.load(open(os.path.join(ROOT, "elastic", "rules", kind, cid + ".toml"), "rb"))["rule"]
            query = open(os.path.join(ROOT, "elastic", "rules", kind, cid + "." + kind), encoding="utf-8").read()
            check(norm(rule["query"]) == norm(query), "%s %s TOML query equals the query file" % (cid, kind))
            check(rule["type"] == kind and rule["language"] == kind, "%s %s TOML type and language" % (cid, kind))
            check(rule["index"] == ["pencore-ocsf"], "%s %s index is the core export index" % (cid, kind))
            check(0 < int(rule["max_signals"]) <= 1000, "%s %s max_signals is bounded" % (cid, kind))
        print("PASS", cid)

    secret_patterns = [
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"(?i)(password|api[_-]?key|client[_-]?secret)\s*[:=]\s*[\"'][^\"']{8,}"),
        # An environment variable name is not a value. A real assignment would be.
    ]
    paths = []
    for pattern in ("sentinel/**/*", "splunk/**/*", "elastic/**/*", "testdata/**/*", "tools/*", "docs/*",
                    ".github/workflows/*"):
        paths += [p for p in glob.glob(os.path.join(ROOT, pattern), recursive=True) if os.path.isfile(p)]
    for path in sorted(set(paths)):
        text = open(path, encoding="utf-8", errors="ignore").read()
        check(MARK in text, "%s carries the Ideolect mark" % os.path.relpath(path, ROOT))
        for pattern in secret_patterns:
            for match in pattern.finditer(text):
                # A name without a value, a variable interpolation, or a value generated at run
                # time is not stored secret material.
                if "$" in match.group(0):
                    continue
                if match.group(0).upper().startswith(("PASSWORD=$", "API_KEY=$", "CLIENT_SECRET=$")):
                    continue
                if "${" in match.group(0) or "$('" in match.group(0) or "$(head" in match.group(0):
                    continue
                failures.append("%s contains a secret-like value" % os.path.relpath(path, ROOT))
                print("FAIL", failures[-1])
    if failures:
        print("\n%d static check(s) failed" % len(failures))
        return 1
    print("\nstatic checks passed: catalog, expected sets, templates, marks, no secret-like values")
    return 0


if __name__ == "__main__":
    sys.exit(main())