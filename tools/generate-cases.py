#!/usr/bin/env python3
# Ideolect · Pencore | pencore-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect)
"""Build the per-rule test cases from testdata/ocsf-catalog.json.

Each case has the sample OCSF events, the expected matched metadata.uid values, and the
negative events that must NOT match. The catalog is produced by the real core exporter from
testdata/source; see docs/PROVENANCE.md. This script only selects and groups records; it never
edits an OCSF event or invents a field.
"""
import json
import os

MARK = "Ideolect · Pencore | pencore-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect)"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

catalog = json.load(open(os.path.join(ROOT, "testdata", "ocsf-catalog.json")))["events"]
by_uid = {e["metadata"]["uid"]: e for e in catalog}
by_code = {}
by_rule = {}
for e in catalog:
    by_code.setdefault(e["metadata"].get("event_code", "finding"), []).append(e)
    analytic = (e.get("finding_info", {}).get("analytic") or {}).get("name")
    if analytic and e["class_uid"] in (2002, 2003):
        by_rule.setdefault(analytic, []).append(e["metadata"]["uid"])


def uids(codes):
    out = []
    for code in codes:
        out += [e["metadata"]["uid"] for e in by_code.get(code, [])]
    return out


def rules(*rule_ids):
    return sum((by_rule.get(r, []) for r in rule_ids), [])


CASES = [
    ("known-used-vulnerability",
     "Vulnerability Finding with CISA KEV, ransomware use, or EPSS at least 0.9.",
     rules("SN001", "SN034", "SCN103", "DEP001") + uids(["cve.new_match", "discovery.found"]),
     ["snf_fb180423ee6c7226cc72d8e94e9021d7", "snf_d05a8be87272f5080eb7ff35123abd4a"]),
    ("confirmed-way-in",
     "A monitor path reached the confirmed (proven) state.",
     uids(["monitor.path_proven", "monitor.path_appeared", "monitor.source_silent", "alert.resolved", "exercise.regressed"]),
     ["sne_aa11df6b816bd59b9b3a1cf740915567", "sne_399ca8be29fbe61db83271e44a276dfc"]),
    ("runtime-credential-access",
     "Runtime signal for T1552 unsecured credentials, from the sensor or the OCSF attack object.",
     uids(["runtime.signal", "cve.new_match", "monitor.path_appeared"]),
     ["sne_173e862c3be774e9f2a68c93324ce2f2", "sne_914bea4a6a9f8a11cc77095c5d2b872b"]),
    ("data-exposure",
     "A data store is exposed; movement or a newly seen store is context, not this alert.",
     uids(["data.exposure", "data.movement", "data.store_seen", "data.detected", "surface.certificate_expiry"]),
     ["sne_31e0e16b5d7bdca1fc280f2c5c69ab65"]),
    ("owner-takeover-reason",
     "Compliance Finding whose Pencore reasons include owner takeover or a handed-out secret.",
     rules("SN001", "SN013", "SN040", "SN004", "SN034", "SN002", "SN006", "SCN103",
           "SN010", "SN011"),
     ["snf_e931cebc52637ff5ae5a212776eede7b", "snf_e098f7943543df292153be23335a971e",
      "snf_35fb9486c77ac739c05275f75cf9a305", "snf_f04c5ddf519e98d2f8ee8b39a5707a4a"]),
    ("alert-sla-breach",
     "A tenant alert is firing or a finding passed its SLA; resolved and state-change records are not new alerts.",
     uids(["alert.firing", "alert.resolved", "finding.sla_breached", "finding.state_changed", "monitor.path_proven"]),
     ["sne_30cd3d4c703478591490cf8c13c4fea9", "sne_5aaee738ed87f176d3904a064dcad918"]),
    ("detection-coverage-gap",
     "A continuous exercise missed a technique that was previously seen, or a monitor source stopped reporting.",
     uids(["exercise.regressed", "monitor.source_silent", "monitor.path_gone", "alert.resolved"]),
     ["sne_e96bea12819c3f5f0744fb44105178fd", "sne_158a0da47c7a82492eb4506760e0d3e1",
      "sne_92819c97bd2c7cda9f2a9627b07f9218"]),
    ("newly-matched-cve",
     "The CVE index newly matched inventory, or an outside collector found a CVE on an asset.",
     uids(["cve.new_match", "discovery.found"]) + rules("SN001", "SCN103"),
     ["sne_f3ab12055f97d7015a09d82403ec26ac", "sne_fdcfe8d8507af1fa6c89123deaffc259"]),
    ("outside-surface-change",
     "A certificate entered its expiry window or a new outside name appeared.",
     uids(["surface.certificate_expiry", "surface.new_subdomain", "monitor.path_appeared", "alert.resolved"]),
     ["sne_aa6f9c2542011e9bda03ee2d643899d2", "sne_5fb3ddcf5e8ee4ad2e7e9d9982d19747"]),
]


def main():
    out_dir = os.path.join(ROOT, "testdata", "cases")
    os.makedirs(out_dir, exist_ok=True)
    written = []
    for cid, desc, sample, expected in CASES:
        missing = [u for u in sample + expected if u not in by_uid]
        if missing:
            raise SystemExit("%s: sample events missing from catalog: %s" % (cid, missing))
        if len(set(sample)) != len(sample):
            raise SystemExit("%s: duplicate sample events" % cid)
        if not set(expected) <= set(sample):
            raise SystemExit("%s: expected match not in sample" % cid)
        case = {"mark": MARK, "id": cid, "description": desc,
                "events": [by_uid[u] for u in sample], "expected": expected}
        path = os.path.join(out_dir, cid + ".json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(case, f, indent=1, ensure_ascii=False)
            f.write("\n")
        written.append(cid)
    print("generated %d cases: %s" % (len(written), ", ".join(written)))


if __name__ == "__main__":
    main()