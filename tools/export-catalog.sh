#!/usr/bin/env bash
# Ideolect · Pencore | pencore-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect)
# Regenerate testdata/ocsf-catalog.json and testdata/cases with the real core exporter.
#
#   PENCORE_BIN=/path/to/pencore tools/export-catalog.sh
#
# PENCORE_BIN must be a binary built from Ideolect/Pencore `main`. The script never edits the
# source documents: it converts the JSON plane-event fixture to the JSON Lines that
# `pencore siem export --events` reads, exports both inputs as OCSF, and asks the real
# exporter to validate every record. Finding timestamps come from the export run; the
# metadata.uid values are stable. No network endpoint is contacted.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${PENCORE_BIN:?set PENCORE_BIN to a pencore binary built from core main}"
[ -x "$PENCORE_BIN" ] || { echo "SOLUTION: PENCORE_BIN is not executable: $PENCORE_BIN" >&2; exit 1; }
command -v python3 >/dev/null || { echo "SOLUTION: install Python 3" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 - "$tmp/events.jsonl" <<'PY'
import json, sys
src = json.load(open("testdata/source/plane-events.json"))["events"]
with open(sys.argv[1], "w") as f:
    for event in src:
        f.write(json.dumps(event) + "\n")
PY
"$PENCORE_BIN" siem export --findings testdata/source/scan-findings.json --format ocsf -o "$tmp/findings-ocsf.jsonl"
"$PENCORE_BIN" siem export --events "$tmp/events.jsonl" --format ocsf -o "$tmp/events-ocsf.jsonl"
python3 - "$tmp/findings-ocsf.jsonl" "$tmp/events-ocsf.jsonl" <<'PY'
import json, sys
mark = "Ideolect · Pencore | pencore-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect)"
events = []
for path in sys.argv[1:]:
    with open(path) as f:
        for line in f:
            if line.strip():
                events.append(json.loads(line))
events.sort(key=lambda e: e["metadata"]["uid"])
with open("testdata/ocsf-catalog.json", "w") as f:
    json.dump({"mark": mark, "events": events}, f, indent=1, ensure_ascii=False)
    f.write("\n")
print("exported %d OCSF records" % len(events))
PY
python3 tools/generate-cases.py