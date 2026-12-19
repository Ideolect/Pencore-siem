#!/usr/bin/env bash
# Ideolect · Securenetes | securenetes-siem | SPDX-License-Identifier: Apache-2.0 | (c) 2026 Mahammadali Palsaniya (Ideolect)
# Every tracked text file carries the Ideolect · Securenetes mark (licence texts and binary archives excepted).
set -euo pipefail
mark="Ideolect · Securenetes"
fail=0
while IFS= read -r f; do
  case "$f" in
    LICENSE|*.zip|*.png|*.jpg|*.svg|*.ico) continue ;;
  esac
  if ! grep -qF "$mark" "$f"; then
    echo "SOLUTION: add the Ideolect · Securenetes header to $f (copy it from any other file in this repository)"
    fail=1
  fi
done < <(git ls-files)
if [ "$fail" -ne 0 ]; then exit 1; fi
echo "PASS: every tracked file carries the mark"
