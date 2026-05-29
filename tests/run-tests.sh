#!/usr/bin/env bash
# Reproducible test harness for aws-posture-scan (offline scoring engine).
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
PASS=0; FAIL=0
ok()  { printf '  PASS  %s\n' "$1"; PASS=$((PASS+1)); }
bad() { printf '  FAIL  %s\n' "$1"; FAIL=$((FAIL+1)); }
FIX="$(mktemp -d)"; trap 'rm -rf "$FIX"' EXIT

echo "== bash syntax =="
for f in bash/*.sh tests/run-tests.sh; do bash -n "$f" && ok "bash -n $f" || bad "bash -n $f"; done

echo "== controls + sample valid json =="
python3 -c 'import json;json.load(open("controls/aws-cis.json"));json.load(open("examples/aws-snapshot.json"));print("ok")' >/dev/null 2>&1 \
  && ok "controls/sample parse" || bad "controls/sample json"

echo "== landing page present =="
{ [ -f web/index.html ] && grep -q 'AWS' web/index.html; } && ok "web/index.html present" || bad "web/index.html"

echo "== powershell scoring engine =="
if command -v pwsh >/dev/null 2>&1; then
  pwsh -NoProfile -Command "\$e=\$null;[void][System.Management.Automation.Language.Parser]::ParseFile('$ROOT/powershell/Invoke-AwsPostureScan.ps1',[ref]\$null,[ref]\$e);exit([int][bool]\$e)" \
    && ok "parse Invoke-AwsPostureScan.ps1" || bad "parse scorer"
  out=$(pwsh -NoProfile -File powershell/Invoke-AwsPostureScan.ps1 -SnapshotPath examples/aws-snapshot.json -Format json 2>/dev/null || true)
  printf '%s' "$out" | python3 -c 'import sys,json;d=json.load(sys.stdin);assert d["summary"]["fail"]>0 and d["summary"]["pass"]>0;assert d["grade"] in "ABCDF";print("ok")' >/dev/null 2>&1 \
    && ok "scores sample (pass+fail+grade)" || bad "score json"
  html=$(pwsh -NoProfile -File powershell/Invoke-AwsPostureScan.ps1 -SnapshotPath examples/aws-snapshot.json -Format html 2>/dev/null || true)
  printf '%s' "$html" | grep -q '<table' && ok "html report renders" || bad "html report"
  pwsh -NoProfile -File powershell/Invoke-AwsPostureScan.ps1 -SnapshotPath examples/aws-snapshot.json -Format html -OutFile "$FIX/r.html" >/dev/null 2>&1
  { [ -f "$FIX/r.html" ] && grep -q 'AWS Security Posture' "$FIX/r.html"; } && ok "writes report to file" || bad "outfile"
else
  echo "  SKIP  pwsh not installed"
fi

echo; echo "Result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
