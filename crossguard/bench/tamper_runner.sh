#!/usr/bin/env bash
# Run on the SERVER (root) with CrossGuard active. For each tamper scenario: apply it, wait for the expected alert in
# /var/log/crossguard/alerts.csv, record time-to-alert, then restore. Results -> tamper_results.csv
# For fail2ban / BFD / CrowdSec the same scenarios are applied but you must check their logs by hand (they have no such alert).
# Usage: tamper_runner.sh [timeout-seconds]
set -u
TO="${1:-120}"; CSV=/var/log/crossguard/alerts.csv; OUT=tamper_results.csv
HERE="$(cd "$(dirname "$0")/.." && pwd)"
echo "scenario,expected_alert,detected,seconds_to_alert" > "$OUT"
run_case() {   # name expected_type
  local name="$1" exp="$2" t0 deadline hit
  t0=$(date +%s); "$HERE/tests/simulate_tamper.sh" "$name" >/dev/null 2>&1
  deadline=$(( t0 + TO )); hit=""
  while [ "$(date +%s)" -lt "$deadline" ]; do
    hit=$(awk -F, -v t0="$t0" -v ty="$exp" '$1 >= t0 && $3 == ty { print $1; exit }' "$CSV" 2>/dev/null)
    [ -n "$hit" ] && break; sleep 2
  done
  if [ -n "$hit" ]; then echo "$name,$exp,yes,$((hit - t0))" >> "$OUT"; else echo "$name,$exp,no,$TO" >> "$OUT"; fi
  echo "$name -> ${hit:+detected}${hit:-NOT detected}"
}
run_case truncate AUDIT_LOG_SHRUNK; [ -f /root/audit.backup ] && cp /root/audit.backup /var/log/audit/audit.log
run_case stop AUDITD_DOWN;          systemctl start auditd
run_case norule UNAUDITED_PROCESS;  augenrules --load >/dev/null 2>&1; pkill -f "sleep 600" 2>/dev/null
echo "saved $OUT"
