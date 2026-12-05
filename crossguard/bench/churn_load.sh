#!/usr/bin/env bash
# Run on the SERVER. Generates process churn (many short-lived processes) to test the cross-check's own false alarms
# and auditd event loss. Optionally lower the audit backlog first:  auditctl -b 64   (restore: auditctl -b 8192)
# Usage: churn_load.sh <seconds> <execs-per-second>
set -u
D="${1:-60}"; R="${2:-200}"; end=$(( $(date +%s) + D ))
echo "lost_before=$(auditctl -s 2>/dev/null | awk '/^lost/ {print $2}')"
while [ "$(date +%s)" -lt "$end" ]; do
  for i in $(seq "$R"); do /bin/true & done; wait; sleep 1
done
echo "lost_after=$(auditctl -s 2>/dev/null | awk '/^lost/ {print $2}')"
