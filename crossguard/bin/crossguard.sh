#!/usr/bin/env bash
# CrossGuard main loop. Usage: crossguard.sh [--once]
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
for f in common detect respond crosscheck; do source "$HERE/lib/$f.sh"; done
init_dirs

cycle() {
  local n="$1" hits
  # 1) collect events from every source, normalise to "<ip> <weight>"
  hits=$( { read_new "$LOG_AUTH" auth | parse_ssh
            read_new "$LOG_KERN" kern | parse_scan
            read_new "$WIN_LOG"  win  | parse_windows; } | score_events)
  # 2) respond
  [ -n "$hits" ] && while read -r ip score; do ban_ip "$ip" "$score" "failed-logins-or-scan"; done <<< "$hits"
  # 3) periodic cross-validation
  if [ $(( n % CHECK_EVERY )) -eq 0 ]; then
    check_audit_health; check_proc_vs_audit; check_suspicious_proc
  fi
}

setup_firewall
if [ "${1:-}" = "--once" ]; then cycle 0; exit 0; fi
alert INFO START "CrossGuard started (interval=${INTERVAL}s dry_run=$DRY_RUN)"
n=0; while true; do cycle "$n"; n=$((n + 1)); sleep "$INTERVAL"; done
