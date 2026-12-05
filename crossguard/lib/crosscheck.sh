#!/usr/bin/env bash
# Cross-validation: compare independent evidence sources (/proc vs auditd).
# A disagreement does NOT prove an attack; it means "a monitoring source may be incomplete".
# Noise control (see GhostBuster/Lycosid in the proposal): a mismatch must persist for
# PERSIST_CYCLES consecutive checks, and is suppressed while auditd reports lost events.

# number of events auditd reports as lost (0 if unknown)
audit_lost_count() {
  local out=""
  if [ -n "${AUDIT_STATUS_FILE:-}" ]; then out=$(cat "$AUDIT_STATUS_FILE" 2>/dev/null)
  elif command -v auditctl >/dev/null 2>&1 && [ "$PROC_ROOT" = /proc ]; then out=$(auditctl -s 2>/dev/null); fi
  echo "$out" | awk '/^lost/ {print $2; f=1} END {if (!f) print 0}'
}

# 1) Is the audit pipeline alive and intact?  Sets AUDIT_LOSS_NOW=1 when events were lost since last check
check_audit_health() {
  local sz last lost prev
  AUDIT_LOSS_NOW=0
  if ! pgrep -x auditd >/dev/null 2>&1 && [ "$PROC_ROOT" = /proc ]; then
    alert HIGH AUDITD_DOWN "auditd is not running"; fi
  if [ ! -r "$AUDIT_LOG" ]; then alert HIGH AUDIT_LOG_MISSING "$AUDIT_LOG unreadable"; return; fi
  sz=$(stat -c %s "$AUDIT_LOG"); last=$(cat "$STATE_DIR/audit.size" 2>/dev/null || echo 0)
  if [ "$sz" -lt "$last" ] && [ ! -e "$STATE_DIR/audit.rotated" ]; then
    alert HIGH AUDIT_LOG_SHRUNK "size $last -> $sz (truncated or rotated)"; fi
  echo "$sz" > "$STATE_DIR/audit.size"
  if [ "$PROC_ROOT" = /proc ] && command -v auditctl >/dev/null 2>&1; then
    auditctl -l 2>/dev/null | grep -q 'cg_exec' || alert HIGH AUDIT_RULE_MISSING "execve rule (key cg_exec) not loaded"; fi
  lost=$(audit_lost_count); prev=$(cat "$STATE_DIR/audit.lost" 2>/dev/null || echo "$lost")
  echo "$lost" > "$STATE_DIR/audit.lost"
  if [ "$lost" -gt "$prev" ]; then
    AUDIT_LOSS_NOW=1; alert MEDIUM AUDIT_EVENTS_LOST "auditd lost $((lost - prev)) events since last check (total $lost); process cross-check suppressed this cycle"; fi
}

# Keep only suspects seen in PERSIST_CYCLES consecutive cycles (alert once). stdin/stdout: "pid comm"
persist_filter() {
  local f="$STATE_DIR/suspects" new="$STATE_DIR/suspects.new" pid comm prev cnt al
  : > "$new"; touch "$f"
  while read -r pid comm; do
    [ -n "$pid" ] || continue
    prev=$(awk -v p="$pid" '$1 == p { print $2 " " $3 }' "$f")
    cnt=${prev%% *}; al=${prev##* }; [ -n "$prev" ] || { cnt=0; al=0; }
    cnt=$((cnt + 1))
    if [ "$cnt" -ge "$PERSIST_CYCLES" ] && [ "$al" = 0 ]; then echo "$pid $comm"; al=1; fi
    echo "$pid $cnt $al" >> "$new"
  done
  mv "$new" "$f"
}

# 2) Processes visible in /proc but never recorded by auditd (execve, key=cg_exec)
check_proc_vs_audit() {
  local now first pids btime
  now=$(NOW)
  [ -r "$AUDIT_LOG" ] || return 0
  if [ "${AUDIT_LOSS_NOW:-0}" = 1 ]; then : > "$STATE_DIR/suspects"; return 0; fi   # confound: auditd dropped events
  btime=$(awk '/^btime/ {print $2}' "$PROC_ROOT/stat")
  first=$(awk -F'audit\\(' '/key="cg_exec"/ { split($2, a, "."); print a[1]; exit }' "$AUDIT_LOG")
  [ -n "$first" ] || { alert MEDIUM NO_AUDIT_EXEC "no cg_exec records in audit log"; return 0; }
  pids=$(mktemp)
  awk '/key="cg_exec"/ { for (i = 1; i <= NF; i++) if ($i ~ /^pid=/) print substr($i, 5) }' "$AUDIT_LOG" | sort -u > "$pids"
  cat "$PROC_ROOT"/[0-9]*/stat 2>/dev/null | awk \
    -v btime="$btime" -v hz="$HZ" -v now="$now" -v first="$first" -v minage="$MIN_PROC_AGE" -v pf="$pids" '
    BEGIN { while ((getline l < pf) > 0) aud[l] = 1 }
    { line = $0; pid = $1; c = index(line, "("); d = 0
      for (i = length(line); i > 0; i--) if (substr(line, i, 1) == ")") { d = i; break }
      comm = substr(line, c + 1, d - c - 1); n = split(substr(line, d + 2), f, " ")
      ppid = f[2]; st = f[20]
      if (pid == 1 || pid == 2 || ppid == 2) next               # init and kernel threads
      start = btime + st / hz
      if (start < first || now - start < minage) next           # started before auditing / too young
      if (!(pid in aud) && !(ppid in aud)) print pid, comm }' |
  persist_filter |
  while read -r pid comm; do
    alert HIGH UNAUDITED_PROCESS "pid=$pid comm=$comm is running but auditd has no execve record (possible audit tampering)"
  done
  rm -f "$pids"
}

# 3) Single-source /proc heuristics: binaries in temp dirs or deleted executables
check_suspicious_proc() {
  local d pid exe
  for d in "$PROC_ROOT"/[0-9]*; do
    pid=${d##*/}; exe=$(readlink "$d/exe" 2>/dev/null) || continue
    case "$exe" in
      /tmp/*|/dev/shm/*|/var/tmp/*) alert MEDIUM EXEC_FROM_TMP "pid=$pid exe=$exe" ;;
      *"(deleted)") alert MEDIUM DELETED_EXE "pid=$pid exe=$exe" ;;
    esac
  done
}

# Optional third witness (eBPF). Not enabled by default: needs bpftrace + root.
