#!/usr/bin/env bash
# Shared helpers for CrossGuard
CG_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONF="${CROSSGUARD_CONF:-$CG_ROOT/etc/crossguard.conf}"
# shellcheck disable=SC1090
source "$CONF"

NOW() { echo "${NOW_OVERRIDE:-$(date +%s)}"; }

init_dirs() { mkdir -p "$STATE_DIR" "$LOG_DIR"; touch "$STATE_DIR/scores" "$STATE_DIR/banned"; }

# alert <severity> <type> <detail>  -> alerts.log (one line per alert)
alert() {
  local line
  line="$(date -d "@$(NOW)" '+%F %T' 2>/dev/null || date '+%F %T') | $1 | $2 | $3"
  echo "$line" >> "$LOG_DIR/alerts.log"
  # machine-readable copy for the evaluation scripts: epoch,severity,type,detail (commas removed)
  [ -s "$LOG_DIR/alerts.csv" ] || echo "epoch,severity,type,detail" > "$LOG_DIR/alerts.csv"
  echo "$(NOW),$1,$2,${3//,/;}" >> "$LOG_DIR/alerts.csv"
  [ "${CG_QUIET:-0}" = 1 ] || echo "$line"
}

is_whitelisted() { local ip="$1" w; for w in $WHITELIST; do [ "$ip" = "$w" ] && return 0; done; return 1; }

# read_new <file> <name> : print bytes appended since last call (handles rotation)
read_new() {
  local f="$1" name="$2" offf="$STATE_DIR/off.$2" off size
  [ -r "$f" ] || return 0
  size=$(stat -c %s "$f")
  off=$(cat "$offf" 2>/dev/null || echo "$size")   # first run: start at end of file
  [ "$off" -gt "$size" ] && off=0                  # file rotated/truncated
  tail -c +"$((off + 1))" "$f"
  echo "$size" > "$offf"
}
