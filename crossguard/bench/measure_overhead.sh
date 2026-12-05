#!/usr/bin/env bash
# Samples CPU% and RSS of a process (by name pattern) once per second. CSV -> stdout.
# Usage: measure_overhead.sh <pattern> <seconds>   e.g.  measure_overhead.sh crossguard.sh 120 > cg_idle.csv
P="${1:?pattern}"; N="${2:-60}"
echo "t,cpu_percent,rss_kb"
for t in $(seq "$N"); do
  ps -eo pcpu,rss,args | awk -v p="$P" -v t="$t" '$0 ~ p && $0 !~ /measure_overhead/ { c += $1; m += $2 } END { printf "%d,%.1f,%d\n", t, c, m }'
  sleep 1
done
