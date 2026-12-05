#!/usr/bin/env bash
# Run on the ATTACKER VM right after starting an attack: polls the target SSH port and
# prints how many seconds until connections are dropped (= ban took effect).
# Usage: detection_latency.sh <target-ip> [port]   (needs the t0 written by attack_sim.sh)
T="${1:?target}"; PORT="${2:-22}"; t0=$(sed 's/t0=//' /tmp/attack_t0)
while nc -z -w1 "$T" "$PORT" 2>/dev/null; do sleep 0.2; done
t1=$(date +%s.%N)
awk -v a="$t0" -v b="$t1" 'BEGIN { printf "detection+ban latency: %.2f s\n", b - a }'
