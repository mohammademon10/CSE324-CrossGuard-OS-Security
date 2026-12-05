#!/usr/bin/env bash
# Run on the ATTACKER (Kali). Repeats the SSH brute-force test for one tool and appends results to a CSV.
# Needs: key-based SSH as root to the server (for reset only), hydra, nc.
# Usage: run_experiment.sh <server-ip> <tool> <runs> [wordlist]
#   e.g. run_experiment.sh 192.168.56.10 crossguard 10 > /dev/null   (results go to results_<tool>.csv)
set -u
S="${1:?server ip}"; TOOL="${2:?tool}"; RUNS="${3:-10}"; WL="${4:-/usr/share/wordlists/rockyou.txt}"
OUT="results_${TOOL}.csv"; TIMEOUT=120
[ -f "$OUT" ] || echo "tool,run,latency_s,status,epoch_start" > "$OUT"
for r in $(seq "$RUNS"); do
  ssh "root@$S" "/opt/crossguard/bench/server_reset.sh $TOOL" >/dev/null 2>&1 || { echo "reset failed"; exit 1; }
  sleep 10                                            # let the tool settle
  t0=$(date +%s.%N)
  hydra -l root -P "$WL" -t 4 "ssh://$S" >/dev/null 2>&1 &
  hp=$!; status=detected
  while nc -z -w1 "$S" 22 2>/dev/null; do
    sleep 0.2
    if awk -v a="$t0" -v b="$(date +%s.%N)" -v m="$TIMEOUT" 'BEGIN{exit !(b-a>m)}'; then status=missed; break; fi
  done
  t1=$(date +%s.%N); kill "$hp" 2>/dev/null; wait "$hp" 2>/dev/null
  lat=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.2f", b-a}')
  echo "$TOOL,$r,$lat,$status,${t0%.*}" >> "$OUT"; echo "run $r: $status in ${lat}s"
  sleep 15
done
echo "saved $OUT"
