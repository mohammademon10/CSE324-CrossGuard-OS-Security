#!/usr/bin/env bash
# Run on the ATTACKER or a client VM. False-positive test: a legitimate user mistypes the password a few times,
# then logs in correctly. Records whether the user is still able to connect afterwards (wrongly banned = FP).
# Needs: sshpass, a real lab account.  Usage: benign_users.sh <server> <user> <good-pass> <runs> <typos>
set -u
S="${1:?server}"; U="${2:?user}"; P="${3:?password}"; R="${4:-10}"; TY="${5:-2}"
OUT="benign_${TY}typos.csv"; echo "run,typos,login_ok,still_reachable,epoch" > "$OUT"
for r in $(seq "$R"); do
  for t in $(seq "$TY"); do sshpass -p "wrong$t" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 "$U@$S" true 2>/dev/null; sleep 1; done
  if sshpass -p "$P" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 "$U@$S" true 2>/dev/null; then ok=yes; else ok=no; fi
  if timeout 2 bash -c "exec 3<>/dev/tcp/$S/22" 2>/dev/null; then reach=yes; else reach=no; fi
  echo "$r,$TY,$ok,$reach,$(date +%s)" >> "$OUT"; echo "run $r: login_ok=$ok reachable=$reach"
  sleep 70          # longer than the score half-life, so runs are independent; ask the server to unban if needed
done
echo "saved $OUT   (wrongly banned run = login_ok=no and reachable=no)"
