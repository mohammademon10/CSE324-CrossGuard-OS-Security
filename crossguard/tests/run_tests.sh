#!/usr/bin/env bash
# Offline tests: no root, no firewall. Uses fixture logs and a fake /proc. Run: bash tests/run_tests.sh
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T=$(mktemp -d); pass=0; fail=0
ok()   { echo "PASS: $1"; pass=$((pass+1)); }
bad()  { echo "FAIL: $1"; fail=$((fail+1)); }

mkconf() {   # mkconf <name> : fresh state + config in $T/<name>
  local d="$T/$1"; mkdir -p "$d/proc" "$d/state" "$d/log"
  : > "$d/auth.log"; : > "$d/kern.log"; : > "$d/audit.log"; : > "$d/win.log"
  sed -e "s#^LOG_AUTH=.*#LOG_AUTH=$d/auth.log#" -e "s#^LOG_KERN=.*#LOG_KERN=$d/kern.log#" \
      -e "s#^AUDIT_LOG=.*#AUDIT_LOG=$d/audit.log#" -e "s#^WIN_LOG=.*#WIN_LOG=$d/win.log#" \
      -e "s#^STATE_DIR=.*#STATE_DIR=$d/state#" -e "s#^LOG_DIR=.*#LOG_DIR=$d/log#" \
      -e "s#^PROC_ROOT=.*#PROC_ROOT=$d/proc#" -e "s#^DRY_RUN=.*#DRY_RUN=1#" \
      -e 's#^WHITELIST=.*#WHITELIST="10.0.0.99"#' "$ROOT/etc/crossguard.conf" > "$d/conf"
  echo "$d"
}
run() { CROSSGUARD_CONF="$1/conf" NOW_OVERRIDE="${2:-1000000}" CG_QUIET=1 bash "$ROOT/bin/crossguard.sh" --once >/dev/null 2>&1; }
fail_lines() { local ip="$1" n="$2" i; for i in $(seq "$n"); do
  echo "Nov 22 10:00:0$i host sshd[1$i]: Failed password for root from $ip port 4$i ssh2"; done; }

# T1: SSH brute force from 6 failures -> BAN
d=$(mkconf t1); run "$d"; fail_lines 203.0.113.5 6 >> "$d/auth.log"; run "$d" 1000010
grep -q "BAN | ip=203.0.113.5" "$d/log/alerts.log" && ok "T1 brute force is banned" || bad "T1 brute force is banned"

# T2: benign user with 2 typos -> no ban
d=$(mkconf t2); run "$d"; fail_lines 198.51.100.7 2 >> "$d/auth.log"; run "$d" 1000010
grep -q BAN "$d/log/alerts.log" 2>/dev/null && bad "T2 typos are not banned" || ok "T2 typos are not banned"

# T3: slow attacker: 3 failures, then 3 more after 5 half-lives -> score decayed, no ban
d=$(mkconf t3); run "$d"; fail_lines 198.51.100.8 3 >> "$d/auth.log"; run "$d" 1000010
fail_lines 198.51.100.8 3 >> "$d/auth.log"; run "$d" 1000400
grep -q BAN "$d/log/alerts.log" 2>/dev/null && bad "T3 decay prevents slow-drip ban" || ok "T3 decay prevents slow-drip ban"

# T4: whitelisted admin IP is never banned
d=$(mkconf t4); run "$d"; fail_lines 10.0.0.99 8 >> "$d/auth.log"; run "$d" 1000010
grep -q "BAN | ip=10.0.0.99" "$d/log/alerts.log" 2>/dev/null && bad "T4 whitelist respected" || ok "T4 whitelist respected"

# T5: port scan log lines -> BAN
d=$(mkconf t5); run "$d"; echo "kernel: CG-SCAN: IN=eth0 SRC=192.0.2.44 DST=10.0.0.5 PROTO=TCP" >> "$d/kern.log"; run "$d" 1000010
grep -q "BAN | ip=192.0.2.44" "$d/log/alerts.log" && ok "T5 port scan is banned" || bad "T5 port scan is banned"

# T6: Windows agent failed logons (4625) with correct token -> BAN; wrong token ignored
d=$(mkconf t6); run "$d"
for i in 1 2 3 4 5; do echo "change-me|1000005|WIN-PC|4625|192.0.2.77|admin" >> "$d/win.log"; echo "wrong|1000005|WIN-PC|4625|192.0.2.78|admin" >> "$d/win.log"; done
run "$d" 1000010
{ grep -q "BAN | ip=192.0.2.77" "$d/log/alerts.log" && ! grep -q "192.0.2.78" "$d/log/alerts.log"; } && ok "T6 Windows events used, bad token ignored" || bad "T6 Windows events used, bad token ignored"

# T7/T8: cross-check. Fake /proc: btime=1000000, HZ=100.
d=$(mkconf t7)
echo "btime 1000000" > "$d/proc/stat"
mkproc() { mkdir -p "$d/proc/$1"; echo "$1 ($2) S $3 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 $4 0 0" > "$d/proc/$1/stat"; }
mkproc 200 bash 1 100000     # started at 1001000, audited
mkproc 300 evil 1 100000     # started at 1001000, NOT audited
mkproc 301 child 200 100000  # forked child of audited pid 200 (no execve of its own) -> ok
mkproc 400 young 1 199990    # started 1001999: younger than MIN_PROC_AGE at now=1002000
echo 'type=SYSCALL msg=audit(1000500.100:7): arch=c000003e syscall=59 success=yes pid=200 ppid=1 comm="bash" key="cg_exec"' > "$d/audit.log"
run "$d" 1002000
{ ! grep -q "UNAUDITED_PROCESS" "$d/log/alerts.log" 2>/dev/null; } && ok "T7a single mismatch is not alerted (persistence rule)" || bad "T7a single mismatch is not alerted (persistence rule)"
run "$d" 1002005
grep -q "UNAUDITED_PROCESS | pid=300" "$d/log/alerts.log" && ok "T7 unaudited process detected after it persists" || bad "T7 unaudited process detected after it persists"
{ ! grep -q "pid=200 " "$d/log/alerts.log" && ! grep -q "pid=301 " "$d/log/alerts.log" && ! grep -q "pid=400 " "$d/log/alerts.log"; } \
  && ok "T8 audited/child/young processes not flagged" || bad "T8 audited/child/young processes not flagged"
run "$d" 1002010
[ "$(grep -c 'UNAUDITED_PROCESS | pid=300' "$d/log/alerts.log")" = 1 ] && ok "T7b alert is raised only once" || bad "T7b alert is raised only once"
head -1 "$d/log/alerts.csv" | grep -q "epoch,severity,type,detail" && ok "T12 alerts.csv written for the evaluation scripts" || bad "T12 alerts.csv written"

# T11: auditd lost events -> cross-check suppressed, loss alert raised
d=$(mkconf t11); echo "btime 1000000" > "$d/proc/stat"
mkproc() { mkdir -p "$d/proc/$1"; echo "$1 ($2) S $3 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 $4 0 0" > "$d/proc/$1/stat"; }
mkproc 300 evil 1 100000
echo 'type=SYSCALL msg=audit(1000500.100:7): pid=200 ppid=1 key="cg_exec"' > "$d/audit.log"
sed -i "s#^AUDIT_STATUS_FILE=.*#AUDIT_STATUS_FILE=$d/auditstatus#" "$d/conf"
printf 'enabled 1\nlost 0\n' > "$d/auditstatus"; run "$d" 1002000
printf 'enabled 1\nlost 25\n' > "$d/auditstatus"; run "$d" 1002005; run "$d" 1002010
grep -q "AUDIT_EVENTS_LOST" "$d/log/alerts.log" && ok "T11a lost audit events are reported" || bad "T11a lost audit events are reported"
{ ! grep -q "UNAUDITED_PROCESS" "$d/log/alerts.log" 2>/dev/null; } && ok "T11b cross-check suppressed while auditd loses events" || bad "T11b cross-check suppressed while auditd loses events"

# T9: audit log truncated (tampering simulation) -> AUDIT_LOG_SHRUNK
d=$(mkconf t9); echo "btime 1000000" > "$d/proc/stat"
for i in $(seq 50); do echo 'type=SYSCALL msg=audit(1000500.100:7): pid=1 key="cg_exec"'; done > "$d/audit.log"
run "$d" 1002000; : > "$d/audit.log"; run "$d" 1002010
grep -q AUDIT_LOG_SHRUNK "$d/log/alerts.log" && ok "T9 truncated audit log detected" || bad "T9 truncated audit log detected"

# T10: executable in /tmp flagged
d=$(mkconf t10); echo "btime 1000000" > "$d/proc/stat"; mkdir -p "$d/proc/500"; ln -s /tmp/x.sh "$d/proc/500/exe"
echo 'type=SYSCALL msg=audit(1000500.100:7): pid=1 key="cg_exec"' > "$d/audit.log"
run "$d" 1002000
grep -q "EXEC_FROM_TMP | pid=500" "$d/log/alerts.log" && ok "T10 exec from /tmp flagged" || bad "T10 exec from /tmp flagged"

echo "---- $pass passed, $fail failed"; rm -rf "$T"; [ "$fail" -eq 0 ]
