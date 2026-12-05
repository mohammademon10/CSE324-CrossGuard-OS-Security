# CrossGuard v0.2 (OS Lab project / conference paper)

Bash-based intrusion detection and auto-response for Linux. It scores SSH, port-scan and Windows failed-logon
events per address (exponential decay), bans offenders with timed nftables rules, and cross-checks independent
evidence (auth logs, /proc, auditd) to flag incomplete or tampered audit evidence. A PowerShell agent forwards
Windows failed logons to the Linux server (engineering feature, bans apply to the Linux server only).

## v0.2 changes (from the literature review)
- Cross-check alerts need the mismatch to persist for `PERSIST_CYCLES` checks (default 2), and are suppressed while auditd reports lost events (`auditctl -s` lost counter).
- `alerts.csv` (epoch,severity,type,detail) for the evaluation scripts.
- New tests/scripts: distributed low-rate attack, benign-user false-positive test, process-churn load, tamper runner, results summariser.

## Verification status (be honest in the report)
| Part | Status |
|---|---|
| Detection, decay, whitelist, scan and Windows parsing, cross-check logic, persistence, lost-event suppression | 15 offline tests pass (`bash tests/run_tests.sh`) |
| bench/summarize.py | smoke-tested on throwaway data only |
| nftables rules, auditd rule, systemd, install.sh, socat receiver, Windows agent, all attack / benchmark / tamper scripts | **written, NOT yet run on a real VM** |
| eBPF witness | not implemented |
| Benchmark results | **none yet** |

## Layout
etc/ settings | lib/ detect, respond, crosscheck | bin/ main loop and Windows receiver | windows/agent.ps1 |
tests/ offline tests, attack and tamper simulations | bench/ experiment, overhead, benign, churn, tamper, summary scripts

## Quick start (Ubuntu Server VM, root)
1. Copy the folder to the VM; `bash tests/run_tests.sh` (expect 15 passed); `sudo ./install.sh`
2. Edit `/opt/crossguard/etc/crossguard.conf`: put your admin/host IP in `WHITELIST`, set `WIN_TOKEN`.
3. Try `DRY_RUN=1` first; then `sudo systemctl enable --now crossguard`; watch `tail -f /var/log/crossguard/alerts.log`
4. Follow the testing guideline document for the full experiment plan.

## Known limitations (state these in the paper)
IPv4 only; per-address scoring is rate-based and can miss distributed or low-rate attacks; user-space cross-view checks can be defeated by a kernel-level attacker or by an attacker who tampers with auditd's process memory;
no cryptographic log protection (unlike tamper-evident logging systems); Windows agent uses plain TCP and a shared token (lab grade).
