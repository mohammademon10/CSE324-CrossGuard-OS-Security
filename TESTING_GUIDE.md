# CrossGuard v0.2 — Complete Lab Testing & Benchmark Guide

This guide lists every setup step, functional test, tamper test, baseline comparison, benchmark, and evidence file needed to validate **CrossGuard v0.2** and collect all real data for the paper.

> **Rules to follow throughout:**
> 1. **Never invent or estimate numbers.** Save raw terminal output and CSVs for every run. If a test fails or cannot run, save the error or mark it `NOT RUN`.
> 2. **Lab-only network.** Run attacks/scans only between your VirtualBox VMs on the Host-Only network (`192.168.56.0/24`).
> 3. **Always whitelist your admin/SSH IP, Host-Only gateway, and Ubuntu IP** in `crossguard.conf` before enabling `DRY_RUN=0`.
> 4. **One defense tool active at a time** during benchmarks (always reset with `server_reset.sh`).
> 5. **Keep all runs and outliers** (including `missed` runs). Report spread (median, mean, std, min, max), not just averages.
> 6. **Log every code/config fix** (file, line, reason, before/after) in `evidence/errors/CHANGELOG.md` and re-run `bash tests/run_tests.sh` (must stay 15/15 passed).

---

## 0. Lab Variables (Fill These In Before Starting)

```bash
export UBUNTU_IP="192.168.56.101"    # Target Ubuntu Server VM
export KALI_IP="192.168.56.102"      # Attacker Kali VM
export HOST_ONLY_GW="192.168.56.1"   # VirtualBox Host-Only adapter
export KALI_IFACE="eth0"             # Kali interface on 192.168.56.x (check with: ip -4 addr)
export LAB_USER="labuser"            # Non-root test user on Ubuntu
export LAB_PASS="Lab#12345"          # Lab-only password for LAB_USER
export WL="/usr/share/wordlists/rockyou.txt"
```

---

## 1. Evidence Folder Structure

Create/use the `evidence/` folder alongside `crossguard/`:

```text
evidence/
  00_environment/    # OS/tool versions, VM specs, configs used, settings_table.md
  01_setup/          # install.sh logs, offline test output, pre-flight checks
  02_functional/     # F1-F7 raw outputs and alerts.log excerpts
  03_tamper/         # tamper_results.csv (all 5 runs) and observations
  04_benchmark/      # results_<tool>.csv, benign_*.csv, overhead_*.csv, distributed_*.csv, churn logs
  05_charts/         # results_summary.csv, latency_boxplot.png, overhead/FP/tamper/distributed charts
  06_screenshots/    # Fig_01_*.png ... Fig_22_*.png (or terminal text if GUI capture unavailable)
  errors/            # Failures, fixes, and CHANGELOG.md
  README_index.md    # Table: file -> what it proves -> paper section
  MANUAL_SCREENSHOTS.md
```

Save terminal sessions with `| tee <logfile>` or `script -q <logfile>`.

---

## 2. Phase 1: Ubuntu Server Setup (Target VM)

Run these commands on the **Ubuntu VM** (unless marked otherwise).

### 2.1 Record Environment
Save to `evidence/00_environment/ubuntu_env.txt`:
```bash
{
  cat /etc/os-release
  uname -r
  nft --version
  auditctl -v
  lscpu | head -n 15
  free -h
  ip -4 addr
} | tee ubuntu_env.txt
```
Also record Kali's `uname -r`, `hydra -h | head -n 2`, `nmap --version`, and `ip -4 addr` into `evidence/00_environment/kali_env.txt`.

### 2.2 Run Offline Unit Tests (Must Pass 15/15)
```bash
cd /path/to/crossguard
bash tests/run_tests.sh | tee ../evidence/01_setup/offline_tests.log
```
**Pass condition:** `15 passed, 0 failed`. Capture screenshot **Fig_03**.

### 2.3 Verify Prerequisites (`openssh-server`, `rsyslog`, `auditd`, `nftables`, `LAB_USER`)
```bash
sudo apt-get update
sudo apt-get install -y openssh-server rsyslog auditd audispd-plugins nftables socat
sudo systemctl enable --now ssh rsyslog auditd nftables

# Check logs exist:
ls -l /var/log/auth.log /var/log/kern.log /var/log/audit/audit.log

# Create LAB_USER if not present:
id "$LAB_USER" || sudo useradd -m -s /bin/bash "$LAB_USER"
echo "$LAB_USER:$LAB_PASS" | sudo chpasswd
```
> If your distro uses a different auth/kern log path, update `LOG_AUTH` / `LOG_KERN` in `/opt/crossguard/etc/crossguard.conf` and log it in `evidence/errors/CHANGELOG.md`.

### 2.4 Install & Configure CrossGuard
```bash
sudo ./install.sh | tee ../evidence/01_setup/install.log
```
Edit `/opt/crossguard/etc/crossguard.conf`:
- Set `WHITELIST="127.0.0.1 192.168.56.1 192.168.56.101"` *(include your SSH admin IP! Do NOT include `192.168.56.102` yet — Kali is the attacker).*
- Set `WIN_TOKEN="<strong-lab-token>"`
- Set `DRY_RUN=0`
- For Phase 2 functional tests only, temporarily set `BAN_TIME=60` (change back to `BAN_TIME=600` before Phase 5 benchmarks).

Restart CrossGuard:
```bash
sudo systemctl restart crossguard
```

### 2.5 Pre-Flight Checks
Save all outputs to `evidence/01_setup/preflight.log`:
```bash
{
  systemctl is-active auditd nftables crossguard
  sudo nft list table inet crossguard
  sudo auditctl -l | grep cg_exec
  tail -n 20 /var/log/crossguard/alerts.log
  head -n 2 /var/log/crossguard/alerts.csv
} | tee ../evidence/01_setup/preflight.log
```
Self-test the nftables ban path with a dummy IP (`192.0.2.99`):
```bash
sudo nft add element inet crossguard blacklist '{ 192.0.2.99 timeout 10s }'
sudo nft list set inet crossguard blacklist
sudo nft delete element inet crossguard blacklist '{ 192.0.2.99 }'
```
> **Known Risk (`scanmeter` rule):** The nftables rule (`limit rate over 15/second` + `log prefix "CG-SCAN: "`) has not yet been tested on a real kernel. If `crossguard.sh` fails to create the table/chain, fix the syntax with the smallest edit, keep the `blacklist` set working, re-run `tests/run_tests.sh` (15/15), and log the exact diff in `evidence/errors/CHANGELOG.md`.

### 2.6 Passwordless Root SSH for Benchmark Reset
`bench/run_experiment.sh` runs from **Kali** and executes:
`ssh root@<server> /opt/crossguard/bench/server_reset.sh <tool>`

On **Kali** (as the user running benchmarks):
```bash
ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
ssh-copy-id root@"$UBUNTU_IP"   # or configure PermitRootLogin prohibit-password on Ubuntu
ssh root@"$UBUNTU_IP" "/opt/crossguard/bench/server_reset.sh crossguard"
```

---

## 3. Phase 2: Functional Tests (CrossGuard Only, `BAN_TIME=60`)

Ensure only CrossGuard is running (`sudo /opt/crossguard/bench/server_reset.sh crossguard`).
Save all command outputs and matching `/var/log/crossguard/alerts.log` lines into `evidence/02_functional/`.

Create a small wordlist on **Kali** for quick tests:
```bash
head -n 300 /usr/share/wordlists/rockyou.txt > ~/small_rockyou.txt
```

### F1 — SSH Brute-Force Detection & Ban Expiry
- **Run on Kali:**
  ```bash
  hydra -l "$LAB_USER" -P ~/small_rockyou.txt -t 4 "ssh://$UBUNTU_IP" | tee f1_hydra.log
  # Verify connection is refused after ban:
  ssh -o ConnectTimeout=3 "$LAB_USER@$UBUNTU_IP"
  ```
- **Verify on Ubuntu:**
  - `grep BAN /var/log/crossguard/alerts.log` shows `BAN` for `KALI_IP`.
  - `sudo nft list set inet crossguard blacklist` shows `KALI_IP` with `timeout` / `expires`.
  - Wait >60s (`BAN_TIME=60`) and verify `KALI_IP` expires from `blacklist` and SSH works again.

### F2 — Benign User (No False Positive)
- **Run on Kali:**
  ```bash
  /path/to/crossguard/bench/benign_users.sh "$UBUNTU_IP" "$LAB_USER" "$LAB_PASS" 5 2 | tee f2_benign.log
  ```
- **Pass condition:** Every run has `login_ok=yes`, `reachable=yes`, no ban in `alerts.log`.

### F3 — Whitelisted Address
- **On Ubuntu:** Temporarily add `KALI_IP` (`192.168.56.102`) to `WHITELIST` in `/opt/crossguard/etc/crossguard.conf` and `sudo systemctl restart crossguard`.
- **On Kali:** Repeat F1 (`hydra -l "$LAB_USER" -P ~/small_rockyou.txt -t 4 "ssh://$UBUNTU_IP"`).
- **Pass condition:** `alerts.log` shows `INFO whitelist` for `KALI_IP`; no `BAN` and no entry in `nft` blacklist.
- **Cleanup:** Remove `KALI_IP` from `WHITELIST` and restart CrossGuard!

### F4 — Port Scan Detection (`nmap`)
- **Run on Kali (sudo):**
  ```bash
  sudo nmap -sS -p 1-2000 -T4 "$UBUNTU_IP" | tee f4_nmap.log
  ```
- **Pass condition (Ubuntu):** `/var/log/kern.log` contains `CG-SCAN:` lines, and `alerts.log` shows `BAN` for `KALI_IP`.

### F5 — Windows Agent *(Optional / Manual)*
If testing with a Windows VM:
1. On Ubuntu, ensure `crossguard-receiver` / socat listener is running on the configured port with `WIN_TOKEN`.
2. On Windows, run `windows/agent.ps1` pointing to `UBUNTU_IP` with matching `WIN_TOKEN`.
3. Trigger 5+ failed logons (Event ID `4625`) on Windows.
4. **Verify on Ubuntu:** `/var/log/crossguard/windows_events.log` logs the events and `alerts.log` issues a `BAN` for the offending source IP.
*(If no Windows VM is used, mark F5 and E6 as `NOT RUN` in `README_index.md`.)*

### F6 — Distributed Low-Rate Attack
- **Run on Kali (root):**
  ```bash
  sudo /path/to/crossguard/tests/attack_distributed.sh "$UBUNTU_IP" "$KALI_IFACE" 192.168.56 20 3 20 | tee f6_distributed.log
  ```
- **Pass condition:** Save the generated `distributed_*.csv`. Record honestly how many of the 20 addresses (`.201`–`.220`) were banned (`connect_after=no`), even if 0 or most are not banned.

### F7 — Tamper Persistence & Churn Suppression
1. **Persistence (`norule`):**
   - On Ubuntu (root):
     ```bash
     sudo /opt/crossguard/tests/simulate_tamper.sh norule
     ```
   - Watch `/var/log/crossguard/alerts.log` across **2 check cycles** (`CHECK_EVERY * INTERVAL = 30s` per cycle, so wait ~65s).
   - **Pass condition:** `UNAUDITED_PROCESS` appears **only after** the mismatch persists for `PERSIST_CYCLES` (2 cycles), not on the first check.
   - Restore: `sudo augenrules --load && sudo pkill -f "sleep 600"`.
2. **Churn / Lost Events (`AUDIT_EVENTS_LOST`):**
   - On Ubuntu (root):
     ```bash
     sudo auditctl -b 64
     sudo /opt/crossguard/bench/churn_load.sh 60 200 | tee f7_churn.log
     sudo auditctl -b 8192
     ```
   - **Pass condition:** `alerts.log` logs `AUDIT_EVENTS_LOST` during heavy churn, and **does NOT** raise a false `UNAUDITED_PROCESS` during that lost-event cycle.

---

## 4. Phase 3: Tamper Tests (5 Repetitions)

> **IMPORTANT:** Before starting Phase 3, take a VirtualBox snapshot of the Ubuntu VM named `clean`!

1. Ensure `BAN_TIME=600` in `/opt/crossguard/etc/crossguard.conf` and restart CrossGuard.
2. Run `tamper_runner.sh 120` **5 times** on **Ubuntu (root)** and preserve every row into `evidence/03_tamper/tamper_results.csv`:
   ```bash
   cd /opt/crossguard
   rm -f /tmp/tamper_all.csv
   for run in 1 2 3 4 5; do
     echo "=== Tamper Run $run ==="
     sudo bench/tamper_runner.sh 120
     if [ "$run" -eq 1 ]; then
       awk -v r="$run" 'NR==1 {print "run," $0} NR>1 {print r "," $0}' tamper_results.csv > /tmp/tamper_all.csv
     else
       awk -v r="$run" 'NR>1 {print r "," $0}' tamper_results.csv >> /tmp/tamper_all.csv
     fi
     sleep 15
   done
   cp /tmp/tamper_all.csv /path/to/evidence/03_tamper/tamper_results.csv
   ```
3. **Scenarios tested:**
   - `truncate` → expects `AUDIT_LOG_SHRUNK`
   - `stop` → expects `AUDITD_DOWN`
   - `norule` → expects `UNAUDITED_PROCESS`

---

## 5. Phase 4: Baseline Tools Setup (Ubuntu VM)

Install all 3 baselines on the Ubuntu VM and document exact versions & settings in `evidence/00_environment/settings_table.md`:

1. **fail2ban**
   - Install (`sudo apt-get install -y fail2ban` or see `bench/setup_baselines.sh`).
   - Configure `/etc/fail2ban/jail.local` for `[sshd]`: `enabled = true`, `maxretry = 5`, `findtime = 600` (or closest match), `bantime = 600`, `banaction = nftables-multiport` (or `nftables`).
2. **BFD (Brute Force Detection)**
   - Install from `https://github.com/rfxn/brute-force-detection` following its official docs. Record commit hash (`git rev-parse HEAD`).
   - Configure SSH rules and nftables/firewall ban command to match 5 failures / 600s ban as closely as supported.
   - **Edit `/opt/crossguard/bench/server_reset.sh`:** Add BFD's stop/start/unban commands where marked in `stop_all()`, `clear_bans()`, and `case "$TOOL"`. Log the edit in `CHANGELOG.md`.
3. **CrowdSec**
   - Install `crowdsec` and `crowdsec-firewall-bouncer-nftables` following CrowdSec's official documentation. Record version (`cscli version`).
   - Configure SSH collection (`crowdsecurity/sshd`) and nftables bouncer. Keep scenario defaults if thresholds cannot match 5/600s, and document the exact difference.
4. **Verify Isolation:**
   For each tool (`crossguard`, `fail2ban`, `bfd`, `crowdsec`), run:
   ```bash
   sudo /opt/crossguard/bench/server_reset.sh <tool>
   ```
   Confirm **only** that tool is active and a test SSH brute-force triggers a ban.

### `settings_table.md` Template (`evidence/00_environment/settings_table.md`)
Fill in real values for all 4 tools:
| Tool | Version / Commit | Threshold | Window / Decay | Ban Time | Log Source | Polling / Trigger Interval | Firewall Backend | Notes / Differences |
|---|---|---|---|---|---|---|---|---|
| CrossGuard | v0.2 | | | | | | | |
| fail2ban | | | | | | | | |
| BFD | | | | | | | | |
| CrowdSec | | | | | | | | |

---

## 6. Phase 5: Benchmarks (All 4 Tools: `crossguard`, `fail2ban`, `bfd`, `crowdsec`)

> Run tools in randomized order if possible, and record the start/end date & time of each batch.

### E1 — SSH Brute-Force Detection Latency (20 runs per tool)
Run on **Kali**:
```bash
/path/to/crossguard/bench/run_experiment.sh "$UBUNTU_IP" <tool> 20 "$WL" | tee e1_<tool>.log
```
- Produces `results_<tool>.csv`. Move all 4 CSVs to `evidence/04_benchmark/`.
- Expect ~1–3 min per run (up to several hours total). Keep `missed` runs in the CSV.

### E2 — Port-Scan Block Time (10 runs per tool that supports it)
- Repeat **F4** (`sudo nmap -sS -p 1-2000 -T4 "$UBUNTU_IP"`) 10 times per tool, resetting with `server_reset.sh <tool>` between runs and timing until port 22 is blocked (or 120s timeout).
- If a tool does not detect port scans by default, record `not supported by default`. Save to `evidence/04_benchmark/portscan_<tool>.csv`.

### E3 — False Positives (Benign Users)
Run on **Kali** for each `<tool>` (after `server_reset.sh <tool>`):
```bash
# 2 typos, 20 runs
/path/to/crossguard/bench/benign_users.sh "$UBUNTU_IP" "$LAB_USER" "$LAB_PASS" 20 2
mv benign_2typos.csv evidence/04_benchmark/benign_<tool>_2typos.csv

# Reset tool, then 3 typos, 20 runs
ssh root@"$UBUNTU_IP" "/opt/crossguard/bench/server_reset.sh <tool>"
/path/to/crossguard/bench/benign_users.sh "$UBUNTU_IP" "$LAB_USER" "$LAB_PASS" 20 3
mv benign_3typos.csv evidence/04_benchmark/benign_<tool>_3typos.csv
```
*(Wrongly banned = `login_ok=no` and `still_reachable=no`.)*

### E4 — CPU & Memory Overhead (Idle vs. Attack)
Run on **Ubuntu** for each `<tool>` (120 seconds each):
- **Process patterns:**
  - `crossguard`: `crossguard.sh`
  - `fail2ban`: `fail2ban-server`
  - `crowdsec`: `crowdsec`
  - `bfd`: `<bfd process or cron script name>`
```bash
# Idle
sudo /opt/crossguard/bench/server_reset.sh <tool>
/opt/crossguard/bench/measure_overhead.sh "<pattern>" 120 > evidence/04_benchmark/overhead_<tool>_idle.csv

# Under attack (start hydra F1 on Kali at the same time)
/opt/crossguard/bench/measure_overhead.sh "<pattern>" 120 > evidence/04_benchmark/overhead_<tool>_attack.csv
```

### E5 — Tamper Detection per Baseline Tool
With each baseline (`fail2ban`, `bfd`, `crowdsec`) active one at a time, apply `truncate`, `stop`, and `norule` (`tests/simulate_tamper.sh`). Check the tool's own logs and `journalctl` for any tamper alert, then restore. Record `yes` (with seconds) or `no sign found` in `evidence/03_tamper/tamper_matrix.csv`.

### F6 & F7 per Baseline Tool
Run **F6** (`attack_distributed.sh`) and **F7** (`churn_load.sh`) once per baseline tool under the same conditions and save logs/CSVs in `evidence/04_benchmark/`.

### E6 — Windows Delay *(Only if F5 was run)*
Compute `BAN_epoch - failed_logon_epoch` from `/var/log/crossguard/alerts.csv` across 10 repetitions.

---

## 7. Phase 6: Analysis & Charts

On a machine with `python3`, `pandas`, and `matplotlib`:
```bash
python3 crossguard/bench/summarize.py evidence/04_benchmark
mv evidence/04_benchmark/results_summary.csv evidence/05_charts/
mv evidence/04_benchmark/latency_boxplot.png evidence/05_charts/
```
Using the real CSVs in `evidence/04_benchmark/` and `evidence/03_tamper/`, also generate and save (along with the Python scripts used):
1. **Overhead bar chart** (mean CPU % and RSS KB, idle vs. attack, per tool) → `evidence/05_charts/overhead_chart.png`
2. **False-positive table** (wrongly banned / 20 runs, per tool and typo count) → `evidence/05_charts/false_positives.csv`
3. **Tamper-detection matrix** (tool × scenario: detected yes/no and seconds) → `evidence/05_charts/tamper_matrix.csv`
4. **Distributed-attack coverage** (addresses banned / 20, per tool) → `evidence/05_charts/distributed_coverage.csv`

---

## 8. Screenshots Checklist (`evidence/06_screenshots/`)

Save as `Fig_XX_name.png` (or terminal text if GUI capture is not possible, and list missing GUI shots in `MANUAL_SCREENSHOTS.md`):

- `Fig_01`: VirtualBox VM list and Host-Only network settings
- `Fig_02`: `ip a` on all VMs
- `Fig_03`: `bash tests/run_tests.sh` showing 15/15 passed
- `Fig_04`: `sudo ./install.sh` success
- `Fig_05`: `systemctl status crossguard auditd nftables`
- `Fig_06`: `sudo nft list table inet crossguard`
- `Fig_07`: `hydra` running on Kali (F1)
- `Fig_08`: `/var/log/crossguard/alerts.log` showing `BAN`
- `Fig_09`: `nft list set inet crossguard blacklist` with `timeout`
- `Fig_10`: SSH connection refused after ban
- `Fig_11`: `benign_users.sh` output (not banned)
- `Fig_12`: `nmap` scan + `CG-SCAN` / `BAN`
- `Fig_13`: Windows `agent.ps1` running *(manual, if F5 run)*
- `Fig_14`: Windows Event ID `4625` + CrossGuard alert *(manual, if F5 run)*
- `Fig_15`: `truncate` → `AUDIT_LOG_SHRUNK`
- `Fig_16`: `norule` → `UNAUDITED_PROCESS`
- `Fig_17`: `stop` → `AUDITD_DOWN`
- `Fig_18`: Each baseline tool (`fail2ban`, `bfd`, `crowdsec`) running
- `Fig_19`: `results_summary.csv`
- `Fig_20`: `latency_boxplot.png` and `overhead_chart.png`
- `Fig_21`: Distributed attack (`attack_distributed.sh`) result
- `Fig_22`: Churn test (`churn_load.sh`) showing `AUDIT_EVENTS_LOST`

---

## 9. Final Deliverable Checklist

1. Fill `evidence/README_index.md` mapping every file → what it proves → paper section (`Setup`, `Functional validation`, `Tamper detection`, `Benchmark`, `Overhead`, `Limitations`).
2. Fill `evidence/errors/CHANGELOG.md` with any code/config edits made.
3. Zip the entire `evidence/` folder (`zip -r evidence.zip evidence/`) and send it back.
