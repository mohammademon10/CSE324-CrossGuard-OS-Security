#!/usr/bin/env bash
# Run on the UBUNTU SERVER (root). Installs the comparison tools with comparable SSH settings.
# Fairness rule: same threshold (5 failures), same ban time (600 s) for every tool where possible.
set -u
apt-get install -y fail2ban git
cat > /etc/fail2ban/jail.d/cg-bench.local <<'JAIL'
[sshd]
enabled  = true
maxretry = 5
findtime = 60
bantime  = 600
JAIL
systemctl enable fail2ban

# Brute Force Detection (BFD, Bash): install per its README. Record the version/commit in your report.
[ -d /opt/bfd-src ] || git clone https://github.com/rfxn/brute-force-detection /opt/bfd-src
echo "BFD cloned to /opt/bfd-src: run its install.sh, then set trigger=5 and use the nftables backend (see its docs)."

echo "CrowdSec: install from the official docs (add repo, install 'crowdsec' and the nftables firewall bouncer)."
echo "Then set its SSH scenario threshold as close to 5 failures / 600 s ban as the scenario allows, and"
echo "WRITE DOWN every difference from the other tools: unequal settings must be stated in the paper."
systemctl disable --now fail2ban 2>/dev/null   # only the tool under test may run
