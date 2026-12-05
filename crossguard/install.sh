#!/usr/bin/env bash
# Install on Ubuntu Server (run as root): sudo ./install.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
apt-get update -y && apt-get install -y auditd nftables socat
install -d /opt/crossguard && cp -r bin lib etc tests bench /opt/crossguard/ && chmod +x /opt/crossguard/bin/*.sh /opt/crossguard/tests/*.sh /opt/crossguard/bench/*.sh
# audit rule: record every execve (the "second witness" used by the cross-check)
cat > /etc/audit/rules.d/crossguard.rules <<'RULES'
-a always,exit -F arch=b64 -S execve -k cg_exec
-a always,exit -F arch=b32 -S execve -k cg_exec
RULES
augenrules --load || true
cp systemd/crossguard.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now auditd nftables
echo "Edit /opt/crossguard/etc/crossguard.conf (WHITELIST, WIN_TOKEN), then:"
echo "  systemctl enable --now crossguard"
