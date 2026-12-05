#!/usr/bin/env bash
# Run on the UBUNTU SERVER (root). Leaves exactly ONE tool active and clears all bans/state.
# Usage: server_reset.sh crossguard|fail2ban|crowdsec|none
# BFD: install it from github.com/rfxn/brute-force-detection and follow its docs; if it runs from
# cron or a service, add the stop/start commands for your install where marked below.
set -u
TOOL="${1:?crossguard|fail2ban|crowdsec|none}"
stop_all() {
  systemctl stop crossguard 2>/dev/null
  systemctl stop fail2ban   2>/dev/null
  systemctl stop crowdsec crowdsec-firewall-bouncer 2>/dev/null
  # BFD: add your stop command here (e.g. remove its cron entry)
}
clear_bans() {
  nft flush set inet crossguard blacklist 2>/dev/null
  fail2ban-client unban --all 2>/dev/null
  cscli decisions delete --all 2>/dev/null
  : > /var/lib/crossguard/scores 2>/dev/null; : > /var/lib/crossguard/banned 2>/dev/null
}
stop_all; clear_bans
case "$TOOL" in
  crossguard) systemctl start crossguard ;;
  fail2ban)   systemctl start fail2ban ;;
  crowdsec)   systemctl start crowdsec crowdsec-firewall-bouncer ;;
  none)       : ;;
esac
sleep 3; echo "active tool: $TOOL"
