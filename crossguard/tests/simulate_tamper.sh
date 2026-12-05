#!/usr/bin/env bash
# SAFE tampering simulations, for your own lab VM only (run as root). No malware involved.
# Each scenario should make CrossGuard raise an alert (see /var/log/crossguard/alerts.log).
set -u
case "${1:?truncate|norule|stop}" in
  truncate) cp /var/log/audit/audit.log /root/audit.backup; : > /var/log/audit/audit.log
            echo "audit log truncated; restore with: cp /root/audit.backup /var/log/audit/audit.log" ;;
  norule)   auditctl -D                 # remove audit rules: new processes are no longer recorded
            sleep 600 & echo "started unaudited 'sleep' pid=$!  (wait for MIN_PROC_AGE + a check cycle)"
            echo "restore rules with: augenrules --load" ;;
  stop)     systemctl stop auditd 2>/dev/null || service auditd stop
            echo "auditd stopped; restore with: systemctl start auditd" ;;
esac
