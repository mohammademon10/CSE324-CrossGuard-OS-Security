#!/usr/bin/env bash
# Run on the ATTACKER VM (Kali) against YOUR OWN lab VM only.
# Usage: attack_sim.sh <target-ip> ssh|scan|benign
set -u
T="${1:?target ip}"; MODE="${2:?ssh|scan|benign}"
case "$MODE" in
  ssh)    echo "t0=$(date +%s.%N)" | tee /tmp/attack_t0
          hydra -l root -P /usr/share/wordlists/rockyou.txt -t 4 -f "ssh://$T" ;;   # or any wordlist
  scan)   echo "t0=$(date +%s.%N)" | tee /tmp/attack_t0
          nmap -sS -p 1-2000 -T4 "$T" ;;
  benign) for i in 1 2; do   # a user who mistypes the password twice (false-positive test)
            sshpass -p wrongpass ssh -o StrictHostKeyChecking=no "labuser@$T" true 2>/dev/null; done ;;
esac
