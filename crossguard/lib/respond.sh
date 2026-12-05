#!/usr/bin/env bash
# Response: timed IPv4 bans with nftables. Bans expire automatically.
setup_firewall() {
  if [ "$DRY_RUN" = 1 ]; then echo "[dry-run] would create nft table $NFT_TABLE"; return 0; fi
  nft list table inet "$NFT_TABLE" >/dev/null 2>&1 && return 0
  nft -f - <<NFT
table inet $NFT_TABLE {
  set blacklist { type ipv4_addr; flags timeout; }
  set scanmeter { type ipv4_addr; flags dynamic,timeout; timeout 30s; size 65535; }
  chain input {
    type filter hook input priority -10; policy accept;
    ip saddr @blacklist drop
    ct state new tcp flags syn update @scanmeter { ip saddr limit rate over 15/second } log prefix "CG-SCAN: "
  }
}
NFT
}

ban_ip() {
  local ip="$1" score="$2" reason="$3" exp now; now=$(NOW)
  if is_whitelisted "$ip"; then alert INFO whitelist "skip ban for $ip"; return 0; fi
  exp=$(awk -v ip="$ip" '$1 == ip { print $2 }' "$STATE_DIR/banned" | tail -1)
  if [ -n "$exp" ] && [ "$exp" -gt "$now" ]; then return 0; fi
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] nft add element inet $NFT_TABLE blacklist { $ip timeout ${BAN_TIME}s }"
  else
    nft add element inet "$NFT_TABLE" blacklist "{ $ip timeout ${BAN_TIME}s }" 2>>"$LOG_DIR/errors.log" \
      || { alert ERROR ban-failed "$ip"; return 1; }
  fi
  echo "$ip $((now + BAN_TIME))" >> "$STATE_DIR/banned"
  alert HIGH BAN "ip=$ip score=$score reason=$reason ttl=${BAN_TIME}s"
}
