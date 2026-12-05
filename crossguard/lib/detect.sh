#!/usr/bin/env bash
# Detection: score IPs with exponential decay; print IPs that cross BAN_SCORE.
# stdin lines: "<ip> <weight>"; stdout: "<ip> <score>" for IPs over threshold
score_events() {
  local now; now=$(NOW)
  awk -v now="$now" -v hl="$HALF_LIFE" -v th="$BAN_SCORE" -v sf="$STATE_DIR/scores" '
    BEGIN { while ((getline l < sf) > 0) { split(l, a, " "); s[a[1]] = a[2]; t[a[1]] = a[3] } }
    { ip = $1; w = $2
      if (ip in s) s[ip] = s[ip] * exp(-log(2) * (now - t[ip]) / hl); else s[ip] = 0
      s[ip] += w; t[ip] = now
      if (s[ip] >= th) hit[ip] = s[ip] }
    END {
      tmp = sf ".new"
      for (ip in s) { sc = s[ip] * exp(-log(2) * (now - t[ip]) / hl)
        if (sc >= 0.05) printf "%s %.4f %d\n", ip, sc, t[ip] > tmp }
      close(tmp)
      for (ip in hit) printf "%s %.2f\n", ip, hit[ip]
    }'
  if [ -f "$STATE_DIR/scores.new" ]; then mv "$STATE_DIR/scores.new" "$STATE_DIR/scores"; else : > "$STATE_DIR/scores"; fi
}

# SSH auth log text on stdin -> "<ip> <weight>"
parse_ssh() {
  awk -v w="$FAIL_WEIGHT" '
    /sshd/ && (/Failed password/ || /Invalid user/ || /authentication failure/) {
      done = 0
      for (i = 1; i <= NF; i++) if ($i == "from" && $(i+1) ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) { print $(i+1), w; done = 1; break }
      if (!done) for (i = 1; i <= NF; i++) if ($i ~ /^rhost=[0-9]/) { sub("rhost=", "", $i); print $i, w; break }
    }'
}

# Port-scan lines written by the nft rule: "... CG-SCAN: ... SRC=1.2.3.4 ..."
parse_scan() {
  awk -v w="$SCAN_WEIGHT" '/CG-SCAN/ { for (i = 1; i <= NF; i++) if ($i ~ /^SRC=/) { sub("SRC=", "", $i); print $i, w; break } }'
}

# Windows agent lines: TOKEN|epoch|host|eventid|ip|user  (4625 = failed logon)
parse_windows() {
  awk -F'|' -v tok="$WIN_TOKEN" -v w="$FAIL_WEIGHT" '$1 == tok && $4 == 4625 && $5 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { print $5, w }'
}
