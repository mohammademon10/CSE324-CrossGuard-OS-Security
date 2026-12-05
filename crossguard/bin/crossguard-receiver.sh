#!/usr/bin/env bash
# Receives Windows agent events (TCP) and appends them to WIN_LOG. Requires socat.
# Restrict the port to the Windows host with the firewall (see README).
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$HERE/lib/common.sh"; init_dirs
PORT="${1:-5514}"
exec socat -u TCP-LISTEN:"$PORT",reuseaddr,fork OPEN:"$WIN_LOG",creat,append
