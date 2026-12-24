#!/usr/bin/env bash
# DVGA learning slice: N NEW consumers per run (new idx range each time, so new
# public XFF IPs + new users), normal traffic only. Called from run_baseline_hourly.sh.
set -u
cd "$(dirname "$(readlink -f "$0")")"
N="${1:-${LEARN_CONSUMERS:-25}}"
BASE="${DVGA_BASE_URL:-http://192.168.1.100}"   # Kong .100; the warmup refuses the hostname
HOST="${DVGA_HOST_HEADER:-dvga.cropseyit.com}"
PY=python3; [ -x .venv/bin/python3 ] && PY=.venv/bin/python3
exec 9>.learning.lock; flock 9   # serialize slices (DVGA is single-threaded; keeps idx ranges unique)
STATE=.learning_next_idx; START=$(cat "$STATE" 2>/dev/null || echo 100000)
echo $((START + N)) > "$STATE"
mkdir -p logs
{ echo "$(date '+%F %T') learning slice: $N new consumers (idx $START) -> $BASE"
  timeout 1500 "$PY" dvga_learning_warmup.py --normal-only --base "$BASE" --host-header "$HOST" \
      --start "$START" --consumers "$N" --threads 3 2>&1 | tail -25; } >> logs/learning_slice.log
