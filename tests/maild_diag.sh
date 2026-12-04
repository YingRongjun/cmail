#!/usr/bin/env bash
# Diagnose: does the production-style daemon exit cleanly on SIGTERM,
# and what does its log contain? (Maild.stop's exit-code-1 mystery)
set -u
D=/tmp/maildtest
cd "$D" || exit 1

if [ -f pid ]; then kill "$(cat pid)" 2>/dev/null || true; sleep 1; fi
rm -rf data

setsid ./cmaild -c config.json > d.log 2>&1 < /dev/null &
echo $! > pid
sleep 1.5
echo "listening: $(ss -tln | grep -c 2993)"

PID="$(cat pid)"
kill "$PID"
sleep 2
if kill -0 "$PID" 2>/dev/null; then echo "daemon STILL RUNNING"; else echo "daemon GONE"; fi
echo "=== d.log ==="
cat d.log
