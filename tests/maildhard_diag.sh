#!/usr/bin/env bash
# Reproduce the exact Maild lifecycle from test_hardening.py against the
# OFFICIAL build, printing the daemon's exit code on SIGTERM.
set -u
D=/tmp/maildhard
cd "$D" || exit 1

if [ -f pid ]; then kill "$(cat pid)" 2>/dev/null || true; sleep 1; fi
rm -rf data

python3 - <<'PY'
import json, os
home = os.path.expanduser("~/cmail")
absp = lambda p: p if os.path.isabs(p) else os.path.normpath(os.path.join(home, p))
cfg = json.load(open(home + "/config.json"))
cfg.update({
    "listen_addr": "127.0.0.1", "smtp_port": 0, "pop3_port": 0, "imap_port": 0,
    "smtps_port": 2465, "pop3s_port": 2995, "imaps_port": 2993,
    "data_dir": "data", "users_file": "data/users.txt",
    "tls_cert": absp(cfg.get("tls_cert", "certs/server.crt")),
    "tls_key": absp(cfg.get("tls_key", "certs/server.key")),
    "auth_fail_max": 5, "auth_fail_window": 4, "verbose": 0,
})
json.dump(cfg, open("config.json", "w"), indent=2)
print("config written")
PY

"$HOME/cmail/cmailctl" -c config.json adduser alice alicepw1 >/dev/null

setsid ./cmaild -c config.json > d.log 2>&1 < /dev/null &
echo $! > pid
sleep 1.5
echo "listening: $(ss -tln | grep -c 2993)"

PID="$(cat pid)"
kill "$PID"
sleep 2
if kill -0 "$PID" 2>/dev/null; then echo "STILL RUNNING"; else echo "GONE"; fi
echo "=== exit code check ==="
wait "$PID" 2>/dev/null
echo "wait rc=$?"
tail -2 d.log
