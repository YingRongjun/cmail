#!/usr/bin/env bash
# Self-contained: restart the -O2 ASan daemon in a clean state, replay the
# suite's multipart sequence, and print any sanitizer findings.
set -u
T=/tmp/cmail-o2asan
cd "$T" || exit 1

# stop a previous test daemon via its pid file only (never pattern matching)
if [ -f o2daemon.pid ]; then
    kill "$(cat o2daemon.pid)" 2>/dev/null || true
    sleep 1
fi

rm -rf data
"$HOME/cmail/cmailctl" -c config.json adduser alice alicepw1 >/dev/null
setsid ./cmaild -c config.json > daemon2.log 2>&1 < /dev/null &
echo $! > o2daemon.pid
sleep 2

python3 - <<'PY'
import imaplib, ssl
ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
m = imaplib.IMAP4_SSL("127.0.0.1", 2993, ssl_context=ctx, timeout=5)
m.login("alice","alicepw1")
print("select1:", m.select("INBOX"))
bnd = "cmail-mp-boundary-42"
part1 = "plain part content\r\n"
part2 = "attachment-data-0123456789abcdef\r\n"
mp = ("Subject: multipart-probe\r\n"
      "Content-Type: multipart/mixed; boundary=\"%s\"\r\n"
      "\r\n"
      "--%s\r\nContent-Type: text/plain\r\n\r\n%s"
      "--%s\r\nContent-Type: application/octet-stream\r\n\r\n%s"
      "--%s--\r\n") % (bnd, bnd, part1, bnd, part2, bnd)
m.append("INBOX", None, None, mp.encode())
print("select2:", m.select("INBOX"))
typ, data = m.fetch("1", "(BODYSTRUCTURE)")
print("BS:", str(data)[:250])
PY

sleep 2
echo "=== ASan findings ==="
grep -a "ERROR: AddressSanitizer" -A 14 daemon2.log | head -18
echo "=== daemon alive check ==="
if kill -0 "$(cat o2daemon.pid)" 2>/dev/null; then echo alive; else echo DEAD; fi
kill "$(cat o2daemon.pid)" 2>/dev/null || true
