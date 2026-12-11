#!/usr/bin/env bash
# test_spam_asan.sh - ASan anchor for M-1 (spam.c request-header buffer).
#
# Regression for the review's T-1: the previous case I could not kill the
# M-1 mutant (host=127.0.0.1 + 489-char path kept the pre-fix header at
# 93 + 489 + 9 + 5 = 596 < 600 — in bounds even before the fix). This test
# uses the config field's full 511 chars on the DEFAULT port
# (http://127.0.0.1/ + 494 a's; an explicit ":port" spends 6 of them and
# lands back at 596), so the pre-fix length is
# 93 + 495 (path) + 9 (host) + 5-digit Content-Length = 602 > 600: the old
# code called spam_write_all with a length 2 bytes past the 600-byte stack
# buffer (ASan: stack-buffer-overflow READ). The fixed code (hdr[1024] + the
# hl range check) runs the same scenario cleanly.
#
# Content-Length is 5 digits, not 6: spam.c truncates the mail text at
# SPAM_CONTENT_LIMIT (16 KiB) before building the JSON, whatever the size of
# the incoming mail.
#
# usage: tests/test_spam_asan.sh            fixed code → must be clean
#        tests/test_spam_asan.sh --mutant   same scenario against the
#            scratch copy with the M-1 fix removed → ASan MUST report
#            (proves this anchor detects the bug; nothing is touched
#            outside the scratch dir)
# Self-contained: builds its own ASan scratch copy of the sources on
# 1465/1995; the mock API runs on 127.0.0.1:80 via docker (spam_mock80.sh).
set -u
umask 077                  # the instance's config is a copy of the live one
export PATH="$HOME/toolchain/go1.22.5/bin:$PATH"
home=$(cd ~ && pwd)
CMAIL="$home/cmail"
T=/tmp/cmail-asan-spam
MUTANT=0
[ "${1:-}" = "--mutant" ] && MUTANT=1
. "$CMAIL/tests/spam_mock80.sh"

bash "$CMAIL/tests/kill_test_daemons.sh" >/dev/null 2>&1
fuser -k 1465/tcp 1995/tcp 18081/tcp 2>/dev/null
mock80_stop
sleep 0.6
rm -rf "$T"
mkdir -p "$T/certs"; cd "$T" || exit 1

# ASan build of the current sources (scratch copy)
cp -r "$CMAIL/src" "$CMAIL/Makefile" "$CMAIL/third_party" "$T/"
if [ "$MUTANT" = 1 ]; then
    # re-introduce M-1 in the scratch copy: the 600-byte header buffer and
    # a range check that cannot trip, so hl (602) is written from hdr[600]
    # exactly as the pre-fix code did
    sed -i 's/char hdr\[1024\];/char hdr[600];/' "$T/src/spam.c"
    sed -i 's/(size_t)hl >= sizeof hdr)/(size_t)hl >= sizeof hdr + 1000)/' "$T/src/spam.c"
    [ "$(grep -c 'char hdr\[600\];\|sizeof hdr + 1000' "$T/src/spam.c")" = 2 ] \
        || { echo "MUTANT PATCH FAILED"; exit 1; }
fi
make CFLAGS="-O1 -g -fsanitize=address -fno-omit-frame-pointer -std=c99 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE" cmaild > build.out 2>&1 || {
    echo "ASAN BUILD FAILED"; tail -5 build.out; exit 1; }

# instance config: spam ON, quota off, URL padded to 511 chars on port 80
python3 - <<PYSETUP
import json
cfg = json.load(open("$CMAIL/config.json"))
cfg.update({"smtp_port":0,"pop3_port":0,"imap_port":0,
            "smtps_port":1465,"pop3s_port":1995,"imaps_port":1993,
            "tls_cert":"$T/certs/server.crt","tls_key":"$T/certs/server.key",
            "hostname":"asan.test","domain":"asan.test",
            "greylist":0,"spam_filter":1,"verbose":1,
            "mailbox_quota":0,
            "spam_api_url":"http://127.0.0.1/" + "a"*494,
            "spam_api_timeout":5,"max_conns_total":128})
json.dump(cfg, open("config.json","w"))
PYSETUP
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -keyout certs/server.key -out certs/server.crt -subj /CN=asan 2>/dev/null
"$CMAIL/cmailctl" -c config.json adduser alice alicepw1 >/dev/null
mock80_build || exit 1
mock80_start spam || { echo "FATAL: port-80 mock did not start (docker unavailable, or port 80 in use?)"; exit 2; }
nohup "$T/cmaild" -c config.json > d.log 2>&1 < /dev/null &
echo $! > d.pid
sleep 1.5
ss -tln | grep -qE ':1465 ' || { echo "FATAL: instance not listening"; cat d.log; exit 2; }

# deliver a >=100KB mail as 1000-byte lines (a single line > 64 KiB is
# dropped by smtp.c before the spam hook is ever reached). In --mutant mode
# the ASan-instrumented child dies on the report, so the client sees the
# connection drop — that is the expected outcome there.
python3 - <<'PYSEND'
import smtplib, ssl, sys
ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
s = smtplib.SMTP_SSL("127.0.0.1", 1465, context=ctx, timeout=20)
s.ehlo("asan")
try:
    s.sendmail("outsider@example.org", ["alice@asan.test"],
               b"Subject: asan anchor\r\n\r\n" + (b"x" * 1000 + b"\r\n") * 103)
    s.quit()
    print("delivered 100KB+ mail")
except (smtplib.SMTPServerDisconnected, smtplib.SMTPResponseException) as e:
    print("client: no reply to DATA (%s)" % type(e).__name__)
PYSEND
sleep 1

passed=0; failed=0
check() { if [ "$2" = "$3" ]; then passed=$((passed+1)); echo "  ok    $1";
          else failed=$((failed+1)); echo "  FAIL  $1  (got: ${2:-} want: ${3:-} ${4:-})"; fi; }

ERRORS=$(grep -c "ERROR: AddressSanitizer" d.log 2>/dev/null || true)
OVERFL=$(grep -c "AddressSanitizer: stack-buffer-overflow" d.log 2>/dev/null || true)
PATHHITS=$(mock80_log | grep -cE "POST /a{494}$")
DELIV=$(grep -c "smtp: delivered" d.log 2>/dev/null || true)
JUNK=$(ls "$T/data/users/alice/.垃圾邮件/new" 2>/dev/null | wc -l)

if [ "$MUTANT" = 0 ]; then
    check "no AddressSanitizer report (stack-buffer-overflow)" "$ERRORS" "0"
    check "request line reached the API with the full 495-char path" "$PATHHITS" "1"
    check "delivery completed despite 511-char spam_api_url" "$DELIV" "1" "delivered=$DELIV"
    check "classified mail landed in 垃圾邮件" "$JUNK" "1" "junk=$JUNK"
else
    [ "${OVERFL:-0}" -ge 1 ] && OVERFL=1 || OVERFL=0
    check "mutant (M-1 fix removed): ASan reports stack-buffer-overflow" "$OVERFL" "1" \
          "errors=$ERRORS"
    grep -m1 -E "READ of size|WRITE of size" d.log 2>/dev/null | sed 's/^/    /'
    grep -m1 -A3 "ERROR: AddressSanitizer" d.log 2>/dev/null | grep "#[0-9]" | sed 's/^/    /'
fi

# teardown
kill "$(cat d.pid)" 2>/dev/null
mock80_stop
sleep 0.3
fuser -k 1465/tcp 1995/tcp 2>/dev/null
cd / || exit 1
rm -rf "$T" /tmp/spam_mock80
echo "$passed passed, $failed failed"
[ "$failed" = "0" ]
