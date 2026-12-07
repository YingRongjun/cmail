#!/usr/bin/env bash
# Spam-filter E2E (steps 1-3 of the decision-model plan):
# instance with spam_filter=1 pointing at the mock API; verifies the
# three-way routing and every fail-open path, plus the chunked-response
# de-chunk path (case G, cf. DeepSeek) and the M-1 anchor (case I).
#
# check() convention: check <name> <actual> <expected> <detail>
# Every case measures its own delivery delta against a per-case baseline.
#
# CMAILD_BIN=<path> overrides the daemon under test (default: the installed
# ~/cmail/cmaild). To prove case I kills the M-1 mutant, point it at a
# scratch build with the fix reverted (char hdr[600]; range check removed):
# every other case passes, case I fails.
set -u
W=/tmp/cmail-spam
CMAILD_BIN=${CMAILD_BIN:-$HOME/cmail/cmaild}
MAINPID=$(systemctl --user show cmail -p MainPID --value)
export PATH="$HOME/toolchain/go1.22.5/bin:$PATH"
. "$(dirname "$0")/spam_mock80.sh"    # port-80 mock for case I

passed=0; failed=0
check()    { if [ "$2" = "$3" ]; then passed=$((passed+1)); echo "  ok    $1";
             else failed=$((failed+1)); echo "  FAIL  $1  (got: ${2:-} want: ${3:-} ${4:-})"; fi; }
check_le() { if [ "${2:-99999}" -le "$3" ]; then passed=$((passed+1)); echo "  ok    $1";
             else failed=$((failed+1)); echo "  FAIL  $1  (took ${2:-?}s, limit ${3}s)"; fi; }

# 0. clean slate: no strays on the ports we need
for p in $(pgrep -x cmaild); do
    if [ "$p" != "$MAINPID" ]; then kill "$p" 2>/dev/null; echo "killed stray $p"; fi
done
P18081=$(ss -tlnp | grep ':18081' | grep -oP 'pid=\K[0-9]+' | head -1)
[ -n "$P18081" ] && { kill "$P18081"; sleep 0.5; }
mock80_stop
rm -rf "$W"; mkdir -p "$W"; cd "$W" || exit 1

# mock API mode switched per case via start_mock
start_mock() { nohup /tmp/spam_mock -addr 127.0.0.1:18081 \
               -mode "$1" > mock.log 2>&1 < /dev/null & echo $! > mock.pid; sleep 0.6; }
stop_mock()  { [ -f mock.pid ] && kill "$(cat mock.pid)" 2>/dev/null; rm -f mock.pid; sleep 0.3; }
# wait until the instance SMTPS port is free again after killing a daemon
# (avoid bind races between consecutive restarts) */
wait_1465_free() { for i in 1 2 3 4 5 6 7 8 9 10; do \
    ss -tln | grep -q ':1465 ' || return 0; sleep 0.3; done; return 1; }

# instance: greylist off (independent coverage), spam filter ON → mock
python3 -c "
import json
cfg = json.load(open('$HOME/cmail/config.json'))
cfg.update({'smtp_port':0,'pop3_port':0,'imap_port':0,
            'smtps_port':1465,'pop3s_port':1995,'imaps_port':1993,
            'tls_cert':'$HOME/cmail/certs/server.crt',
            'tls_key':'$HOME/cmail/certs/server.key',
            'greylist':0,'spam_filter':1,'mailbox_quota':0,
            'spam_api_url':'http://127.0.0.1:18081/v1/chat/completions',
            'spam_api_key':'testkey123','spam_api_model':'mock-model',
            'spam_api_timeout':5,'verbose':0})
json.dump(cfg, open('config.json','w'))"
(cd "$HOME/cmail/tests" && go build -o /tmp/spam_mock spam_mock_api.go) || exit 1
mock80_build || exit 1
~/cmail/cmailctl -c config.json adduser alice alicepw1 >/dev/null
nohup "$CMAILD_BIN" -c config.json > d.log 2>&1 < /dev/null &
echo $! > daemon.pid
sleep 1

send_mail() {
python3 - "$1" "${2:-0}" <<'PYINNER'
import ssl, smtplib, sys, json, traceback
ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
try:
    dom = json.load(open("config.json")).get("domain", "example.com")
    # optional 2nd arg pads the body to >= that many bytes, in 1000-byte
    # lines: cmaild drops a DATA line longer than 64 KiB (smtp.c), so one
    # giant line never reaches the spam hook
    pad = (b"x" * 1000 + b"\r\n") * ((int(sys.argv[2]) + 1001) // 1002)
    s = smtplib.SMTP_SSL("127.0.0.1", 1465, context=ctx, timeout=10)
    s.ehlo("tester")
    s.sendmail("outsider@example.org", ["alice@" + dom],
               ("From: outsider@example.org\r\nTo: alice@%s\r\n"
                "Subject: case %s\r\n\r\nbody\r\n" % (dom, sys.argv[1])
                ).encode() + pad)
    s.quit()
except Exception:
    traceback.print_exc()
    sys.exit(1)
PYINNER
}
inbox_count()    { ls "$W/data/users/alice/new/" 2>/dev/null | wc -l; }
junk_count()     { ls "$W/data/users/alice/.垃圾邮件/new/" 2>/dev/null | wc -l; }
JUNKDIR="$W/data/users/alice/.垃圾邮件/new"

# ---- case A: mock says spam → Junk mailbox with X-Spam-Flag ----
start_mock spam
send_mail A
sleep 0.5
N=$(junk_count)
check "A: spam decision delivered to 垃圾邮件 folder" "$N" "1" "junk=$N"
F=$(ls "$JUNKDIR" 2>/dev/null | head -1)
check "A: X-Spam-Flag header present" \
      "$(grep -ac 'X-Spam-Flag: YES' "$JUNKDIR/$F" 2>/dev/null)" "1" "$F"
stop_mock

# ---- case B: mock says clean → INBOX ----
B_IN_BEFORE=$(inbox_count)
start_mock clean
send_mail B
sleep 0.5
N=$(( $(inbox_count) - B_IN_BEFORE ))
check "B: clean decision delivered to INBOX" "$N" "1" "inbox delta=$N"
stop_mock

# ---- case C: garbage content → parse failure → fail open INBOX ----
C_IN_BEFORE=$(inbox_count)
start_mock garbage
send_mail C
sleep 0.5
N=$(( $(inbox_count) - C_IN_BEFORE ))
check "C: garbage API output fails open to INBOX" "$N" "1" "inbox delta=$N"
stop_mock

# ---- case D: slow API (6s) > timeout (5s) → fail open INBOX ----
D_IN_BEFORE=$(inbox_count)
start_mock delay
send_mail D
sleep 0.5
N=$(( $(inbox_count) - D_IN_BEFORE ))
check "D: slow API times out and fails open to INBOX" "$N" "1" "inbox delta=$N"
stop_mock

# ---- case E: API down entirely → fail open INBOX (and quick) ----
E_IN_BEFORE=$(inbox_count)
T0=$(date +%s%N)
send_mail E
T1=$(date +%s%N)
sleep 0.5
N=$(( $(inbox_count) - E_IN_BEFORE ))
check "E: API down fails open to INBOX" "$N" "1" "inbox delta=$N"
check_le "E: API down returns quickly (<=2s)" "$(( (T1 - T0) / 1000000000 ))" 2

# ---- case F: config spam_filter=0 → API is never consulted ----
python3 -c "
import json
cfg = json.load(open('config.json')); cfg['spam_filter']=0
json.dump(cfg, open('config.json','w'))"
kill "$(cat daemon.pid)" 2>/dev/null || true
wait_1465_free || { echo "F: port 1465 never freed"; exit 1; }
nohup "$CMAILD_BIN" -c config.json > d2.log 2>&1 < /dev/null &
echo $! > daemon.pid
sleep 1
F_IN_BEFORE=$(inbox_count)
start_mock spam
send_mail F
sleep 0.5
N=$(( $(inbox_count) - F_IN_BEFORE ))
check "F: filter off → mail to INBOX even with spam verdict" "$N" "1" "inbox delta=$N"
stop_mock

# ---- case G: chunked response (real cloud APIs answer chunked even with
#      Connection: close, cf. DeepSeek) → de-chunked → Junk ----
python3 -c "
import json
cfg = json.load(open('config.json')); cfg['spam_filter']=1
json.dump(cfg, open('config.json','w'))"
kill "$(cat daemon.pid)" 2>/dev/null || true
wait_1465_free || { echo "G: port 1465 never freed"; exit 1; }
nohup "$CMAILD_BIN" -c config.json > d3.log 2>&1 < /dev/null &
echo $! > daemon.pid
sleep 1
G_JUNK_BEFORE=$(junk_count)
start_mock chunk
send_mail G
sleep 0.5
N=$(( $(junk_count) - G_JUNK_BEFORE ))
check "G: chunked API response de-chunked → 垃圾邮件 folder" "$N" "1" "junk delta=$N"
stop_mock

# ---- case H: spam_api_timeout=0 is clamped to 5s (L-2) — slow API still
#      times out and fails open instead of wedging the child forever ----
python3 -c "
import json
cfg = json.load(open('config.json'))
cfg.update({'spam_filter':1,'spam_api_timeout':0,
            'spam_api_url':'http://127.0.0.1:18081/v1/chat/completions'})
json.dump(cfg, open('config.json','w'))"
kill "$(cat daemon.pid)" 2>/dev/null || true
wait_1465_free || { echo "H: port 1465 never freed"; exit 1; }
nohup "$CMAILD_BIN" -c config.json > d4.log 2>&1 < /dev/null &
echo $! > daemon.pid
sleep 1
H_IN_BEFORE=$(inbox_count)
start_mock delay
send_mail H
sleep 1
N=$(( $(inbox_count) - H_IN_BEFORE ))
check "H: timeout=0 clamped → slow API fails open to INBOX" "$N" "1" "inbox delta=$N"
stop_mock

# ---- case I: 511-char spam_api_url on the default port → request header
#      stays in bounds, classification still works (M-1 anchor) ----
# The request line carries the whole URL path and the Host: line the host,
# so the header length is 93 (fixed text) + path + host + Content-Length
# digits = 86 + len(url) + d when the URL has no ":port". With the URL at
# the config field's 511-char cap and d = 5 (spam.c caps the mail text at
# SPAM_CONTENT_LIMIT, 16 KiB, so any mail >= 10 KB gives a 5-digit length):
# 93 + 495 (path) + 9 (host) + 5 = 602. The pre-fix code built this in
# hdr[600] and wrote 602 bytes from it — 2 bytes past the buffer, and a
# truncated header (see test_spam_asan.sh for the ASan proof). The fix
# (hdr[1024] + the hl range check) sends it complete.
# The URL must use the default port: an explicit ":18081" would keep the
# pre-fix header at 596 < 600, in bounds even before the fix — the false
# pass the review's T-1 flagged. Hence the port-80 mock (spam_mock80.sh).
# Body lines stay <= 1000 bytes: smtp.c drops a DATA line > 64 KiB, so a
# single 102400-byte line never reached the spam hook at all.
LONGPATH=$(python3 -c "print('a'*494)")
python3 -c "
import json
cfg = json.load(open('config.json'))
cfg['spam_api_url'] = 'http://127.0.0.1/' + '$LONGPATH'
json.dump(cfg, open('config.json','w'))"
kill "$(cat daemon.pid)" 2>/dev/null || true
wait_1465_free || { echo "I: port 1465 never freed"; exit 1; }
nohup "$CMAILD_BIN" -c config.json > d5.log 2>&1 < /dev/null &
echo $! > daemon.pid
# wait until d5 actually LISTENS on 1465 (bind race caused the I-mail to
# hit the dead previous daemon and vanish)
for _ in 1 2 3 4 5 6 7 8 9 10; do
    ss -tln | grep -q ':1465 ' && break
    sleep 0.3
done
ss -tln | grep -q ':1465 ' || { echo "I: d5 never listening"; exit 1; }
I_JUNK_BEFORE=$(junk_count)
mock80_start spam || { echo "  FAIL  I: port-80 mock did not start (docker unavailable, or port 80 in use?)";
                      failed=$((failed+1)); }
send_mail I 102400
sleep 0.5
N=$(( $(junk_count) - I_JUNK_BEFORE ))
check "I: 511-char spam_api_url classified → 垃圾邮件 folder" "$N" "1" "junk delta=$N"
# the mock logs the request line of every request it handles: exactly
# 494 a's means the header reached the API complete — neither truncated
# nor read past the buffer
check "I: request line reached the API with the full 495-char path" \
      "$(mock80_log | grep -cE "POST /a{494}$")" "1"
mock80_stop

# ---- log evidence ----
echo "---- daemon log (spam decisions):"
grep -hE "spam filter decision|failing open|greylist" d.log d2.log d3.log d4.log d5.log 2>/dev/null | tail -6

kill "$(cat daemon.pid)" 2>/dev/null || true
cd / || exit 0
rm -rf "$W" /tmp/spam_mock /tmp/spam_mock80
echo "$passed passed, $failed failed"
[ "$failed" = "0" ]
