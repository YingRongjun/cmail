#!/usr/bin/env bash
# Spam-filter E2E (steps 1-3 of the decision-model plan):
# instance with spam_filter=1 pointing at the mock API; verifies the
# three-way routing and every fail-open path, plus the chunked-response
# de-chunk path (case G, cf. DeepSeek) and the M-1 anchor (case I).
# Cases J-O check what lands in the mail text the API receives: encoded
# words and bodies decoded, markup stripped, attachments left out
# (src/spamtext.c); the mock audits its input via -want / -notwant.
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
# start_mock <mode> [further mock flags: -delay / -want / -notwant]
start_mock() { local mode=$1; shift
               nohup /tmp/spam_mock -addr 127.0.0.1:18081 -mode "$mode" "$@" \
               > mock.log 2>&1 < /dev/null & echo $! > mock.pid; sleep 0.6; }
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

# send_mail <label> [pad the body to this many bytes] [client timeout, s]
send_mail() {
python3 - "$1" "${2:-0}" "${3:-10}" <<'PYINNER'
import ssl, smtplib, sys, json, traceback
ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
try:
    dom = json.load(open("config.json")).get("domain", "example.com")
    # optional 2nd arg pads the body to >= that many bytes, in 1000-byte
    # lines: cmaild drops a DATA line longer than 64 KiB (smtp.c), so one
    # giant line never reaches the spam hook
    pad = (b"x" * 1000 + b"\r\n") * ((int(sys.argv[2]) + 1001) // 1002)
    s = smtplib.SMTP_SSL("127.0.0.1", 1465, context=ctx, timeout=int(sys.argv[3]))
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
# send_raw <file holding the raw message> [client timeout, s]
send_raw() {
python3 - "$1" "${2:-10}" <<'PYINNER'
import ssl, smtplib, sys, json, traceback
ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
try:
    dom = json.load(open("config.json")).get("domain", "example.com")
    s = smtplib.SMTP_SSL("127.0.0.1", 1465, context=ctx, timeout=int(sys.argv[2]))
    s.ehlo("tester")
    s.sendmail("outsider@example.org", ["alice@" + dom], open(sys.argv[1], "rb").read())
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
# a timeout used to be logged as an unparseable response
check "D: the timeout is logged as a timeout, with its limit" \
      "$(grep -ac 'API response timed out after .* (limit 5s,' d.log)" "1" \
      "$(grep -a 'timed out' d.log | tail -1)"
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

# ---- case H: spam_api_timeout=0 is clamped to the built-in default (20s,
#      L-2) — a hung API still times out and fails open instead of wedging
#      the connection child forever ----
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
start_mock delay -delay 90s
send_mail H 0 40          # the client has to outwait the server-side timeout
# the daemon gives up at the clamped limit, then delivers
for _ in $(seq 1 30); do [ "$(inbox_count)" -gt "$H_IN_BEFORE" ] && break; sleep 1; done
N=$(( $(inbox_count) - H_IN_BEFORE ))
check "H: timeout=0 clamped → hung API fails open to INBOX" "$N" "1" "inbox delta=$N"
check "H: the clamp is the built-in default, logged as a timeout" \
      "$(grep -ac 'API response timed out after .* (limit 20s,' d4.log)" "1" \
      "$(grep -a 'timed out' d4.log | tail -1)"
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

# ---- what the API is given (src/spamtext.c). The mock audits the "user"
#      message of every request: -want strings must occur in it, -notwant
#      strings must not ----
python3 -c "
import json
cfg = json.load(open('config.json'))
cfg.update({'spam_filter':1,'spam_api_timeout':5,
            'spam_api_url':'http://127.0.0.1:18081/v1/chat/completions'})
json.dump(cfg, open('config.json','w'))"
kill "$(cat daemon.pid)" 2>/dev/null || true
wait_1465_free || { echo "J: port 1465 never freed"; exit 1; }
nohup "$CMAILD_BIN" -c config.json > d6.log 2>&1 < /dev/null &
echo $! > daemon.pid
for _ in 1 2 3 4 5 6 7 8 9 10; do
    ss -tln | grep -q ':1465 ' && break
    sleep 0.3
done
ss -tln | grep -q ':1465 ' || { echo "J: daemon never listening"; exit 1; }

DOM=$(python3 -c "import json; print(json.load(open('config.json'))['domain'])")
mkdir -p mails
python3 - "$DOM" <<'PYMAILS'
import base64, quopri, sys
CRLF = "\r\n"
dom = sys.argv[1]
to = "To: alice@" + dom + CRLF
b64 = lambda s, enc="utf-8": base64.b64encode(s.encode(enc)).decode()
ewb = lambda s, enc="utf-8": "=?%s?B?%s?=" % (enc, b64(s, enc))
def put(name, data):
    open("mails/" + name, "wb").write(data.encode() if isinstance(data, str) else data)

# J: a Chinese plain-text mail the way Outlook/Foxmail send it — encoded
#   words in gb2312, base64 body in gb2312
put("J.eml",
    "From: " + ewb("李四", "gb2312") + " <lisi@example.cn>" + CRLF + to +
    "Subject: " + ewb("cmail测试", "gb2312") + CRLF +
    "Date: Tue, 8 Dec 2026 12:00:00 +0800" + CRLF +
    "MIME-Version: 1.0" + CRLF +
    'Content-Type: text/plain; charset="gb2312"' + CRLF +
    "Content-Transfer-Encoding: base64" + CRLF + CRLF +
    b64("张工您好，请查收附件。\r\n\r\n此致", "gb2312") + CRLF)

# K: a 20 KB picture ahead of the text part
pic = bytes((i * 7919 + 13) % 256 for i in range(15000))
pic64 = base64.b64encode(pic).decode()
open("mails/K.ban", "w").write(pic64[:40])
put("K.eml",
    "From: wangli@example-corp.cn" + CRLF + to + "Subject: weekly notes" + CRLF +
    "MIME-Version: 1.0" + CRLF +
    'Content-Type: multipart/mixed; boundary="----k"' + CRLF + CRLF +
    "------k" + CRLF + 'Content-Type: image/png; name="logo.png"' + CRLF +
    "Content-Transfer-Encoding: base64" + CRLF +
    'Content-Disposition: attachment; filename="logo.png"' + CRLF + CRLF +
    CRLF.join(pic64[i:i + 76] for i in range(0, len(pic64), 76)) + CRLF +
    "------k" + CRLF + 'Content-Type: text/plain; charset="utf-8"' + CRLF +
    "Content-Transfer-Encoding: base64" + CRLF + CRLF +
    b64("这是正文的中文内容，请审阅。") + CRLF +
    "------k--" + CRLF)

# L: HTML only, quoted-printable, with style, script and entities
html = ('<html><head><style>p { color: red }</style><script>alert(1)</script></head>'
        '<body>\r\n<div style="margin:0">\r\n<p>尊敬的用户&amp;&nbsp;您已中奖&#65292;点击'
        '<a href="http://x.example/c">这里</a>领取<br>限时优惠</p>\r\n</div>\r\n</body></html>')
put("L.eml",
    "From: promo@deals.example" + CRLF + to +
    "Subject: " + ewb("恭喜您中奖") + CRLF +
    "MIME-Version: 1.0" + CRLF + 'Content-Type: text/html; charset="utf-8"' + CRLF +
    "Content-Transfer-Encoding: quoted-printable" + CRLF + CRLF +
    # quopri ends a soft line break with CRLF and a source line with LF:
    # one CRLF for both
    quopri.encodestring(html.encode()).decode().replace("\r\n", "\n").replace("\n", CRLF) + CRLF)

# M: Q-encoded words and an 8-bit UTF-8 body
put("M.eml",
    "From: =?UTF-8?Q?Zhang_San?= <zsan@example.org>" + CRLF +
    "Reply-To: other@example.net" + CRLF + to +
    "Subject: =?UTF-8?Q?cmail=20=E6=B5=8B=E8=AF=95?= =?UTF-8?Q?_report?=" + CRLF +
    'Content-Type: text/plain; charset="utf-8"' + CRLF + CRLF +
    "8位正文，不需要编码。" + CRLF)

# N: 8-bit bodies labelled ISO-8859-1 — one really is, the other is UTF-8
#   under the wrong label
latin = ("From: a@example.org" + CRLF + "Subject: case N" + CRLF + to +
         'Content-Type: text/plain; charset="iso-8859-1"' + CRLF + CRLF)
put("N1.eml", latin + "标签写的是 latin1，实际是 UTF-8。" + CRLF)
put("N2.eml", latin.encode() + "Café Français".encode("iso-8859-1") + b"\r\n")

# O: nothing but a PDF attachment
pdf = base64.b64encode(b"%PDF-1.4 pretend invoice " * 300).decode()
open("mails/O.ban", "w").write(pdf[:40])
put("O.eml",
    "From: billing@example-vendor.com" + CRLF + to + "Subject: case O invoice" + CRLF +
    "MIME-Version: 1.0" + CRLF +
    'Content-Type: multipart/mixed; boundary="----o"' + CRLF + CRLF +
    "------o" + CRLF + 'Content-Type: application/pdf; name="invoice.pdf"' + CRLF +
    "Content-Transfer-Encoding: base64" + CRLF +
    'Content-Disposition: attachment; filename="invoice.pdf"' + CRLF + CRLF +
    pdf + CRLF + "------o--" + CRLF)
PYMAILS

# the mock's report on the last request: "content bytes=N want=.. banned=.."
last_content() { grep -a '^content ' mock.log | tail -1; }
text_ok()     { last_content | grep -cE 'bytes=[0-9]+ want=OK banned=OK$'; }
text_bytes()  { last_content | sed -E 's/.*bytes=([0-9]+).*/\1/'; }

start_mock clean -want "Subject: cmail测试,李四 <lisi@example.cn>,张工您好，请查收附件。" \
                 -notwant "=?gb2312?B?,Content-Transfer-Encoding"
J_IN_BEFORE=$(inbox_count)
send_raw mails/J.eml
sleep 0.5
N=$(( $(inbox_count) - J_IN_BEFORE ))
check "J: Outlook-style mail (encoded words + base64 gb2312) → INBOX" "$N" "1" "inbox delta=$N"
check "J: the API got the decoded subject, sender and body" "$(text_ok)" "1" "$(last_content)"
stop_mock

start_mock junk -want "这是正文的中文内容，请审阅。,[attachments not shown: image/png logo.png" \
                 -notwant "$(cat mails/K.ban)"
K_JUNK_BEFORE=$(junk_count)
send_raw mails/K.eml
sleep 0.5
N=$(( $(junk_count) - K_JUNK_BEFORE ))
check "K: text part after a 20 KB picture, junk verdict → 垃圾邮件 folder" "$N" "1" "junk delta=$N"
check "K: the API got the text; the picture's base64 stayed home" "$(text_ok)" "1" "$(last_content)"
check "K: mail text bounded (<= 16384 bytes)" \
      "$( [ "$(text_bytes)" -le 16384 ] && echo 1 )" "1" "$(last_content)"
stop_mock

start_mock spam -want "Subject: 恭喜您中奖,尊敬的用户& 您已中奖，点击这里领取,限时优惠" \
                 -notwant "<div,alert(1),color: red,&nbsp;,&#65292;"
L_JUNK_BEFORE=$(junk_count)
send_raw mails/L.eml
sleep 0.5
N=$(( $(junk_count) - L_JUNK_BEFORE ))
check "L: HTML-only mail, spam verdict → 垃圾邮件 folder" "$N" "1" "junk delta=$N"
check "L: the API got the visible text, not the markup" "$(text_ok)" "1" "$(last_content)"
stop_mock

start_mock clean -want "Subject: cmail 测试 report,Reply-To: other@example.net,8位正文，不需要编码。" \
                 -notwant "=?UTF-8?Q?"
M_IN_BEFORE=$(inbox_count)
send_raw mails/M.eml
sleep 0.5
N=$(( $(inbox_count) - M_IN_BEFORE ))
check "M: Q-encoded words + 8-bit UTF-8 → INBOX" "$N" "1" "inbox delta=$N"
check "M: the API got the decoded subject and the body" "$(text_ok)" "1" "$(last_content)"
stop_mock

start_mock clean -want "标签写的是 latin1，实际是 UTF-8。"
N_IN_BEFORE=$(inbox_count)
send_raw mails/N1.eml
sleep 0.5
check "N1: 8-bit UTF-8 labelled ISO-8859-1 reaches the API intact" "$(text_ok)" "1" "$(last_content)"
stop_mock
start_mock clean -want "Café Français"
send_raw mails/N2.eml
sleep 0.5
check "N2: real Latin-1 is converted to UTF-8" "$(text_ok)" "1" "$(last_content)"
check "N1+N2: both mails delivered to INBOX" "$(( $(inbox_count) - N_IN_BEFORE ))" "2"
stop_mock

start_mock clean -want "Subject: case O invoice,[attachments not shown: application/pdf invoice.pdf" \
                 -notwant "$(cat mails/O.ban)"
O_IN_BEFORE=$(inbox_count)
send_raw mails/O.eml
sleep 0.5
N=$(( $(inbox_count) - O_IN_BEFORE ))
check "O: attachment-only mail → INBOX" "$N" "1" "inbox delta=$N"
check "O: headers and the attachment's name, no attachment bytes" "$(text_ok)" "1" "$(last_content)"
stop_mock

# ---- log evidence ----
echo "---- daemon log (spam decisions, timeouts):"
grep -haE "spam filter decision|failing open|timed out|greylist" d.log d2.log d3.log d4.log d5.log d6.log 2>/dev/null | tail -8

kill "$(cat daemon.pid)" 2>/dev/null || true
cd / || exit 0
rm -rf "$W" /tmp/spam_mock /tmp/spam_mock80
echo "$passed passed, $failed failed"
[ "$failed" = "0" ]
