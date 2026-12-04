#!/usr/bin/env bash
# debug: single spam-decision round with full logging on both sides
set -u
W=/tmp/cmail-spam
MAINPID=$(systemctl --user show cmail -p MainPID --value)
export PATH="$HOME/toolchain/go1.22.5/bin:$PATH"

for p in $(pgrep -x cmaild); do
    [ "$p" != "$MAINPID" ] && kill "$p" 2>/dev/null
done
P=$(ss -tlnp | grep ':18081' | grep -oP 'pid=\K[0-9]+' | head -1)
[ -n "$P" ] && kill "$P"
sleep 0.5
rm -rf "$W"; mkdir -p "$W"; cd "$W" || exit 1

python3 -c "
import json
cfg = json.load(open('$HOME/cmail/config.json'))
cfg.update({'smtp_port':0,'pop3_port':0,'imap_port':0,
            'smtps_port':1465,'pop3s_port':1995,'imaps_port':1993,
            'tls_cert':'$HOME/cmail/certs/server.crt',
            'tls_key':'$HOME/cmail/certs/server.key',
            'greylist':0,'spam_filter':1,
            'spam_api_url':'http://127.0.0.1:18081/v1/chat/completions',
            'spam_api_key':'testkey123','spam_api_model':'mock-model',
            'spam_api_timeout':5,'verbose':1})
json.dump(cfg, open('config.json','w'))"
(cd "$HOME/cmail/tests" && go build -o /tmp/spam_mock spam_mock_api.go)
~/cmail/cmailctl -c config.json adduser alice alicepw1 >/dev/null
nohup /tmp/spam_mock -addr 127.0.0.1:18081 -mode spam > mock.log 2>&1 < /dev/null &
nohup ~/cmail/cmaild -c config.json > d.log 2>&1 < /dev/null &
sleep 1

python3 - <<'PYINNER'
import ssl, smtplib
ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
s = smtplib.SMTP_SSL("127.0.0.1", 1465, context=ctx, timeout=10)
s.ehlo("tester")
s.sendmail("outsider@example.org", ["alice@cftools.space"],
           "From: outsider@example.org\r\nTo: alice@cftools.space\r\n"
           "Subject: dbg\r\n\r\nbody\r\n")
s.quit()
print("sent OK")
PYINNER
sleep 1
echo "=== mock.log:"; cat mock.log
echo "=== d.log (spam/error lines):"; grep -aiE "spam|error" d.log | tail -8
echo "=== folders:"; ls -a data/users/alice/ 2>/dev/null | grep "^\." ; ls data/users/alice/new 2>/dev/null | wc -l
echo "=== junk dir:"; ls ".垃圾邮件/new" 2>/dev/null 2>&1; ls .垃圾邮件/new 2>/dev/null | wc -l

kill %1 %2 2>/dev/null || true
cd / || exit 0; rm -rf "$W"
