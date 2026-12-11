#!/usr/bin/env bash
# combined debug: greylist (450→250 promotion) then spam filter (Junk folder)
# keeps the instance alive afterwards for inspection
set -u
umask 077                  # the instance's config is a copy of the live one
W=/tmp/cmail-spam
export PATH="$HOME/toolchain/go1.22.5/bin:$PATH"

# the helper leaves the production daemon alone with every connection it is serving
bash "$HOME/cmail/tests/kill_test_daemons.sh" > /dev/null
P18081=$(ss -tlnp | grep ':18081' | grep -oP 'pid=\K[0-9]+' | head -1)   # a mock left behind
[ -n "$P18081" ] && kill "$P18081"
sleep 0.5
rm -rf "$W"; mkdir -p "$W"; cd "$W" || exit 1

python3 -c "
import json
cfg = json.load(open('$HOME/cmail/config.json'))
cfg.update({'smtp_port':0,'pop3_port':0,'imap_port':0,
            'smtps_port':1465,'pop3s_port':1995,'imaps_port':1993,
            'tls_cert':'$HOME/cmail/certs/server.crt',
            'tls_key':'$HOME/cmail/certs/server.key',
            'greylist':1,'spam_filter':1,
            'spam_api_url':'http://127.0.0.1:18081/v1/chat/completions',
            'spam_api_key':'testkey','spam_api_model':'mock',
            'spam_api_timeout':5,'verbose':1})
json.dump(cfg, open('config.json','w'))"
(cd "$HOME/cmail/tests" && go build -o /tmp/spam_mock spam_mock_api.go) || exit 1
~/cmail/cmailctl -c config.json adduser alice alicepw1 >/dev/null
echo "users.txt: $(cut -d: -f1 data/users.txt | tr '\n' ' ')"
nohup /tmp/spam_mock -addr 127.0.0.1:18081 -mode spam > mock.log 2>&1 < /dev/null &
nohup ~/cmail/cmaild -c config.json > d.log 2>&1 < /dev/null &
sleep 1
DPID=$(ss -tlnp | grep ':1465' | grep -oP 'pid=\K[0-9]+' | head -1)
echo "daemon pid=$DPID  cwd=$(readlink /proc/$DPID/cwd 2>/dev/null)"

python3 - <<'PYINNER'
import ssl, socket, time
CTX = ssl.create_default_context(); CTX.check_hostname=False; CTX.verify_mode=ssl.CERT_NONE
s = CTX.wrap_socket(socket.create_connection(("127.0.0.1", 1465), timeout=8))
s.settimeout(5)
def cmd(c):
    s.sendall((c + "\r\n").encode()); time.sleep(0.15)
    return s.recv(2048).decode(errors="replace").strip()[:52]
print("banner:", s.recv(256).decode()[:28])
print("MAIL :", cmd("MAIL FROM:<outsider@example.org>"))
print("RCPT :", cmd("RCPT TO:<alice>"))                      # greylist 450 expected
s.sendall(b"QUIT\r\n"); s.close()
print("--- retry (fresh connection, aged tuple pre-seeded) ---")
time.sleep(0.3)
lines = open("data/greylist.tsv").read().splitlines()
out = []
for ln in lines:
    p = ln.split()
    if len(p) == 6 and p[2] == "alice":
        p[3] = str(int(time.time()) - 400); p[4] = p[3]
        ln = " ".join(p)
    out.append(ln)
open("data/greylist.tsv", "w").write("\n".join(out) + "\n")

s = CTX.wrap_socket(socket.create_connection(("127.0.0.1", 1465), timeout=8))
s.settimeout(5)
s.recv(256)
def cmd2(c):
    s.sendall((c + "\r\n").encode()); time.sleep(0.15)
    return s.recv(2048).decode(errors="replace").strip()[:52]
print("MAIL :", cmd2("MAIL FROM:<outsider@example.org>"))
print("RCPT :", cmd2("RCPT TO:<alice>"))                     # 250 expected
print("DATA :", cmd2("DATA"))                                 # 354 expected
s.sendall(b"From: outsider@example.org\r\nSubject: junk test\r\n\r\nbuy things\r\n.\r\n")
print("DOT  :", s.recv(2048).decode(errors="replace").strip()[:52])
s.sendall(b"QUIT\r\n"); s.close()
PYINNER
sleep 0.5
echo "=== 文件夹:"
J=$(ls data/users/alice/.垃圾邮件/new/ 2>/dev/null | wc -l)
I=$(ls data/users/alice/new/ 2>/dev/null | wc -l)
echo "junk=$J inbox=$I"
[ "$J" -gt 0 ] && grep -a "X-Spam" "data/users/alice/.垃圾邮件/new/"* | head -2
echo "=== d.log 关键行:"
grep -aE "spam|greylist|error" d.log | tail -8
echo "=== 实例保留在 $W（检查完手动删除）"
