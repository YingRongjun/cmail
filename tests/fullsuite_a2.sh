#!/usr/bin/env bash
# fullsuite_a2.sh - redo test_tls (plaintext ports = 0) and test_webui
# with ./cmailctl available in the instance dir. Isolated instance
# 1465/1995/1993 + web 18090, same setup as fullsuite_a.sh.
set -u
home=$(cd ~ && pwd)
CMAIL="$home/cmail"
W=/tmp/cmailfull2
PORT_WEB=18090
bash "$CMAIL/tests/kill_test_daemons.sh"
fuser -k 1465/tcp 2>/dev/null; fuser -k 1995/tcp 2>/dev/null
fuser -k 1993/tcp 2>/dev/null; fuser -k $PORT_WEB/tcp 2>/dev/null
sleep 0.6
rm -rf "$W"; mkdir -p "$W/certs"; cd "$W" || exit 1

python3 - <<PYSETUP
import json
cfg = json.load(open("$CMAIL/config.json"))
cfg.update({"smtp_port":0,"pop3_port":0,"imap_port":0,
            "smtps_port":1465,"pop3s_port":1995,"imaps_port":1993,
            "tls_cert":"$W/certs/server.crt","tls_key":"$W/certs/server.key",
            "hostname":"rj103","domain":"rj103",
            "greylist":0,"spam_filter":0,"mailbox_quota":0,"verbose":1})
json.dump(cfg, open("config.json","w"))
PYSETUP
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -keyout "$W/certs/server.key" -out "$W/certs/server.crt" \
    -subj "/CN=rj103" 2>/dev/null
"$CMAIL/cmailctl" -c config.json adduser alice alicepw1 >/dev/null 2>&1
"$CMAIL/cmailctl" -c config.json adduser bob bobpw2222 >/dev/null 2>&1
ln -sf "$CMAIL/cmailctl" "$W/cmailctl"
nohup "$CMAIL/cmaild" -c config.json > d.log 2>&1 < /dev/null &
sleep 1.2
nohup "$CMAIL/cmailweb" -root "$W" -addr "127.0.0.1:$PORT_WEB" > w.log 2>&1 < /dev/null &
sleep 1.2
ss -tln | grep -qE ':1465 ' || { echo "FATAL: instance not listening"; exit 2; }

echo "===== 3. test_tls.py (plain ports 0 = must refuse) ====="
python3 "$CMAIL/tests/test_tls.py" 127.0.0.1 1465 1995 1993 0 0 0 2>&1 | tail -3
echo "===== 4. test_webui.py (web 18090 + POP3 1995 tls) ====="
python3 "$CMAIL/tests/test_webui.py" 127.0.0.1:18090 1995 tls tls 2>&1 | tail -4

for p in $(pgrep -x cmaild); do
    cwd=$(readlink /proc/$p/cwd 2>/dev/null)
    [ "$cwd" = "$W" ] && kill "$p" 2>/dev/null
done
bash "$CMAIL/tests/kill_test_daemons.sh"
fuser -k 1465/tcp 2>/dev/null; fuser -k 1995/tcp 2>/dev/null
fuser -k 1993/tcp 2>/dev/null; fuser -k $PORT_WEB/tcp 2>/dev/null
sleep 0.5
rm -rf "$W"
echo "PART-A2-DONE"
