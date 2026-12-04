#!/usr/bin/env bash
# Reproduce the multipart FETCH crash with an -O2 ASan build (same opt level
# as production) and print the stack.
set -u
SRC=$HOME/cmail
T=/tmp/cmail-o2asan
rm -rf "$T"; mkdir -p "$T"
cp -r "$SRC/src" "$SRC/third_party" "$T/"
cd "$T" || exit 1
S=$HOME/toolchain/ssl-dev
INC="-I$S/usr/include -I$S/usr/include/x86_64-linux-gnu"
LIB="-L$S/usr/lib/x86_64-linux-gnu -lssl -lcrypto"
gcc -O2 -g -fsanitize=address -fno-omit-frame-pointer -std=c99 \
    -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -Ithird_party/cjson $INC \
    -o cmaild $(ls src/*.c | grep -v cmailctl.c) third_party/cjson/cJSON.c \
    $LIB 2>&1 | grep -E "error|warning" | head -5

cat > config.json <<'JSON'
{"listen_addr": "127.0.0.1", "smtp_port": 0, "pop3_port": 0, "imap_port": 0,
 "smtps_port": 2465, "pop3s_port": 2995, "imaps_port": 2993,
 "tls_cert": "/home/rjying/cmail/certs/server.crt",
 "tls_key": "/home/rjying/cmail/certs/server.key",
 "data_dir": "data", "users_file": "data/users.txt", "verbose": 0}
JSON
rm -rf data
"$SRC/cmailctl" -c config.json adduser alice alicepw1 >/dev/null
setsid ./cmaild -c config.json > daemon.log 2>&1 < /dev/null &
sleep 1.5

python3 - <<'PY'
import imaplib, ssl
ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
m = imaplib.IMAP4_SSL("127.0.0.1", 2993, ssl_context=ctx, timeout=5)
m.login("alice","alicepw1")
print("select:", m.select("INBOX"))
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
print("select:", m.select("INBOX"))
typ, data = m.search(None, "HEADER", "Subject", "multipart-probe")
seq = data[0].split()[-1].decode()
typ, data = m.fetch(seq, "(BODYSTRUCTURE)")
print("BS raw:", str(data)[:300])
PY
sleep 1.5
pkill -f "cmail-o2asan/cmaild" 2>/dev/null || true
sleep 1
echo "=== ASan findings (-O2 build) ==="
grep -a "ERROR: AddressSanitizer" -A 16 daemon.log | head -22
