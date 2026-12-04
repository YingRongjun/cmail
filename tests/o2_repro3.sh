#!/usr/bin/env bash
# Reproduce the multipart FETCH crash against a COPY of the production
# mailbox data (read-only path: SELECT + FETCH BODYSTRUCTURE).
set -u
T=/tmp/cmail-o2asan
cd "$T" || exit 1

if [ -f o2daemon.pid ]; then
    kill "$(cat o2daemon.pid)" 2>/dev/null || true
    sleep 1
fi

echo "==> snapshotting production data"
rm -rf data_prod_backup
cp -r "$HOME/cmail/data" data_prod_backup 2>/dev/null || true
rm -rf data
cp -r data_prod_backup data
rm -f data/users.txt.lock data/authfail.lock data/authfail.tsv

cat > config.json <<'JSON'
{"listen_addr": "127.0.0.1", "smtp_port": 0, "pop3_port": 0, "imap_port": 0,
 "smtps_port": 2465, "pop3s_port": 2995, "imaps_port": 2993,
 "tls_cert": "/home/rjying/cmail/certs/server.crt",
 "tls_key": "/home/rjying/cmail/certs/server.key",
 "data_dir": "data", "users_file": "data/users.txt", "verbose": 0,
 "auth_fail_max": 0}
JSON

S=$HOME/toolchain/ssl-dev
INC="-I$S/usr/include -I$S/usr/include/x86_64-linux-gnu"
LIB="-L$S/usr/lib/x86_64-linux-gnu -lssl -lcrypto"
# production-equivalent hardening + sanitizer: fortify aborts on any
# runtime-detected overflow, and ASan prints the stack
# PRODUCTION-EQUIVALENT: pure fortify, NO sanitizer (ASan would disable the
# fortify checks by making __builtin_object_size unknown). ASAN_OPTIONS
# handle_abort=1 makes a separate ASan runtime (preloaded via the sanitizer
# only if available) print the stack on the abort -- instead we simply let
# it abort and inspect the core-less log + use the fortify message itself.
gcc -O2 -g -fstack-protector-strong -D_FORTIFY_SOURCE=2     -fno-omit-frame-pointer -std=c99 -D_POSIX_C_SOURCE=200809L     -D_DEFAULT_SOURCE -Ithird_party/cjson $INC     -o cmaild.fortify $(ls src/*.c | grep -v cmailctl.c) third_party/cjson/cJSON.c     $LIB 2>&1 | grep -E "error|warning" | head -5
setsid env ASAN_OPTIONS=handle_abort=1:abort_on_error=0     ./cmaild.fortify -c config.json > daemon3.log 2>&1 < /dev/null &
echo $! > o2daemon.pid
sleep 2

python3 - <<'PY'
import imaplib, ssl
ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
m = imaplib.IMAP4_SSL("127.0.0.1", 2993, ssl_context=ctx, timeout=5)
m.login("alice","alicepw1")
print("select:", m.select("INBOX"))
typ, data = m.search(None, "HEADER", "Subject", "multipart-probe")
seqs = data[0].split()
print("multipart seqs:", seqs)
if not seqs:
    typ, data = m.search(None, "ALL")
    print("ALL:", data)
else:
    seq = seqs[-1].decode()
    typ, data = m.fetch(seq, "(BODYSTRUCTURE)")
    print("BS:", str(data)[:250])
PY

sleep 2
echo "=== ASan findings ==="
grep -a "ERROR: AddressSanitizer" -A 14 daemon3.log | head -18
echo "=== daemon alive ==="
if kill -0 "$(cat o2daemon.pid)" 2>/dev/null; then
    kill "$(cat o2daemon.pid)" 2>/dev/null || true
    echo alive-then-stopped
else
    echo DEAD
fi
