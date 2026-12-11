#!/usr/bin/env bash
# ASan/LSan re-check of the current sources, in a scratch copy.
#
# Fork mode: every connection child runs exit(0) in an ASan build (see the
# __SANITIZE_ADDRESS__ branch in main.c), so LeakSanitizer checks each
# connection on its own; memory errors are reported as they happen.
# Production keeps serving on 465/995/993 - the scratch daemon uses
# 1465/1995/1993 with a private data dir.
set -u
umask 077                  # the instance's config is a copy of the live one
SRC=$HOME/cmail
T=/tmp/cmail-asan-t
PORTS="127.0.0.1 1465 1995 1993"
ASAN="-O1 -g -fsanitize=address -fno-omit-frame-pointer -std=c99 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE"

rm -rf "$T"; mkdir -p "$T"
cp -r "$SRC/src" "$SRC/Makefile" "$SRC/third_party" "$SRC/tests" "$T/"
cp "$SRC/cmailweb" "$T/cmailweb"
cd "$T" || exit 1

build() {
    make CFLAGS="$ASAN" >build.out 2>&1 || { echo "ASAN BUILD FAILED"; tail -5 build.out; exit 1; }
}
build

python3 - <<'PY'
import json, os
home = os.path.expanduser("~/cmail")
cfg = json.load(open(home + "/config.json"))
absp = lambda p: p if os.path.isabs(p) else os.path.normpath(os.path.join(home, p))
cfg.update({"smtp_port": 0, "pop3_port": 0, "imap_port": 0,
            "smtps_port": 1465, "pop3s_port": 1995, "imaps_port": 1993,
            "tls_cert": absp(cfg["tls_cert"]), "tls_key": absp(cfg["tls_key"]),
            "greylist": 0,   # protocol suites cover it in test_greylist.py
            # the instance inherits the live config, API key included: the
            # decision model stays off, or every test mail goes to the real
            # API and one "junk" verdict moves it out of the INBOX the
            # protocol suites count (test_spam_filter.sh covers it, mocked)
            "spam_filter": 0,
            "verbose": 0})
json.dump(cfg, open("config.json", "w"), indent=2)
PY

seed() {
    rm -rf data/users
    ./cmailctl -c config.json adduser alice alicepw1 > /dev/null
    ./cmailctl -c config.json adduser bob bobpw2222 > /dev/null
}
start() { nohup ./cmaild -c config.json > leak.log 2>&1 < /dev/null & echo $! > daemon.pid; sleep 1.2; }
stop()   { kill -TERM "$(cat daemon.pid)" 2>/dev/null; sleep 2; }

echo "### 1. positive control: an unreachable leak injected into a connection child"
python3 - <<'PY'
p = "src/imap.c"
s = open(p).read()
old = '        } else if (!strcmp(name, "NOOP")) {\n'
assert s.count(old) == 1
s = s.replace(old, old + '            { static void *volatile g_p; g_p = malloc(4321); g_p = NULL; }\n')
open(p, "w").write(s)
PY
build
start
python3 - <<'PY'
import socket, ssl
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", 1993), timeout=5)); s.settimeout(5)
s.recv(4096)
s.sendall(b"x1 NOOP\r\n"); s.recv(256)
s.sendall(b"x2 LOGOUT\r\n"); s.close()
PY
sleep 1.5
stop
echo "  leak reports with the probe injected (must be >= 1): $(grep -c 'LeakSanitizer: detected memory leaks' leak.log)"
grep -m1 "Direct leak" leak.log | sed 's/^/  /'

echo "### 2. real run (probe removed, sources restored)"
cp "$SRC/src/imap.c" src/imap.c
build
echo "  probe occurrences in imap.c (must be 0): $(grep -c g_p src/imap.c)"
seed
start
python3 tests/test_suite.py       $PORTS tls 2>&1 | grep -E "FAIL|passed"
python3 tests/stdlib_clients.py   $PORTS tls 2>&1 | grep -E "FAIL|passed"
python3 tests/test_tls.py         127.0.0.1 1465 1995 1993 0 0 0 2>&1 | grep -E "FAIL|passed"
python3 tests/abuse.py            $PORTS tls
# the hardening test starts its OWN server instances on these very ports:
# the scratch daemon has to be gone first
stop

echo "### 3. sanitizer findings over the protocol suites"
echo "  memory errors (overflow / UAF / invalid free): $(grep -cE 'ERROR: AddressSanitizer' leak.log)"
echo "  leak reports:                                $(grep -c 'LeakSanitizer: detected memory leaks' leak.log)"
grep -E "Direct leak|Indirect leak|SUMMARY" leak.log | head -12 | sed 's/^/  /'
echo "  connections served (child exits):            $(grep -c 'connection from 127.0.0.1 closed' leak.log)"

echo "### 4. hardening tests (throttling / uidlist / web), own instances"
# each test daemon's log is checked by the test itself: a sanitizer report or
# a non-zero exit shows up as a FAIL below
python3 tests/test_hardening.py "$T" 2>&1 | grep -E "FAIL|passed|Traceback|sanitizer"

if pgrep -f "$T/cmaild" > /dev/null; then echo "scratch daemon STILL RUNNING"; else echo "scratch daemon stopped"; fi
