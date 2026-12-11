#!/usr/bin/env bash
# one-shot: what the daemon logs when a TLS handshake does not complete.
# A peer that closes the connection - after nothing at all (the console's
# status table does that to every port on each page it shows) or in the
# middle of a record - is a line at INFO, not an ERROR: these were most of
# the ERROR lines in the journal and the real ones drowned in them. A
# handshake that fails for another reason is still an ERROR, and a real one
# still succeeds. The production unit is never touched.
#
# CMAIL=<dir> overrides the cmaild/cmailctl under test (default: the
# installed ~/cmail), as CMAILD_BIN does in test_spam_filter.sh. Against
# the build before the fix this must fail: there every closed connection
# was "SSL_accept failed" at ERROR.
set -u
umask 077                  # the instance's config and keys stay private
W=/tmp/cmail-tlslog
CMAIL=${CMAIL:-$HOME/cmail}
S=2465                     # SMTPS for this instance
P=2995                     # POP3S for this instance
I=2993                     # IMAPS for this instance

passed=0; failed=0
check()    { if [ "$2" = "$3" ]; then passed=$((passed+1)); echo "  ok    $1";
             else failed=$((failed+1)); echo "  FAIL  $1  (got: ${2:-} want: ${3:-} ${4:-})"; fi; }
wait_port() { for i in $(seq 30); do ss -tln | grep -q ":$1 " && return 0; sleep 0.2; done; return 1; }
# how many daemon log lines say this, at INFO / at ERROR ("[INFO ] x", "[ERROR] x")
at_info()  { grep -ac "INFO \] tls: $1" d.log; }
at_error() { grep -ac "ERROR\] tls: $1" d.log; }

rm -rf "$W"; mkdir -p "$W/certs" || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
    -keyout "$W/certs/server.key" -out "$W/certs/server.crt" \
    -subj "/CN=tlslog.test" > /dev/null 2>&1
cd "$W" || exit 1
cat > config.json <<JSON
{
    "hostname": "tlslog.test",
    "domain":   "tlslog.test",
    "data_dir": "./data",
    "users_file": "./data/users.txt",
    "smtp_port": 0,
    "smtps_port": $S,
    "pop3s_port": $P,
    "imaps_port": $I,
    "pop3_port": 0,
    "imap_port": 0,
    "tls_cert": "./certs/server.crt",
    "tls_key":  "./certs/server.key",
    "greylist": 0,
    "spam_filter": 0,
    "mailbox_quota": 0,
    "verbose": 0
}
JSON
"$CMAIL/cmailctl" -c config.json adduser alice alicepw1 > /dev/null || exit 1
nohup "$CMAIL/cmaild" -c config.json > d.log 2>&1 < /dev/null &
echo $! > daemon.pid
wait_port "$S" || { echo "daemon never listening on $S"; tail -3 d.log; exit 1; }
wait_port "$P" && wait_port "$I" || { echo "daemon not listening on $P and $I"; tail -3 d.log; exit 1; }
sleep 0.5

# 1. connect and close, one byte never sent, on every implicit-TLS port
for port in $S $P $I; do
python3 -c "import socket; socket.create_connection(('127.0.0.1', $port), timeout=5).close()"
done
sleep 1
check "a peer that closes at once is one INFO line per TLS port (SMTPS, POP3S, IMAPS)" \
      "$(at_info 'peer closed the connection during the handshake')" "3" "$(grep -a 'tls:' d.log | tail -4 | cut -c21- | tr '\n' ';')"
check "and no ERROR line for them" "$(at_error 'SSL_accept failed')" "0" "$(grep -a 'ERROR' d.log | tail -3 | cut -c21- | tr '\n' ';')"

# 2. a TLS record header that promises 16 bytes, then three, then closed
python3 - <<'PYINNER'
import socket, time
s = socket.create_connection(("127.0.0.1", 2465), timeout=5)
s.sendall(b"\x16\x03\x01\x00\x10abc")
time.sleep(0.2)
s.close()
PYINNER
sleep 1
check "a peer that breaks off inside a record is INFO too" \
      "$(at_info 'peer closed the connection during the handshake') $(at_error 'SSL_accept failed')" "4 0"

# 3. plaintext on a TLS port: a handshake that fails for another reason
python3 - <<'PYINNER'
import socket
s = socket.create_connection(("127.0.0.1", 2465), timeout=5)
s.sendall(b"GET / HTTP/1.0\r\n\r\n")
s.settimeout(2)
try:
    s.recv(200)
except OSError:
    pass                      # the daemon closes without a word: that is fine here
s.close()
PYINNER
sleep 1
check "a handshake that fails for another reason is still one ERROR line" \
      "$(at_error 'SSL_accept failed') $(at_info 'peer closed the connection during the handshake')" "1 4" \
      "$(grep -a 'ERROR' d.log | tail -2 | cut -c21- | tr '\n' ';')"
check "and that line is not about a closed peer" "$(grep -a 'ERROR\] tls: SSL_accept failed' d.log | grep -c 'eof')" "0"

# 4. a real handshake still goes through, on each port
python3 - <<'PYINNER'
import imaplib, poplib, smtplib, ssl, sys
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
try:
    s = smtplib.SMTP_SSL("127.0.0.1", 2465, context=ctx, timeout=10); code = s.ehlo("t")[0]; s.quit()
    p = poplib.POP3_SSL("127.0.0.1", 2995, context=ctx, timeout=10); ok = p.getwelcome().startswith(b"+OK"); p.quit()
    m = imaplib.IMAP4_SSL("127.0.0.1", 2993, ssl_context=ctx, timeout=10); ok2 = "OK" in str(m.welcome); m.logout()
except Exception as e:
    print("  FAIL  a real handshake: %r" % e)
    sys.exit(1)
if code != 250 or not (ok and ok2):
    print("  FAIL  a real handshake: SMTPS %r, POP3S %r, IMAPS %r" % (code, ok, ok2))
    sys.exit(1)
PYINNER
check "a real handshake still succeeds on all three ports" "$?" "0"
sleep 0.5
check "and is logged as one" "$(at_info 'handshake ok')" "3"

kill "$(cat daemon.pid)" 2>/dev/null || true
cd / || exit 0
rm -rf "$W"
echo "$passed passed, $failed failed"
[ "$failed" = "0" ]
