#!/usr/bin/env bash
# Clean -O2 ASan instance on 2994 + multipart replay.
set -u
T=/tmp/cmail-asan-t          # build dir (has the -O2 ASan cmaild at /tmp/cmaild2994)
O=/tmp/cmail-o2b             # instance dir
cd "$T" || exit 1

S=$HOME/toolchain/ssl-dev
INC="-I$S/usr/include -I$S/usr/include/x86_64-linux-gnu"
FL="-O2 -g -fsanitize=address -fno-omit-frame-pointer -std=c99 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -Ithird_party/cjson"
LIB="-L$S/usr/lib/x86_64-linux-gnu -lssl -lcrypto"

gcc $FL $INC -o /tmp/cmaild2994 \
    $(ls src/*.c | grep -v cmailctl.c) third_party/cjson/cJSON.c $LIB || exit 1

if [ -f o2b.pid ]; then kill "$(cat o2b.pid)" 2>/dev/null || true; sleep 1; fi
rm -rf "$O"
mkdir -p "$O"
cp /tmp/cmaild2994 "$O/cmaild"
cp config.json "$O/config.json"
cd "$O" || exit 1
"$HOME/cmail/cmailctl" -c config.json adduser alice alicepw1 >/dev/null

setsid ./cmaild -c config.json > d.log 2>&1 < /dev/null &
echo $! > o2b.pid
sleep 2

python3 /tmp/repro2994.py
RC=$?
sleep 1.5
echo "=== ASan (-O2) ==="
grep -a "ERROR: AddressSanitizer" -A 12 d.log | head -16
# daemon is left RUNNING for the caller (tests/bisect connect to it);
# stop it with: kill $(cat o2b.pid)
exit $RC
