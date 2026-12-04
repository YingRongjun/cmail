#!/usr/bin/env bash
cd ~/cmail || exit 1
rm -rf data/users
timeout 420 python3 tests/test_hardening.py . > /tmp/h3.out 2>&1
echo "exit=$?"
grep -c " ok " /tmp/h3.out | xargs echo "ok count:"
grep "FAIL" /tmp/h3.out | head -8
echo "=== authfail.tsv ==="
cat data/authfail.tsv 2>/dev/null || echo "(none)"
echo "=== daemon logs ==="
for f in /tmp/cmail-asan-t/daemon.log /tmp/cmail-o2b/d.log; do
  [ -f "$f" ] && { echo "-- $f"; grep -aE "blocked|auth failure" "$f" | tail -4; }
done
