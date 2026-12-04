#!/usr/bin/env bash
# Greylist suite runner: kills stray test daemons (never the systemd
# production instance), then runs the self-contained test_greylist.py
# (it manages its own instance and cleanup).
set -u
MAINPID=$(systemctl --user show cmail -p MainPID --value)

for p in $(pgrep -x cmaild); do
    if [ "$p" != "$MAINPID" ]; then
        kill "$p" 2>/dev/null
        echo "killed stray $p"
    fi
done
sleep 1
LEFT=$(ss -tln | grep -cE ':1465|:1995|:1993')
echo "test ports after cleanup: $LEFT (want 0)"
if [ "$LEFT" != "0" ]; then
    echo "FATAL: test ports still occupied"; ss -tlnp | grep -E ':1465|:1995|:1993'; exit 1
fi

python3 "$HOME/cmail/tests/test_greylist.py" > /tmp/gl_result.txt 2>&1
RC=$?
tail -4 /tmp/gl_result.txt
echo "RC=$RC"
rm -rf /tmp/cmail-gl /tmp/cmail-relayreg /tmp/cmail-dkimreg /tmp/dkim_regress.eml 2>/dev/null
echo done
