#!/usr/bin/env bash
# kill_test_daemons.sh - kill every cmaild/cmailweb instance EXCEPT the
# production ones. Production processes carry the absolute production
# config path in their cmdline; test instances use relative or /tmp paths.
# /proc/<pid>/cwd is unreadable on this host (hidepid), so cwd-based
# identification does not work — cmdline matching is the reliable way.
for p in $(pgrep -x cmaild) $(pgrep -x cmailweb); do
    c=$(tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null)
    case "$c" in
        *"/home/rjying/cmail/config.json"*|*"cmailweb -root /home/rjying/cmail"*)
            ;;  # production: keep
        *)
            [ -n "$c" ] && { kill "$p" 2>/dev/null && echo "killed test instance $p ($c)"; }
            ;;
    esac
done
sleep 0.5
# backstop: free the standard test ports if anything is still bound
fuser -k 1465/tcp 1995/tcp 1993/tcp 18090/tcp 18091/tcp 2>/dev/null
exit 0
