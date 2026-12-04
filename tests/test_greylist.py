#!/usr/bin/env python3
"""Greylisting regression: strict-tuple mode on inbound MX traffic.

Covers: unknown tuple → 450; pre-aged tuple → 250 promotion; whitelisted
tuple → direct 250; too-early retry stays 450; authenticated sessions
bypass; config greylist=0 bypasses; cmailctl greylist list/allow/clear.
Self-contained instance on 127.0.0.1 (TLS 1465/1995/1993).
"""
import base64
import json
import os
import ssl
import subprocess
import sys
import time

HOME = os.path.expanduser("~")
CMAIL = os.path.join(HOME, "cmail")
WDIR = "/tmp/cmail-gl"
PIDFILE = os.path.join(WDIR, "pid")

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

passed = failed = 0

def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("  ok    %s" % name)
    else:
        failed += 1
        print("  FAIL  %s  %s" % (name, detail))

def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)

def alive():
    try:
        os.kill(int(open(PIDFILE).read().strip()), 0)
        return True
    except (OSError, ValueError):
        return False

def smtp_450(rcpt, mailfrom="spam@evil.example", authed=False):
    """returns the RCPT reply code for a fresh session"""
    import smtplib
    c = smtplib.SMTP_SSL("127.0.0.1", 1465, context=CTX, timeout=8)
    c.ehlo("tester")
    if authed:
        c.login("alice", "alicepw1")
    c.docmd("MAIL FROM:<%s>" % mailfrom)
    code = c.docmd("RCPT TO:<%s>" % rcpt)[0]
    c.quit()
    return code

# ---------------------------------------------------------------- setup
sh("rm -rf %s" % WDIR)
os.makedirs(WDIR, exist_ok=True)
os.chdir(WDIR)
cfg = json.load(open(os.path.join(CMAIL, "config.json")))
cfg.update({
    "smtp_port": 0, "pop3_port": 0, "imap_port": 0,
    "smtps_port": 1465, "pop3s_port": 1995, "imaps_port": 1993,
    "tls_cert": os.path.join(CMAIL, "certs/server.crt"),
    "tls_key": os.path.join(CMAIL, "certs/server.key"),
    "verbose": 0,
    "greylist": 1,
    "max_conn_per_ip": 100,
})
json.dump(cfg, open("config.json", "w"))
sh("%s -c config.json adduser alice alicepw1" % os.path.join(CMAIL, "cmailctl"))

log = open("d.log", "w")
proc = subprocess.Popen([os.path.join(CMAIL, "cmaild"), "-c", "config.json"],
                        stdout=log, stderr=subprocess.STDOUT,
                        stdin=subprocess.DEVNULL, start_new_session=True)
open(PIDFILE, "w").write(str(proc.pid))
time.sleep(1.2)

GLTBL = os.path.join(WDIR, "data/greylist.tsv")
now = int(time.time())

try:
    # 1. unknown tuple → 450
    code = smtp_450("alice")
    check("unknown tuple greylisted with 450", code == 450, str(code))
    check("tuple recorded in table", os.path.exists(GLTBL),
          "greylist.tsv missing")

    # 2. too-early retry (< 300s) stays 450
    code = smtp_450("alice")
    check("too-early retry still 450", code == 450, str(code))

    # 3. pre-age the tuple past MIN_INTERVAL → promotion to 250
    time.sleep(0.2)
    lines = open(GLTBL).read().splitlines()
    out = []
    for ln in lines:
        parts = ln.split()
        if len(parts) == 6 and parts[2] == "alice":
            parts[3] = str(now - 400)      # first seen 400s ago
            parts[4] = str(now - 400)
        out.append(" ".join(parts))
    open(GLTBL, "w").write("\n".join(out) + "\n")
    code = smtp_450("alice")
    check("retry after min interval promoted to 250", code == 250, str(code))

    # 4. promoted tuple → direct accept for a NEW message (same tuple)
    code = smtp_450("alice", mailfrom="spam@evil.example")
    check("promoted tuple: same sender/rcpt accepted directly",
          code == 250, str(code))

    # 5. different sender → different tuple → 450 again
    code = smtp_450("alice", mailfrom="newguy@spam.example")
    check("new sender on same /24+rcpt is a new tuple (450)",
          code == 450, str(code))

    # 6. authenticated session bypasses greylisting
    code = smtp_450("alice", mailfrom="authed@cftools.space", authed=True)
    check("authenticated session bypasses greylist", code == 250, str(code))

    # 7. cmailctl greylist list shows entries
    r = sh("%s -c config.json greylist list" % os.path.join(CMAIL, "cmailctl"))
    check("cmailctl greylist list works",
          "alice" in r.stdout and "whitelist" in r.stdout, r.stdout[:80])

    # 8. cmailctl greylist allow promotes an arbitrary tuple
    sh("%s -c config.json greylist allow 10.20.30.0 "
       "manual@trusted.example alice" % os.path.join(CMAIL, "cmailctl"))
    # simulate delivery from that IP: local socket is 127.0.0.1 though —
    # verify via the table instead (allow writes a whitelist entry)
    tbl = open(GLTBL).read()
    check("cmailctl greylist allow writes whitelist entry",
          "manual@trusted.example" in tbl and "10.20.30.0" in tbl,
          tbl[:120])

    # 9. config greylist=0 bypasses
    try:
        os.kill(int(open(PIDFILE).read().strip()), 15)
    except OSError:
        pass
    time.sleep(1)
    cfg["greylist"] = 0
    json.dump(cfg, open("config.json", "w"))
    log2 = open("d2.log", "w")
    proc = subprocess.Popen([os.path.join(CMAIL, "cmaild"), "-c", "config.json"],
                            stdout=log2, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, start_new_session=True)
    open(PIDFILE, "w").write(str(proc.pid))
    time.sleep(1.2)
    code = smtp_450("alice", mailfrom="offswitch@spam.example")
    check("config greylist=0 bypasses greylisting", code == 250, str(code))
finally:
    try:
        os.kill(proc.pid, 15)
    except OSError:
        pass
    time.sleep(1)
    sh("rm -rf %s" % WDIR)

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
