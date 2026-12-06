#!/usr/bin/env python3
"""diag: fresh instance -> alice POP3S login immediately after adduser"""
import http.client, json, os, re, subprocess, time, ssl, poplib
home = os.path.expanduser("~")
CMAIL = os.path.join(home, "cmail")
W = "/tmp/cmaildiag"
subprocess.run(["fuser", "-k", "1465/tcp"], capture_output=True)
subprocess.run(["fuser", "-k", "1995/tcp"], capture_output=True)
time.sleep(0.6)
subprocess.run(["rm", "-rf", W])
os.makedirs(W + "/certs")
os.chdir(W)
cfg = json.load(open(os.path.join(CMAIL, "config.json")))
cfg.update({"smtp_port": 0, "pop3_port": 0, "imap_port": 0,
            "smtps_port": 1465, "pop3s_port": 1995, "imaps_port": 1993,
            "tls_cert": W + "/certs/server.crt",
            "tls_key": W + "/certs/server.key",
            "hostname": "rj103", "domain": "rj103",
            "greylist": 0, "spam_filter": 0, "verbose": 1})
json.dump(cfg, open("config.json", "w"))
r = subprocess.run([os.path.join(CMAIL, "cmailctl"), "-c", "config.json",
                    "adduser", "alice", "alicepw1"], capture_output=True, text=True)
print("adduser:", r.returncode, r.stdout.strip()[:80], r.stderr.strip()[:80])
print("users.txt:", open(W + "/data/users.txt").read().strip()[:100])
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "30", "-keyout", W + "/certs/server.key",
                "-out", W + "/certs/server.crt", "-subj", "/CN=rj103"],
               capture_output=True)
web = subprocess.Popen([os.path.join(CMAIL, "cmaild"), "-c", "config.json"],
                       stdout=open("d.log", "w"), stderr=subprocess.STDOUT,
                       stdin=subprocess.DEVNULL, start_new_session=True)
time.sleep(1.5)
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
try:
    p = poplib.POP3_SSL("127.0.0.1", 1995, context=ctx, timeout=5)
    print("greeting:", p.getwelcome()[:40])
    print("user:", p.user("alice"))
    print("pass:", p.pass_("alicepw1"))
    print("stat:", p.stat())
    p.quit()
    print("LOGIN OK")
except Exception as e:
    print("LOGIN FAIL:", repr(e))
print("=== d.log:")
print("".join(open("d.log").read().splitlines(True)[-8:]))
for p2 in subprocess.run(["pgrep", "-x", "cmaild"], capture_output=True,
                         text=True).stdout.split():
    cwd = os.path.realpath("/proc/%s/cwd" % p2) if os.path.exists("/proc/%s" % p2) else ""
    if cwd == W:
        os.kill(int(p2), 15)
subprocess.run(["fuser", "-k", "1465/tcp"], capture_output=True)
subprocess.run(["fuser", "-k", "1995/tcp"], capture_output=True)
subprocess.run(["rm", "-rf", W])
print("cleaned")
