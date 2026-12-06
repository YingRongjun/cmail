#!/usr/bin/env python3
"""test_quota_suffix.py - K/M/G/T suffixed mailbox_quota formats.

A. C daemon: config.json with "mailbox_quota": "4K" (string) — the daemon
   loads it as 4096 bytes and enforces (second delivery rejected).
B. Webapp: POST /config/save with mailbox_quota=5G — config.json stores
   5368709120 (canonical bytes).
"""
import glob
import http.client
import json
import os
import re
import socket
import ssl
import urllib.parse
import subprocess
import time

home = os.path.expanduser("~")
CMAIL = os.path.join(home, "cmail")
passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    print(("  ok    " if cond else "  FAIL  ") + name +
          ("  " + detail if detail and not cond else ""))
    if cond:
        passed += 1
    else:
        failed += 1


# ---------- A. C daemon parses "4K" ----------
W = "/tmp/quota-sfx"
subprocess.run(["bash", os.path.join(CMAIL, "tests", "kill_test_daemons.sh")],
               capture_output=True)
subprocess.run(["fuser", "-k", "1465/tcp 1995/tcp"], capture_output=True)
time.sleep(0.5)
subprocess.run(["rm", "-rf", W, "/tmp/quota-sfx-d.log"])
os.makedirs(W + "/certs", exist_ok=True)
os.chdir(W)

cfg = json.load(open(os.path.join(CMAIL, "config.json")))
cfg.update({"smtp_port": 0, "pop3_port": 0, "imap_port": 0,
            "smtps_port": 1465, "pop3s_port": 1995, "imaps_port": 1993,
            "tls_cert": W + "/certs/server.crt",
            "tls_key": W + "/certs/server.key",
            "hostname": "q.test", "domain": "q.test",
            "greylist": 0, "spam_filter": 0, "verbose": 0,
            "mailbox_quota": "4K"})
json.dump(cfg, open("config.json", "w"))
subprocess.run([os.path.join(CMAIL, "cmailctl"), "-c", "config.json",
                "adduser", "alice", "alicepw1"], capture_output=True)
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "30", "-keyout", W + "/certs/server.key",
                "-out", W + "/certs/server.crt", "-subj", "/CN=q"],
               capture_output=True)
d = subprocess.Popen([os.path.join(CMAIL, "cmaild"), "-c", "config.json"],
                     cwd=W, stdout=open("d.log", "w"),
                     stderr=subprocess.STDOUT,
                     stdin=subprocess.DEVNULL, start_new_session=True)
time.sleep(1.5)
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


def deliver(size):
    """True = accepted; reads multiline replies properly (EHLO is 5 lines)."""
    c = socket.create_connection(("127.0.0.1", 1465), timeout=10)
    s = ctx.wrap_socket(c, server_hostname="q")
    f = s.makefile("rb")
    f.readline()

    def cmd(line, want):
        s.sendall(line.encode() + b"\r\n")
        ln = f.readline()
        while ln[3:4] == b"-":          # 250- continuation lines
            ln = f.readline()
        return ln.startswith(str(want).encode())

    ok = cmd("EHLO q", 250)
    ok = cmd("MAIL FROM:<s@example.org>", 250) and ok
    ok = cmd("RCPT TO:<alice@q.test>", 250) and ok
    ok = cmd("DATA", 354) and ok
    s.sendall(b"Subject: t\r\n\r\n" + b"x" * size + b"\r\n.\r\n")
    ok = f.readline().startswith(b"250") and ok
    s.sendall(b"QUIT\r\n")
    s.close()
    return ok


print("DIAG certs:", os.listdir(W + "/certs"))
print("DIAG d.log:", repr(open(W + "/d.log").read()[:250]))
print("DIAG ss:", subprocess.run(["ss", "-tln"], capture_output=True,
      text=True).stdout[:200])
check("A1: 2200B accepted within 4K", deliver(2200))
check("A2: 2200B rejected over 4K", not deliver(2200))
import glob
print("DIAG mailbox files:", glob.glob(W + "/data/users/*/new/*") +
      glob.glob(W + "/data/users/*/cur/*"))
d.kill()
subprocess.run(["fuser", "-k", "1465/tcp"], capture_output=True)
# subprocess.run(["rm", "-rf", W, "/tmp/quota-sfx-d.log"])

# ---------- B. webapp stores 5G as bytes ----------
W2 = "/tmp/quota-sfx-web"
WEBPORT = 18098
subprocess.run(["fuser", "-k", "%d/tcp" % WEBPORT], capture_output=True)
time.sleep(0.4)
subprocess.run(["rm", "-rf", W2])
os.makedirs(W2)
cfg = json.load(open(os.path.join(CMAIL, "config.json")))
cfg["tls_cert"] = W2 + "/certs/server.crt"
cfg["tls_key"] = W2 + "/certs/server.key"
json.dump(cfg, open(W2 + "/config.json", "w"))
subprocess.run([os.path.join(CMAIL, "cmailctl"), "-c", W2 + "/config.json",
                "webadmin"], capture_output=True, cwd=W2)
web = subprocess.Popen([os.path.join(CMAIL, "cmailweb"), "-root", W2,
                        "-addr", "127.0.0.1:%d" % WEBPORT],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       stdin=subprocess.DEVNULL, start_new_session=True)
time.sleep(1.5)
r = subprocess.run([os.path.join(CMAIL, "cmailctl"), "-c", W2 + "/config.json",
                    "webadmin"], capture_output=True, text=True, cwd=W2)
user = re.search(r"username:\s*(\S+)", r.stdout).group(1)
pw = re.search(r"password:\s*(\S+)", r.stdout).group(1)
jar = {}


def req(method, path, form=None):
    c = http.client.HTTPConnection("127.0.0.1", WEBPORT, timeout=10)
    h = {}
    body = None
    if form is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
        body = urllib.parse.urlencode(form)
    if jar:
        h["Cookie"] = "; ".join("%s=%s" % kv for kv in jar.items())
    c.request(method, path, body=body, headers=h)
    resp = c.getresponse()
    data = resp.read().decode(errors="replace")
    loc = resp.getheader("Location")
    for raw in (resp.msg.get_all("Set-Cookie") or []):
        nm, _, rest = raw.partition("=")
        val = rest.split(";", 1)[0]
        if val and "Max-Age=0" not in raw:
            jar[nm.strip()] = val
    c.close()
    return resp.status, data, loc


st, b, l = req("GET", "/login")
tok = re.search(r"_csrf.{1,4}value=\"([0-9a-f]{20,128})\"", b).group(1)
st, b, l = req("POST", "/login/post",
               {"_csrf": tok, "username": user, "password": pw})
st, b, l = req("GET", "/config")
tok = re.search(r"_csrf.{1,4}value=\"([0-9a-f]{20,128})\"", b).group(1)
saved = json.load(open(W2 + "/config.json"))
st, b, l = req("POST", "/config/save",
               {"_csrf": tok, "tab": "basic",
                "hostname": saved["hostname"], "domain": saved["domain"],
                "data_dir": saved["data_dir"],
                "users_file": saved["users_file"],
                "mailbox_quota": "5G", "restart_after_save": "0"})
saved = json.load(open(W2 + "/config.json"))
check("B1: 5G stored as bytes (5368709120)",
      saved.get("mailbox_quota") == 5368709120,
      repr(saved.get("mailbox_quota")))
web.kill()
subprocess.run(["fuser", "-k", "%d/tcp" % WEBPORT], capture_output=True)
subprocess.run(["rm", "-rf", W2])

print("\n%d passed, %d failed" % (passed, failed))
