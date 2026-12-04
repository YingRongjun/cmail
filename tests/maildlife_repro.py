#!/usr/bin/env python3
"""Replay the EXACT Maild lifecycle from test_hardening.py and print the
daemon's exit code on SIGTERM."""
import json, os, socket, ssl, subprocess, tempfile, time

T = tempfile.mkdtemp(prefix="maildlife.")
home = os.path.expanduser("~/cmail")
absp = lambda p: p if os.path.isabs(p) else os.path.normpath(os.path.join(home, p))
cfg = json.load(open(home + "/config.json"))
cfg.update({
    "listen_addr": "127.0.0.1", "smtp_port": 0, "pop3_port": 0, "imap_port": 0,
    "smtps_port": 2465, "pop3s_port": 2995, "imaps_port": 2993,
    "data_dir": "data", "users_file": "data/users.txt",
    "tls_cert": absp(cfg.get("tls_cert", "certs/server.crt")),
    "tls_key": absp(cfg.get("tls_key", "certs/server.key")),
    "auth_fail_max": 5, "auth_fail_window": 4, "verbose": 0,
})
json.dump(cfg, open(os.path.join(T, "config.json"), "w"), indent=2)

subprocess.run([home + "/cmailctl", "-c", T + "/config.json",
                "adduser", "alice", "alicepw1"], capture_output=True)

log = open(os.path.join(T, "d.log"), "w+")
proc = subprocess.Popen([home + "/cmaild", "-c", T + "/config.json"],
                        stdout=log, stderr=subprocess.STDOUT)
time.sleep(1.5)

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

def one_login(ip, pw):
    s = ctx.wrap_socket(socket.create_connection((ip, 2993), timeout=10))
    s.settimeout(10)
    s.recv(4096)
    s.sendall(b"a1 LOGIN alice %s\r\n" % pw.encode())
    r = s.recv(4096)
    s.sendall(b"a2 LOGOUT\r\n")
    s.recv(4096)
    s.close()
    return r

print("4 failures:")
for i in range(4):
    print("  ", one_login("127.0.0.2", "wrongpw")[:60])
print("correct:", one_login("127.0.0.2", "alicepw1")[:60])
print("5th failure:", one_login("127.0.0.2", "wrongpw")[:60])

proc.terminate()
try:
    proc.wait(timeout=5)
except subprocess.TimeoutExpired:
    proc.kill()
print("daemon rc =", proc.returncode)
import shutil
shutil.rmtree(T, ignore_errors=True)
