#!/usr/bin/env python3
"""Replay the suite's IMAP operations one by one against a private ASan
instance, printing the alice mailbox contents after every step, to find the
exact step at which the 'append' message file disappears."""
import socket, ssl, subprocess, sys, os, time

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
T = "/tmp/cmail-asan-t"


class C:
    def __init__(self):
        raw = socket.create_connection(("127.0.0.1", 1993), timeout=20)
        self.s = ctx.wrap_socket(raw)
        self.s.settimeout(20)
        self.buf = b""
        self.n = 0
        self.readline()

    def readline(self):
        while b"\n" not in self.buf:
            d = self.s.recv(65536)
            if not d:
                raise ConnectionError("EOF")
            self.buf += d
        ln, self.buf = self.buf.split(b"\n", 1)
        return ln.rstrip(b"\r").decode("utf-8", "replace")

    def send(self, data):
        self.s.sendall(data.encode() if isinstance(data, str) else data)

    def cmd(self, line):
        self.n += 1
        tag = "T%d" % self.n
        self.send("%s %s\r\n" % (tag, line))
        lines = []
        while True:
            ln = self.readline()
            lines.append(ln)
            if ln.startswith(tag + " "):
                return lines

    def append(self, folder, msg):
        self.n += 1
        tag = "T%d" % self.n
        data = msg.encode()
        self.send("%s APPEND %s {%d+}\r\n" % (tag, folder, len(data)))
        self.send(data + b"\r\n")
        while True:
            ln = self.readline()
            if ln.startswith(tag + " "):
                return ln


def ls_maildir(base):
    out = []
    for sub in ("new", "cur"):
        d = os.path.join(base, sub)
        if not os.path.isdir(d):
            continue
        for f in sorted(os.listdir(d)):
            out.append("%s/%s" % (sub, f))
    return out


SMTP = ("From: Sender One <sender@example.org>\r\nTo: alice@rj103\r\n"
        "Subject: SMTP test\r\nDate: Thu, 22 Nov 2026 10:00:00 +0800\r\n"
        "Message-ID: <s1@example.org>\r\n\r\nhello world\r\n.leading\r\n")
APPENDED = ("From: Appender <app@example.org>\r\nTo: alice@rj103\r\n"
            "Subject: appended message\r\n\r\nappended body line\r\n")
kw = " ".join(("kw%02d" % i) + ("x" * (60 - len("kw%02d" % i))) for i in range(10))
deep = "Subject: deep-nest-suite\r\n"
for _ in range(40):
    deep += "Content-Type: message/rfc822\r\n\r\nSubject: level\r\n"
deep += "leaf body\r\n"
probe = ("Subject: header-probe\r\nFrom: probe@example.org\r\n"
         "X-Test: hello\r\n\r\nprobe body\r\n")
bnd = "cmail-mp-boundary-42"
mp = ("Subject: multipart-probe\r\n"
      "Content-Type: multipart/mixed; boundary=\"%s\"\r\n"
      "\r\n"
      "--%s\r\nContent-Type: text/plain\r\n\r\nplain part content\r\n"
      "--%s\r\nContent-Type: application/octet-stream\r\n\r\n"
      "attachment-data-0123456789abcdef\r\n"
      "--%s--\r\n") % (bnd, bnd, bnd, bnd)

base = os.path.join(T, "data", "users", "alice")

c = C()

def step(name, fn):
    try:
        fn()
    except Exception as e:
        print('%-34s EXC %r' % (name, e))
        raise SystemExit(0)

print("login:", c.cmd("LOGIN alice alicepw1")[-1][:44])


def snapshot(label):
    files = ls_maildir(base)
    uidl = os.path.join(T, "data", "users", "alice", "cmail-uidlist")
    uids = []
    try:
        with open(uidl) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith(("V", "U")):
                    uids.append(line.split()[0])
    except OSError:
        pass
    print("%-34s files=%d uids=%s" % (label, len(files), uids))
    for f in files:
        print("      ", f)


step("initial", lambda: None)
snapshot("initial")

step("APPEND smtp", lambda: c.append("INBOX", SMTP))
snapshot("after smtp APPEND")

step("SELECT INBOX (take_new)", lambda: c.cmd("SELECT INBOX"))
snapshot("after SELECT")

step("APPEND appended", lambda: c.append("INBOX", APPENDED))
snapshot("after appended APPEND")

step("SELECT INBOX", lambda: c.cmd("SELECT INBOX"))
snapshot("after 2nd SELECT")

step("STORE 1 +FLAGS (kw)", lambda: c.cmd("STORE 1 +FLAGS (%s)" % kw))
snapshot("after STORE kw")

step("FETCH 1 FLAGS", lambda: c.cmd("FETCH 1 (FLAGS)"))
snapshot("after FETCH FLAGS")

step("STORE 1 FLAGS ()", lambda: c.cmd("STORE 1 FLAGS ()"))
snapshot("after cleanup STORE")

step("APPEND deep", lambda: c.append("INBOX", deep))
snapshot("after deep APPEND")

step("FETCH 3 BODYSTRUCTURE", lambda: c.cmd("FETCH 3 (BODYSTRUCTURE)"))
snapshot("after deep BS FETCH")

step("APPEND probe", lambda: c.append("INBOX", probe))
snapshot("after probe APPEND")

step("SELECT INBOX", lambda: c.cmd("SELECT INBOX"))
snapshot("after probe SELECT")

step("UID SEARCH HEADER X-Test", lambda: c.cmd("UID SEARCH HEADER X-Test hello"))
snapshot("after UID SEARCH")

step("UID FETCH 4 HEADER", lambda: c.cmd("UID FETCH 4 (BODY.PEEK[HEADER.FIELDS (X-TEST)])"))
snapshot("after UID FETCH")

step("APPEND mp", lambda: c.append("INBOX", mp))
snapshot("after mp APPEND")

step("SELECT INBOX", lambda: c.cmd("SELECT INBOX"))
snapshot("after mp SELECT")

step("FETCH 5 BODYSTRUCTURE", lambda: c.cmd("FETCH 5 (BODYSTRUCTURE)"))
snapshot("after FETCH 5")

c.cmd("LOGOUT")
