#!/usr/bin/env python3
"""Replay the suite's INBOX construction step by step and catch crashes."""
import socket, ssl, sys

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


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


c = C()
print("login:", c.cmd("LOGIN alice alicepw1")[-1][:44])

def step(name, fn):
    try:
        r = fn()
        print("%-28s OK   %s" % (name, (r[-1] if isinstance(r, list) else r)[:60]))
    except Exception as e:
        print("%-28s CRASH %s: %s" % (name, type(e).__name__, e))
        raise SystemExit(0)

step("SELECT INBOX", lambda: c.cmd("SELECT INBOX"))

# 1. the suite's SMTP mail (headers identical to test_smtp)
step("APPEND smtp mail", lambda: c.append("INBOX",
     "From: Sender One <sender@example.org>\r\nTo: alice@rj103\r\n"
     "Subject: SMTP test\r\nDate: Thu, 22 Nov 2026 10:00:00 +0800\r\n"
     "Message-ID: <s1@example.org>\r\n\r\nhello world\r\n.leading\r\n"))

# 2. the APPEND-test mail
step("APPEND appended mail", lambda: c.append("INBOX",
     "From: Appender <app@example.org>\r\nTo: alice@rj103\r\n"
     "Subject: appended message\r\n\r\nappended body line\r\n"))

# 3. STORE keywords on msg 1 then clean (N-1 path)
kw = " ".join(("kw%02d" % i) + ("x" * (60 - len("kw%02d" % i))) for i in range(10))
step("STORE 1 +FLAGS (10 kw)", lambda: c.cmd("STORE 1 +FLAGS (%s)" % kw))
step("STORE 1 FLAGS ()", lambda: c.cmd("STORE 1 FLAGS ()"))

# 4. deep-nest
deep = "Subject: deep-nest-suite\r\n"
for _ in range(40):
    deep += "Content-Type: message/rfc822\r\n\r\nSubject: level\r\n"
deep += "leaf body\r\n"
step("APPEND deep-nest", lambda: c.append("INBOX", deep))
step("FETCH 3 BODYSTRUCTURE", lambda: c.cmd("FETCH 3 (BODYSTRUCTURE)"))

# 5. header-probe
step("APPEND header-probe", lambda: c.append("INBOX",
     "Subject: header-probe\r\nFrom: probe@example.org\r\n"
     "X-Test: hello\r\n\r\nprobe body\r\n"))
step("SELECT INBOX", lambda: c.cmd("SELECT INBOX"))
step("FETCH 2 HEADER.FIELDS", lambda: c.cmd(
    "FETCH 2 (BODY.PEEK[HEADER.FIELDS (SUBJECT X-TEST)])"))
step("FETCH 3 HEADER.FIELDS", lambda: c.cmd(
    "FETCH 3 (BODY.PEEK[HEADER.FIELDS (SUBJECT X-TEST)])"))
step("SEARCH HEADER", lambda: c.cmd("SEARCH HEADER X-Test hello"))

# 6. multipart
bnd = "cmail-mp-boundary-42"
part1 = "plain part content\r\n"
part2 = "attachment-data-0123456789abcdef\r\n"
mp = ("Subject: multipart-probe\r\n"
      "Content-Type: multipart/mixed; boundary=\"%s\"\r\n"
      "\r\n"
      "--%s\r\nContent-Type: text/plain\r\n\r\n%s"
      "--%s\r\nContent-Type: application/octet-stream\r\n\r\n%s"
      "--%s--\r\n") % (bnd, bnd, part1, bnd, part2, bnd)
step("APPEND multipart", lambda: c.append("INBOX", mp))
step("SELECT INBOX", lambda: c.cmd("SELECT INBOX"))
step("FETCH 5 BODYSTRUCTURE", lambda: c.cmd("FETCH 5 (BODYSTRUCTURE)"))
step("FETCH 5 BODY[1]", lambda: c.cmd("FETCH 5 (BODY.PEEK[1])"))
step("FETCH 5 BODY[2]", lambda: c.cmd("FETCH 5 (BODY.PEEK[2])"))
step("NOOP", lambda: c.cmd("NOOP"))
print("ALL STEPS COMPLETED")
