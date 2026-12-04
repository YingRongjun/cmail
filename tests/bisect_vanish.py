#!/usr/bin/env python3
"""Bisect what makes a just-APPENDed message disappear before the next
SELECT. Variants run the candidate trigger operations, then check EXISTS."""
import imaplib, socket, ssl, sys

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


class C:
    def __init__(self):
        raw = socket.create_connection(("127.0.0.1", 2994), timeout=20)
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


SMTP = ("From: Sender One <sender@example.org>\r\nTo: alice@rj103\r\n"
        "Subject: SMTP test\r\nDate: Thu, 22 Nov 2026 10:00:00 +0800\r\n"
        "Message-ID: <s1@example.org>\r\n\r\nhello world\r\n.leading\r\n")
kw = " ".join(("kw%02d" % i) + ("x" * (60 - len("kw%02d" % i))) for i in range(10))
deep_part = ".".join(["1"] * 20)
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

variant = sys.argv[1] if len(sys.argv) > 1 else "none"

c = C()
c.cmd("LOGIN alice alicepw1")
c.cmd("SELECT INBOX")

# seed: SMTP mail via APPEND (equivalent to the suite's delivery)
c.append("INBOX", SMTP)
c.cmd("SELECT INBOX")            # take_new: moves to cur, EXISTS=1
c.cmd("NOOP")

if variant in ("n1", "n4", "all"):
    # N-1: keywords store on msg 1
    c.cmd("STORE 1 +FLAGS (%s)" % kw)
    c.cmd("FETCH 1 (FLAGS)")
    c.cmd("STORE 1 FLAGS ()")
if variant in ("n3", "n4", "all"):
    # N-3: header probe message
    c.append("INBOX", probe)
    c.cmd("SELECT INBOX")
    c.cmd("SEARCH HEADER X-Test hello")
    c.cmd("UID SEARCH HEADER X-Test nope")
    c.cmd('UID FETCH 4 (BODY.PEEK[HEADER.FIELDS (X-TEST)])')
if variant in ("n4", "all"):
    # N-4: absurd part path on msg 1
    c.cmd("FETCH 1 BODY.PEEK[%s]" % deep_part)
    c.cmd("NOOP")

# the multipart APPEND (the message that keeps vanishing)
c.append("INBOX", mp)
c.cmd("SELECT INBOX")
r = c.cmd("FETCH * (BODYSTRUCTURE)")      # '*' is not a valid seq; use last
# find the highest seq via STATUS-less search
r = c.cmd("STATUS INBOX (MESSAGES)")
status_line = [l for l in r if "MESSAGES" in l][0]
n_msg = int(status_line.split("MESSAGES ")[1].split(")")[0])
r = c.cmd("FETCH %d (BODYSTRUCTURE)" % n_msg)
bs = "\n".join(r[:-1])
print("variant=%s messages=%d" % (variant, n_msg))
print("  BODYSTRUCTURE ok:", "OCTET-STREAM" in bs.upper(), bs[-160:])
