#!/usr/bin/env python3
"""Clean-instance replay of the suite's multipart section (code copied
verbatim from tests/test_suite.py) plus per-step EXISTS printouts."""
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
c.cmd("SELECT INBOX")

bnd = "cmail-mp-boundary-42"
part1 = "plain part content\r\n"
part2 = "attachment-data-0123456789abcdef\r\n"
mp = ("Subject: multipart-probe\r\n"
      "Content-Type: multipart/mixed; boundary=\"%s\"\r\n"
      "\r\n"
      "--%s\r\nContent-Type: text/plain\r\n\r\n%s"
      "--%s\r\nContent-Type: application/octet-stream\r\n\r\n%s"
      "--%s--\r\n") % (bnd, bnd, part1, bnd, part2, bnd)
r = c.append("INBOX", mp)
print("APPEND:", r)
r = c.cmd("SELECT INBOX")
print("SELECT:", [l for l in r if "EXISTS" in l])
r = c.cmd("FETCH 1 (BODYSTRUCTURE)")
print("FETCH 1 BS:", "\n".join(r[:-1])[:250])
r = c.cmd("FETCH 1 BODY.PEEK[1]")
print("FETCH 1 BODY[1]:", "\n".join(r[:-1])[:160])
r = c.cmd("FETCH 1 BODY.PEEK[2]")
print("FETCH 1 BODY[2]:", "\n".join(r[:-1])[:160])
print("DONE")
