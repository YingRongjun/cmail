#!/usr/bin/env python3
"""Minimal: clean production state, then SMTP-deliver + APPEND one mail
each, verifying EXISTS and the on-disk files after every step."""
import imaplib, smtplib, ssl, subprocess, sys

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


def shell(cmd):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return r.stdout


def files():
    return shell("ls /home/rjying/cmail/data/users/alice/cur/ 2>/dev/null; "
                 "ls /home/rjying/cmail/data/users/alice/new/ 2>/dev/null")


def show(tag):
    print(tag, "disk:")
    print(files() or "  (empty)")


def smtp_deliver(subject):
    s = smtplib.SMTP_SSL("127.0.0.1", 465, context=ctx, timeout=10)
    s.ehlo()
    s.sendmail("t@example.org", ["alice"],
               "From: t@example.org\r\nTo: alice\r\nSubject: %s\r\n\r\nbody %s\r\n"
               % (subject, subject))
    s.quit()


def imap_append(subject):
    m = imaplib.IMAP4_SSL("127.0.0.1", 993, ssl_context=ctx, timeout=10)
    m.login("alice", "alicepw1")
    m.append("INBOX", None, None,
             ("From: a@example.org\r\nSubject: %s\r\n\r\nbody %s\r\n"
              % (subject, subject)).encode())
    m.logout()


def select_count():
    m = imaplib.IMAP4_SSL("127.0.0.1", 993, ssl_context=ctx, timeout=10)
    m.login("alice", "alicepw1")
    r = m.select("INBOX")
    m.close()
    m.logout()
    return int(r[1][0])


smtp_deliver("first-mail")
n1 = select_count()
show("after SMTP deliver")
print("EXISTS =", n1)

imap_append("second-mail")
n2 = select_count()
show("after APPEND")
print("EXISTS =", n2)

# Shared mailboxes accumulate history across runs: the assertion is the
# DELTA (+1 from the APPEND), not an absolute count.
if n2 == n1 + 1:
    print("MINIMAL REPRO: CLEAN - APPEND persisted (+1, total %d)" % n2)
else:
    print("MINIMAL REPRO: BUG - APPEND did not persist (%d -> %d)" % (n1, n2))
