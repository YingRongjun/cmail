/* smtp.c - RFC 5321 (simplified) SMTP server, local delivery into Maildir.
 *
 * Supports: HELO/EHLO, MAIL, RCPT, DATA, AUTH, RSET, NOOP, QUIT, VRFY, HELP.
 * Delivery policy: RCPT for local users is always accepted (MX role); RCPT
 * for non-local domains only on authenticated sessions, queued for
 * direct-to-MX outbound delivery (outbound.c) — never an open relay.
 */
#include "common.h"

#define SMTP_MAX_RCPT 32

/* extract address after "FROM:" / "TO:"; accepts <a@b> or bare token */
static void smtp_extract_addr(const char *rest, char *out, size_t cap)
{
    out[0] = 0;
    while (*rest == ' ' || *rest == '\t')
        rest++;
    const char *a = rest, *b = rest;
    if (*a == '<') {
        a++;
        const char *gt = strchr(a, '>');
        b = gt ? gt : a + strlen(a);
    } else {
        b = a;
        while (*b && *b != ' ' && *b != '\t')
            b++;
    }
    /* strip source route "@a,@b:" */
    const char *colon = NULL;
    for (const char *p = a; p < b; p++) {
        if (*p == ':')
            colon = p;
        else if (*p == '@' && !colon)
            break;
    }
    if (colon && colon > a && colon < b)
        a = colon + 1;
    /* sanitize: keep printable non-space characters only, so CR/LF from a
     * crafted MAIL FROM can never reach the stored Return-Path/Received
     * headers (C-5 header injection) */
    size_t o = 0;
    for (const char *p = a; p < b && o + 1 < cap; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t' ||
            c == '<' || c == '>' || !isprint(c))
            continue;
        out[o++] = (char)c;
    }
    out[o] = 0;
    str_trim(out);
}

static void smtp_reset_tx(char *mailfrom, size_t flen, char rcpts[][512], int *nrcpt)
{
    mailfrom[0] = 0;
    (void)flen;
    for (int i = 0; i < *nrcpt; i++)
        rcpts[i][0] = 0;
    *nrcpt = 0;
}

/* read one continuation line for the AUTH dialogue; -1 on EOF/overlong */
static int smtp_auth_line(RBuf *rb, char *out, size_t cap)
{
    int n = rbuf_readline(rb, out, cap);
    return (n < 0) ? -1 : 0;
}

/* AUTH LOGIN / AUTH PLAIN for mail clients. The credentials go through the
 * same auth_check and authfail throttling as IMAP/POP3 logins. A successful
 * login marks the session authenticated, which is what allows RCPT to
 * non-local domains (outbound submission); MX-role sessions (unauthenticated
 * port 25) stay local-only so the server can never serve as an open relay. */
static void smtp_auth_cmd(int fd, RBuf *rb, const Config *cfg,
                          const char *peer, const char *line, int *authed)
{
    char user[192] = "", pass[256] = "";
    char b64[1200], dec[900];

    if (!tls_conn_active()) {
        write_str(fd, "538 5.7.11 Encryption required for AUTH\r\n");
        return;
    }

    const char *p = line + 4;
    while (*p == ' ')
        p++;
    char mech[16];
    size_t mi = 0;
    while (*p && *p != ' ' && mi + 1 < sizeof mech)
        mech[mi++] = (char)(*p++);
    mech[mi] = 0;
    str_upper(mech);

    if (!strcmp(mech, "PLAIN")) {
        /* [authzid] NUL authcid NUL passwd, base64 — optionally inline */
        const char *ir = p;
        while (*ir == ' ')
            ir++;
        if (!*ir) {
            write_str(fd, "334 \r\n");
            if (smtp_auth_line(rb, b64, sizeof b64) < 0)
                return;
            ir = b64;
        }
        int n = base64_decode(ir, strlen(ir), dec, sizeof dec);
        if (n <= 0) {
            write_str(fd, "535 5.7.8 Bad base64 in AUTH PLAIN\r\n");
            return;
        }
        /* split on the two NULs within the decoded length */
        const char *z1 = memchr(dec, '\0', (size_t)n);
        if (!z1)
            goto badplain;
        const char *authcid = z1 + 1;
        size_t left = (size_t)n - (size_t)(authcid - dec);
        const char *z2 = memchr(authcid, '\0', left);
        if (!z2)
            goto badplain;
        const char *pw = z2 + 1;
        size_t pwlen = (size_t)n - (size_t)(pw - dec);
        snprintf(user, sizeof user, "%.*s", (int)sizeof user - 1, authcid);
        snprintf(pass, sizeof pass, "%.*s",
                 (int)(pwlen < sizeof pass - 1 ? pwlen : sizeof pass - 1), pw);
        goto have_creds;
    badplain:
        write_str(fd, "535 5.7.8 Malformed AUTH PLAIN\r\n");
        return;
    } else if (!strcmp(mech, "LOGIN")) {
        write_str(fd, "334 VXNlcm5hbWU6\r\n"); /* base64("Username:") */
        if (smtp_auth_line(rb, b64, sizeof b64) < 0)
            return;
        int n = base64_decode(b64, strlen(b64), dec, sizeof dec - 1);
        if (n <= 0) {
            write_str(fd, "535 5.7.8 Bad base64 in username\r\n");
            return;
        }
        dec[n] = 0;
        snprintf(user, sizeof user, "%.*s", (int)sizeof user - 1, dec);
        write_str(fd, "334 UGFzc3dvcmQ6\r\n"); /* base64("Password:") */
        if (smtp_auth_line(rb, b64, sizeof b64) < 0)
            return;
        n = base64_decode(b64, strlen(b64), dec, sizeof dec - 1);
        if (n <= 0) {
            write_str(fd, "535 5.7.8 Bad base64 in password\r\n");
            return;
        }
        dec[n] = 0;
        snprintf(pass, sizeof pass, "%.*s", (int)sizeof pass - 1, dec);
    } else {
        write_str(fd, "504 5.5.4 Only LOGIN and PLAIN are supported\r\n");
        return;
    }

have_creds:
    /* same throttling as IMAP/POP3: recent failures refuse without even
     * looking at the password */
    int wait = authfail_blocked(cfg, peer);
    if (wait > 0) {
        log_msg(LOG_INFO, "smtp: AUTH for %s from %s blocked (%ds left)",
                user, peer, wait);
        write_fmt(fd, "421 4.7.1 Too many failed login attempts; "
                      "try again in %d seconds\r\n", wait);
        return;
    }
    if (auth_check(cfg, user, pass)) {
        *authed = 1;
        log_msg(LOG_INFO, "smtp: %s authenticated from %s", user, peer);
        write_str(fd, "235 2.7.0 Authentication successful\r\n");
    } else {
        authfail_record(cfg, peer);
        log_msg(LOG_INFO, "smtp: auth failure for %s from %s", user, peer);
        write_str(fd, "535 5.7.8 Authentication credentials invalid\r\n");
    }
}

void smtp_serve(int fd, const Config *cfg, int implicit_tls)
{
    set_sock_timeouts(fd, 300);
    tls_conn_reset();

    char peer[64] = "unknown";
    struct sockaddr_in sa;
    socklen_t sl = sizeof sa;
    if (getpeername(fd, (struct sockaddr *)&sa, &sl) == 0)
        inet_ntop(AF_INET, &sa.sin_addr, peer, sizeof peer);
    log_msg(LOG_INFO, "smtp: connection from %s%s", peer,
            implicit_tls ? " (implicit TLS)" : "");

    if (implicit_tls) {
        if (tls_accept_conn(fd) != 0)
            return; /* handshake failed: nothing sensible to say in clear */
        log_msg(LOG_INFO, "smtp: TLS session from %s", peer);
    }

    RBuf rb;
    rbuf_init(&rb, fd);
    char helo[256] = "unknown";
    char mailfrom[512] = "";
    char rcpts[SMTP_MAX_RCPT][512];
    char rcpts_ext[SMTP_MAX_RCPT][512];
    int nrcpt = 0;
    int next = 0;                        /* external recipients */
    int authed = 0;
    int had_mail = 0;                    /* MAIL seen; an empty reverse-path
                                            (<>) is still a MAIL command */
    memset(rcpts, 0, sizeof rcpts);

    write_fmt(fd, "220 %s ESMTP cmail ready\r\n", cfg->hostname);

    char line[8192];
    for (;;) {
        int n = rbuf_readline(&rb, line, sizeof line);
        if (n < 0)
            break;
        if (n == 0) {
            write_str(fd, "500 Empty command\r\n");
            continue;
        }

        if (strncasecmp(line, "EHLO", 4) == 0 && (line[4] == ' ' || line[4] == '\t')) {
            char arg[256];
            const char *r = line + 4;
            while (*r == ' ' || *r == '\t') r++;
            snprintf(arg, sizeof arg, "%.*s", (int)strcspn(r, " \t\r"), r);
            if (*arg)
                snprintf(helo, sizeof helo, "%s", arg);
            write_fmt(fd, "250-%s Hello %s [%s]\r\n", cfg->hostname, helo, peer);
            write_fmt(fd, "250-PIPELINING\r\n");
            write_fmt(fd, "250-SIZE %ld\r\n", cfg->max_mail_size);
            write_str(fd, "250-8BITMIME\r\n");
            if (tls_conn_active())
                write_str(fd, "250-AUTH LOGIN PLAIN\r\n");
            if (tls_ready() && !tls_conn_active())
                write_str(fd, "250-STARTTLS\r\n");
            write_str(fd, "250 HELP\r\n");
        } else if (strncasecmp(line, "HELO", 4) == 0 && (line[4] == ' ' || line[4] == '\t')) {
            char arg[256];
            const char *r = line + 4;
            while (*r == ' ' || *r == '\t') r++;
            snprintf(arg, sizeof arg, "%.*s", (int)strcspn(r, " \t\r"), r);
            if (*arg)
                snprintf(helo, sizeof helo, "%s", arg);
            write_fmt(fd, "250 %s Hello %s [%s]\r\n", cfg->hostname, helo, peer);
        } else if (strncasecmp(line, "MAIL", 4) == 0 &&
                   strncasecmp(line + 4, " FROM:", 6) == 0) {
            smtp_extract_addr(line + 10, mailfrom, sizeof mailfrom);
            nrcpt = 0;
            next = 0;
            had_mail = 1;   /* <> (bounce/null reverse-path) counts as MAIL */
            log_msg(LOG_DEBUG, "smtp: MAIL FROM:<%s>", mailfrom);
            write_str(fd, "250 2.1.0 OK\r\n");
        } else if (strncasecmp(line, "RCPT", 4) == 0 &&
                   strncasecmp(line + 4, " TO:", 4) == 0) {
            char addr[512];
            smtp_extract_addr(line + 8, addr, sizeof addr);
            if (!had_mail) {
                write_str(fd, "503 5.5.1 Error: need MAIL command\r\n");
                continue;
            }
            /* local part = up to '@' (or whole), lowercased */
            char local[512];
            snprintf(local, sizeof local, "%s", addr);
            char *at = strchr(local, '@');
            const char *domain = "";
            if (at) {
                *at = 0;
                domain = at + 1;
            }
            str_lower(local);
            if (nrcpt + next >= SMTP_MAX_RCPT) {
                write_str(fd, "452 4.5.3 Too many recipients\r\n");
                continue;
            }
            int is_local = !*domain ||
                           str_ieq(domain, cfg->domain) ||
                           str_ieq(domain, cfg->hostname);
            if (is_local) {
                /* local recipient (MX role, no authentication required):
                 * bare name, the mail domain, or the server's own hostname */
                if (auth_exists(cfg, local)) {
                    /* per-user mailbox quota: reject the recipient up front
                     * so the sender learns immediately (452 = retry later,
                     * e.g. after the user cleans up) */
                    if (cfg->mailbox_quota > 0) {
                        char qmd[1100];
                        if (maildir_folder_path(cfg, local, "", qmd,
                                                sizeof qmd) == 0 &&
                            maildir_quota_exceeded(cfg, qmd, 0)) {
                            log_msg(LOG_INFO,
                                    "smtp: RCPT %s rejected (mailbox over "
                                    "quota)", local);
                            write_str(fd, "452 4.2.2 Mailbox full (quota exceeded)\r\n");
                            continue;
                        }
                    }
                    /* greylisting (strict tuple): unknown (IP/24, sender,
                     * recipient) on an unauthenticated MX session gets a
                     * temporary 450 — legitimate MTAs retry and are then
                     * whitelisted; authenticated sessions skip it */
                    if (!authed && cfg->greylist &&
                        !greylist_check(cfg, peer, mailfrom, local)) {
                        log_msg(LOG_INFO,
                                "smtp: greylisted %s from %s (rcpt %s)",
                                mailfrom, peer, local);
                        write_str(fd,
                                  "450 4.7.1 Greylisted, please try again "
                                  "later\r\n");
                        continue;
                    }
                    snprintf(rcpts[nrcpt++], 512, "%s", local);
                    log_msg(LOG_DEBUG, "smtp: RCPT TO:<%s> ok", local);
                    write_str(fd, "250 2.1.5 OK\r\n");
                } else {
                    log_msg(LOG_INFO,
                            "smtp: RCPT TO:<%s> rejected (no such user)",
                            local);
                    write_str(fd, "550 5.1.1 No such user here\r\n");
                }
            } else if (authed) {
                if (next >= SMTP_MAX_RCPT) {         /* belt and braces */
                    write_str(fd, "452 4.5.3 Too many recipients\r\n");
                    continue;
                }
                /* authenticated submission: queue for direct-to-MX delivery */
                snprintf(rcpts_ext[next++], 512, "%.500s", addr);
                log_msg(LOG_INFO, "smtp: RCPT TO:<%s> accepted (outbound)",
                        addr);
                write_str(fd, "250 2.1.5 OK\r\n");
            } else {
                log_msg(LOG_INFO,
                        "smtp: RCPT TO:<%s> rejected (relay denied, "
                        "not authenticated)", addr);
                write_str(fd,
                          "550 5.7.1 Relay denied: authentication required "
                          "for external recipients\r\n");
            }
        } else if (strncasecmp(line, "DATA", 4) == 0 &&
                   (line[4] == '\r' || line[4] == '\n' || line[4] == 0)) {
            if (!had_mail || (nrcpt == 0 && next == 0)) {
                write_str(fd, "503 5.5.1 Error: need MAIL and RCPT first\r\n");
                continue;
            }
            write_str(fd, "354 End data with <CR><LF>.<CR><LF>\r\n");

            Buf msg = {0};
            int failed = 0;
            /* DATA lines: RFC 5322 recommends <=998 bytes; 64 KiB leaves
             * generous headroom for non-conformant senders */
            char *ln = malloc(65536);
            if (!ln) {
                write_str(fd, "451 4.3.0 Out of memory\r\n");
                smtp_reset_tx(mailfrom, sizeof mailfrom, rcpts, &nrcpt);
                had_mail = 0;
                continue;
            }
            for (;;) {
                int rn = rbuf_readline(&rb, ln, 65536);
                if (rn < 0) {          /* connection lost or line too long */
                    failed = 2;
                    break;
                }
                if (strcmp(ln, ".") == 0)
                    break;
                const char *d = ln;
                if (d[0] == '.')
                    d++;               /* un-stuff */
                /* C-1: once over the size limit, keep consuming the DATA
                 * stream (to leave the session usable) but buffer nothing */
                if (!failed &&
                    (buf_append(&msg, d, strlen(d)) < 0 ||
                     buf_append(&msg, "\r\n", 2) < 0))
                    failed = 1;
                if (!failed && msg.len > (size_t)cfg->max_mail_size)
                    failed = 1;
            }
            free(ln);
            if (failed == 2) {
                buf_free(&msg);
                break;
            }
            if (failed == 1) {
                write_str(fd, "552 5.3.4 Message size exceeds fixed maximum\r\n");
                smtp_reset_tx(mailfrom, sizeof mailfrom, rcpts, &nrcpt);
                had_mail = 0;
                next = 0;
                buf_free(&msg);
                continue;
            }

            char date[128];
            rfc5322_date(time(NULL), date, sizeof date);
            char qid[64];
            snprintf(qid, sizeof qid, "%ld.%d", (long)time(NULL), (int)getpid());

            /* external spam classifier (review: decision-model hook) —
             * MX-inbound mail only, once per message, fail-open to INBOX.
             * decision: 0 clean → INBOX · 1 junk / 2 spam → Junk folder,
             * or the INBOX by spam_junk_delivery (delivered, never
             * rejected) */
            log_msg(LOG_DEBUG,
                    "smtp: spam hook entry (authed=%d filter=%d "
                    "url='%.80s' nrcpt=%d next=%d)",
                    authed, cfg->spam_filter, cfg->spam_api_url, nrcpt, next);
            int spam_dec = -1;
            double spam_score = 0;
            if (!authed && cfg->spam_filter && cfg->spam_api_url[0] &&
                nrcpt > 0 &&
                spam_classify(cfg, msg.d, msg.len, &spam_dec,
                              &spam_score) == 0) {
                log_msg(LOG_INFO, "smtp: spam filter decision %d (score %.2f)",
                        spam_dec, spam_score);
            } else {
                spam_dec = -1;               /* off / failed: deliver as-is */
            }
            const char *spam_flag = spam_dec == 2 ? "YES" : "NO";
            const char *junkfolder = SPAM_FOLDER;
            /* junk and spam go to the Junk mailbox — or stay in the INBOX
             * for clients that cannot look into it (POP3 has no folders),
             * the X-Spam headers being the only mark */
            int junk_in_inbox = !strcmp(cfg->spam_junk_delivery,
                                        SPAM_JUNK_INBOX);

            int ok = 1;
            int quota_fail = 0;
            for (int i = 0; i < nrcpt && ok; i++) {
                Buf fin = {0};
                buf_appendf(&fin,
                            "Received: from %.200s ([%.60s])\r\n"
                            "\tby %.250s (cmail) with ESMTP id %.60s\r\n"
                            "%s%.500s%s"
                            "\t%.120s\r\n",
                            helo, peer, cfg->hostname, qid,
                            nrcpt == 1 ? "\tfor <" : "",
                            nrcpt == 1 ? rcpts[i] : "",
                            nrcpt == 1 ? ">\r\n" : "",
                            date);
                buf_appendf(&fin, "Return-Path: <%.500s>\r\n", mailfrom);
                if (spam_dec >= 0)
                    buf_appendf(&fin,
                                "X-Spam-Flag: %s\r\nX-Spam-Score: %.2f\r\n",
                                spam_flag, spam_score);
                buf_appendf(&fin, "Delivered-To: %.500s@%.250s\r\n",
                            rcpts[i], cfg->domain);
                buf_append(&fin, msg.d, msg.len);

                char md[1100];
                const char *folder = (spam_dec == 1 || spam_dec == 2) &&
                                     !junk_in_inbox ? junkfolder : "";
                int drc = -1;
                if (maildir_folder_path(cfg, rcpts[i], folder, md,
                                        sizeof md) == 0)
                    drc = maildir_deliver(md, fin.d, fin.len, 0, 0,
                                          cfg->hostname, NULL, 0,
                                          cfg->mailbox_quota);
                if (drc == -2)
                    quota_fail = 1;
                if (drc < 0) {
                    ok = 0;
                }
                buf_free(&fin);
                if (ok)
                    log_msg(LOG_INFO, "smtp: delivered id=%s to %s%s (%zu bytes)",
                            qid, rcpts[i],
                            spam_dec != 1 && spam_dec != 2 ? ""
                            : junk_in_inbox ? " [junk, kept in INBOX]"
                                            : " [junk]",
                            msg.len);
            }
            /* external recipients: enqueue for direct-to-MX delivery */
            int qfail = 0;
            for (int i = 0; i < next; i++) {
                Buf fin = {0};
                buf_appendf(&fin,
                            "Received: from %.200s ([%.60s])\r\n"
                            "\tby %.250s (cmail) with ESMTP id %.60s;\r\n"
                            "\t%.120s\r\n"
                            "Return-Path: <%.500s>\r\n",
                            helo, peer, cfg->hostname, qid, date, mailfrom);
                buf_append(&fin, msg.d, msg.len);
                char oqid[96];
                snprintf(oqid, sizeof oqid, "%s.%d", qid, i);
                if (outbound_enqueue(cfg, mailfrom, rcpts_ext[i],
                                     fin.d, fin.len, oqid, sizeof oqid) < 0) {
                    log_msg(LOG_ERROR, "smtp: outbound enqueue failed for %s",
                            rcpts_ext[i]);
                    qfail = 1;
                } else {
                    log_msg(LOG_INFO,
                            "smtp: queued outbound id=%s to %s (%zu bytes)",
                            oqid, rcpts_ext[i], msg.len);
                }
                buf_free(&fin);
            }
            buf_free(&msg);
            if (ok && !qfail)
                write_fmt(fd, "250 2.0.0 OK: queued as %s\r\n", qid);
            else if (quota_fail)
                write_str(fd, "452 4.2.2 Mailbox full (quota exceeded)\r\n");
            else
                write_str(fd, "451 4.3.0 Temporary local delivery failure\r\n");
            smtp_reset_tx(mailfrom, sizeof mailfrom, rcpts, &nrcpt);
            had_mail = 0;
            next = 0;
        } else if (strncasecmp(line, "STARTTLS", 8) == 0 &&
                   (line[8] == '\r' || line[8] == '\n' || line[8] == 0)) {
            if (tls_conn_active()) {
                write_str(fd, "503 5.5.1 TLS already active\r\n");
            } else if (!tls_ready()) {
                write_str(fd, "454 4.7.0 TLS not available\r\n");
            } else {
                write_str(fd, "220 2.0.0 Ready to start TLS\r\n");
                if (tls_accept_conn(fd) != 0)
                    return; /* handshake broken: close */
                rbuf_discard_buffered(&rb); /* discard pipelined plaintext */
                smtp_reset_tx(mailfrom, sizeof mailfrom, rcpts, &nrcpt);
            had_mail = 0;
                helo[0] = 0; /* RFC 3207: forget client knowledge */
                log_msg(LOG_INFO, "smtp: STARTTLS established from %s", peer);
            }
        } else if (strncasecmp(line, "RSET", 4) == 0 &&
                   (line[4] == '\r' || line[4] == '\n' || line[4] == 0)) {
            smtp_reset_tx(mailfrom, sizeof mailfrom, rcpts, &nrcpt);
            had_mail = 0;
            write_str(fd, "250 2.0.0 OK\r\n");
        } else if (strncasecmp(line, "NOOP", 4) == 0) {
            write_str(fd, "250 2.0.0 OK\r\n");
        } else if (strncasecmp(line, "QUIT", 4) == 0) {
            write_fmt(fd, "221 2.0.0 %s closing connection\r\n", cfg->hostname);
            break;
        } else if (strncasecmp(line, "VRFY", 4) == 0) {
            write_str(fd, "252 2.1.5 Cannot VRFY user, but will accept message and attempt delivery\r\n");
        } else if (strncasecmp(line, "HELP", 4) == 0) {
            write_str(fd, "214 2.0.0 Commands: HELO EHLO MAIL RCPT DATA RSET NOOP QUIT VRFY\r\n");
        } else if (strncasecmp(line, "STARTTLS", 8) == 0) {
            write_str(fd, "502 5.5.1 STARTTLS not implemented\r\n");
        } else if (strncasecmp(line, "AUTH", 4) == 0) {
            smtp_auth_cmd(fd, &rb, cfg, peer, line, &authed);
        } else {
            write_str(fd, "500 5.5.2 Error: command not recognized\r\n");
        }
    }
    tls_conn_close();
    log_msg(LOG_INFO, "smtp: connection from %s closed", peer);
}
