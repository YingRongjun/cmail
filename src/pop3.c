/* pop3.c - RFC 1939 POP3 server over the Maildir store.
 *
 * USER/PASS auth, then STAT/LIST/UIDL/RETR/TOP/DELE/RSET/NOOP/CAPA/QUIT.
 * Messages RETRieved are marked \Seen in the Maildir. DELE applies at QUIT.
 */
#include "common.h"

typedef struct {
    int fd;
    RBuf rb;
    const Config *cfg;
    char user[128];
    char maildir[1100];
    MailMsg *msgs;
    int nmsgs;
    char *delmask;
    int authed;
} PopSess;

static void pop_load_mailbox(PopSess *s)
{
    if (s->msgs) {
        maildir_free_msgs(s->msgs);
        s->msgs = NULL;
    }
    free(s->delmask);
    s->delmask = NULL;
    s->nmsgs = 0;
    maildir_scan(s->maildir, &s->msgs, &s->nmsgs, 0);
    s->delmask = calloc((size_t)(s->nmsgs ? s->nmsgs : 1), 1);
}

/* msg index args are 1-based POP3 sequence numbers */
static int pop_msg_idx(PopSess *s, const char *arg, size_t *size_out)
{
    if (!arg || !*arg)
        return -1;
    char *end = NULL;
    long n = strtol(arg, &end, 10);
    /* C-14: reject trailing garbage ("1abc" is not a message number) */
    if (end == arg || *end != '\0' || n < 1 || n > s->nmsgs)
        return -1;
    int i = (int)n - 1;
    if (s->delmask[i])
        return -2; /* deleted */
    if (size_out)
        *size_out = (size_t)s->msgs[i].size;
    return i;
}

static int pop_mark_seen(PopSess *s, int i)
{
    MailMsg *m = &s->msgs[i];
    if (m->flags & MF_SEEN)
        return 0;
    unsigned nf = m->flags | MF_SEEN;
    if (maildir_set_flags(s->maildir, m->base, nf, m->fname) == 0) {
        m->flags = nf;
        return 0;
    }
    return -1;
}

void pop3_serve(int fd, const Config *cfg, int implicit_tls)
{
    set_sock_timeouts(fd, 600);
    tls_conn_reset();

    char peer[64] = "unknown";
    struct sockaddr_in sa;
    socklen_t sl = sizeof sa;
    if (getpeername(fd, (struct sockaddr *)&sa, &sl) == 0)
        inet_ntop(AF_INET, &sa.sin_addr, peer, sizeof peer);
    log_msg(LOG_INFO, "pop3: connection from %s%s", peer,
            implicit_tls ? " (implicit TLS)" : "");

    if (implicit_tls) {
        if (tls_accept_conn(fd) != 0)
            return;
        log_msg(LOG_INFO, "pop3: TLS session from %s", peer);
    }

    PopSess s;
    memset(&s, 0, sizeof s);
    s.fd = fd;
    s.cfg = cfg;
    rbuf_init(&s.rb, fd);

    write_str(fd, "+OK POP3 cmail server ready\r\n");

    char line[4096];
    int done = 0;
    int authfails = 0;   /* failed PASS commands on this connection (C-7) */
    while (!done) {
        int n = rbuf_readline(&s.rb, line, sizeof line);
        if (n < 0)
            break;
        /* tokenize */
        char cmd[16] = "", arg[256] = "", rest[512] = "";
        {
            char *p = line;
            int ci = 0;
            while (*p && !isspace((unsigned char)*p) && ci < 15)
                cmd[ci++] = *p++;
            cmd[ci] = 0;
            str_upper(cmd);
            while (*p && isspace((unsigned char)*p))
                p++;
            ci = 0;
            while (*p && !isspace((unsigned char)*p) && ci < 255)
                arg[ci++] = *p++;
            arg[ci] = 0;
            while (*p && isspace((unsigned char)*p))
                p++;
            snprintf(rest, sizeof rest, "%.511s", p);
            str_trim(rest);
        }

        if (!s.authed) {
            if (!strcmp(cmd, "USER")) {
                /* C-13: validate (after lowercasing) and refuse bad names;
                 * a local-domain suffix ("user@domain") is stripped first,
                 * matching how mail clients send the login name */
                if (!*arg) {
                    write_str(fd, "-ERR USER requires a username\r\n");
                    continue;
                }
                char norm[256];
                snprintf(s.user, sizeof s.user, "%.127s",
                         auth_normalize_login(cfg, arg, norm, sizeof norm));
                str_lower(s.user);
                if (!valid_username(s.user)) {
                    s.user[0] = 0;
                    write_str(fd, "-ERR invalid username\r\n");
                    continue;
                }
                write_str(fd, "+OK send PASS\r\n");
            } else if (!strcmp(cmd, "PASS")) {
                if (!s.user[0]) {
                    write_str(fd, "-ERR send USER first\r\n");
                    continue;
                }
                /* C-7: an address with too many recent failures (counted
                 * across connections, together with IMAP) is turned away
                 * before the password is checked, and not counted */
                int wait = authfail_blocked(cfg, peer);
                if (wait > 0) {
                    log_msg(LOG_INFO, "pop3: login for %s from %s blocked (%ds left)",
                            s.user, peer, wait);
                    write_fmt(fd, "-ERR [AUTH] Too many failed logins; "
                                  "try again in %d seconds\r\n", wait);
                    done = 1;
                    continue;
                }
                if (auth_check(cfg, s.user, arg)) {
                    if (maildir_ensure_folder(cfg, s.user, "", s.maildir,
                                              sizeof s.maildir) < 0) {
                        write_str(fd, "-ERR mailbox storage failure\r\n");
                        continue;
                    }
                    pop_load_mailbox(&s);
                    s.authed = 1;
                    log_msg(LOG_INFO, "pop3: %s logged in from %s", s.user, peer);
                    write_fmt(fd, "+OK %s's maildrop has %d messages\r\n",
                              s.user, s.nmsgs);
                } else {
                    authfail_record(cfg, peer);
                    log_msg(LOG_INFO, "pop3: auth failure for %s from %s",
                            s.user, peer);
                    write_str(fd, "-ERR invalid user or password\r\n");
                    /* C-7: hang up on a connection that keeps guessing */
                    if (++authfails >= 3) {
                        write_str(fd, "-ERR Too many authentication failures, "
                                      "closing connection\r\n");
                        done = 1;
                    }
                }
            } else if (!strcmp(cmd, "CAPA")) {
                write_str(fd, "+OK capability list follows\r\n"
                              "USER\r\nTOP\r\nUIDL\r\nPIPELINING\r\n");
                if (tls_ready() && !tls_conn_active())
                    write_str(fd, "STLS\r\n");
                write_str(fd, "IMPLEMENTATION cmail\r\n.\r\n");
            } else if (!strcmp(cmd, "STLS")) {
                if (tls_conn_active()) {
                    write_str(fd, "-ERR TLS already active\r\n");
                } else if (!tls_ready()) {
                    write_str(fd, "-ERR TLS not available\r\n");
                } else {
                    write_str(fd, "+OK Begin TLS negotiation\r\n");
                    if (tls_accept_conn(fd) != 0)
                        return;
                    rbuf_discard_buffered(&s.rb);
                    log_msg(LOG_INFO, "pop3: STLS established from %s", peer);
                }
            } else if (!strcmp(cmd, "QUIT")) {
                write_str(fd, "+OK cmail POP3 server signing off\r\n");
                done = 1;
            } else if (!strcmp(cmd, "NOOP")) {
                write_str(fd, "+OK\r\n");
            } else {
                write_str(fd, "-ERR not authenticated\r\n");
            }
            continue;
        }

        /* --- transaction state --- */
        if (!strcmp(cmd, "STAT")) {
            int cnt = 0;
            size_t bytes = 0;
            for (int i = 0; i < s.nmsgs; i++)
                if (!s.delmask[i]) {
                    cnt++;
                    bytes += (size_t)s.msgs[i].size;
                }
            write_fmt(fd, "+OK %d %zu\r\n", cnt, bytes);
        } else if (!strcmp(cmd, "LIST")) {
            if (*arg) {
                size_t sz = 0;
                int i = pop_msg_idx(&s, arg, &sz);
                if (i < 0) {
                    write_str(fd, i == -2 ? "-ERR message deleted\r\n"
                                          : "-ERR no such message\r\n");
                } else {
                    write_fmt(fd, "+OK %ld %zu\r\n", (long)(i + 1), sz);
                }
            } else {
                int cnt = 0;
                size_t bytes = 0;
                for (int i = 0; i < s.nmsgs; i++)
                    if (!s.delmask[i]) {
                        cnt++;
                        bytes += (size_t)s.msgs[i].size;
                    }
                write_fmt(fd, "+OK %d messages (%zu octets)\r\n", cnt, bytes);
                for (int i = 0; i < s.nmsgs; i++)
                    if (!s.delmask[i])
                        write_fmt(fd, "%ld %zu\r\n", (long)(i + 1),
                                  (size_t)s.msgs[i].size);
                write_str(fd, ".\r\n");
            }
        } else if (!strcmp(cmd, "UIDL")) {
            if (*arg) {
                int i = pop_msg_idx(&s, arg, NULL);
                if (i < 0) {
                    write_str(fd, i == -2 ? "-ERR message deleted\r\n"
                                          : "-ERR no such message\r\n");
                } else {
                    write_fmt(fd, "+OK %ld %s\r\n", (long)(i + 1), s.msgs[i].base);
                }
            } else {
                write_str(fd, "+OK unique-id listing follows\r\n");
                for (int i = 0; i < s.nmsgs; i++)
                    if (!s.delmask[i])
                        write_fmt(fd, "%ld %s\r\n", (long)(i + 1), s.msgs[i].base);
                write_str(fd, ".\r\n");
            }
        } else if (!strcmp(cmd, "RETR")) {
            int i = pop_msg_idx(&s, arg, NULL);
            if (i < 0) {
                write_str(fd, i == -2 ? "-ERR message deleted\r\n"
                                      : "-ERR no such message\r\n");
                continue;
            }
            char *data = NULL;
            size_t len = 0;
            if (maildir_msg_read(s.msgs[i].fname, &data, &len) < 0) {
                write_str(fd, "-ERR message unreadable\r\n");
                continue;
            }
            write_fmt(fd, "+OK %zu octets\r\n", len);
            send_stuffed(fd, data, len);
            write_str(fd, ".\r\n");
            pop_mark_seen(&s, i);
            free(data);
        } else if (!strcmp(cmd, "TOP")) {
            int i = pop_msg_idx(&s, arg, NULL);
            long klines = -1;
            if (i >= 0) {
                char *end = NULL;
                klines = strtol(rest, &end, 10);
                /* L-5: reject trailing garbage ("2abc"), same as C-14 */
                if (end == rest || *end != '\0' || klines < 0)
                    i = -1;
            }
            if (i < 0) {
                write_str(fd, i == -2 ? "-ERR message deleted\r\n"
                                      : "-ERR bad message number or line count\r\n");
                continue;
            }
            char *data = NULL;
            size_t len = 0;
            if (maildir_msg_read(s.msgs[i].fname, &data, &len) < 0) {
                write_str(fd, "-ERR message unreadable\r\n");
                continue;
            }
            size_t body_start = 0;
            if (!find_blank_line(data, len, &body_start)) {
                body_start = len; /* headers only */
            }
            Buf out = {0};
            buf_append(&out, data, body_start); /* headers incl. blank line */
            /* first k body lines */
            long k = 0;
            size_t p = body_start;
            while (p < len && k < klines) {
                size_t e = p;
                while (e < len && data[e] != '\n')
                    e++;
                size_t e2 = (e < len) ? e + 1 : e;
                buf_append(&out, data + p, e2 - p);
                p = e2;
                k++;
            }
            write_fmt(fd, "+OK top of message %ld follows\r\n", (long)(i + 1));
            send_stuffed(fd, out.d ? out.d : "", out.len);
            write_str(fd, ".\r\n");
            buf_free(&out);
            free(data);
        } else if (!strcmp(cmd, "DELE")) {
            int i = pop_msg_idx(&s, arg, NULL);
            if (i < 0) {
                write_str(fd, i == -2 ? "-ERR message already deleted\r\n"
                                      : "-ERR no such message\r\n");
            } else {
                s.delmask[i] = 1;
                write_fmt(fd, "+OK message %ld deleted\r\n", (long)(i + 1));
            }
        } else if (!strcmp(cmd, "RSET")) {
            for (int i = 0; i < s.nmsgs; i++)
                s.delmask[i] = 0;
            write_str(fd, "+OK\r\n");
        } else if (!strcmp(cmd, "NOOP")) {
            write_str(fd, "+OK\r\n");
        } else if (!strcmp(cmd, "CAPA")) {
            write_str(fd, "+OK capability list follows\r\n"
                          "USER\r\nTOP\r\nUIDL\r\nPIPELINING\r\n"
                          "IMPLEMENTATION cmail\r\n.\r\n");
        } else if (!strcmp(cmd, "QUIT")) {
            int removed = 0;
            for (int i = 0; i < s.nmsgs; i++)
                if (s.delmask[i]) {
                    if (maildir_expunge_base(s.maildir, s.msgs[i].base) == 0)
                        removed++;
                }
            log_msg(LOG_INFO, "pop3: %s quit (%d messages removed)",
                    s.user, removed);
            write_fmt(fd, "+OK cmail POP3 server signing off (%d messages removed)\r\n",
                      removed);
            done = 1;
        } else {
            write_str(fd, "-ERR unknown command\r\n");
        }
    }
    tls_conn_close();
    free(s.msgs);
    free(s.delmask);
    log_msg(LOG_INFO, "pop3: connection from %s closed", peer);
}
