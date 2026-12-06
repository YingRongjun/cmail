/* outbound.c - direct-to-MX outbound delivery.
 *
 * External recipients accepted from authenticated submission sessions are
 * written to a file queue (data_dir/outqueue/<id>.eml). A periodic runner
 * in cmaild forks a short-lived child per due queue item; the child makes
 * one delivery attempt: resolve the recipient domain's MX records (RFC
 * 5321 implicit-MX fallback), connect on port 25, opportunistic STARTTLS
 * (self-signed certificates accepted, matching MTA practice), and relay
 * the message. 5xx rejections are permanent (a bounce is generated for
 * the local sender); timeouts, 4xx and unreachable hosts are temporary
 * (exponential backoff retry, give up after 48h with a bounce).
 *
 * Queue file layout (the message follows the blank line):
 *   X-Cmail-Queue: 1
 *   EnvelopeFrom: <addr>
 *   EnvelopeTo: <addr>
 *   Created: <unix ts>
 *   Attempts: <n>
 *   NextRetry: <unix ts>
 *   LastErr: <one-line reason>
 */
#include "common.h"
#include <netdb.h>
#include <openssl/ssl.h>

#define OUTQ_LIFETIME   (48 * 3600)
#define OUTQ_MAX_DELAY  7200

/* ------------------------------------------------------------------ */
/* queue file helpers                                                  */
/* ------------------------------------------------------------------ */

static void qdir_of(const Config *cfg, char *out, size_t cap)
{
    snprintf(out, cap, "%.400s/outqueue", cfg->data_dir);
}

/* read a queue file into its meta fields and message; 0 ok */
static int qfile_read(const char *path, char *from, size_t fcap,
                      char *to, size_t tcap, long *created, long *attempts,
                      long *nextretry, char *lasterr, size_t ecaps,
                      char **msg, size_t *msglen)
{
    size_t flen = 0;
    char *raw = file_read_all(path, &flen);
    if (!raw)
        return -1;
    const char *blank = strstr(raw, "\r\n\r\n");
    if (!blank || strncmp(raw, "X-Cmail-Queue:", 14) != 0) {
        free(raw);
        return -1;
    }
    size_t mlen = (size_t)(blank - raw) + 4;
    *msg = malloc(flen - mlen + 1);
    if (!*msg) {
        free(raw);
        return -1;
    }
    memcpy(*msg, raw + mlen, flen - mlen);
    (*msg)[flen - mlen] = 0;
    *msglen = flen - mlen;

    *attempts = 0;
    *nextretry = 0;
    *created = 0;
    snprintf(lasterr, ecaps, "-");
    from[0] = 0;
    to[0] = 0;
    for (char *ln = raw, *e; ln < raw + mlen; ln = e + 1) {
        e = strchr(ln, '\n');
        if (!e || e >= raw + mlen)
            break;
        *e = 0;
        if (e > ln && e[-1] == '\r')
            e[-1] = 0;                   /* strip the CR before the LF */
        char *v = strchr(ln, ':');
        if (!v)
            continue;
        *v++ = 0;
        while (*v == ' ')
            v++;
        if (!strncmp(ln, "EnvelopeFrom", 12))
            snprintf(from, fcap, "%s", v);
        else if (!strncmp(ln, "EnvelopeTo", 10))
            snprintf(to, tcap, "%s", v);
        else if (!strncmp(ln, "Created", 7))
            *created = atol(v);
        else if (!strncmp(ln, "Attempts", 8))
            *attempts = atol(v);
        else if (!strncmp(ln, "NextRetry", 9))
            *nextretry = atol(v);
        else if (!strncmp(ln, "LastErr", 7))
            snprintf(lasterr, ecaps, "%s", v);
    }
    free(raw);
    return 0;
}

static int qfile_update(const char *path, long attempts, long nextretry,
                        const char *lasterr)
{
    size_t flen = 0;
    char *raw = file_read_all(path, &flen);
    if (!raw)
        return -1;
    const char *blank = strstr(raw, "\r\n\r\n");
    if (!blank) {
        free(raw);
        return -1;
    }
    size_t mlen = (size_t)(blank - raw) + 4;

    Buf nb = {0};
    for (char *ln = raw; ln < raw + mlen;) {
        char *e = strchr(ln, '\n');
        if (!e || e >= raw + mlen) {
            buf_append(&nb, ln, (size_t)(raw + mlen - ln));
            break;
        }
        size_t ll = (size_t)(e - ln) + 1;
        if (!strncmp(ln, "Attempts:", 9))
            buf_appendf(&nb, "Attempts: %ld\r\n", attempts);
        else if (!strncmp(ln, "NextRetry:", 10))
            buf_appendf(&nb, "NextRetry: %ld\r\n", nextretry);
        else if (!strncmp(ln, "LastErr:", 8))
            buf_appendf(&nb, "LastErr: %.280s\r\n", lasterr);
        else
            buf_append(&nb, ln, ll);
        ln = e + 1;
    }
    buf_append(&nb, raw + mlen, flen - mlen);
    int rc = file_write_atomic(path, nb.d ? nb.d : "", nb.len);
    buf_free(&nb);
    free(raw);
    return rc;
}

/* ------------------------------------------------------------------ */
/* bounce (DSN) generation                                             */
/* ------------------------------------------------------------------ */

static void outbound_bounce(const Config *cfg, const char *from,
                            const char *to, const char *err, const char *qid)
{
    /* bounces go to the (local) envelope sender */
    char local[128];
    snprintf(local, sizeof local, "%.127s", from);
    char *at = strchr(local, '@');
    if (at)
        *at = 0;
    str_lower(local);
    char md[1100];
    if (maildir_folder_path(cfg, local, "", md, sizeof md) < 0)
        return;

    char date[128];
    rfc5322_date(time(NULL), date, sizeof date);
    Buf b = {0};
    buf_appendf(&b,
                "Received: by %.250s (cmail outbound)\r\n"
                "Return-Path: <>\r\n"
                "Delivered-To: %.128s\r\n"
                "From: Mail Delivery System <mailer-daemon@%.250s>\r\n"
                "To: <%.128s>\r\n"
                "Subject: Undelivered Mail Returned to Sender\r\n"
                "Date: %.120s\r\n"
                "Auto-Submitted: auto-replied\r\n"
                "MIME-Version: 1.0\r\n"
                "Content-Type: text/plain; charset=utf-8\r\n"
                "\r\n"
                "This message was created automatically by cmail.\r\n"
                "\r\n"
                "Delivery to the following recipient failed permanently:\r\n"
                "\r\n"
                "  <%.250s>\r\n"
                "\r\n"
                "Reason: %.280s\r\n"
                "Queue ID: %.80s\r\n"
                "\r\n"
                "The original message is not attached. Contact the server\r\n"
                "administrator if you need help.\r\n",
                cfg->hostname, local, cfg->domain, local, date, to, err, qid);
    /* bounce delivery is exempt from the per-user quota: a mailbox that is
     * already full must still receive its own bounces/over-quota notices */
    maildir_deliver(md, b.d, b.len, 0, 0, cfg->hostname, NULL, 0, 0);
    buf_free(&b);
}

/* ------------------------------------------------------------------ */
/* enqueue                                                             */
/* ------------------------------------------------------------------ */

static long g_seq;                       /* uniqueness within one second */

int outbound_enqueue(const Config *cfg, const char *from, const char *to,
                     const char *data, size_t len, char *qid, size_t qcap)
{
    char dir[600];
    qdir_of(cfg, dir, sizeof dir);
    mkdir_p(dir);

    long now = time(NULL);
    snprintf(qid, qcap, "%ld.%d.%ld", now, (int)getpid(), ++g_seq);

    /* DKIM-sign once at enqueue time (skipped when no key is configured) */
    Buf signedmsg = {0};
    const char *body = data;
    size_t blen = len;
    if (dkim_sign(cfg, data, len, &signedmsg) == 0 && signedmsg.d) {
        body = signedmsg.d;
        blen = signedmsg.len;
    }

    Buf f = {0};
    buf_appendf(&f,
                "X-Cmail-Queue: 1\r\n"
                "EnvelopeFrom: %.500s\r\n"
                "EnvelopeTo: %.500s\r\n"
                "Created: %ld\r\n"
                "Attempts: 0\r\n"
                "NextRetry: %ld\r\n"
                "LastErr: -\r\n"
                "\r\n",
                from, to, now, now);
    buf_append(&f, body, blen);

    char path[700];
    snprintf(path, sizeof path, "%.600s/%s.eml", dir, qid);
    int w = file_write_atomic(path, f.d ? f.d : "", f.len);
    buf_free(&f);
    buf_free(&signedmsg);
    return w;
}

int outbound_scan_due(const Config *cfg, char paths[][512], int maxp)
{
    char dir[600];
    qdir_of(cfg, dir, sizeof dir);
    DIR *d = opendir(dir);
    if (!d)
        return 0;
    long now = time(NULL);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) && n < maxp) {
        size_t dl = strlen(de->d_name);
        if (dl < 5 || strcmp(de->d_name + dl - 4, ".eml") != 0)
            continue;
        char path[700];
        snprintf(path, sizeof path, "%.380s/%.110s", dir, de->d_name);
        long created, attempts, nextretry;
        char from[512], to[512], lasterr[300];
        char *msg = NULL;
        size_t mlen = 0;
        if (qfile_read(path, from, sizeof from, to, sizeof to, &created,
                       &attempts, &nextretry, lasterr, sizeof lasterr,
                       &msg, &mlen) < 0) {
            free(msg);
            continue;
        }
        free(msg);
        (void)created;
        (void)attempts;
        if (nextretry <= now)
            snprintf(paths[n++], 512, "%.510s", path);
    }
    closedir(d);
    return n;
}

/* ------------------------------------------------------------------ */
/* SMTP client                                                         */
/* ------------------------------------------------------------------ */

typedef struct {
    int fd;
    RBuf rb;
    SSL *ssl;
} Cli;

static int cli_write(Cli *c, const char *buf, size_t n)
{
    if (c->ssl)
        return SSL_write(c->ssl, buf, (int)n) == (int)n ? 0 : -1;
    return write_all(c->fd, buf, n);
}

/* read one SMTP reply ("NNN text"); multiline replies are consumed until
 * the final line (' ' separator); returns the code or -1 */
static int cli_read_reply(Cli *c, char *text, size_t tcap)
{
    for (;;) {
        char ln[1024];
        int n = rbuf_readline(&c->rb, ln, sizeof ln);
        if (n < 0)
            return -1;
        if (n < 3 || ln[0] < '1' || ln[0] > '5' ||
            ln[1] < '0' || ln[1] > '9' || ln[2] < '0' || ln[2] > '9')
            continue;                    /* greeting noise: skip */
        int code = (ln[0] - '0') * 100 + (ln[1] - '0') * 10 + (ln[2] - '0');
        if (n == 3 || ln[3] == ' ') {
            snprintf(text, tcap, "%s", ln);
            return code;
        }
        /* continuation line ('-'): keep reading */
    }
}

static int cli_cmd(Cli *c, const char *cmd, size_t len,
                   char *text, size_t tcap)
{
    if (cli_write(c, cmd, len) < 0)
        return -1;
    return cli_read_reply(c, text, tcap);
}

/* EHLO, recording whether the remote advertises STARTTLS; 0 ok */
static int cli_ehlo(Cli *c, const char *hostname, int *has_starttls)
{
    char cmd[300];
    *has_starttls = 0;
    snprintf(cmd, sizeof cmd, "EHLO %.250s\r\n", hostname);
    if (cli_write(c, cmd, strlen(cmd)) < 0)
        return -1;
    for (;;) {
        char ln[1024];
        int n = rbuf_readline(&c->rb, ln, sizeof ln);
        if (n < 0)
            return -1;
        if (n < 3 || ln[0] != '2' || ln[1] != '5' || ln[2] < '0' || ln[2] > '9')
            continue;
        if (n > 9 && !strncasecmp(ln + 4, "STARTTLS", 8))
            *has_starttls = 1;
        if (n == 3 || ln[3] == ' ')
            return 0;
    }
}

/* one delivery attempt for the queue item at path:
   0 delivered · 1 temporary failure · 2 permanent failure */
int outbound_attempt(const Config *cfg, const char *path)
{
    char from[512], to[512], lasterr[300] = "-", qid[80];
    long created, attempts, nextretry;
    char *msg = NULL;
    size_t mlen = 0;

    snprintf(qid, sizeof qid, "%.79s", path);
    char *base = strrchr(qid, '/');
    if (base) {
        memmove(qid, base + 1, strlen(base));   /* drop dir + ".eml" */
        char *dot = strrchr(qid, '.');
        if (dot)
            *dot = 0;
    }

    if (qfile_read(path, from, sizeof from, to, sizeof to, &created,
                   &attempts, &nextretry, lasterr, sizeof lasterr,
                   &msg, &mlen) < 0) {
        unlink(path);                    /* unreadable: drop it */
        return 2;
    }

    /* recipient domain */
    char domain[256] = "";
    const char *at = strrchr(to, '@');
    if (!at || !at[1]) {
        snprintf(lasterr, sizeof lasterr, "malformed recipient '%.60s'", to);
        outbound_bounce(cfg, from, to, lasterr, qid);
        free(msg);
        unlink(path);
        return 2;
    }
    snprintf(domain, sizeof domain, "%s", at + 1);

    char hosts[5][256];
    int nh = dns_mx_lookup(domain, hosts, 5);
    if (nh < 0) {
        snprintf(lasterr, sizeof lasterr, "DNS resolver unreachable");
        goto temporary;
    }
    if (nh == 0) {
        snprintf(lasterr, sizeof lasterr, "domain '%.60s' does not exist",
                 domain);
        goto permanent;
    }

    for (int h = 0; h < nh; h++) {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(hosts[h], "25", &hints, &res) != 0 || !res)
            continue;

        int fd = -1;
        for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (fd < 0)
                continue;
            set_sock_timeouts(fd, 60);
            if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
                break;
            close(fd);
            fd = -1;
        }
        freeaddrinfo(res);
        if (fd < 0)
            continue;                    /* host unreachable: next MX */

        Cli c;
        memset(&c, 0, sizeof c);
        c.fd = fd;
        rbuf_init(&c.rb, fd);
        char text[1024];
        int code;

        code = cli_read_reply(&c, text, sizeof text);
        if (code != 220) {
            snprintf(lasterr, sizeof lasterr, "%.200s: %.90s", hosts[h], text);
            close(fd);
            if (code >= 500)
                goto permanent;
            continue;
        }
        /* EHLO on the plaintext connection first: this is where the
         * remote advertises STARTTLS */
        int has_tls = 0;
        if (cli_ehlo(&c, cfg->hostname, &has_tls) < 0) {
            snprintf(lasterr, sizeof lasterr, "%.200s: EHLO failed", hosts[h]);
            close(fd);
            continue;
        }

        if (has_tls) {
            code = cli_cmd(&c, "STARTTLS\r\n", 10, text, sizeof text);
            if (code == 220) {
                rbuf_discard_buffered(&c.rb);   /* RFC 3207: drop plaintext */
                SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
                SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
                SSL *ssl = SSL_new(ctx);
                SSL_set_fd(ssl, fd);
                SSL_set_tlsext_host_name(ssl, hosts[h]);
                if (SSL_connect(ssl) == 1) {
                    rbuf_set_ssl(&c.rb, ssl);
                    c.ssl = ssl;
                    if (cli_ehlo(&c, cfg->hostname, &(int){ 0 }) < 0) {
                        snprintf(lasterr, sizeof lasterr,
                                 "%.200s: EHLO after TLS failed", hosts[h]);
                        SSL_free(ssl);
                        SSL_CTX_free(ctx);
                        close(fd);
                        continue;
                    }
                } else {
                    /* opportunistic TLS failed: fall back to plaintext */
                    SSL_free(ssl);
                    ssl = NULL;
                }
                SSL_CTX_free(ctx);
            }
        }

        char cmd[700];
        snprintf(cmd, sizeof cmd, "MAIL FROM:<%.500s>\r\n", from);
        code = cli_cmd(&c, cmd, strlen(cmd), text, sizeof text);
        if (code != 250) {
            snprintf(lasterr, sizeof lasterr, "%.200s: %.90s", hosts[h], text);
            if (code >= 500) {
                cli_write(&c, "QUIT\r\n", 6);
                close(fd);
                goto permanent;
            }
            cli_write(&c, "QUIT\r\n", 6);
            close(fd);
            continue;
        }
        snprintf(cmd, sizeof cmd, "RCPT TO:<%.500s>\r\n", to);
        code = cli_cmd(&c, cmd, strlen(cmd), text, sizeof text);
        if (code != 250 && code != 251) {
            snprintf(lasterr, sizeof lasterr, "%.200s: %.90s", hosts[h], text);
            int perm = code >= 500;
            cli_write(&c, "QUIT\r\n", 6);
            close(fd);
            if (perm)
                goto permanent;
            continue;
        }
        code = cli_cmd(&c, "DATA\r\n", 6, text, sizeof text);
        if (code != 354) {
            snprintf(lasterr, sizeof lasterr, "%.200s: %.90s", hosts[h], text);
            int perm = code >= 500;
            cli_write(&c, "QUIT\r\n", 6);
            close(fd);
            if (perm)
                goto permanent;
            continue;
        }
        /* DATA payload with SMTP dot-stuffing */
        int wok = 1;
        {
            const char *p = msg;
            size_t left = mlen;
            while (left && wok) {
                const char *nl = memchr(p, '\n', left);
                if (!nl) {
                    if (p[0] == '.')
                        wok = cli_write(&c, ".", 1) == 0;
                    wok = wok && cli_write(&c, p, left) == 0;
                    break;
                }
                size_t ll = (size_t)(nl - p) + 1;
                if (p[0] == '.')
                    wok = cli_write(&c, ".", 1) == 0;
                wok = wok && cli_write(&c, p, ll) == 0;
                p += ll;
                left -= ll;
            }
            if (wok)
                wok = cli_write(&c, ".\r\n", 3) == 0;
        }
        code = wok ? cli_read_reply(&c, text, sizeof text) : -1;
        cli_write(&c, "QUIT\r\n", 6);
        if (c.ssl)
            SSL_free(c.ssl);
        close(fd);
        if (code == 250) {
            free(msg);
            unlink(path);
            log_msg(LOG_INFO, "outbound: delivered %s -> %s via %s",
                    from, to, hosts[h]);
            return 0;
        }
        snprintf(lasterr, sizeof lasterr, "%.200s: %.90s", hosts[h],
                 code < 0 ? "connection lost during DATA" : text);
        if (code >= 500)
            goto permanent;
        continue;                        /* next MX */
    }

temporary:
    attempts++;
    long shift = attempts - 1 < 4 ? attempts - 1 : 4;
    long delay = 300L << shift;
    if (delay > OUTQ_MAX_DELAY)
        delay = OUTQ_MAX_DELAY;
    long now = time(NULL);
    if (created && now - created > OUTQ_LIFETIME) {
        char tmsg[300];
        snprintf(tmsg, sizeof tmsg, "gave up after 48h: %.200s", lasterr);
        snprintf(lasterr, sizeof lasterr, "%s", tmsg);
        outbound_bounce(cfg, from, to, lasterr, qid);
        free(msg);
        unlink(path);
        return 2;
    }
    qfile_update(path, attempts, now + delay, lasterr);
    free(msg);
    log_msg(LOG_INFO, "outbound: temporary failure for %s (%s), retry in %lds",
            to, lasterr, delay);
    return 1;

permanent:
    outbound_bounce(cfg, from, to, lasterr, qid);
    free(msg);
    unlink(path);
    log_msg(LOG_INFO, "outbound: permanent failure for %s (%s)", to, lasterr);
    return 2;
}
