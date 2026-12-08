/* spam.c - external spam-classification API client (decision model hook).
 *
 * After DATA completes, an MX-inbound message can be classified by an
 * external decision model (e.g. Laya served behind an OpenAI-compatible
 * endpoint). Contract (step-0, see README):
 *   request : POST <spam_api_url>  {"model": id,
 *              "messages":[{"role":"system","content":<contract>},
 *                          {"role":"user","content":<mail text>}],
 *              "temperature": 0}
 *            Authorization: Bearer <spam_api_key> when a key is set.
 *            <mail text> is the readable text of the message — headers and
 *            the decoded body, no attachment bytes (spamtext.c) — cut at
 *            SPAM_CONTENT_LIMIT bytes.
 *   response: either an OpenAI-style body whose choices[0].message.content
 *             is a JSON object, or a flat JSON object with the fields:
 *               {"decision": "clean"|"junk"|"spam", "score": 0.0-1.0}
 *   semantics: ANY failure — disabled, connection/timeout, HTTP error,
 *              unparseable output — is fail-open: the mail is delivered to
 *              INBOX. The classifier can only route mail to the Junk
 *              mailbox, never reject or delete it. A timeout gets its own
 *              log line (it used to read as an unparseable response), and
 *              every decision is logged with the time it took.
 */
#include "common.h"
#include "cJSON.h"
#include <ctype.h>
#include <netdb.h>
#include <openssl/ssl.h>

const char *const SPAM_FOLDER = "垃圾邮件";

#define SPAM_CONTENT_LIMIT 16384    /* mail text sent to the API (bytes)  */
#define SPAM_CONNECT_TIMEOUT_MS 5000

/* ------------------------------------------------------------------ */
/* url / tcp / tls                                                     */
/* ------------------------------------------------------------------ */

static int spam_parse_url(const char *url, int *tls, char *host, size_t hcap,
                          int *port, char *path, size_t pcap)
{
    if (!strncmp(url, "https://", 8)) {
        *tls = 1;
        *port = 443;
        url += 8;
    } else if (!strncmp(url, "http://", 7)) {
        *tls = 0;
        *port = 80;
        url += 7;
    } else {
        return -1;
    }
    const char *slash = strchr(url, '/');
    const char *hostend = slash ? slash : url + strlen(url);
    size_t hl = (size_t)(hostend - url);
    if (hl == 0 || hl >= hcap)
        return -1;
    snprintf(host, hcap, "%.*s", (int)hl, url);
    *path = slash ? '/' : '/';
    snprintf(path, pcap, "%s", slash ? slash : "/");
    char *colon = strchr(host, ':');
    if (colon) {
        *colon = 0;
        *port = atoi(colon + 1);
        if (*port <= 0 || *port > 65535)
            return -1;
    }
    return 0;
}

/* connect with timeout (non-blocking connect + poll) */
static int spam_tcp_connect(const char *host, int port, int timeout_sec)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char portstr[16];
    snprintf(portstr, sizeof portstr, "%d", port);
    if (getaddrinfo(host, portstr, &hints, &res) != 0 || !res)
        return -1;

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) {
            fcntl(fd, F_SETFL, flags);  /* back to blocking */
            break;
        }
        if (errno != EINPROGRESS) {
            close(fd);
            fd = -1;
            continue;
        }
        struct pollfd pf = { fd, POLLOUT, 0 };
        if (poll(&pf, 1, timeout_sec * 1000) == 1) {
            int err = 0;
            socklen_t el = sizeof err;
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
            if (err == 0) {
                fcntl(fd, F_SETFL, flags);
                break;
            }
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

/* ------------------------------------------------------------------ */
/* http response helpers                                               */
/* ------------------------------------------------------------------ */

/* write all bytes through the raw fd (http) or the TLS session (https).
 * fd_write_all alone would push PLAINTEXT into an established TLS
 * session — the server drops the connection and the read side sees a
 * silent EOF (this is exactly what happened against api.deepseek.com).
 * Returns 0, -1 on a write error, -2 when SO_SNDTIMEO ran out. */
static int spam_write_all(int fd, SSL *ssl, const void *buf, size_t len)
{
    if (!ssl) {
        if (fd_write_all(fd, buf, len) == 0)
            return 0;
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? -2 : -1;
    }
    const char *p = buf;
    size_t off = 0;
    while (off < len) {
        int n = SSL_write(ssl, p + off, (int)(len - off));
        if (n <= 0) {
            int err = SSL_get_error(ssl, n);
            return (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
                       ? -2 : -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/* spam_write_all for the request, reporting a timed-out write through
 * *wtimeout as well (the caller then names the cause in its log line) */
static int spam_send(int fd, SSL *ssl, const void *buf, size_t len, int *wtimeout)
{
    int r = spam_write_all(fd, ssl, buf, len);
    if (r == -2) {
        *wtimeout = 1;
        r = -1;
    }
    return r;
}

/* seconds since t0 (monotonic) */
static double since_s(const struct timespec *t0)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)(now.tv_sec - t0->tv_sec) +
           (double)(now.tv_nsec - t0->tv_nsec) / 1e9;
}

/* Cloud APIs (DeepSeek among them) answer with Transfer-Encoding: chunked
 * even when the request says Connection: close; the raw body then carries
 * hex chunk-size lines that break JSON parsing.  When the headers announce
 * chunked encoding, rebuild the clean body into a new Buf and swap it in;
 * any structural surprise keeps the original (parse fails open as before). */
static void http_dechunk(Buf *resp)
{
    if (!resp->d || resp->len < 4)
        return;
    char *hdr_end = strstr(resp->d, "\r\n\r\n");
    if (!hdr_end)
        return;
    size_t hlen = (size_t)(hdr_end - resp->d);
    char *lc = malloc(hlen + 1);
    if (!lc)
        return;
    for (size_t i = 0; i < hlen; i++)
        lc[i] = (char)tolower((unsigned char)resp->d[i]);
    lc[hlen] = '\0';
    char *te = strstr(lc, "transfer-encoding:");
    int chunked = te && strstr(te, "chunked");
    free(lc);
    if (!chunked)
        return;

    Buf out = {0};
    const char *r = hdr_end + 4;
    const char *end = resp->d + resp->len;
    for (;;) {
        unsigned long sz = 0;
        int ndig = 0;
        while (r < end && isxdigit((unsigned char)*r)) {
            unsigned long v = (unsigned long)*r - '0';
            if (*r > '9')
                v = (unsigned long)(*r | 32) - 'a' + 10;
            sz = sz * 16 + v;
            ndig++;
            r++;
        }
        if (ndig == 0)
            goto keep;               /* not chunk-shaped */
        while (r < end && *r != '\n') /* skip chunk extensions */
            r++;
        if (r >= end)
            goto keep;
        r++;
        if (sz == 0)
            break;                   /* last-chunk terminator */
        if ((unsigned long)(end - r) < sz)
            goto keep;               /* truncated stream */
        if (buf_append(&out, r, (size_t)sz) != 0)
            goto keep;
        r += sz;
        while (r < end && (*r == '\r' || *r == '\n'))
            r++;
    }
    /* rebuild as <headers>\r\n\r\n<body> — downstream logic still needs the
     * header block to locate the body */
    {
        size_t htot = (size_t)(hdr_end - resp->d) + 4;
        Buf nb = {0};
        if (buf_append(&nb, resp->d, htot) != 0 ||
            buf_append(&nb, out.d, out.len) != 0) {
            buf_free(&nb);
            goto keep;
        }
        buf_free(&out);
        buf_free(resp);
        *resp = nb;
    }
    return;
keep:
    buf_free(&out);
}

/* ------------------------------------------------------------------ */
/* classify                                                            */
/* ------------------------------------------------------------------ */

static const char SPAM_SYSTEM_PROMPT[] =
    "You are an email security classifier. Decide whether the email is spam. "
    "Answer ONLY with a JSON object, exactly this shape and nothing else: "
    "{\"decision\": \"clean\"|\"junk\"|\"spam\", \"score\": 0.0-1.0}. "
    "\"spam\" = unsolicited bulk/phishing mail (high confidence), "
    "\"junk\" = suspicious but uncertain, \"clean\" = legitimate mail. "
    "No explanations, no markdown, no other keys.";

/* extract decision/score from a JSON object: accepts the flat contract
 * {"decision": ..., "score": ...}; returns 0 on success */
static int spam_parse_decision(cJSON *obj, int *decision, double *score)
{
    cJSON *d = cJSON_GetObjectItem(obj, "decision");
    if (!d || !cJSON_IsString(d))
        return -1;
    const char *v = d->valuestring ? d->valuestring : "";
    if (!strcasecmp(v, "spam"))
        *decision = 2;
    else if (!strcasecmp(v, "junk"))
        *decision = 1;
    else if (!strcasecmp(v, "clean") || !strcasecmp(v, "ham"))
        *decision = 0;
    else
        return -1;
    /* score optional: default to the decision's representative value */
    cJSON *sc = cJSON_GetObjectItem(obj, "score");
    *score = (sc && cJSON_IsNumber(sc)) ? sc->valuedouble
           : (*decision == 2 ? 0.99 : *decision == 1 ? 0.60 : 0.10);
    return 0;
}

int spam_classify(const Config *cfg, const char *msg, size_t len,
                  int *decision, double *score)
{
    log_msg(LOG_DEBUG, "spam: classify check (filter=%d url=%s)",
            cfg->spam_filter, cfg->spam_api_url);
    *decision = -1;
    *score = 0;
    if (!cfg->spam_filter || !cfg->spam_api_url[0])
        return -1;                       /* disabled: no check */

    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    /* build request JSON (cJSON escapes the mail text safely) */
    cJSON *req = cJSON_CreateObject();
    if (!req)
        return -1;
    cJSON_AddStringToObject(req, "model",
                            cfg->spam_api_model[0] ? cfg->spam_api_model
                                                   : "laya");
    cJSON *msgs = cJSON_AddArrayToObject(req, "messages");
    {
        /* the readable text of the mail (decoded headers and body, no
         * attachment bytes), truncated to SPAM_CONTENT_LIMIT */
        char *text = spam_text_extract(msg, len, SPAM_CONTENT_LIMIT);
        if (!text) {
            cJSON_Delete(req);
            return -1;
        }
        cJSON *sys = cJSON_CreateObject();
        cJSON_AddStringToObject(sys, "role", "system");
        cJSON_AddStringToObject(sys, "content", SPAM_SYSTEM_PROMPT);
        cJSON_AddItemToArray(msgs, sys);
        cJSON *usr = cJSON_CreateObject();
        cJSON_AddStringToObject(usr, "role", "user");
        cJSON_AddStringToObject(usr, "content", text);
        cJSON_AddItemToArray(msgs, usr);
        free(text);
    }
    cJSON_AddNumberToObject(req, "temperature", 0);
    char *body = cJSON_PrintUnformatted(req);
    cJSON_Delete(req);
    if (!body)
        return -1;
    size_t blen = strlen(body);

    /* url */
    int tls = 0, port = 0;
    char host[256], path[600];
    if (spam_parse_url(cfg->spam_api_url, &tls, host, sizeof host,
                       &port, path, sizeof path) < 0) {
        free(body);
        return -1;
    }

    /* the connect phase keeps its own short limit, so raising
     * spam_api_timeout for a slow model does not also make an unreachable
     * API hold every inbound mail that long */
    int fd = spam_tcp_connect(host, port, SPAM_CONNECT_TIMEOUT_MS / 1000);
    if (fd < 0) {
        free(body);
        log_msg(LOG_ERROR, "spam: API %s unreachable, failing open",
                cfg->spam_api_url);
        return -1;
    }
    set_sock_timeouts(fd, cfg->spam_api_timeout);

    SSL_CTX *sctx = NULL;
    SSL *ssl = NULL;
    const char *proto = "http";
    if (tls) {
        sctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_min_proto_version(sctx, TLS1_2_VERSION);
        /* cloud API: verify like a normal client; a self-signed endpoint
         * would fail here and mail fails open (delivered to INBOX) */
        SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_default_verify_paths(sctx);
        ssl = SSL_new(sctx);
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, host);
        SSL_set1_host(ssl, host);
        int cr = SSL_connect(ssl);
        if (cr != 1) {
            /* a blocking socket whose SO_RCVTIMEO/SO_SNDTIMEO ran out shows
             * up here as a retryable error */
            int se = SSL_get_error(ssl, cr);
            if (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE)
                log_msg(LOG_ERROR,
                        "spam: API TLS handshake timed out after %.1fs (limit %ds), failing open",
                        since_s(&t0), cfg->spam_api_timeout);
            else
                log_msg(LOG_ERROR, "spam: TLS to API failed, failing open");
            SSL_free(ssl);
            SSL_CTX_free(sctx);
            close(fd);
            free(body);
            return -1;
        }
        proto = "https";
    }

    /* send request */
    {
        /* 1024 covers path (599) + host (255) + fixed overhead with slack;
         * snprintf's return value is still checked below — writing with a
         * possibly-truncated length would read past the buffer (M-1) */
        char hdr[1024];
        int hl = snprintf(hdr, sizeof hdr,
                          "POST %s HTTP/1.1\r\n"
                          "Host: %s\r\n"
                          "Content-Type: application/json\r\n"
                          "Connection: close\r\n"
                          "Content-Length: %zu\r\n",
                          path, host, blen);
        int wfail = 0, wtimeout = 0;
        if (hl < 0 || (size_t)hl >= sizeof hdr) {
            if (ssl) SSL_free(ssl);
            if (sctx) SSL_CTX_free(sctx);
            close(fd);
            free(body);
            log_msg(LOG_ERROR, "spam: request header too long, failing open");
            return -1;
        }
        if (cfg->spam_api_key[0]) {
            char auth[400];
            /* the Authorization header (with the blank line that terminates
             * the header block) must go BEFORE the empty line — writing hdr
             * with its own "\r\n\r\n" first used to strand the auth header
             * inside the request body */
            int al = snprintf(auth, sizeof auth,
                              "Authorization: Bearer %.300s\r\n"
                              "\r\n",
                              cfg->spam_api_key);
            if (al < 0 || (size_t)al >= sizeof auth) {
                wfail = 1;
            } else {
                wfail = (spam_send(fd, ssl, hdr, (size_t)hl, &wtimeout) < 0 ||
                         spam_send(fd, ssl, auth, (size_t)al, &wtimeout) < 0);
            }
        } else {
            wfail = spam_send(fd, ssl, hdr, (size_t)hl, &wtimeout) < 0 ||
                    spam_send(fd, ssl, "\r\n", 2, &wtimeout) < 0;
        }
        wfail = wfail || spam_send(fd, ssl, body, blen, &wtimeout) < 0;
        free(body);
        if (wfail) {
            if (ssl) SSL_free(ssl);
            if (sctx) SSL_CTX_free(sctx);
            close(fd);
            if (wtimeout)
                log_msg(LOG_ERROR,
                        "spam: API write timed out after %.1fs (limit %ds), failing open",
                        since_s(&t0), cfg->spam_api_timeout);
            else
                log_msg(LOG_ERROR, "spam: API write failed, failing open");
            return -1;
        }
    }

    /* read the whole response (Connection: close ⇒ EOF terminates) */
    Buf resp = {0};
    int timed_out = 0;
    {
        char rbuf[8192];
        ssize_t n;
        for (;;) {
            if (ssl) {
                n = SSL_read(ssl, rbuf, sizeof rbuf);
                if (n <= 0) {
                    /* SO_RCVTIMEO: no answer within spam_api_timeout. Over
                     * TLS it surfaces as a retryable error — errno alone
                     * is not reliable there — so ask SSL_get_error first */
                    int err = errno;
                    int se = SSL_get_error(ssl, n);
                    if (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE ||
                        (se == SSL_ERROR_SYSCALL && (err == EAGAIN || err == EWOULDBLOCK)))
                        timed_out = 1;
                    break;
                }
            } else {
                n = recv(fd, rbuf, sizeof rbuf, 0);
                if (n <= 0) {
                    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                        timed_out = 1;
                    break;
                }
            }
            buf_append(&resp, rbuf, (size_t)n);
            if (resp.len > 1024 * 1024)
                break;                   /* absurd: stop reading */
        }
    }
    if (ssl) SSL_free(ssl);
    if (sctx) SSL_CTX_free(sctx);
    close(fd);

    if (timed_out) {
        log_msg(LOG_ERROR,
                "spam: API response timed out after %.1fs (limit %ds, %zu bytes received), failing open",
                since_s(&t0), cfg->spam_api_timeout, resp.len);
        buf_free(&resp);
        return -1;
    }

    http_dechunk(&resp);

    /* locate the body */
    char *pbody = NULL;
    {
        char *p = resp.d ? strstr(resp.d, "\r\n\r\n") : NULL;
        if (p)
            pbody = p + 4;
    }
    int rc = -1;
    cJSON *root = pbody ? cJSON_Parse(pbody) : NULL;
    if (!root) {
        char peek[120];
        snprintf(peek, sizeof peek, "%.80s", pbody ? pbody
                 : (resp.d ? resp.d : "(no response)"));
        log_msg(LOG_ERROR, "spam: API response unparseable, failing open (body: %s)",
                peek);
        buf_free(&resp);
        return -1;
    }
    /* HTTP status check via status line? body-level error fields: */
    cJSON *err = cJSON_GetObjectItem(root, "error");
    if (err) {
        log_msg(LOG_ERROR, "spam: API returned error, failing open");
        cJSON_Delete(root);
        buf_free(&resp);
        return -1;
    }

    /* flat contract first, then OpenAI-style content */
    cJSON *flat = cJSON_GetObjectItem(root, "decision");
    if (flat) {
        rc = spam_parse_decision(root, decision, score);
    } else {
        cJSON *choices = cJSON_GetObjectItem(root, "choices");
        cJSON *c0 = choices ? cJSON_GetArrayItem(choices, 0) : NULL;
        cJSON *message = c0 ? cJSON_GetObjectItem(c0, "message") : NULL;
        cJSON *content = message ? cJSON_GetObjectItem(message, "content") : NULL;
        if (content && cJSON_IsString(content) && content->valuestring) {
            cJSON *inner = cJSON_Parse(content->valuestring);
            if (inner) {
                rc = spam_parse_decision(inner, decision, score);
                cJSON_Delete(inner);
            }
        }
    }
    cJSON_Delete(root);
    buf_free(&resp);

    if (rc != 0) {
        log_msg(LOG_ERROR, "spam: API decision unparseable, failing open");
        return -1;
    }
    log_msg(LOG_INFO, "spam: API decision %d (score %.2f) via %s in %.2fs",
            *decision, *score, proto, since_s(&t0));
    return 0;
}
