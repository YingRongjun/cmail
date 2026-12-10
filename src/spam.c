/* spam.c - external spam-classification API client (decision model hook).
 *
 * After DATA completes, an MX-inbound message can be classified by an
 * external decision model. spam_api_protocol selects the wire protocol.
 *
 * "openai" — an OpenAI-compatible chat endpoint (a cloud model, or a local
 * one served the same way):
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
 *
 * "jev" — the Jev-compatible System One endpoint (TypeSafe's Jev, or laya
 * served over its Jev-compatible API). Nothing is generated: the mail goes
 * as a structured state, the task is put as typed questions — this
 * protocol's prompt, JEV_Q_* below — and the answer is a probability per
 * question:
 *   request : POST <spam_api_url>  {"model": id, "state": {subject, from,
 *              body, attachments}, "questions": {"is_spam": …, "kind": …}}
 *            Authorization: Bearer <spam_api_key>, or the default key
 *            SPAM_JEV_DEFAULT_KEY when none is set.
 *   response: {"answers": {"is_spam": {"noul": P(spam)},
 *               "kind": {"probabilities": {"own_notice": P, …}}},
 *               "usage": {...}}
 *   decision: min(P(spam), 1 − P(own notice)), from JEV_T_SPAM on filed as
 *             spam, from the score spam_filter_level names (0.30, 0.50 or
 *             0.70) on as junk, else clean.
 *            429, 503 and 529 are retried inside spam_api_timeout; every
 *            other status fails open with the server's reason in the log.
 *
 * semantics (both): ANY failure — disabled, connection/timeout, HTTP error,
 * unparseable output — is fail-open: the mail is delivered to
 * INBOX. The classifier can only route mail to the Junk
 * mailbox, never reject or delete it. A timeout gets its own
 * log line (it used to read as an unparseable response), and
 * every decision is logged with the time it took.
 */
#include "common.h"
#include "cJSON.h"
#include <ctype.h>
#include <netdb.h>
#include <openssl/ssl.h>

const char *const SPAM_FOLDER = "垃圾邮件";

#define SPAM_CONTENT_LIMIT 16384    /* mail text sent to the API (bytes)  */
#define SPAM_CONNECT_TIMEOUT_MS 5000
#define SPAM_RETRY_MAX      3       /* retries on HTTP 429 / 503 / 529     */
#define SPAM_RETRY_MS     250       /* first pause; it doubles every time  */
#define SPAM_RETRY_CAP_MS 2000      /* no pause is longer than this        */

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
/* the OpenAI-compatible protocol                                      */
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

/* the request body (cJSON escapes the mail text safely); NULL when out of
 * memory */
static char *openai_request(const Config *cfg, const char *msg, size_t len)
{
    cJSON *req = cJSON_CreateObject();
    if (!req)
        return NULL;
    cJSON_AddStringToObject(req, "model",
                            cfg->spam_api_model[0] ? cfg->spam_api_model
                                                   : "laya");
    cJSON *msgs = cJSON_AddArrayToObject(req, "messages");
    {
        /* the readable text of the mail (decoded headers and body, no
         * attachment bytes), truncated to SPAM_CONTENT_LIMIT */
        char *text = spam_text_extract(msg, len, SPAM_CONTENT_LIMIT);
        if (text) {
            cJSON *sys = cJSON_CreateObject();
            if (sys) {
                cJSON_AddStringToObject(sys, "role", "system");
                cJSON_AddStringToObject(sys, "content", SPAM_SYSTEM_PROMPT);
                cJSON_AddItemToArray(msgs, sys);
            }
            cJSON *usr = cJSON_CreateObject();
            if (usr) {
                cJSON_AddStringToObject(usr, "role", "user");
                cJSON_AddStringToObject(usr, "content", text);
                cJSON_AddItemToArray(msgs, usr);
            }
            free(text);
        }
    }
    cJSON_AddNumberToObject(req, "temperature", 0);
    char *body = cJSON_PrintUnformatted(req);
    cJSON_Delete(req);
    return body;
}

/* the OpenAI-compatible answer → decision/score. pbody is the body of the
 * response, raw the whole of it; returns 0, or -1 after logging why the
 * answer cannot be used */
static int openai_decision(const char *pbody, const char *raw,
                           int *decision, double *score)
{
    int rc = -1;
    cJSON *root = pbody ? cJSON_Parse(pbody) : NULL;
    if (!root) {
        char peek[120];
        snprintf(peek, sizeof peek, "%.80s", pbody ? pbody
                 : (raw ? raw : "(no response)"));
        log_msg(LOG_ERROR, "spam: API response unparseable, failing open (body: %s)",
                peek);
        return -1;
    }
    /* HTTP status check via status line? body-level error fields: */
    cJSON *err = cJSON_GetObjectItem(root, "error");
    if (err) {
        log_msg(LOG_ERROR, "spam: API returned error, failing open");
        cJSON_Delete(root);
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

    if (rc != 0) {
        log_msg(LOG_ERROR, "spam: API decision unparseable, failing open");
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* the Jev-compatible protocol                                         */
/* ------------------------------------------------------------------ */

/* This protocol has no system prompt. What a server is told about the
 * task is the questions it is asked — an instruction each, and a
 * description per option for a choice — about the structured state
 * jev_request() builds; these two are that prompt.
 *
 * The wording is not arbitrary. About 45 wordings and 35 combinations of
 * them were measured against a laya-multilingual checkpoint, on 74
 * labelled mails (36 unwanted, 32 wanted, 6 subscribed marketing), and
 * the two below were measured again as this program sends them:
 *   - "is this spam" alone (laya's own preset) flags 34 of the 36 unwanted
 *     mails, but also 7 of the 32 wanted ones — the recipient's own bills,
 *     tickets, codes and delivery notices, each at probability 1.0;
 *   - asking what kind of mail it is tells those apart only in part;
 *     requiring both answers — spam, AND not a notice about the recipient's
 *     own account — files all 36 (4 of them as junk only) and misfiles 6 of
 *     the 32 (an LLM judge misfiles 3 of the same 32).
 * The question names are what jev_decision() reads the answers by; the
 * criteria names too. The thresholds are on raw probabilities: that
 * checkpoint ships without fitted temperatures, so they are over-confident,
 * and its answers all report the same action probability — there is no
 * abstain to go by. */
static const char JEV_Q_IS_SPAM[] =
    "{\"type\": \"noul\","
    "\"instructions\": \"Is this email unsolicited spam or bulk marketing?\"}";
static const char JEV_Q_KIND[] =
    "{\"type\": \"choice\","
    "\"instructions\": \"What kind of email is `body`?\","
    "\"criteria\": {"
    "\"conversation\": \"people writing to each other\","
    "\"own_notice\": \"an automated notice about the recipient's own "
    "account, order, bill or booking\","
    "\"promotion\": \"an advertisement or newsletter\","
    "\"fraud\": \"a scam or phishing\"}}";

#define JEV_T_SPAM 0.90   /* min(P(spam), 1-P(own notice)) filed as spam */

/* ... and filed as junk from the score spam_filter_level names, which the
 * administrator picks in the web UI. Junk and spam go to the same folder;
 * the level says how sure the model has to be before a mail leaves the
 * INBOX. On the 74 labelled mails (unwanted filed / wanted misfiled):
 * strict 36/11 — it caught nothing more and misfiled a payslip and a
 * verification code —, balanced 36/6, lenient 33/5 */
static double junk_threshold(const Config *cfg)
{
    if (!strcmp(cfg->spam_filter_level, SPAM_LEVEL_STRICT))
        return 0.30;
    if (!strcmp(cfg->spam_filter_level, SPAM_LEVEL_LENIENT))
        return 0.70;
    return 0.50;                          /* balanced */
}

/* the request body: the mail as a state and the two questions. NULL when
 * out of memory */
static char *jev_request(const Config *cfg, const char *msg, size_t len)
{
    char *subject = NULL, *from = NULL, *body = NULL, *atts = NULL;
    if (spam_fields_extract(msg, len, &subject, &from, &body, &atts) != 0)
        return NULL;
    cJSON *req = cJSON_CreateObject();
    cJSON *state = req ? cJSON_AddObjectToObject(req, "state") : NULL;
    cJSON *qs = req ? cJSON_AddObjectToObject(req, "questions") : NULL;
    cJSON *q1 = qs ? cJSON_Parse(JEV_Q_IS_SPAM) : NULL;
    cJSON *q2 = qs ? cJSON_Parse(JEV_Q_KIND) : NULL;
    if (state) {
        cJSON_AddStringToObject(state, "subject", subject);
        cJSON_AddStringToObject(state, "from", from);
        cJSON_AddStringToObject(state, "body", body);
        if (atts[0])
            cJSON_AddStringToObject(state, "attachments", atts);
    }
    if (q1)
        cJSON_AddItemToObject(qs, "is_spam", q1);
    if (q2)
        cJSON_AddItemToObject(qs, "kind", q2);
    /* Jev's own API requires a model; laya picks its checkpoint itself when
     * none is named. The built-in default "laya" is not sent: on a laya
     * server that name pins the English checkpoint, which cannot read other
     * scripts. */
    const char *model = cfg->spam_api_model;
    if (model[0] && strcasecmp(model, "laya"))
        cJSON_AddStringToObject(req, "model", model);
    char *out = state && q1 && q2 ? cJSON_PrintUnformatted(req) : NULL;
    cJSON_Delete(req);
    free(subject);
    free(from);
    free(body);
    free(atts);
    return out;
}

/* the Jev-compatible answer → decision/score (the file comment says how).
 * Returns 0, or -1 after logging why the answer cannot be used: a status
 * other than 2xx, with the server's reason, or no usable probability */
static int jev_decision(const Config *cfg, const char *pbody, const char *raw,
                        int status, int *decision, double *score)
{
    cJSON *root = pbody ? cJSON_Parse(pbody) : NULL;
    if (status < 200 || status >= 300) {
        /* these servers name the reason: {"detail": "..."} */
        cJSON *d = root ? cJSON_GetObjectItem(root, "detail") : NULL;
        if (d && cJSON_IsString(d) && d->valuestring)
            log_msg(LOG_ERROR,
                    "spam: API answered HTTP %d, failing open (%.120s)",
                    status, d->valuestring);
        else
            log_msg(LOG_ERROR,
                    "spam: API answered HTTP %d, failing open (body: %.80s)",
                    status, pbody ? pbody : (raw ? raw : "(no response)"));
        /* refused with the default key: the server wants another one */
        if (status == 401 && !cfg->spam_api_key[0])
            log_msg(LOG_ERROR,
                    "spam: no API key is set, so the default one was sent: "
                    "set the server's key, or serve the model with \"%s\"",
                    SPAM_JEV_DEFAULT_KEY);
        cJSON_Delete(root);
        return -1;
    }
    cJSON *answers = root ? cJSON_GetObjectItem(root, "answers") : NULL;
    cJSON *a1 = answers ? cJSON_GetObjectItem(answers, "is_spam") : NULL;
    cJSON *noul = a1 ? cJSON_GetObjectItem(a1, "noul") : NULL;
    if (!noul || !cJSON_IsNumber(noul)) {
        cJSON_Delete(root);
        log_msg(LOG_ERROR, "spam: API decision unparseable, failing open");
        return -1;
    }
    double s = noul->valuedouble;
    /* a notice about the recipient's own account is not spam, whatever the
     * first question makes of its bulk-mail look */
    cJSON *a2 = cJSON_GetObjectItem(answers, "kind");
    cJSON *probs = a2 ? cJSON_GetObjectItem(a2, "probabilities") : NULL;
    cJSON *own = probs ? cJSON_GetObjectItem(probs, "own_notice") : NULL;
    if (own && cJSON_IsNumber(own) && 1.0 - own->valuedouble < s)
        s = 1.0 - own->valuedouble;
    /* laya reports here when the state was longer than its context: the
     * mail was judged without its end, and the estimate of spamtext.c fell
     * short for it */
    cJSON *usage = cJSON_GetObjectItem(root, "usage");
    cJSON *tr = usage ? cJSON_GetObjectItem(usage, "truncated") : NULL;
    if (tr && cJSON_IsTrue(tr)) {
        cJSON *dropped = cJSON_GetObjectItem(usage, "state_tokens_dropped");
        log_msg(LOG_INFO, "spam: API cut the state, %d tokens dropped",
                dropped && cJSON_IsNumber(dropped) ? (int)dropped->valuedouble : -1);
    }
    cJSON_Delete(root);
    if (!(s >= 0.0 && s <= 1.0)) {         /* NaN, or out of range */
        log_msg(LOG_ERROR, "spam: API decision unparseable, failing open");
        return -1;
    }
    *score = s;
    *decision = s >= JEV_T_SPAM ? 2 : s >= junk_threshold(cfg) ? 1 : 0;
    return 0;
}

/* ------------------------------------------------------------------ */
/* transport: one POST, the whole answer read back                     */
/* ------------------------------------------------------------------ */

/* POST `body` to cfg->spam_api_url and read the whole answer — headers
 * included — into *resp. *status gets the HTTP status code, 0 when there
 * is no status line. `timeout` (seconds) bounds each socket operation; t0 is
 * when the classification started, for the log lines. Returns 0, or -1 after
 * logging the cause: unreachable, TLS failure, write failure, or a
 * response that did not arrive in time. */
static int spam_http_post(const Config *cfg, const char *body, size_t blen,
                          double timeout, Buf *resp, int *status,
                          const struct timespec *t0)
{
    *status = 0;

    /* url */
    int tls = 0, port = 0;
    char host[256], path[600];
    if (spam_parse_url(cfg->spam_api_url, &tls, host, sizeof host,
                       &port, path, sizeof path) < 0) {
        return -1;
    }

    /* the connect phase keeps its own short limit, so raising
     * spam_api_timeout for a slow model does not also make an unreachable
     * API hold every inbound mail that long */
    int fd = spam_tcp_connect(host, port, SPAM_CONNECT_TIMEOUT_MS / 1000);
    if (fd < 0) {
        log_msg(LOG_ERROR, "spam: API %s unreachable, failing open",
                cfg->spam_api_url);
        return -1;
    }
    /* SO_RCVTIMEO / SO_SNDTIMEO to the millisecond: util.c's
     * set_sock_timeouts takes whole seconds, and a retry gets what is left
     * of the timeout, which is not a round number */
    {
        double s = timeout < 0.001 ? 0.001 : timeout;
        struct timeval tv;
        tv.tv_sec = (time_t)s;
        tv.tv_usec = (suseconds_t)((s - (double)tv.tv_sec) * 1000000.0);
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    }

    SSL_CTX *sctx = NULL;
    SSL *ssl = NULL;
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
                        since_s(t0), cfg->spam_api_timeout);
            else
                log_msg(LOG_ERROR, "spam: TLS to API failed, failing open");
            SSL_free(ssl);
            SSL_CTX_free(sctx);
            close(fd);
            return -1;
        }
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
            log_msg(LOG_ERROR, "spam: request header too long, failing open");
            return -1;
        }
        /* with no key set, the Jev-compatible protocol sends its default
         * one; the OpenAI-compatible one sends no Authorization at all, as
         * before (a local server that needs no key) */
        const char *key = cfg->spam_api_key;
        if (!key[0] && !strcmp(cfg->spam_api_protocol, SPAM_PROTO_JEV))
            key = SPAM_JEV_DEFAULT_KEY;
        if (key[0]) {
            char auth[400];
            /* the Authorization header (with the blank line that terminates
             * the header block) must go BEFORE the empty line — writing hdr
             * with its own "\r\n\r\n" first used to strand the auth header
             * inside the request body */
            int al = snprintf(auth, sizeof auth,
                              "Authorization: Bearer %.300s\r\n"
                              "\r\n",
                              key);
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
        if (wfail) {
            if (ssl) SSL_free(ssl);
            if (sctx) SSL_CTX_free(sctx);
            close(fd);
            if (wtimeout)
                log_msg(LOG_ERROR,
                        "spam: API write timed out after %.1fs (limit %ds), failing open",
                        since_s(t0), cfg->spam_api_timeout);
            else
                log_msg(LOG_ERROR, "spam: API write failed, failing open");
            return -1;
        }
    }

    /* read the whole response (Connection: close ⇒ EOF terminates) */
    Buf r = {0};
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
            buf_append(&r, rbuf, (size_t)n);
            if (r.len > 1024 * 1024)
                break;                   /* absurd: stop reading */
        }
    }
    if (ssl) SSL_free(ssl);
    if (sctx) SSL_CTX_free(sctx);
    close(fd);

    if (timed_out) {
        log_msg(LOG_ERROR,
                "spam: API response timed out after %.1fs (limit %ds, %zu bytes received), failing open",
                since_s(t0), cfg->spam_api_timeout, r.len);
        buf_free(&r);
        return -1;
    }
    *resp = r;
    /* the status line: "HTTP/1.1 200 OK" */
    if (r.d && !strncmp(r.d, "HTTP/", 5))
        *status = atoi(r.d + 9);
    return 0;
}

/* the seconds a Retry-After header names, 0 when there is none */
static int retry_after_s(const char *resp)
{
    if (!resp)
        return 0;
    const char *end = strstr(resp, "\r\n\r\n");
    size_t hlen = end ? (size_t)(end - resp) : strlen(resp);
    char *lc = malloc(hlen + 1);
    if (!lc)
        return 0;
    for (size_t i = 0; i < hlen; i++)
        lc[i] = (char)tolower((unsigned char)resp[i]);
    lc[hlen] = '\0';
    const char *ra = strstr(lc, "\nretry-after:");
    int s = ra ? atoi(ra + 13) : 0;
    free(lc);
    return s > 0 ? s : 0;
}

/* The servers of the Jev-compatible protocol refuse what they cannot take
 * right now: 429 is a rate limit, 529 an overload, and laya answers 503 to
 * every request beyond the 16 it admits at once. cmail classifies in one
 * child process per connection, so a burst of mail arrives here as a burst
 * of simultaneous requests — and a burst is exactly what unwanted mail is.
 * Without a retry every mail beyond that limit would fail open,
 * unclassified. The pauses stay inside spam_api_timeout, like the rest.
 * Returns 0 with the last response in *resp (its status may still be a
 * refusal once the retries are spent), or -1 as spam_http_post does. */
static int spam_http_post_retry(const Config *cfg, const char *body, size_t blen,
                                Buf *resp, int *status, const struct timespec *t0)
{
    int pause = SPAM_RETRY_MS;
    for (int attempt = 0; ; attempt++) {
        /* what is left of the timeout bounds this attempt */
        double left = cfg->spam_api_timeout - since_s(t0);
        if (left < 0.05)
            left = 0.05;
        buf_free(resp);
        memset(resp, 0, sizeof *resp);
        if (spam_http_post(cfg, body, blen, left, resp, status, t0) != 0)
            return -1;
        if (*status != 429 && *status != 503 && *status != 529)
            return 0;
        int wait = retry_after_s(resp->d) * 1000;
        if (wait <= 0)
            wait = pause;
        if (wait > SPAM_RETRY_CAP_MS)
            wait = SPAM_RETRY_CAP_MS;
        if (attempt >= SPAM_RETRY_MAX ||
            since_s(t0) + wait / 1000.0 >= cfg->spam_api_timeout)
            return 0;          /* the caller reports the status and fails open */
        log_msg(LOG_INFO, "spam: API busy (HTTP %d), retry %d of %d in %.1fs",
                *status, attempt + 1, SPAM_RETRY_MAX, wait / 1000.0);
        poll(NULL, 0, wait);
        pause *= 2;
    }
}

/* ------------------------------------------------------------------ */
/* classify                                                            */
/* ------------------------------------------------------------------ */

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

    int jev = !strcmp(cfg->spam_api_protocol, SPAM_PROTO_JEV);
    char *body = jev ? jev_request(cfg, msg, len)
                     : openai_request(cfg, msg, len);
    if (!body)
        return -1;
    size_t blen = strlen(body);

    Buf resp = {0};
    int status = 0, failed;
    if (jev) {
        failed = spam_http_post_retry(cfg, body, blen, &resp, &status, &t0);
    } else {
        failed = spam_http_post(cfg, body, blen, cfg->spam_api_timeout, &resp,
                                &status, &t0);
    }
    free(body);
    if (failed) {
        buf_free(&resp);
        return -1;                       /* logged by the transport */
    }

    http_dechunk(&resp);

    /* locate the body */
    char *pbody = NULL;
    {
        char *p = resp.d ? strstr(resp.d, "\r\n\r\n") : NULL;
        if (p)
            pbody = p + 4;
    }
    int rc = jev ? jev_decision(cfg, pbody, resp.d, status, decision, score)
                 : openai_decision(pbody, resp.d, decision, score);
    buf_free(&resp);

    if (rc != 0)
        return -1;
    const char *proto = !strncmp(cfg->spam_api_url, "https://", 8) ? "https" : "http";
    log_msg(LOG_INFO, "spam: API decision %d (score %.2f) via %s in %.2fs",
            *decision, *score, proto, since_s(&t0));
    return 0;
}
