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
 *   response: either an OpenAI-style body whose choices[0].message.content
 *             is a JSON object, or a flat JSON object with the fields:
 *               {"decision": "clean"|"junk"|"spam", "score": 0.0-1.0}
 *   semantics: ANY failure — disabled, connection/timeout, HTTP error,
 *              unparseable output — is fail-open: the mail is delivered to
 *              INBOX. The classifier can only route mail to the Junk
 *              mailbox, never reject or delete it.
 */
#include "common.h"
#include "cJSON.h"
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

    size_t clen = len < SPAM_CONTENT_LIMIT ? len : SPAM_CONTENT_LIMIT;

    /* build request JSON (cJSON escapes the mail text safely) */
    cJSON *req = cJSON_CreateObject();
    if (!req)
        return -1;
    cJSON_AddStringToObject(req, "model",
                            cfg->spam_api_model[0] ? cfg->spam_api_model
                                                   : "laya");
    cJSON *msgs = cJSON_AddArrayToObject(req, "messages");
    {
        /* mail text truncated to SPAM_CONTENT_LIMIT */
        char *text = malloc(clen + 1);
        if (!text) {
            cJSON_Delete(req);
            return -1;
        }
        memcpy(text, msg, clen);
        text[clen] = 0;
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

    int fd = spam_tcp_connect(host, port, cfg->spam_api_timeout);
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
        if (SSL_connect(ssl) != 1) {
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
        char hdr[600];
        int hl = snprintf(hdr, sizeof hdr,
                          "POST %s HTTP/1.1\r\n"
                          "Host: %s\r\n"
                          "Content-Type: application/json\r\n"
                          "Connection: close\r\n"
                          "Content-Length: %zu\r\n"
                          "\r\n",                            /* 头块结束空行 */
                          path, host, blen);
        int wfail = 0;
        if (cfg->spam_api_key[0]) {
            char auth[400];
            int al = snprintf(auth, sizeof auth, "Authorization: Bearer %.300s\r\n",
                              cfg->spam_api_key);
            wfail = (fd_write_all(fd, hdr, (size_t)hl) < 0 ||
                     fd_write_all(fd, auth, (size_t)al) < 0);
        } else {
            wfail = fd_write_all(fd, hdr, (size_t)hl) < 0;
        }
        wfail = wfail || fd_write_all(fd, body, blen) < 0;
        free(body);
        if (wfail) {
            if (ssl) SSL_free(ssl);
            if (sctx) SSL_CTX_free(sctx);
            close(fd);
            log_msg(LOG_ERROR, "spam: API write failed, failing open");
            return -1;
        }
    }

    /* read the whole response (Connection: close ⇒ EOF terminates) */
    Buf resp = {0};
    {
        char rbuf[8192];
        ssize_t n;
        for (;;) {
            if (ssl)
                n = SSL_read(ssl, rbuf, sizeof rbuf);
            else
                n = recv(fd, rbuf, sizeof rbuf, 0);
            if (n <= 0)
                break;
            buf_append(&resp, rbuf, (size_t)n);
            if (resp.len > 1024 * 1024)
                break;                   /* absurd: stop reading */
        }
    }
    if (ssl) SSL_free(ssl);
    if (sctx) SSL_CTX_free(sctx);
    close(fd);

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
        log_msg(LOG_ERROR, "spam: API response unparseable, failing open");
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
    log_msg(LOG_INFO, "spam: API decision %d (score %.2f) via %s",
            *decision, *score, proto);
    return 0;
}
