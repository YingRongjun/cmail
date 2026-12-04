/* dkim.c - DKIM signing (RFC 6376) for outbound mail and key generation.
 *
 * Algorithm: rsa-sha256, canonicalization relaxed/relaxed. The private key
 * lives at cfg->dkim_key (PEM); the public half is published by the
 * operator as a TXT record at "<selector>._domainkey.<domain>" (printed by
 * `cmailctl dkim`). Signing is skipped silently when the key file is
 * absent, so outbound delivery works with or without DKIM configured.
 */
#include "common.h"
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/bio.h>

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

static void b64_of(const unsigned char *in, size_t n, char *out, size_t cap)
{
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO *mem = BIO_new(BIO_s_mem());
    b64 = BIO_push(b64, mem);
    BIO_write(b64, in, (int)n);
    (void)BIO_flush(b64);
    BUF_MEM *bm = NULL;
    BIO_get_mem_ptr(b64, &bm);
    snprintf(out, cap, "%.*s", (int)bm->length, bm->data);
    BIO_free_all(b64);
}

/* relaxed header canonicalization into out: lowercase name, single SP
 * after ':', unfolding, WSP runs compressed, trailing WSP removed */
static void canon_header(const char *in, size_t len, Buf *out)
{
    const char *colon = memchr(in, ':', len);
    size_t name = colon ? (size_t)(colon - in) : len;
    for (size_t i = 0; i < name; i++) {
        char c = (char)tolower((unsigned char)in[i]);
        buf_append(out, &c, 1);
    }
    buf_append(out, ":", 1);
    const char *v = colon ? colon + 1 : in;
    const char *end = in + len;
    int started = 0, pending_sp = 0;
    for (const char *p = v; p < end; p++) {
        if (*p == '\r' || *p == '\n')
            continue;                    /* unfold */
        if (*p == ' ' || *p == '\t') {
            pending_sp = 1;
            continue;
        }
        if (pending_sp && started)
            buf_append(out, " ", 1);
        pending_sp = 0;
        started = 1;
        buf_append(out, p, 1);
    }
}

/* relaxed body canonicalization: per line compress WSP runs to one SP and
 * strip trailing WSP; interior empty lines survive; trailing empty lines
 * are dropped; a non-empty body keeps CRLF line endings */
static void canon_body(const char *body, size_t len, Buf *out)
{
    Buf acc = {0};
    size_t *loff = NULL, *llen = NULL;
    size_t nlines = 0, cap = 0;

    size_t i = 0;
    while (i <= len) {
        size_t eol = i;
        while (eol < len && !(eol + 1 < len && body[eol] == '\r' &&
                              body[eol + 1] == '\n') && body[eol] != '\n')
            eol++;
        size_t s = acc.len;
        int started = 0, pending = 0;
        for (size_t j = i; j < eol; j++) {
            char c = body[j];
            if (c == ' ' || c == '\t') {
                pending = 1;
                continue;
            }
            if (pending && started)
                buf_append(&acc, " ", 1);
            pending = 0;
            started = 1;
            buf_append(&acc, &c, 1);
        }
        if (nlines == cap) {
            cap = cap ? cap * 2 : 128;
            size_t *nloff = realloc(loff, cap * sizeof *loff);
            size_t *nllen = realloc(llen, cap * sizeof *llen);
            if (!nloff || !nllen) {
                /* original blocks: nloff/nllen NULL leaves the old pointer
                 * intact where it succeeded — free what we still own */
                free(nloff ? nloff : loff);
                free(nllen ? nllen : llen);
                buf_free(&acc);
                return;
            }
            loff = nloff;
            llen = nllen;
        }
        loff[nlines] = s;
        llen[nlines] = acc.len - s;
        nlines++;
        if (eol >= len)
            break;
        i = (body[eol] == '\r') ? eol + 2 : eol + 1;
    }

    /* drop trailing empty lines */
    while (nlines > 0 && llen[nlines - 1] == 0)
        nlines--;
    for (size_t k = 0; k < nlines; k++) {
        buf_append(out, acc.d + loff[k], llen[k]);
        buf_append(out, "\r\n", 2);
    }
    free(loff);
    free(llen);
    buf_free(&acc);
}

/* split the header block into logical (unfolded) headers */
typedef struct {
    size_t off, len;                     /* byte range in the message */
} HdrEnt;

static int split_headers(const char *msg, size_t hlen, HdrEnt *ent, int max)
{
    int n = 0;
    size_t i = 0;
    while (i < hlen && n < max) {
        size_t start = i;
        /* one logical header: through all continuation lines */
        while (i < hlen) {
            const char *nl = memchr(msg + i, '\n', hlen - i);
            if (!nl) {
                i = hlen;
                break;
            }
            i = (size_t)(nl - msg) + 1;
            if (i >= hlen || (msg[i] != ' ' && msg[i] != '\t'))
                break;
        }
        if (i > start) {
            ent[n].off = start;
            ent[n].len = i - start;
            n++;
        }
    }
    return n;
}

/* ------------------------------------------------------------------ */
/* signing                                                             */
/* ------------------------------------------------------------------ */

static EVP_PKEY *load_key(const char *path)
{
    BIO *b = BIO_new_file(path, "r");
    if (!b)
        return NULL;
    EVP_PKEY *k = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    BIO_free(b);
    return k;
}

int dkim_sign(const Config *cfg, const char *msg, size_t len, Buf *out)
{
    EVP_PKEY *pkey = load_key(cfg->dkim_key);
    if (!pkey)
        return 1;                        /* no key configured: send unsigned */
    int rc = -1;
    Buf tosign = {0}, body = {0}, draft = {0};
    char bh[128], b64sig[600], hval[256] = "";
    /* one timestamp for both draft and final header — two time(NULL) calls
     * straddling a second boundary would invalidate the signature */
    long long now = (long long)time(NULL);

    static const char *const hlist[] = { "from", "to", "subject", "date",
                                         "message-id", "mime-version" };

    size_t hstart = 0;
    if (!find_blank_line(msg, len, &hstart))
        hstart = len;

    HdrEnt ent[64];
    int nh = split_headers(msg, hstart, ent, 64);

    /* select the last instance of each h= name, in h= order */
    for (size_t hi = 0; hi < sizeof hlist / sizeof hlist[0]; hi++) {
        int found = -1;
        for (int i = nh - 1; i >= 0; i--) {
            const char *hp = msg + ent[i].off;
            size_t nl = 0;
            while (nl < ent[i].len && hp[nl] != ':')
                nl++;
            if (nl == 0 || nl >= ent[i].len)
                continue;
            char tmp[64];
            snprintf(tmp, sizeof tmp, "%.*s", (int)nl, hp);
            for (char *q = tmp; *q; q++)
                *q = (char)tolower((unsigned char)*q);
            if (!strcmp(tmp, hlist[hi])) {
                found = i;
                break;
            }
        }
        if (found < 0)
            continue;
        canon_header(msg + ent[found].off, ent[found].len, &tosign);
        buf_append(&tosign, "\r\n", 2);
    }
    /* h= list built in a second pass to keep snprintf bounds simple */
    hval[0] = 0;
    for (size_t hi = 0; hi < sizeof hlist / sizeof hlist[0]; hi++) {
        for (int i = nh - 1; i >= 0; i--) {
            const char *hp = msg + ent[i].off;
            size_t nl = 0;
            while (nl < ent[i].len && hp[nl] != ':')
                nl++;
            if (nl == 0 || nl >= ent[i].len)
                continue;
            char tmp[64];
            snprintf(tmp, sizeof tmp, "%.*s", (int)nl, hp);
            for (char *q = tmp; *q; q++)
                *q = (char)tolower((unsigned char)*q);
            if (strcmp(tmp, hlist[hi]))
                continue;
            if (hval[0])
                snprintf(hval + strlen(hval),
                         sizeof hval - strlen(hval), ":");
            snprintf(hval + strlen(hval),
                     sizeof hval - strlen(hval), "%s", hlist[hi]);
            break;
        }
    }
    if (!strstr(hval, "from")) {
        /* RFC 6376: From: must be signed; without it skip DKIM entirely */
        rc = 1;
        goto done;
    }

    canon_body(msg + hstart, len - hstart, &body);
    {
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int dl = 0;
        EVP_MD_CTX *m = EVP_MD_CTX_new();
        EVP_DigestInit_ex(m, EVP_sha256(), NULL);
        EVP_DigestUpdate(m, body.d ? body.d : "", body.len);
        EVP_DigestFinal_ex(m, digest, &dl);
        EVP_MD_CTX_free(m);
        b64_of(digest, dl, bh, sizeof bh);
    }

    /* draft DKIM-Signature with an empty b= tag */
    buf_appendf(&draft,
                "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;\r\n"
                "\td=%s; s=%s; t=%lld;\r\n"
                "\th=%s;\r\n"
                "\tbh=%s;\r\n"
                "\tb=",
                cfg->domain, cfg->dkim_selector, now,
                hval, bh);
    canon_header(draft.d, draft.len, &tosign);   /* no trailing CRLF */
    {
        EVP_MD_CTX *m = EVP_MD_CTX_new();
        if (!m || EVP_DigestSignInit(m, NULL, EVP_sha256(), NULL, pkey) <= 0) {
            EVP_MD_CTX_free(m);
            goto done;
        }
        EVP_DigestUpdate(m, tosign.d ? tosign.d : "", tosign.len);
        size_t siglen = (size_t)EVP_PKEY_size(pkey);
        unsigned char *sig = malloc(siglen);
        if (!sig || EVP_DigestSignFinal(m, sig, &siglen) != 1) {
            free(sig);
            EVP_MD_CTX_free(m);
            goto done;
        }
        EVP_MD_CTX_free(m);
        b64_of(sig, siglen, b64sig, sizeof b64sig);
        free(sig);
    }

    /* prepend the final header (b= folded every 60 chars) to the message */
    buf_appendf(out,
                "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;\r\n"
                "\td=%s; s=%s; t=%lld;\r\n"
                "\th=%s;\r\n"
                "\tbh=%s;\r\n"
                "\tb=",
                cfg->domain, cfg->dkim_selector, now,
                hval, bh);
    for (const char *q = b64sig; *q; q++) {
        buf_append(out, q, 1);
        if ((q - b64sig) % 60 == 59 && q[1])
            buf_append(out, "\r\n\t", 3);
    }
    buf_append(out, "\r\n", 2);
    buf_append(out, msg, len);
    rc = 0;
done:
    buf_free(&tosign);
    buf_free(&body);
    buf_free(&draft);
    EVP_PKEY_free(pkey);
    return rc;
}

/* ------------------------------------------------------------------ */
/* key generation (cmailctl)                                           */
/* ------------------------------------------------------------------ */

int dkim_keygen(const char *keypath, const char *domain, const char *selector,
                char *txt, size_t txtcap)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *pkey = NULL;
    int rc = -1;
    unsigned char *der = NULL;

    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0 ||
        EVP_PKEY_keygen(ctx, &pkey) <= 0)
        goto done;

    {
        BIO *b = BIO_new_file(keypath, "w");
        if (!b)
            goto done;
        int ok = PEM_write_bio_PrivateKey(b, pkey, NULL, NULL, 0, NULL, NULL);
        BIO_free(b);
        if (!ok)
            goto done;
        chmod(keypath, 0600);
    }

    {
        int dl = i2d_PublicKey(pkey, &der);
        if (dl <= 0)
            goto done;
        char pub[600];
        b64_of(der, (size_t)dl, pub, sizeof pub);
        snprintf(txt, txtcap,
                 "%s._domainkey.%s  TXT  \"v=DKIM1; k=rsa; p=%s\"",
                 selector, domain, pub);
        rc = 0;
    }
done:
    OPENSSL_free(der);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return rc;
}
