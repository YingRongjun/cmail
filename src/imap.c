/* imap.c - IMAP4rev1 (RFC 3501 subset) server over the Maildir store.
 *
 * Implemented: CAPABILITY NOOP LOGOUT LOGIN AUTHENTICATE PLAIN ID NAMESPACE
 *   SELECT EXAMINE CLOSE UNSELECT EXPUNGE FETCH UID FETCH/STORE/SEARCH
 *   STORE COPY MOVE LIST LSUB STATUS CREATE DELETE RENAME SUBSCRIBE
 *   UNSUBSCRIBE APPEND (UIDPLUS APPENDUID/COPYUID).
 *
 * Known limits: no STARTTLS, no concurrent-session mailbox resync (new mail
 * becomes visible on re-SELECT), no server-side threading.
 */
#include "common.h"

#define IMAP_CAPS_BASE "IMAP4rev1 AUTH=PLAIN LITERAL+ UIDPLUS UNSELECT MOVE CHILDREN ID NAMESPACE"

/* current capability list; STARTTLS is advertised only while TLS is
 * available and not yet active on this connection */
static void build_caps(char *buf, size_t cap)
{
    snprintf(buf, cap, "%s%s", IMAP_CAPS_BASE,
             (tls_ready() && !tls_conn_active()) ? " STARTTLS" : "");
}

/* ------------------------------------------------------------------ */
/* session                                                             */
/* ------------------------------------------------------------------ */
typedef struct {
    int fd;
    RBuf rb;
    const Config *cfg;
    char peer[64];
    char user[128];
    int state;        /* 0 = not auth, 1 = auth, 2 = selected */
    int readonly;
    char maildir[1100];
    char folder[256];
    MailMsg *msgs;
    int nmsgs;
    int authfails;    /* failed logins on this connection (C-7) */
    int close_now;    /* a handler asks the main loop to hang up */
} Sess;

/* ------------------------------------------------------------------ */
/* command reader with literal support                                 */
/* ------------------------------------------------------------------ */
/* Assembles one command (possibly spanning literals) into out.
 * The raw protocol text is preserved: "{n}\r\n" is followed by n bytes,
 * so the parser can find literal payloads inline.
 * returns 0 ok, -1 io error, -2 literal too large. */
static int read_command(Sess *s, Buf *out)
{
    buf_free(out);
    out->d = NULL;
    out->len = out->cap = 0;
    /* C-2: one command may carry many literals; cap the assembled total so
     * consecutive literals cannot grow the buffer without bound */
    size_t cap_total = (size_t)s->cfg->max_mail_size;
    for (;;) {
        char line[16384];
        int n = rbuf_readline(&s->rb, line, sizeof line);
        if (n < 0)
            return -1;
        long lit = -1;
        int litplus = 0;
        size_t l = strlen(line);
        if (l > 2 && line[l - 1] == '}') {
            char *br = strrchr(line, '{');
            if (br && isdigit((unsigned char)br[1])) {
                char *e = NULL;
                long v = strtol(br + 1, &e, 10);
                if (e && e > br + 1) {
                    if (*e == '}' && e[1] == '\0')
                        lit = v;
                    else if (*e == '+' && e[1] == '}' && e[2] == '\0') {
                        lit = v;
                        litplus = 1;
                    }
                }
            }
        }
        if (out->len + l + 2 > cap_total)
            return -2;
        buf_append(out, line, l);
        buf_append(out, "\r\n", 2);
        if (lit < 0)
            break;
        if (lit > s->cfg->max_mail_size)
            return -2;
        if ((size_t)lit > cap_total - out->len)
            return -2;
        if (!litplus && write_str(s->fd, "+ OK\r\n") < 0)
            return -1;
        char *tmp = malloc((size_t)lit + 1);
        if (!tmp)
            return -1;
        if (lit > 0 && rbuf_readbytes(&s->rb, tmp, (size_t)lit) < 0) {
            free(tmp);
            return -1;
        }
        buf_append(out, tmp, (size_t)lit);
        free(tmp);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* parse cursor                                                        */
/* ------------------------------------------------------------------ */
typedef struct { char *s; size_t len, pos; } PC;

static void pc_skipsp(PC *p)
{
    while (p->pos < p->len && p->s[p->pos] == ' ')
        p->pos++;
}

static int pc_end(PC *p)
{
    pc_skipsp(p);
    return p->pos >= p->len || p->s[p->pos] == '\r' || p->s[p->pos] == '\n';
}

/* atom: up to SP ( ) or CRLF */
static int pc_word(PC *p, char *out, size_t cap)
{
    pc_skipsp(p);
    size_t st = p->pos;
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c == ' ' || c == '(' || c == ')' || c == '\r' || c == '\n')
            break;
        p->pos++;
    }
    size_t n = p->pos - st;
    if (n == 0 || n >= cap)
        return 0;
    memcpy(out, p->s + st, n);
    out[n] = 0;
    return 1;
}

/* astring: atom | quoted | literal. Returns malloc'd NUL-terminated buffer
 * (length via *outlen). NULL on parse error. */
static char *pc_astring(PC *p, size_t *outlen)
{
    pc_skipsp(p);
    if (p->pos >= p->len)
        return NULL;
    char c = p->s[p->pos];
    if (outlen)
        *outlen = 0;
    if (c == '"') {
        p->pos++;
        Buf b = {0};
        while (p->pos < p->len && p->s[p->pos] != '"') {
            if (p->s[p->pos] == '\\' && p->pos + 1 < p->len)
                p->pos++;
            buf_append(&b, p->s + p->pos, 1);
            p->pos++;
        }
        if (p->pos >= p->len) {
            buf_free(&b);
            return NULL;
        }
        p->pos++;
        if (!b.d) {
            b.d = malloc(1);
            if (!b.d)
                return NULL;
            b.d[0] = 0;
        }
        if (outlen)
            *outlen = b.len;
        return b.d;
    }
    if (c == '{') {
        char *e = NULL;
        long v = strtol(p->s + p->pos + 1, &e, 10);
        /* "{n+}" is the non-synchronising literal (LITERAL+, RFC 7888),
         * which the CAPABILITY list advertises: read_command already frames
         * it, so it must be accepted here as well */
        if (e && *e == '+' && e[1] == '}')
            e++;
        if (e && *e == '}' && e + 2 < p->s + p->len &&
            e[1] == '\r' && e[2] == '\n') {
            p->pos = (size_t)(e + 3 - p->s);
            if (v < 0)
                return NULL;
            char *d = malloc((size_t)v + 1);
            if (!d)
                return NULL;
            if (v > 0 && p->pos + (size_t)v > p->len) {
                free(d);
                return NULL;
            }
            memcpy(d, p->s + p->pos, (size_t)v);
            d[v] = 0;
            p->pos += (size_t)v;
            if (outlen)
                *outlen = (size_t)v;
            return d;
        }
        return NULL;
    }
    /* atom */
    size_t st = p->pos;
    while (p->pos < p->len) {
        char ch = p->s[p->pos];
        if (ch == ' ' || ch == '(' || ch == ')' || ch == '\r' || ch == '\n')
            break;
        p->pos++;
    }
    size_t n = p->pos - st;
    if (n == 0)
        return NULL;
    char *d = malloc(n + 1);
    if (!d)
        return NULL;
    memcpy(d, p->s + st, n);
    d[n] = 0;
    if (outlen)
        *outlen = n;
    return d;
}

static void pc_free(char *p)
{
    free(p);
}

/* ------------------------------------------------------------------ */
/* quoting helpers                                                     */
/* ------------------------------------------------------------------ */
static void buf_qstr(Buf *b, const char *s)
{
    if (!s || !*s) {
        buf_append(b, "NIL", 3);
        return;
    }
    buf_append(b, "\"", 1);
    for (; *s; s++) {
        if (*s == '"' || *s == '\\')
            buf_append(b, "\\", 1);
        buf_append(b, s, 1);
    }
    buf_append(b, "\"", 1);
}

/* ------------------------------------------------------------------ */
/* IMAP modified UTF-7 (RFC 3501 §5.1.3) for non-ASCII mailbox names   */
/* ------------------------------------------------------------------ */

/* modified base64 alphabet ('/' replaced by ',') */
static int mb64_val(char c)
{
    const char *ab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";
    const char *q = strchr(ab, c);
    return (c && q) ? (int)(q - ab) : -1;
}

/* UTF-16 code unit -> append UTF-8; returns bytes appended (0 on bad surrogate pair) */
static size_t utf16_append_utf8(unsigned int u, Buf *b)
{
    if (u >= 0xD800 && u < 0xDC00)
        return 0;                        /* high surrogate handled by caller */
    if (u >= 0xDC00 && u < 0xE000)
        return 0;
    char s[4];
    int n;
    if (u < 0x80) {
        s[0] = (char)u; n = 1;
    } else if (u < 0x800) {
        s[0] = (char)(0xC0 | (u >> 6));
        s[1] = (char)(0x80 | (u & 0x3F)); n = 2;
    } else {
        s[0] = (char)(0xE0 | (u >> 12));
        s[1] = (char)(0x80 | ((u >> 6) & 0x3F));
        s[2] = (char)(0x80 | (u & 0x3F)); n = 3;
    }
    buf_append(b, s, (size_t)n);
    return (size_t)n;
}

/* decode modified UTF-7 (protocol name -> UTF-8 directory name), in-place
 * with a bound; decoded output may be longer than the encoded form */
static void folder_decode(char *s, size_t cap)
{
    if (!strchr(s, '&'))
        return;                          /* pure ASCII: identical */
    Buf b = {0};
    for (const char *p = s; *p;) {
        if (*p != '&') {
            buf_append(&b, p, 1);
            p++;
            continue;
        }
        p++;                             /* skip '&' */
        if (*p == '-') {                 /* "&-" encodes a literal '&' */
            buf_append(&b, "&", 1);
            p++;
            continue;
        }
        /* base64 run until '-' or end */
        unsigned acc = 0;
        int bits = 0;
        unsigned int hi = 0;
        int have_hi = 0;
        int bad = 0;
        for (; *p && *p != '-'; p++) {
            int v = mb64_val(*p);
            if (v < 0) { bad = 1; break; }
            acc = (acc << 6) | (unsigned)v;
            bits += 6;
            if (bits >= 16) {
                unsigned int u = (acc >> (bits - 16)) & 0xFFFF;
                bits -= 16;
                if (u >= 0xD800 && u < 0xDC00) {
                    hi = u;              /* high surrogate: pair with next */
                    have_hi = 1;
                } else if (u >= 0xDC00 && u < 0xE000 && have_hi) {
                    utf16_append_utf8(0x10000 + ((hi - 0xD800) << 10) +
                                      (u - 0xDC00), &b);
                    have_hi = 0;
                } else {
                    utf16_append_utf8(u, &b);
                }
            }
        }
        if (*p == '-')
            p++;
        if (bad) {
            buf_free(&b);
            return;                      /* invalid encoding: keep original */
        }
    }
    if (b.d)
        snprintf(s, cap, "%s", b.d);
    buf_free(&b);
}

/* UTF-8 -> UTF-16 code unit (BMP only + surrogate pair for astral); returns
 * units appended to u16, or -1 on invalid sequence */
static int utf8_next_utf16(const unsigned char *p, size_t left,
                           unsigned int *out)
{
    if (left == 0)
        return 0;
    unsigned char c = p[0];
    if (c < 0x80) {
        *out = c;
        return 1;
    }
    if ((c & 0xE0) == 0xC0 && left >= 2 && (p[1] & 0xC0) == 0x80) {
        *out = ((c & 0x1F) << 6) | (p[1] & 0x3F);
        return 2;
    }
    if ((c & 0xF0) == 0xE0 && left >= 3 && (p[1] & 0xC0) == 0x80 &&
        (p[2] & 0xC0) == 0x80) {
        *out = ((c & 0x0F) << 12) | ((p[1] & 0x3F) << 6) | (p[2] & 0x3F);
        return 3;
    }
    if ((c & 0xF8) == 0xF0 && left >= 4 && (p[1] & 0xC0) == 0x80 &&
        (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80) {
        unsigned int cp = ((c & 0x07) << 18) | ((p[1] & 0x3F) << 12) |
                          ((p[2] & 0x3F) << 6) | (p[3] & 0x3F);
        if (cp >= 0x10000 && cp <= 0x10FFFF) {
            *out = 0xD800 + ((cp - 0x10000) >> 10);
            return 4;                    /* caller must pair with low half */
        }
        return -1;
    }
    return -1;
}

/* encode a UTF-8 directory name into modified UTF-7 appended to out */
static void folder_encode(const char *s, Buf *out)
{
    for (const unsigned char *p = (const unsigned char *)s; *p;) {
        unsigned char c = *p;
        /* direct: printable ASCII except '&' (special) and specials */
        if (c >= 0x20 && c <= 0x7E && c != '&' &&
            c != '(' && c != ')' && c != '%' && c != '*' && c != '\\' &&
            c != '"') {
            buf_append(out, (const char *)p, 1);
            p++;
            continue;
        }
        if (c == '&') {
            buf_append(out, "&-", 2);
            p++;
            continue;
        }
        /* non-ASCII run -> one base64 section */
        buf_append(out, "&", 1);
        unsigned acc = 0;
        int bits = 0;
        const unsigned char *run = p;
        size_t rleft = strlen(s) - (size_t)((const char *)p - s);
        /* build UTF-16 sequence for this maximal non-direct run */
        unsigned int units[512];
        int nu = 0;
        while (run && rleft) {
            unsigned int u = 0;
            int n = utf8_next_utf16(run, rleft, &u);
            if (n <= 0)
                break;
            /* stop the run when a direct-encodable ASCII char follows */
            if (n == 1 && u >= 0x20 && u <= 0x7E && u != '&' &&
                u != '(' && u != ')' && u != '%' && u != '*' &&
                u != '\\' && u != '"')
                break;
            if (nu + 2 > 512)
                break;
            units[nu++] = u;
            if (u >= 0xD800 && u < 0xDC00) {
                /* need the low surrogate too: peek 4 bytes ahead */
                unsigned int lo = 0;
                int m = utf8_next_utf16(run + n, rleft - (size_t)n, &lo);
                if (m == 4 && lo >= 0xDC00 && lo < 0xE000) {
                    units[nu++] = lo;
                    n += m;
                } else {
                    u = 0xFFFD;          /* unpaired: replacement char */
                }
            }
            run += n;
            rleft -= (size_t)n;
        }
        for (int k = 0; k < nu; k++) {
            acc = (acc << 16) | units[k];
            bits += 16;
            while (bits >= 6) {
                static const char *ab =
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    "abcdefghijklmnopqrstuvwxyz0123456789+,";
                bits -= 6;
                char ch = ab[(acc >> bits) & 0x3F];
                buf_append(out, &ch, 1);
            }
        }
        if (bits > 0) {                  /* flush partial group */
            static const char *ab =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "abcdefghijklmnopqrstuvwxyz0123456789+,";
            char ch = ab[(acc << (6 - bits)) & 0x3F];
            buf_append(out, &ch, 1);
        }
        buf_append(out, "-", 1);
        p = (const unsigned char *)run;
    }
}

/* normalize a mailbox argument received from the client: modified UTF-7
 * (e.g. "&XvYT1w-" for CJK names) -> UTF-8 used for the Maildir path */
static void folder_norm(char **s)
{
    char tmp[600];
    snprintf(tmp, sizeof tmp, "%.599s", *s);
    folder_decode(tmp, sizeof tmp);
    char *n = strdup(tmp);
    if (!n)
        return;
    free(*s);
    *s = n;
}

/* ------------------------------------------------------------------ */
/* flags <-> response string                                           */
/* ------------------------------------------------------------------ */
/* N-1: append s at out[o..cap) with a NUL terminator. snprintf's return
 * value is the length it WANTED to write, so accumulating it into an
 * offset let `o` run past `cap` (stack overflow at `out[o] = 0`). This
 * helper never writes past the buffer and never lets the offset exceed
 * cap - 1. */
static size_t app_tok(char *out, size_t cap, size_t o, const char *s)
{
    size_t n = strlen(s);
    if (o >= cap)
        return o;                        /* full: nothing fits any more */
    if (o + n + 1 > cap)
        n = cap - o - 1;                 /* truncate to the remaining space */
    memcpy(out + o, s, n);
    out[o + n] = 0;
    return o + n;
}

static void msg_flags_str(MailMsg *m, Keyword *kw, int nkw, char *out, size_t cap)
{
    size_t o = 0;
    const char *sys[] = { NULL, "\\Seen", "\\Answered", "\\Flagged",
                          "\\Deleted", "\\Draft" };
    static const unsigned bits[] = { 0, MF_SEEN, MF_ANSWERED, MF_FLAGGED,
                                     MF_DELETED, MF_DRAFT };
    for (int i = 1; i <= 5; i++) {
        if (m->flags & bits[i]) {
            o = app_tok(out, cap, o, sys[i]);
            o = app_tok(out, cap, o, " ");
        }
    }
    for (int i = 0; i < nkw; i++) {
        if (m->flags & kwbit(i)) {
            o = app_tok(out, cap, o, kw[i].name);
            o = app_tok(out, cap, o, " ");
        }
    }
    if (m->recent) {
        o = app_tok(out, cap, o, "\\Recent");
        o = app_tok(out, cap, o, " ");
    }
    while (o > 0 && out[o - 1] == ' ')
        o--;
    out[o] = 0;
}

/* ------------------------------------------------------------------ */
/* address parsing for ENVELOPE                                        */
/* ------------------------------------------------------------------ */
static void unescape_name(char *s)
{
    char *w = s;
    for (char *r = s; *r; r++) {
        if (*r == '\\' && r[1])
            r++;
        *w++ = *r;
    }
    *w = 0;
}

static void addr_parse_item(const char *item, char *name, size_t ncap,
                            char *mb, size_t mcap, char *host, size_t hcap)
{
    name[0] = mb[0] = host[0] = 0;
    const char *lt = strchr(item, '<');
    const char *gt = lt ? strchr(lt, '>') : NULL;
    const char *addr = item;
    size_t alen = strlen(item);
    if (lt && gt && gt > lt) {
        addr = lt + 1;
        alen = (size_t)(gt - addr);
        size_t nn = (size_t)(lt - item);
        if (nn >= ncap)
            nn = ncap - 1;
        memcpy(name, item, nn);
        name[nn] = 0;
        str_trim(name);
        if (name[0] == '"') {
            size_t nl = strlen(name);
            if (nl >= 2 && name[nl - 1] == '"') {
                name[nl - 1] = 0;
                memmove(name, name + 1, nl - 1);
            }
            unescape_name(name);
        }
    }
    char abuf[512];
    if (alen >= sizeof abuf)
        alen = sizeof abuf - 1;
    memcpy(abuf, addr, alen);
    abuf[alen] = 0;
    str_trim(abuf);
    char *at = strrchr(abuf, '@');
    if (at) {
        *at = 0;
        snprintf(mb, mcap, "%s", abuf);
        snprintf(host, hcap, "%s", at + 1);
    } else {
        snprintf(mb, mcap, "%s", abuf);
        host[0] = 0;
    }
}

static int split_addr_list(const char *v, char items[][512], int max)
{
    int n = 0;
    int inq = 0, inangle = 0;
    const char *st = v;
    for (const char *p = v; ; p++) {
        if (*p == '"' && (p == v || p[-1] != '\\'))
            inq = !inq;
        else if (*p == '<' && !inq)
            inangle++;
        else if (*p == '>' && !inq && inangle)
            inangle--;
        if ((*p == ',' && !inq && !inangle) || !*p) {
            size_t len = (size_t)(p - st);
            if (len >= 512)
                len = 511;
            char tmp[512];
            memcpy(tmp, st, len);
            tmp[len] = 0;
            str_trim(tmp);
            if (*tmp && n < max)
                snprintf(items[n++], 512, "%s", tmp);
            if (!*p)
                break;
            st = p + 1;
        }
    }
    return n;
}

static void env_addrlist(Buf *b, const char *val)
{
    char items[32][512];
    int n = val ? split_addr_list(val, items, 32) : 0;
    if (n == 0) {
        buf_append(b, "NIL", 3);
        return;
    }
    buf_append(b, "(", 1);
    for (int i = 0; i < n; i++) {
        char name[512], mb[512], host[512];
        addr_parse_item(items[i], name, sizeof name, mb, sizeof mb,
                        host, sizeof host);
        buf_append(b, "(", 1);
        buf_qstr(b, name);
        buf_append(b, " NIL ", 5);
        buf_qstr(b, mb);
        buf_append(b, " ", 1);
        buf_qstr(b, host);
        buf_append(b, ")", 1);
    }
    buf_append(b, ")", 1);
}

static void build_envelope(const char *base, MimeNode *root, Buf *out)
{
    char v[2048];
    buf_append(out, "(", 1);
    mime_header_get(base, root->hdr_off, root->hdr_len, "Date", v, sizeof v);
    buf_qstr(out, v);
    /* RFC 3501: envelope = "(" env-date SP env-subject SP ... ")" — every
     * field after the first needs a leading SP. Adjacent quoted strings or
     * NILs ("" "x" → """x", NIL NIL → NILNIL) made strict parsers such as
     * Outlook-Android discard the whole envelope, leaving subjects blank */
    mime_header_get(base, root->hdr_off, root->hdr_len, "Subject", v, sizeof v);
    buf_append(out, " ", 1);
    buf_qstr(out, v);

    char from[2048];
    mime_header_get(base, root->hdr_off, root->hdr_len, "From", from, sizeof from);
    buf_append(out, " ", 1);
    env_addrlist(out, from);
    mime_header_get(base, root->hdr_off, root->hdr_len, "Sender", v, sizeof v);
    buf_append(out, " ", 1);
    env_addrlist(out, *v ? v : from);
    mime_header_get(base, root->hdr_off, root->hdr_len, "Reply-To", v, sizeof v);
    buf_append(out, " ", 1);
    env_addrlist(out, *v ? v : from);
    mime_header_get(base, root->hdr_off, root->hdr_len, "To", v, sizeof v);
    buf_append(out, " ", 1);
    env_addrlist(out, v);
    mime_header_get(base, root->hdr_off, root->hdr_len, "Cc", v, sizeof v);
    buf_append(out, " ", 1);
    env_addrlist(out, v);
    mime_header_get(base, root->hdr_off, root->hdr_len, "Bcc", v, sizeof v);
    buf_append(out, " ", 1);
    env_addrlist(out, v);
    mime_header_get(base, root->hdr_off, root->hdr_len, "In-Reply-To", v, sizeof v);
    buf_append(out, " ", 1);
    buf_qstr(out, v);
    mime_header_get(base, root->hdr_off, root->hdr_len, "Message-ID", v, sizeof v);
    buf_append(out, " ", 1);
    buf_qstr(out, v);
    buf_append(out, ")", 1);
}

/* ------------------------------------------------------------------ */
/* BODYSTRUCTURE                                                       */
/* ------------------------------------------------------------------ */
static void bs_leaf_params(const char *base, MimeNode *n, Buf *out)
{
    char ct[512], params[512] = "";
    mime_header_get(base, n->hdr_off, n->hdr_len, "Content-Type", ct, sizeof ct);
    /* find charset=... (case-insensitive) */
    char *p = ct;
    while (p && *p) {
        char *semi = strchr(p, ';');
        char chunk[256];
        size_t cl = semi ? (size_t)(semi - p) : strlen(p);
        if (cl >= sizeof chunk)
            cl = sizeof chunk - 1;
        memcpy(chunk, p, cl);
        chunk[cl] = 0;
        str_trim(chunk);
        char *eq = strchr(chunk, '=');
        if (eq) {
            *eq = 0;
            char *k = chunk;
            str_trim(k);
            if (strcasecmp(k, "charset") == 0) {
                char *val = eq + 1;
                str_trim(val);
                if (val[0] == '"') {
                    size_t vl = strlen(val);
                    if (vl >= 2 && val[vl - 1] == '"') {
                        val[vl - 1] = 0;
                        val++;
                    }
                }
                snprintf(params, sizeof params, "%s", val);
            }
        }
        p = semi ? semi + 1 : NULL;
    }
    if (*params) {
        buf_append(out, "(\"CHARSET\" ", 11);
        buf_qstr(out, params);
        buf_append(out, ")", 1);
    } else {
        buf_append(out, "NIL", 3);
    }
}

static void build_bodystructure(const char *base, MimeNode *n, int ext, Buf *out);

static void bs_node(const char *base, MimeNode *n, int ext, Buf *out)
{
    char typeup[64], subup[64];
    snprintf(typeup, sizeof typeup, "%.63s", n->type[0] ? n->type : "TEXT");
    snprintf(subup, sizeof subup, "%.63s", n->subtype[0] ? n->subtype : "PLAIN");
    str_upper(typeup);
    str_upper(subup);

    if (n->is_multipart) {
        buf_append(out, "(", 1);
        for (int i = 0; i < n->nchildren; i++)
            build_bodystructure(base, n->children[i], ext, out);
        if (n->nchildren == 0) {
            /* degenerate multipart without parseable parts */
            buf_append(out, "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"us-ascii\") "
                            "NIL NIL \"7BIT\" 0 0 NIL NIL NIL NIL)", 74);
        }
        buf_appendf(out, " \"%s\"", subup[0] ? subup : "MIXED");
        if (n->boundary[0]) {
            buf_append(out, " (\"BOUNDARY\" ", 13);
            buf_qstr(out, n->boundary);
            buf_append(out, ")", 1);
        } else {
            buf_append(out, " NIL", 4);
        }
        if (ext)
            /* body-ext-mpart (RFC 3501): params md5 dsp lang loc — id/desc/
             * enc belong to single-part bodies only; seven NILs here made
             * the structure nonconformant for strict parsers (T-3) */
            buf_append(out, " NIL NIL NIL NIL", 16);
        /* close the multipart list paren opened above — the missing close
         * left the whole FETCH response unbalanced and Outlook-Android
         * retried the same FETCH forever ("downloading your mail") */
        buf_append(out, ")", 1);
        return;
    }
    if (strcasecmp(n->type, "message") == 0 &&
        strcasecmp(n->subtype, "rfc822") == 0 && n->child) {
        buf_appendf(out, "(\"MESSAGE\" \"RFC822\" NIL NIL NIL \"%s\" %ld ",
                    n->encoding[0] ? n->encoding : "7BIT", (long)n->body_len);
        build_envelope(base, n->child, out);
        buf_append(out, " ", 1);
        build_bodystructure(base, n->child, 0, out);
        buf_appendf(out, " %ld)", n->lines);
        if (ext)
            buf_append(out, " NIL NIL NIL NIL", 16);
        return;
    }
    /* ordinary leaf */
    buf_appendf(out, "(\"%s\" \"%s\" ", typeup, subup);
    bs_leaf_params(base, n, out);
    buf_appendf(out, " NIL NIL \"%s\" %ld",
                n->encoding[0] ? n->encoding : "7BIT", (long)n->body_len);
    if (strcasecmp(n->type, "text") == 0 || !strcasecmp(n->type, "message"))
        buf_appendf(out, " %ld", n->lines);
    if (ext)
        buf_append(out, " NIL NIL NIL NIL", 16);
    buf_append(out, ")", 1);
}

static void build_bodystructure(const char *base, MimeNode *n, int ext, Buf *out)
{
    bs_node(base, n, ext, out);
}

/* ------------------------------------------------------------------ */
/* section extraction for BODY[...]                                    */
/* ------------------------------------------------------------------ */
static int fetch_section(const char *data, size_t len, const char *spec,
                         char **out, size_t *outlen)
{
    *out = NULL;
    *outlen = 0;
    Buf b = {0};
    int rc = 0;
    if (!*spec) {
        buf_append(&b, data, len);
        goto done;
    }
    /* numeric part path */
    int path[16], depth = 0;
    const char *p = spec;
    if (isdigit((unsigned char)*p)) {
        for (;;) {
            char *end;
            long v = strtol(p, &end, 10);
            if (end == p || v < 1) {
                rc = -1;
                goto done;
            }
            /* N-4: more part levels than the path table holds is a malformed
             * request — depth is used to READ path[] further down, so
             * counting past the table would read stack garbage */
            if (depth >= (int)(sizeof path / sizeof path[0])) {
                rc = -1;
                goto done;
            }
            path[depth++] = (int)v;
            p = end;
            if (*p == '.') {
                p++;
                if (!isdigit((unsigned char)*p)) {
                    rc = -1;
                    goto done;
                }
                continue;
            }
            break;
        }
        if (*p == '.') {
            rc = -1;
            goto done;
        }
    }
    /* suffix */
    const char *fstart = NULL;
    int invert = 0, kind = 0; /* 0=none,1=HEADER,2=TEXT,3=MIME,4=HEADER.FIELDS */
    if (!*p) {
        kind = 0;
    } else if (!strncasecmp(p, "HEADER.FIELDS.NOT", 17)) {
        kind = 4;
        invert = 1;
        fstart = p + 17;
    } else if (!strncasecmp(p, "HEADER.FIELDS", 13)) {
        kind = 4;
        fstart = p + 13;
    } else if (!strncasecmp(p, "HEADER", 6)) {
        kind = 1;
        p += 6;
        if (*p) {
            rc = -1;
            goto done;
        }
    } else if (!strncasecmp(p, "TEXT", 4)) {
        kind = 2;
        p += 4;
        if (*p) {
            rc = -1;
            goto done;
        }
    } else if (!strncasecmp(p, "MIME", 4)) {
        kind = 3;
        p += 4;
        if (*p) {
            rc = -1;
            goto done;
        }
    } else {
        rc = -1;
        goto done;
    }
    if (depth == 0 && (kind == 3 || kind == 0) && kind == 3) {
        /* MIME without a part number is invalid */
        rc = -1;
        goto done;
    }

    MimeNode *root = mime_parse(data, len, 0, len);
    if (!root) {
        rc = -1;
        goto done;
    }
    MimeNode *node = root;
    if (depth > 0) {
        node = mime_find_part(root, path, depth);
        if (!node) {
            mime_free(root);
            goto done; /* empty */
        }
    }
    if (kind == 0) {
        if (depth == 0)
            buf_append(&b, data, len);
        else
            buf_append(&b, data + node->body_off, node->body_len);
    } else if (kind == 1) {
        buf_append(&b, data + node->hdr_off, node->hdr_len);
    } else if (kind == 2) {
        buf_append(&b, data + node->body_off, node->body_len);
    } else if (kind == 3) {
        buf_append(&b, data + node->hdr_off, node->hdr_len);
    } else {
        /* HEADER.FIELDS: parse field names from "(A B C)" */
        const char *q = fstart;
        while (*q == ' ')
            q++;
        const char *fields[64];
        char names[64][128];
        int nf = 0;
        if (*q == '(') {
            q++;
            const char *st = q;
            while (*q && *q != ')') {
                /* C-18: field names may be separated by tabs too */
                if (*q == ' ' || *q == '\t') {
                    size_t wl = (size_t)(q - st);
                    if (wl > 0 && wl < sizeof names[0] && nf < 64) {
                        memcpy(names[nf], st, wl);
                        names[nf][wl] = 0;
                        str_trim(names[nf]);
                        if (*names[nf]) {
                            fields[nf] = names[nf];
                            nf++;
                        }
                    }
                    st = q + 1;
                }
                q++;
            }
            size_t wl = (size_t)(q - st);
            if (wl > 0 && wl < sizeof names[0] && nf < 64) {
                memcpy(names[nf], st, wl);
                names[nf][wl] = 0;
                str_trim(names[nf]);
                if (*names[nf]) {
                    fields[nf] = names[nf];
                    nf++;
                }
            }
        }
        if (nf == 0) {
            rc = -1;
        } else {
            mime_header_fields_filter(data, node->hdr_off, node->hdr_len,
                                      fields, nf, invert, &b);
        }
    }
    mime_free(root);
done:
    if (rc == 0) {
        if (b.d) {
            *out = b.d;
            *outlen = b.len;
        } else {
            *out = strdup("");
            *outlen = 0;
        }
    } else {
        buf_free(&b);
    }
    return rc;
}

/* ------------------------------------------------------------------ */
/* sequence sets                                                       */
/* ------------------------------------------------------------------ */
/* mask over 1..nmax; returns 0 ok, -1 bad syntax */
static int parse_seqset(const char *set, long nmax, char *mask)
{
    for (long i = 0; i <= nmax; i++)
        mask[i] = 0;
    const char *p = set;
    int any = 0;
    while (*p) {
        long a = -1, b = -1;
        int star = 0;
        if (*p == '*') {
            star = 1;
            a = nmax;
            p++;
        } else {
            char *end;
            a = strtol(p, &end, 10);
            if (end == p)
                return -1;
            p = end;
        }
        if (*p == ':') {
            p++;
            if (*p == '*') {
                star = 1;
                b = nmax;
                p++;
            } else {
                char *end;
                b = strtol(p, &end, 10);
                if (end == p)
                    return -1;
                p = end;
            }
        } else {
            b = a;
        }
        any = 1;
        if (star && a > b && nmax > 0) {
            /* RFC 3501: when one end is '*', the largest number in the
             * mailbox is used — so both "100:*" and "*:50" mean "from the
             * lower end to the end of the mailbox" */
            long lo = b < 1 ? 1 : b;
            for (long v = lo; v <= nmax; v++)
                mask[v] = 1;
        } else {
            if (a > b) {
                long t = a;
                a = b;
                b = t;
            }
            /* N-2: clamp BEFORE looping — b comes straight from strtol, and
             * "1:9223372036854775807" used to spin this loop ~9.2e18 times
             * with no socket I/O in between, so the connection timeouts
             * never fired and the child span forever */
            if (a < 1)
                a = 1;
            if (b > nmax)
                b = nmax;
            for (long v = a; v <= b; v++)
                mask[v] = 1;
        }
        if (*p == ',') {
            p++;
        } else if (*p) {
            return -1;
        }
    }
    (void)any;
    return 0;
}

static long uidmax_of(Sess *s)
{
    return s->nmsgs ? s->msgs[s->nmsgs - 1].uid : 0;
}

/* ------------------------------------------------------------------ */
/* socket timeout helper                                               */
/* ------------------------------------------------------------------ */
/* ------------------------------------------------------------------ */
/* system flags                                                        */
/* ------------------------------------------------------------------ */
static unsigned imap_sysflag(const char *name)
{
    static const struct { const char *n; unsigned b; } tbl[] = {
        { "SEEN",     MF_SEEN     },
        { "ANSWERED", MF_ANSWERED },
        { "FLAGGED",  MF_FLAGGED  },
        { "DELETED",  MF_DELETED  },
        { "DRAFT",    MF_DRAFT    },
    };
    for (size_t i = 0; i < sizeof tbl / sizeof tbl[0]; i++)
        if (strcasecmp(name, tbl[i].n) == 0)
            return tbl[i].b;
    return 0;
}

/* parse a flag list "(\\Seen kw1 ...)"; updates (and saves) the keyword table.
 * returns 0 ok, -1 parse error. */
static int parse_flags_list(PC *pc, Keyword **kw, int *nkw, unsigned *flags_out,
                            const char *md)
{
    pc_skipsp(pc);
    if (pc->pos >= pc->len)
        return -1;
    if (pc->s[pc->pos] == '(')
        pc->pos++;
    unsigned bits = 0;
    char kwnames[24][64];
    int nk = 0;
    for (;;) {
        pc_skipsp(pc);
        if (pc->pos >= pc->len)
            break;
        char c = pc->s[pc->pos];
        if (c == '\r' || c == '\n')
            break;
        if (c == ')') {
            pc->pos++;
            break;
        }
        size_t st = pc->pos;
        while (pc->pos < pc->len) {
            char ch = pc->s[pc->pos];
            if (ch == ' ' || ch == ')' || ch == '\r' || ch == '\n')
                break;
            pc->pos++;
        }
        size_t wl = pc->pos - st;
        if (wl == 0 || wl >= 64)
            return -1;
        char tok[64];
        memcpy(tok, pc->s + st, wl);
        tok[wl] = 0;
        if (tok[0] == '\\') {
            bits |= imap_sysflag(tok + 1);
        } else if (nk < 24) {
            snprintf(kwnames[nk++], 64, "%s", tok);
        }
    }
    for (int i = 0; i < nk; i++)
        kw_assign(kw, nkw, kwnames[i]);
    if (nk && md)
        kw_save(md, *kw, *nkw);
    for (int i = 0; i < nk; i++)
        for (int j = 0; j < *nkw; j++)
            if (strcasecmp((*kw)[j].name, kwnames[i]) == 0)
                bits |= kwbit(j);
    *flags_out = bits;
    return 0;
}

/* ------------------------------------------------------------------ */
/* FETCH                                                               */
/* ------------------------------------------------------------------ */
enum {
    FI_FLAGS, FI_UID, FI_INTERNALDATE, FI_SIZE, FI_ENVELOPE,
    FI_BODYSTRUCT, FI_BODYONLY, FI_RFC822, FI_RFC822HEADER, FI_RFC822TEXT,
    FI_SECTION
};

typedef struct {
    int  kind;
    int  peek;
    char spec[256];
    int  has_partial;
    long pstart, plen;
} FetchItem;

static int push_item(FetchItem **items, int *n, int *cap, FetchItem it)
{
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 8;
        FetchItem *ni = realloc(*items, (size_t)*cap * sizeof(FetchItem));
        if (!ni)
            return -1;
        *items = ni;
    }
    (*items)[(*n)++] = it;
    return 0;
}

static int push_named_item(FetchItem **items, int *n, int *cap, const char *name)
{
    FetchItem it;
    memset(&it, 0, sizeof it);
    if (!strcmp(name, "FLAGS"))              it.kind = FI_FLAGS;
    else if (!strcmp(name, "UID"))           it.kind = FI_UID;
    else if (!strcmp(name, "INTERNALDATE"))  it.kind = FI_INTERNALDATE;
    else if (!strcmp(name, "RFC822.SIZE"))   it.kind = FI_SIZE;
    else if (!strcmp(name, "ENVELOPE"))      it.kind = FI_ENVELOPE;
    else if (!strcmp(name, "BODYSTRUCTURE")) it.kind = FI_BODYSTRUCT;
    else if (!strcmp(name, "BODY"))          it.kind = FI_BODYONLY;
    else if (!strcmp(name, "RFC822"))        it.kind = FI_RFC822;
    else if (!strcmp(name, "RFC822.HEADER")) it.kind = FI_RFC822HEADER;
    else if (!strcmp(name, "RFC822.TEXT"))   it.kind = FI_RFC822TEXT;
    else return -1;
    return push_item(items, n, cap, it);
}

static int parse_fetch_items(PC *p, FetchItem **out, int *nout)
{
    FetchItem *items = NULL;
    int n = 0, cap = 0;
    int paren = 0;
    pc_skipsp(p);
    if (p->pos < p->len && p->s[p->pos] == '(') {
        paren = 1;
        p->pos++;
    }
    int rc = 0;
    for (;;) {
        pc_skipsp(p);
        if (p->pos >= p->len)
            break;
        char c = p->s[p->pos];
        if (c == '\r' || c == '\n')
            break;
        if (paren && c == ')') {
            p->pos++;
            break;
        }
        size_t st = p->pos;
        while (p->pos < p->len) {
            char ch = p->s[p->pos];
            if (ch == ' ' || ch == '(' || ch == ')' || ch == '\r' ||
                ch == '\n' || ch == '[')
                break;
            p->pos++;
        }
        size_t wl = p->pos - st;
        if (wl == 0 || wl > 40) {
            rc = -1;
            break;
        }
        char name[48];
        memcpy(name, p->s + st, wl);
        name[wl] = 0;
        str_upper(name);

        if (!strcmp(name, "ALL") || !strcmp(name, "FAST") || !strcmp(name, "FULL")) {
            int cnt = !strcmp(name, "FAST") ? 3 : !strcmp(name, "ALL") ? 4 : 5;
            const char *lst[5] = { "FLAGS", "INTERNALDATE", "RFC822.SIZE",
                                   "ENVELOPE", "BODY" };
            for (int mi = 0; mi < cnt && rc == 0; mi++)
                rc = push_named_item(&items, &n, &cap, lst[mi]);
            if (rc != 0)
                break;
            continue;
        }

        FetchItem it;
        memset(&it, 0, sizeof it);
        if (p->pos < p->len && p->s[p->pos] == '[') {
            if (!strcmp(name, "BODY.PEEK")) {
                it.peek = 1;
            } else if (strcmp(name, "BODY")) {
                rc = -1;
                break;
            }
            p->pos++; /* '[' */
            char *close = memchr(p->s + p->pos, ']', p->len - p->pos);
            if (!close) {
                rc = -1;
                break;
            }
            size_t slen = (size_t)(close - (p->s + p->pos));
            if (slen >= sizeof it.spec) {
                rc = -1;
                break;
            }
            memcpy(it.spec, p->s + p->pos, slen);
            it.spec[slen] = 0;
            p->pos += slen + 1;
            if (p->pos < p->len && p->s[p->pos] == '<') {
                char *gt = memchr(p->s + p->pos, '>', p->len - p->pos);
                if (!gt) {
                    rc = -1;
                    break;
                }
                long a = 0, b = 0;
                /* C-18: BODY[]<start> (no ".len") is valid — fetch to the end */
                if (sscanf(p->s + p->pos + 1, "%ld.%ld", &a, &b) == 2) {
                    it.has_partial = 1;
                    it.pstart = a;
                    it.plen = b;
                } else if (sscanf(p->s + p->pos + 1, "%ld>", &a) == 1) {
                    it.has_partial = 1;
                    it.pstart = a;
                    it.plen = -1;   /* to the end of the section */
                }
                p->pos = (size_t)(gt - p->s) + 1;
            }
            it.kind = FI_SECTION;
            if (push_item(&items, &n, &cap, it) < 0) {
                rc = -1;
                break;
            }
            continue;
        }
        if (push_named_item(&items, &n, &cap, name) < 0) {
            rc = -1;
            break;
        }
    }
    if (rc != 0) {
        free(items);
        return -1;
    }
    *out = items;
    *nout = n;
    return 0;
}

static void cmd_fetch(Sess *s, PC *pc, const char *tag, int byuid)
{
    if (s->state < 2) {
        write_fmt(s->fd, "%s BAD No mailbox selected\r\n", tag);
        return;
    }
    char set[300];
    if (!pc_word(pc, set, sizeof set)) {
        write_fmt(s->fd, "%s BAD Bad sequence set\r\n", tag);
        return;
    }
    FetchItem *items = NULL;
    int nitems = 0;
    if (parse_fetch_items(pc, &items, &nitems) < 0 || nitems == 0) {
        free(items);
        write_fmt(s->fd, "%s BAD Bad fetch items\r\n", tag);
        return;
    }
    long nmax = byuid ? uidmax_of(s) : s->nmsgs;
    char *mask = malloc((size_t)nmax + 2);
    if (!mask || parse_seqset(set, nmax, mask) < 0) {
        free(mask);
        free(items);
        write_fmt(s->fd, "%s BAD Bad sequence set\r\n", tag);
        return;
    }
    Keyword *kw = NULL;
    int nkw = 0;
    kw_load(s->maildir, &kw, &nkw);

    for (int i = 1; i <= s->nmsgs; i++) {
        long key = byuid ? s->msgs[i - 1].uid : i;
        if (key < 0 || key > nmax || !mask[key])
            continue;
        MailMsg *m = &s->msgs[i - 1];

        int need_data = 0, need_seen = 0;
        for (int k = 0; k < nitems; k++) {
            FetchItem *it = &items[k];
            if (it->kind == FI_SECTION) {
                need_data = 1;
                if (!it->peek)
                    need_seen = 1;
            } else if (it->kind == FI_RFC822 || it->kind == FI_RFC822TEXT) {
                need_data = 1;
                need_seen = 1;
            } else if (it->kind == FI_RFC822HEADER || it->kind == FI_ENVELOPE ||
                       it->kind == FI_BODYONLY || it->kind == FI_BODYSTRUCT) {
                need_data = 1;
            }
        }
        int newly = 0;
        if (need_seen && !(m->flags & MF_SEEN) && !s->readonly) {
            unsigned nf = m->flags | MF_SEEN;
            if (maildir_set_flags(s->maildir, m->base, nf, m->fname) == 0) {
                m->flags = nf;
                newly = 1;
            }
        }
        char *data = NULL;
        size_t dlen = 0;
        MimeNode *root = NULL;
        if (need_data && maildir_msg_read(m->fname, &data, &dlen) == 0)
            root = mime_parse(data, dlen, 0, dlen);

        write_fmt(s->fd, "* %d FETCH (", i);
        int first = 1;
        char fbuf[512];
        if (newly) {
            msg_flags_str(m, kw, nkw, fbuf, sizeof fbuf);
            write_fmt(s->fd, "FLAGS (%s)", fbuf);
            first = 0;
        }
        for (int k = 0; k < nitems; k++) {
            FetchItem *it = &items[k];
            if (!first)
                write_str(s->fd, " ");
            first = 0;
            switch (it->kind) {
            case FI_FLAGS:
                msg_flags_str(m, kw, nkw, fbuf, sizeof fbuf);
                write_fmt(s->fd, "FLAGS (%s)", fbuf);
                break;
            case FI_UID:
                write_fmt(s->fd, "UID %ld", m->uid);
                break;
            case FI_INTERNALDATE: {
                char dt[128];
                imap_internaldate(m->idate, dt, sizeof dt);
                write_fmt(s->fd, "INTERNALDATE \"%s\"", dt);
                break;
            }
            case FI_SIZE:
                write_fmt(s->fd, "RFC822.SIZE %zu", (size_t)m->size);
                break;
            case FI_ENVELOPE: {
                Buf e = {0};
                if (root)
                    build_envelope(data, root, &e);
                else
                    buf_append(&e, "NIL", 3);
                write_fmt(s->fd, "ENVELOPE %s", e.d ? e.d : "NIL");
                buf_free(&e);
                break;
            }
            case FI_BODYONLY:
            case FI_BODYSTRUCT: {
                Buf e = {0};
                if (root)
                    build_bodystructure(data, root, it->kind == FI_BODYSTRUCT, &e);
                else
                    buf_append(&e, "NIL", 3);
                write_fmt(s->fd, "%s %s",
                          it->kind == FI_BODYSTRUCT ? "BODYSTRUCTURE" : "BODY",
                          e.d ? e.d : "NIL");
                buf_free(&e);
                break;
            }
            case FI_SECTION:
            case FI_RFC822:
            case FI_RFC822HEADER:
            case FI_RFC822TEXT: {
                const char *label;
                const char *spec;
                if (it->kind == FI_SECTION) {
                    label = "BODY";
                    spec = it->spec;
                } else if (it->kind == FI_RFC822) {
                    label = "RFC822";
                    spec = "";
                } else if (it->kind == FI_RFC822HEADER) {
                    label = "RFC822.HEADER";
                    spec = "HEADER";
                } else {
                    label = "RFC822.TEXT";
                    spec = "TEXT";
                }
                char *sec = NULL;
                size_t seclen = 0;
                int ok = data && fetch_section(data, dlen, spec, &sec, &seclen) == 0;
                if (!ok) {
                    if (it->kind == FI_RFC822)
                        write_str(s->fd, "RFC822 NIL");
                    else
                        write_fmt(s->fd, "%s[%s] NIL", label, it->spec);
                    break;
                }
                if (it->has_partial && it->kind == FI_SECTION) {
                    long start = it->pstart;
                    long avail = (long)seclen - start;
                    if (avail < 0)
                        avail = 0;
                    long want = it->plen < 0 ? avail : it->plen; /* <0 = to end */
                    long nn = want < avail ? want : avail;
                    if (nn < 0)
                        nn = 0;
                    write_fmt(s->fd, "%s[%s]<%ld> {%ld}\r\n", label, it->spec,
                              start, nn);
                    size_t off = (start >= 0 && start <= (long)seclen)
                                     ? (size_t)start : seclen;
                    write_all(s->fd, sec + off, (size_t)nn);
                } else if (it->kind == FI_RFC822) {
                    write_fmt(s->fd, "RFC822 {%zu}\r\n", seclen);
                    write_all(s->fd, sec, seclen);
                } else {
                    write_fmt(s->fd, "%s[%s] {%zu}\r\n", label, it->spec, seclen);
                    write_all(s->fd, sec, seclen);
                }
                free(sec);
                break;
            }
            default:
                break;
            }
        }
        write_str(s->fd, ")\r\n");
        if (root)
            mime_free(root);
        free(data);
    }
    free(mask);
    free(items);
    free(kw);
    write_fmt(s->fd, "%s OK FETCH completed\r\n", tag);
}

/* ------------------------------------------------------------------ */
/* STORE                                                               */
/* ------------------------------------------------------------------ */
static void cmd_store(Sess *s, PC *pc, const char *tag, int byuid)
{
    if (s->state < 2) {
        write_fmt(s->fd, "%s BAD No mailbox selected\r\n", tag);
        return;
    }
    char set[300], item[64];
    if (!pc_word(pc, set, sizeof set) || !pc_word(pc, item, sizeof item)) {
        write_fmt(s->fd, "%s BAD Bad STORE arguments\r\n", tag);
        return;
    }
    int op = 0;
    const char *fl = item;
    if (*fl == '+')      { op = 1; fl++; }
    else if (*fl == '-') { op = 2; fl++; }
    int silent = 0;
    if (!strncasecmp(fl, "FLAGS.SILENT", 12))
        silent = 1;
    else if (strncasecmp(fl, "FLAGS", 5) != 0) {
        write_fmt(s->fd, "%s BAD Unknown STORE item\r\n", tag);
        return;
    }
    if (s->readonly) {
        write_fmt(s->fd, "%s NO Mailbox is read-only\r\n", tag);
        return;
    }
    Keyword *kw = NULL;
    int nkw = 0;
    kw_load(s->maildir, &kw, &nkw);
    unsigned bits = 0;
    if (parse_flags_list(pc, &kw, &nkw, &bits, s->maildir) < 0) {
        free(kw);
        write_fmt(s->fd, "%s BAD Bad flag list\r\n", tag);
        return;
    }

    long nmax = byuid ? uidmax_of(s) : s->nmsgs;
    char *mask = malloc((size_t)nmax + 2);
    if (!mask || parse_seqset(set, nmax, mask) < 0) {
        free(mask);
        free(kw);
        write_fmt(s->fd, "%s BAD Bad sequence set\r\n", tag);
        return;
    }
    for (int i = 1; i <= s->nmsgs; i++) {
        long key = byuid ? s->msgs[i - 1].uid : i;
        if (key < 0 || key > nmax || !mask[key])
            continue;
        MailMsg *m = &s->msgs[i - 1];
        unsigned nf;
        if (op == 1)      nf = m->flags | bits;
        else if (op == 2) nf = m->flags & ~bits;
        else              nf = bits;
        if (nf != m->flags) {
            if (maildir_set_flags(s->maildir, m->base, nf, m->fname) == 0)
                m->flags = nf;
        }
        if (!silent) {
            char fbuf[512];
            msg_flags_str(m, kw, nkw, fbuf, sizeof fbuf);
            write_fmt(s->fd, "* %d FETCH (FLAGS (%s))\r\n", i, fbuf);
        }
    }
    free(mask);
    free(kw);
    write_fmt(s->fd, "%s OK STORE completed\r\n", tag);
}

/* ------------------------------------------------------------------ */
/* SEARCH                                                              */
/* ------------------------------------------------------------------ */
enum {
    K_ALL, K_OR, K_NOT, K_LIST, K_FLAGS, K_NEW, K_OLD, K_RECENT,
    K_TEXT, K_SIZE, K_DATE, K_UID, K_SEQSET
};

typedef struct SearchKey {
    int  op;
    int  inv;
    long num;
    char a1[256];
    char a2[256];
    char set[300];
    char *mask;
    struct SearchKey *sub[2];
    struct SearchKey **list;
    int nlist;
} SearchKey;

static void search_free(SearchKey *k)
{
    if (!k)
        return;
    search_free(k->sub[0]);
    search_free(k->sub[1]);
    for (int i = 0; i < k->nlist; i++)
        search_free(k->list[i]);
    free(k->list);
    free(k->mask);
    free(k);
}

static SearchKey *search_parse(Sess *s, PC *pc, int depth)
{
    if (depth > 24)
        return NULL;
    pc_skipsp(pc);
    if (pc->pos >= pc->len)
        return NULL;
    SearchKey *k = calloc(1, sizeof(SearchKey));
    if (!k)
        return NULL;
    if (pc->s[pc->pos] == '(') {
        pc->pos++;
        k->op = K_LIST;
        int cap = 0;
        for (;;) {
            pc_skipsp(pc);
            if (pc->pos >= pc->len) { search_free(k); return NULL; }
            if (pc->s[pc->pos] == ')') { pc->pos++; break; }
            SearchKey *sub = search_parse(s, pc, depth + 1);
            if (!sub) { search_free(k); return NULL; }
            if (k->nlist == cap) {
                cap = cap ? cap * 2 : 4;
                SearchKey **nl = realloc(k->list, (size_t)cap * sizeof(SearchKey *));
                if (!nl) { search_free(sub); search_free(k); return NULL; }
                k->list = nl;
            }
            k->list[k->nlist++] = sub;
        }
        if (k->nlist == 0) { search_free(k); return NULL; }
        return k;
    }
    char word[64];
    if (!pc_word(pc, word, sizeof word)) { search_free(k); return NULL; }
    str_upper(word);

    if (!strcmp(word, "ALL")) {
        k->op = K_ALL;
    } else if (!strcmp(word, "OR")) {
        k->op = K_OR;
        k->sub[0] = search_parse(s, pc, depth + 1);
        k->sub[1] = search_parse(s, pc, depth + 1);
        if (!k->sub[0] || !k->sub[1]) { search_free(k); return NULL; }
    } else if (!strcmp(word, "NOT")) {
        k->op = K_NOT;
        k->sub[0] = search_parse(s, pc, depth + 1);
        if (!k->sub[0]) { search_free(k); return NULL; }
    } else if (!strcmp(word, "SEEN"))     { k->op = K_FLAGS; k->num = MF_SEEN; }
    else if (!strcmp(word, "UNSEEN"))     { k->op = K_FLAGS; k->num = MF_SEEN; k->inv = 1; }
    else if (!strcmp(word, "ANSWERED"))   { k->op = K_FLAGS; k->num = MF_ANSWERED; }
    else if (!strcmp(word, "UNANSWERED")) { k->op = K_FLAGS; k->num = MF_ANSWERED; k->inv = 1; }
    else if (!strcmp(word, "FLAGGED"))    { k->op = K_FLAGS; k->num = MF_FLAGGED; }
    else if (!strcmp(word, "UNFLAGGED"))  { k->op = K_FLAGS; k->num = MF_FLAGGED; k->inv = 1; }
    else if (!strcmp(word, "DELETED"))    { k->op = K_FLAGS; k->num = MF_DELETED; }
    else if (!strcmp(word, "UNDELETED"))  { k->op = K_FLAGS; k->num = MF_DELETED; k->inv = 1; }
    else if (!strcmp(word, "DRAFT"))      { k->op = K_FLAGS; k->num = MF_DRAFT; }
    else if (!strcmp(word, "UNDRAFT"))    { k->op = K_FLAGS; k->num = MF_DRAFT; k->inv = 1; }
    else if (!strcmp(word, "NEW"))        k->op = K_NEW;
    else if (!strcmp(word, "OLD"))        k->op = K_OLD;
    else if (!strcmp(word, "RECENT"))     k->op = K_RECENT;
    else if (!strcmp(word, "FROM") || !strcmp(word, "TO") || !strcmp(word, "CC") ||
             !strcmp(word, "BCC") || !strcmp(word, "SUBJECT") ||
             !strcmp(word, "BODY") || !strcmp(word, "TEXT")) {
        k->op = K_TEXT;
        k->num = !strcmp(word, "FROM") ? 0 : !strcmp(word, "TO") ? 1 :
                 !strcmp(word, "CC") ? 2 : !strcmp(word, "BCC") ? 3 :
                 !strcmp(word, "SUBJECT") ? 4 : !strcmp(word, "BODY") ? 5 : 6;
        char *a = pc_astring(pc, NULL);
        if (!a) { search_free(k); return NULL; }
        snprintf(k->a1, sizeof k->a1, "%s", a);
        pc_free(a);
    } else if (!strcmp(word, "HEADER")) {
        k->op = K_TEXT;
        k->num = 7;
        char *a = pc_astring(pc, NULL);
        char *b = pc_astring(pc, NULL);
        if (!a || !b) { pc_free(a); pc_free(b); search_free(k); return NULL; }
        snprintf(k->a1, sizeof k->a1, "%s", a);
        snprintf(k->a2, sizeof k->a2, "%s", b);
        pc_free(a);
        pc_free(b);
    } else if (!strcmp(word, "LARGER") || !strcmp(word, "SMALLER")) {
        k->op = K_SIZE;
        k->inv = !strcmp(word, "SMALLER");
        char w[64];
        if (!pc_word(pc, w, sizeof w)) { search_free(k); return NULL; }
        k->num = atol(w);
    } else if (!strcmp(word, "BEFORE") || !strcmp(word, "ON") ||
               !strcmp(word, "SINCE") || !strcmp(word, "SENTBEFORE") ||
               !strcmp(word, "SENTON") || !strcmp(word, "SENTSINCE")) {
        k->op = K_DATE;
        /* SENT* keys compare the Date: header; BEFORE/ON/SINCE compare
         * INTERNALDATE — SINCE also starts with 'S', so match on the
         * full prefix instead of word[0] */
        k->a2[0] = (strncmp(word, "SENT", 4) == 0) ? 'S' : 'I';
        if (!strcmp(word, "BEFORE"))     k->a2[1] = '<';
        if (!strcmp(word, "ON"))         k->a2[1] = '=';
        if (!strcmp(word, "SINCE"))      k->a2[1] = '>';
        if (!strcmp(word, "SENTBEFORE")) k->a2[1] = '<';
        if (!strcmp(word, "SENTON"))     k->a2[1] = '=';
        if (!strcmp(word, "SENTSINCE"))  k->a2[1] = '>';
        char *a = pc_astring(pc, NULL);
        if (!a || parse_imap_datetime(a, &k->num) < 0) {
            pc_free(a);
            search_free(k);
            return NULL;
        }
        pc_free(a);
    } else if (!strcmp(word, "UID")) {
        k->op = K_UID;
        char *a = pc_astring(pc, NULL);
        if (!a) { search_free(k); return NULL; }
        snprintf(k->set, sizeof k->set, "%s", a);
        pc_free(a);
    } else {
        int is_set = 1;
        for (const char *c = word; *c; c++)
            if (!isdigit((unsigned char)*c) && *c != '*' && *c != ':' && *c != ',') {
                is_set = 0;
                break;
            }
        if (!is_set) {
            search_free(k);
            return NULL;
        }
        k->op = K_SEQSET;
        snprintf(k->set, sizeof k->set, "%s", word);
    }
    return k;
}

static int search_prep(Sess *s, SearchKey *k)
{
    if (!k)
        return 0;
    if (k->op == K_UID || k->op == K_SEQSET) {
        long nmax = k->op == K_UID ? uidmax_of(s) : s->nmsgs;
        k->num = nmax;
        k->mask = malloc((size_t)nmax + 2);
        if (!k->mask)
            return -1;
        return parse_seqset(k->set, nmax, k->mask);
    }
    if (search_prep(s, k->sub[0]) < 0 || search_prep(s, k->sub[1]) < 0)
        return -1;
    for (int i = 0; i < k->nlist; i++)
        if (search_prep(s, k->list[i]) < 0)
            return -1;
    return 0;
}

static void day_ymd(time_t t, int *y, int *m, int *d)
{
    struct tm tm;
    localtime_r(&t, &tm);
    *y = tm.tm_year + 1900;
    *m = tm.tm_mon + 1;
    *d = tm.tm_mday;
}

static int ci_contains(const char *hay, const char *needle)
{
    if (!needle || !*needle)
        return 1;
    size_t nl = strlen(needle);
    for (; *hay; hay++) {
        size_t i = 0;
        while (i < nl && hay[i] &&
               tolower((unsigned char)hay[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nl)
            return 1;
    }
    return 0;
}

static int search_eval(Sess *s, SearchKey *k, int seq, MailMsg *m,
                   char **cache, size_t *cachelen)
{
    switch (k->op) {
    case K_ALL:
        return 1;
    case K_LIST:
        for (int i = 0; i < k->nlist; i++)
            if (!search_eval(s, k->list[i], seq, m, cache, cachelen))
                return 0;
        return 1;
    case K_OR:
        return search_eval(s, k->sub[0], seq, m, cache, cachelen) ||
               search_eval(s, k->sub[1], seq, m, cache, cachelen);
    case K_NOT:
        return !search_eval(s, k->sub[0], seq, m, cache, cachelen);
    case K_FLAGS: {
        int r = (m->flags & (unsigned)k->num) != 0;
        return k->inv ? !r : r;
    }
    case K_RECENT:
        return m->recent;
    case K_NEW:
        return m->recent && !(m->flags & MF_SEEN);
    case K_OLD:
        return !m->recent;
    case K_SIZE:
        return k->inv ? (m->size < (off_t)k->num)
                      : (m->size > (off_t)k->num);
    case K_TEXT: {
        if (!*cache) {
            if (maildir_msg_read(m->fname, cache, cachelen) < 0)
                return 0;
        }
        size_t bs = 0;
        if (!find_blank_line(*cache, *cachelen, &bs))
            bs = *cachelen;
        if (k->num == 5 || k->num == 6) {
            /* BODY searches the body region, TEXT the whole message */
            const char *hay = (k->num == 6) ? *cache : *cache + bs;
            return ci_contains(hay, k->a1);
        }
        /* header-based search */
        {
            char v[2048];
            if (k->num == 7) {
                /* N-3: HEADER <field> <string> matches the VALUE of the
                 * field (k->a1 is the field NAME, k->a2 the string); the
                 * empty string only asks whether the header is present
                 * (RFC 3501) */
                mime_header_get(*cache, 0, bs, k->a1, v, sizeof v);
                if (!v[0])
                    return 0;               /* header not present */
                if (!k->a2[0])
                    return 1;               /* empty string: presence only */
                return ci_contains(v, k->a2);
            } else {
                static const char *names[] = { "From", "To", "Cc", "Bcc",
                                               "Subject" };
                mime_header_get(*cache, 0, bs, names[k->num], v, sizeof v);
                return ci_contains(v, k->a1);
            }
        }
    }
    case K_DATE: {
        time_t t;
        if (k->a2[0] == 'I') {
            t = m->idate;
        } else {
            if (!*cache) {
                if (maildir_msg_read(m->fname, cache, cachelen) < 0)
                    return 0;
            }
            size_t bs = 0;
            if (!find_blank_line(*cache, *cachelen, &bs))
                bs = *cachelen;
            char v[512];
            mime_header_get(*cache, 0, bs, "Date", v, sizeof v);
            if (parse_rfc5322_date(v, &t) < 0)
                return 0;
        }
        int y1, m1, d1, y2, m2, d2;
        day_ymd(k->num, &y1, &m1, &d1);
        day_ymd(t, &y2, &m2, &d2);
        int c = (y1 != y2) ? (y1 < y2 ? -1 : 1)
              : (m1 != m2) ? (m1 < m2 ? -1 : 1)
              : (d1 != d2) ? (d1 < d2 ? -1 : 1) : 0;
        /* c compares the SEARCH date (y1) with the message date (y2):
         * BEFORE = message strictly before the date  -> c > 0
         * SINCE  = message on or after the date       -> c <= 0
         * ON     = same calendar day                  -> c == 0 */
        return k->a2[1] == '<' ? c > 0 : k->a2[1] == '>' ? c <= 0 : c == 0;
    }
    case K_UID:
        return k->mask && m->uid >= 1 && m->uid <= k->num && k->mask[m->uid];
    case K_SEQSET:
        return k->mask && seq >= 1 && seq <= k->num && k->mask[seq];
    default:
        return 0;
    }
}

static void cmd_search(Sess *s, PC *pc, const char *tag, int byuid)
{
    if (s->state < 2) {
        write_fmt(s->fd, "%s BAD No mailbox selected\r\n", tag);
        return;
    }
    /* optional CHARSET specifier */
    {
        PC tmp = *pc;
        char w[16];
        pc_skipsp(&tmp);
        if (pc_word(&tmp, w, sizeof w) && !strcasecmp(w, "CHARSET")) {
            char *cs = pc_astring(&tmp, NULL);
            if (!cs || (strcasecmp(cs, "US-ASCII") && strcasecmp(cs, "UTF-8"))) {
                pc_free(cs);
                write_fmt(s->fd, "%s NO [BADCHARSET (US-ASCII UTF-8)] "
                                 "Charset not supported\r\n", tag);
                return;
            }
            pc_free(cs);
            *pc = tmp;
        }
    }
    /* RFC 3501 6.4.4: multiple search keys are implicitly ANDed —
     * e.g. Outlook's `UID SEARCH 1:* SINCE <date>` sends a seq-set and
     * a date criterion in one key list. Parse all of them and wrap in
     * an AND node, or such clients never discover new mail. */
    SearchKey *k = calloc(1, sizeof(SearchKey));
    if (!k) {
        write_fmt(s->fd, "%s NO Search failed\r\n", tag);
        return;
    }
    k->op = K_LIST;
    int cap = 0;
    while (pc->pos < pc->len) {
        if (k->nlist == cap) {
            cap = cap ? cap * 2 : 8;
            SearchKey **nl = realloc(k->list, (size_t)cap * sizeof(SearchKey *));
            if (!nl) {
                search_free(k);
                write_fmt(s->fd, "%s NO Search failed\r\n", tag);
                return;
            }
            k->list = nl;
        }
        SearchKey *sub = search_parse(s, pc, 0);
        if (!sub)
            break; /* no more parseable keys — pc_end validates the tail */
        k->list[k->nlist++] = sub;
    }
    if (k->nlist == 0 || !pc_end(pc)) {
        search_free(k);
        write_fmt(s->fd, "%s BAD Bad search key\r\n", tag);
        return;
    }
    if (search_prep(s, k) < 0) {
        search_free(k);
        write_fmt(s->fd, "%s NO Search failed\r\n", tag);
        return;
    }
    Buf res = {0};
    for (int i = 1; i <= s->nmsgs; i++) {
        /* per-message content cache; must not leak across messages */
        char *cache = NULL;
        size_t cachelen = 0;
        if (search_eval(s, k, i, &s->msgs[i - 1], &cache, &cachelen))
            buf_appendf(&res, byuid ? "%ld " : "%d ",
                        byuid ? s->msgs[i - 1].uid : i);
        free(cache);
    }
    write_fmt(s->fd, "* SEARCH %s\r\n", res.d ? res.d : "");
    buf_free(&res);
    search_free(k);
    write_fmt(s->fd, "%s OK SEARCH completed\r\n", tag);
}

/* ------------------------------------------------------------------ */
/* COPY / MOVE                                                         */
/* ------------------------------------------------------------------ */
/* append uids[0..n) as an IMAP uid-set, compressing consecutive runs
 * ("1,3,5:7"). RFC 4315 uid-set syntax has no trailing comma. */
static void append_uidset(Buf *b, const long *uids, int n)
{
    for (int i = 0; i < n; ) {
        int j = i;
        while (j + 1 < n && uids[j + 1] == uids[j] + 1)
            j++;
        if (i > 0)
            buf_append(b, ",", 1);
        if (j > i)
            buf_appendf(b, "%ld:%ld", uids[i], uids[j]);
        else
            buf_appendf(b, "%ld", uids[i]);
        i = j + 1;
    }
}

typedef struct { int seq; long srcuid; char base[256]; } CopyItem;

static void cmd_copy(Sess *s, PC *pc, const char *tag, int byuid, int is_move)
{
    if (s->state < 2) {
        write_fmt(s->fd, "%s BAD No mailbox selected\r\n", tag);
        return;
    }
    char set[300];
    if (!pc_word(pc, set, sizeof set)) {
        write_fmt(s->fd, "%s BAD Bad sequence set\r\n", tag);
        return;
    }
    char *folder = pc_astring(pc, NULL);
    if (folder)
        folder_norm(&folder);
    char md[1100];
    if (!folder || maildir_folder_path(s->cfg, s->user, folder, md, sizeof md) < 0 ||
        !maildir_folder_exists(md)) {
        pc_free(folder);
        write_fmt(s->fd, "%s NO [TRYCREATE] No such mailbox\r\n", tag);
        return;
    }
    pc_free(folder);
    if (s->readonly && is_move) {
        write_fmt(s->fd, "%s NO Mailbox is read-only\r\n", tag);
        return;
    }
    long nmax = byuid ? uidmax_of(s) : s->nmsgs;
    char *mask = malloc((size_t)nmax + 2);
    if (!mask || parse_seqset(set, nmax, mask) < 0) {
        free(mask);
        write_fmt(s->fd, "%s BAD Bad sequence set\r\n", tag);
        return;
    }
    /* Deliver every copy and remember its Maildir base name, so the real
     * destination UID can be read back afterwards (see below). */
    CopyItem *items = NULL;
    int nitems = 0;
    for (int i = 1; i <= s->nmsgs; i++) {
        long key = byuid ? s->msgs[i - 1].uid : i;
        if (key < 0 || key > nmax || !mask[key])
            continue;
        MailMsg *m = &s->msgs[i - 1];
        char *data = NULL;
        size_t dl = 0;
        if (maildir_msg_read(m->fname, &data, &dl) < 0)
            continue;
        char base[256] = "";
        int drc = maildir_deliver(md, data, dl, m->flags, 0,
                                  s->cfg->hostname, base, sizeof base,
                                  s->cfg->mailbox_quota);
        int ok = drc == 0;
        free(data);
        if (!ok)
            continue;
        CopyItem *ni = realloc(items, ((size_t)nitems + 1) * sizeof(CopyItem));
        if (!ni)
            break; /* out of memory: report what has been tracked so far */
        items = ni;
        items[nitems].seq = i;
        items[nitems].srcuid = m->uid;
        snprintf(items[nitems].base, sizeof items[nitems].base, "%s", base);
        nitems++;
    }
    free(mask);
    if (nitems == 0) {
        free(items);
        write_fmt(s->fd, "%s NO No matching messages\r\n", tag);
        return;
    }

    /* C-15: the UIDs of exactly the messages just delivered are assigned
     * and read back from the target's uidlist in one locked step. Deriving
     * them from a uidnext delta instead would be wrong whenever another
     * session appends into the same mailbox between the two readings. */
    long v1 = 0, un1 = 0;
    long *srcuids = malloc((size_t)nitems * sizeof(long));
    long *dstuids = malloc((size_t)nitems * sizeof(long));
    const char **bases = malloc((size_t)nitems * sizeof(char *));
    int resolved = 0;
    if (srcuids && dstuids && bases) {
        for (int k = 0; k < nitems; k++) {
            srcuids[k] = items[k].srcuid;
            bases[k] = items[k].base;
        }
        resolved = maildir_uid_assign(md, bases, nitems, dstuids, &v1, &un1) == 0;
    }
    free(bases);

    if (is_move) {
        /* emit untagged EXPUNGE descending by original sequence, then rebuild */
        log_msg(LOG_DEBUG, "imap: MOVE %s -> %s, %d messages", s->maildir, md, nitems);
        for (int j = nitems - 1; j >= 0; j--) {
            int idx = items[j].seq;
            if (maildir_expunge_base(s->maildir, s->msgs[idx - 1].base) < 0)
                log_msg(LOG_ERROR, "imap: MOVE expunge failed base=%s in %s",
                        s->msgs[idx - 1].base, s->maildir);
            write_fmt(s->fd, "* %d EXPUNGE\r\n", idx);
        }
        int w = 0;
        for (int i = 0; i < s->nmsgs; i++) {
            int moved = 0;
            for (int j = 0; j < nitems; j++)
                if (items[j].seq == i + 1)
                    moved = 1;
            if (!moved)
                s->msgs[w++] = s->msgs[i];
        }
        s->nmsgs = w;
    }

    /* the uid-sets can be long: build the tagged line in a growable buffer
     * (write_fmt would truncate past its 16 KiB scratch buffer) */
    Buf resp = {0};
    if (!resolved || !srcuids || !dstuids) {
        buf_appendf(&resp, "%s NO [SERVERBUG] Could not resolve the UIDs of the "
                           "copied messages\r\n", tag);
    } else {
        buf_appendf(&resp, "%s OK [COPYUID %ld ", tag, v1);
        append_uidset(&resp, srcuids, nitems);
        buf_append(&resp, " ", 1);
        append_uidset(&resp, dstuids, nitems);
        buf_appendf(&resp, "] %s completed\r\n", is_move ? "MOVE" : "COPY");
    }
    write_all(s->fd, resp.d ? resp.d : "", resp.len);
    buf_free(&resp);
    free(srcuids);
    free(dstuids);
    free(items);
}

/* ------------------------------------------------------------------ */
/* APPEND                                                              */
/* ------------------------------------------------------------------ */
static void cmd_append(Sess *s, PC *pc, const char *tag)
{
    char *folder = pc_astring(pc, NULL);
    if (folder)
        folder_norm(&folder);
    char md[1100];
    if (!folder || !valid_foldername(folder) ||
        maildir_folder_path(s->cfg, s->user, folder, md, sizeof md) < 0) {
        pc_free(folder);
        write_fmt(s->fd, "%s BAD Invalid mailbox name\r\n", tag);
        return;
    }
    if (!maildir_folder_exists(md)) {
        pc_free(folder);
        write_fmt(s->fd, "%s NO [TRYCREATE] No such mailbox\r\n", tag);
        return;
    }
    Keyword *kw = NULL;
    int nkw = 0;
    kw_load(md, &kw, &nkw);
    unsigned flags = 0;
    {
        PC tmp = *pc;
        pc_skipsp(&tmp);
        if (tmp.pos < tmp.len && tmp.s[tmp.pos] == '(')
            parse_flags_list(pc, &kw, &nkw, &flags, md);
    }
    time_t idate = 0;
    pc_skipsp(pc);
    if (pc->pos < pc->len && pc->s[pc->pos] == '"') {
        char *dt = pc_astring(pc, NULL);
        if (dt) {
            if (parse_imap_datetime(dt, &idate) < 0)
                idate = 0;
            pc_free(dt);
        }
    }
    size_t mlen = 0;
    char *msg = pc_astring(pc, &mlen);
    free(kw);
    if (!msg) {
        pc_free(folder);
        write_fmt(s->fd, "%s BAD Message literal required\r\n", tag);
        return;
    }
    if ((long)mlen > s->cfg->max_mail_size) {
        free(msg);
        pc_free(folder);
        write_fmt(s->fd, "%s NO [TOOBIG] Message too large\r\n", tag);
        return;
    }
    char base[256] = "";
    int drc = maildir_deliver(md, msg, mlen, flags, idate, s->cfg->hostname,
                              base, sizeof base, s->cfg->mailbox_quota);
    if (drc == -2) {
        free(msg);
        pc_free(folder);
        write_fmt(s->fd, "%s NO Mailbox is full (quota exceeded)\r\n", tag);
        return;
    }
    if (drc < 0) {
        free(msg);
        pc_free(folder);
        write_fmt(s->fd, "%s NO Server storage failure\r\n", tag);
        return;
    }
    free(msg);
    {
        DIR *dd = opendir(md);
        int nn = 0, nc = 0;
        if (dd) {
            struct dirent *e2;
            while ((e2 = readdir(dd)) != NULL) {
                if (e2->d_name[0] == '.')
                    continue;
                if (strncmp(e2->d_name + strlen(e2->d_name) - 3, ":2,", 3) == 0)
                    nc++;
                else
                    nn++;
            }
            closedir(dd);
        }
        log_msg(LOG_DEBUG, "append: stored base=%s in %s (new=%d cur=%d)",
                base, md, nn, nc);
    }

    /* UIDs are assigned lazily by scans, so APPEND names its own UID now:
     * APPENDUID must be exactly the message just stored, not "uidnext - 1"
     * read from the file, which is wrong as soon as another session appends
     * concurrently or the target is not the selected mailbox (C-15). */
    int selected_here = (s->state == 2 && strcmp(md, s->maildir) == 0 && !s->readonly);
    long v = 0, un = 0, newuid = 0;
    if (maildir_uid_assign(md, (const char *[]){ base }, 1, &newuid, &v, &un) < 0)
        newuid = 0;

    /* the session view follows when appending into the selected mailbox */
    if (selected_here) {
        MailMsg *tmsgs = NULL;
        int tn = 0;
        if (maildir_scan_ex(md, &tmsgs, &tn, 1, NULL, NULL) == 0) {
            maildir_free_msgs(s->msgs);
            s->msgs = tmsgs;
            s->nmsgs = tn;
            int recent = 0;
            for (int i = 0; i < s->nmsgs; i++)
                if (s->msgs[i].recent)
                    recent++;
            write_fmt(s->fd, "* %d EXISTS\r\n", s->nmsgs);
            write_fmt(s->fd, "* %d RECENT\r\n", recent);
        }
    }
    pc_free(folder);
    if (newuid > 0)
        write_fmt(s->fd, "%s OK [APPENDUID %ld %ld] APPEND completed\r\n",
                  tag, v, newuid);
    else
        write_fmt(s->fd, "%s OK APPEND completed\r\n", tag);
}

/* ------------------------------------------------------------------ */
/* LIST / LSUB / STATUS                                                */
/* ------------------------------------------------------------------ */
static void cmd_list(Sess *s, PC *pc, const char *tag)
{
    char *ref = pc_astring(pc, NULL);
    char *pat = pc_astring(pc, NULL);
    if (!ref || !pat) {
        pc_free(ref);
        pc_free(pat);
        write_fmt(s->fd, "%s BAD Bad LIST arguments\r\n", tag);
        return;
    }
    if (!*pat) {
        write_fmt(s->fd, "* LIST (\\Noselect) \".\" \"\"\r\n");
        pc_free(ref);
        pc_free(pat);
        write_fmt(s->fd, "%s OK LIST completed\r\n", tag);
        return;
    }
    char full[700];
    snprintf(full, sizeof full, "%s%s", ref, pat);
    folder_decode(full, sizeof full);    /* match against UTF-8 names */
    char **names = NULL;
    int n = 0;
    maildir_list_folders(s->cfg, s->user, &names, &n);
    for (int i = 0; i < n; i++) {
        if (!wildmatch(full, names[i], '.'))
            continue;
        int has = 0;
        size_t bl = strlen(names[i]);
        for (int j = 0; j < n; j++)
            if (j != i && strlen(names[j]) > bl &&
                names[j][bl] == '.' &&
                strncmp(names[j], names[i], bl) == 0)
                has = 1;
        const char *attr = has ? "\\HasChildren" : "\\HasNoChildren";
        /* RFC 6154 SPECIAL-USE: fixed special folder names advertise their
         * role so clients (Outlook/Thunderbird) bind them automatically */
        const char *spat = NULL;
        static const char *const spnames[] = {
            "已发送邮件", "草稿", "垃圾邮件", "已删除邮件",
        };
        static const char *const spattrs[] = {
            "\\Sent", "\\Drafts", "\\Junk", "\\Trash",
        };
        for (size_t si = 0; si < sizeof spnames / sizeof spnames[0]; si++)
            if (!has && !strcmp(names[i], spnames[si])) {
                spat = spattrs[si];
                break;
            }
        Buf en = {0};
        folder_encode(names[i], &en);
        Buf line = {0};
        buf_append(&line, "* LIST (", 8);
        buf_append(&line, spat ? spat : attr,
                   strlen(spat ? spat : attr));
        buf_append(&line, ") \".\" ", 6);
        buf_qstr(&line, en.d ? en.d : "");
        buf_append(&line, "\r\n", 2);
        write_all(s->fd, line.d, line.len);
        buf_free(&line);
        buf_free(&en);
    }
    for (int i = 0; i < n; i++)
        free(names[i]);
    free(names);
    pc_free(ref);
    pc_free(pat);
    write_fmt(s->fd, "%s OK LIST completed\r\n", tag);
}

static void cmd_status(Sess *s, PC *pc, const char *tag)
{
    char *folder = pc_astring(pc, NULL);
    if (folder)
        folder_norm(&folder);
    if (!folder) {
        write_fmt(s->fd, "%s BAD Bad STATUS arguments\r\n", tag);
        return;
    }
    char md[1100];
    if (maildir_folder_path(s->cfg, s->user, folder, md, sizeof md) < 0 ||
        !maildir_folder_exists(md)) {
        pc_free(folder);
        write_fmt(s->fd, "%s NO No such mailbox\r\n", tag);
        return;
    }
    char items[8][24];
    int ni = 0;
    pc_skipsp(pc);
    int paren = 0;
    if (pc->pos < pc->len && pc->s[pc->pos] == '(') {
        paren = 1;
        pc->pos++;
    }
    for (;;) {
        pc_skipsp(pc);
        if (pc->pos >= pc->len)
            break;
        if (pc->s[pc->pos] == ')') {
            pc->pos++;
            break;
        }
        char w[24];
        if (!pc_word(pc, w, sizeof w) || ni >= 8)
            break;
        str_upper(w);
        snprintf(items[ni++], 24, "%s", w);
    }
    (void)paren;
    MailMsg *msgs = NULL;
    int nn = 0;
    long v = 0, un = 0;
    maildir_scan_ex(md, &msgs, &nn, 0, &v, &un);
    int rec = 0, unseen = 0;
    for (int i = 0; i < nn; i++) {
        if (msgs[i].recent)
            rec++;
        if (!(msgs[i].flags & MF_SEEN))
            unseen++;
    }
    Buf b = {0};
    buf_append(&b, "* STATUS ", 9);
    char canon[300];
    if (!strcasecmp(folder, "INBOX"))
        snprintf(canon, sizeof canon, "INBOX");
    else
        snprintf(canon, sizeof canon, "%s", folder);
    buf_qstr(&b, canon);
    buf_append(&b, " (", 2);
    for (int i = 0; i < ni; i++) {
        if (i)
            buf_append(&b, " ", 1);
        if (!strcmp(items[i], "MESSAGES"))
            buf_appendf(&b, "MESSAGES %d", nn);
        else if (!strcmp(items[i], "RECENT"))
            buf_appendf(&b, "RECENT %d", rec);
        else if (!strcmp(items[i], "UIDNEXT"))
            buf_appendf(&b, "UIDNEXT %ld", un);
        else if (!strcmp(items[i], "UIDVALIDITY"))
            buf_appendf(&b, "UIDVALIDITY %ld", v);
        else if (!strcmp(items[i], "UNSEEN"))
            buf_appendf(&b, "UNSEEN %d", unseen);
    }
    buf_append(&b, ")\r\n", 3);
    write_all(s->fd, b.d, b.len);
    buf_free(&b);
    maildir_free_msgs(msgs);
    pc_free(folder);
    write_fmt(s->fd, "%s OK STATUS completed\r\n", tag);
}

/* ------------------------------------------------------------------ */
/* SELECT / CLOSE / EXPUNGE                                            */
/* ------------------------------------------------------------------ */
static void cmd_select(Sess *s, PC *pc, const char *tag, int examine)
{
    char *folder = pc_astring(pc, NULL);
    if (folder)
        folder_norm(&folder);
    char md[1100];
    if (!folder || maildir_folder_path(s->cfg, s->user, folder, md, sizeof md) < 0 ||
        !maildir_folder_exists(md)) {
        pc_free(folder);
        write_fmt(s->fd, "%s NO No such mailbox\r\n", tag);
        return;
    }
    MailMsg *msgs = NULL;
    int nn = 0;
    long v = 0, un = 0;
    if (maildir_scan_ex(md, &msgs, &nn, examine ? 0 : 1, &v, &un) < 0) {
        pc_free(folder);
        write_fmt(s->fd, "%s NO Mailbox scan failed\r\n", tag);
        return;
    }
    if (s->msgs)
        maildir_free_msgs(s->msgs);
    s->msgs = msgs;
    s->nmsgs = nn;
    s->readonly = examine;
    snprintf(s->maildir, sizeof s->maildir, "%s", md);
    snprintf(s->folder, sizeof s->folder, "%s", folder);
    pc_free(folder);
    s->state = 2;
    int recent = 0, first_unseen = 0;
    for (int i = 0; i < nn; i++) {
        if (s->msgs[i].recent)
            recent++;
        if (!first_unseen && !(s->msgs[i].flags & MF_SEEN))
            first_unseen = i + 1;
    }
    write_str(s->fd, "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n");
    write_fmt(s->fd, "* %d EXISTS\r\n", nn);
    write_fmt(s->fd, "* %d RECENT\r\n", recent);
    if (first_unseen)
        write_fmt(s->fd, "* OK [UNSEEN %d] First unseen message\r\n", first_unseen);
    if (examine)
        write_str(s->fd, "* OK [PERMANENTFLAGS ()] Read-only mailbox\r\n");
    else
        write_str(s->fd, "* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted "
                         "\\Seen \\Draft \\*)] Flags permitted\r\n");
    write_fmt(s->fd, "* OK [UIDVALIDITY %ld] UIDs valid\r\n", v);
    write_fmt(s->fd, "* OK [UIDNEXT %ld] Predicted next UID\r\n", un);
    write_fmt(s->fd, "%s OK [%s] %s completed\r\n", tag,
              examine ? "READ-ONLY" : "READ-WRITE",
              examine ? "EXAMINE" : "SELECT");
}

static void cmd_close(Sess *s, PC *pc, const char *tag, int expunge)
{
    (void)pc;
    if (s->state < 2) {
        write_fmt(s->fd, "%s BAD No mailbox selected\r\n", tag);
        return;
    }
    if (expunge && !s->readonly) {
        for (int i = 0; i < s->nmsgs; i++)
            if (s->msgs[i].flags & MF_DELETED)
                maildir_expunge_base(s->maildir, s->msgs[i].base);
    }
    maildir_free_msgs(s->msgs);
    s->msgs = NULL;
    s->nmsgs = 0;
    s->state = 1;
    write_fmt(s->fd, "%s OK %s completed\r\n", tag, expunge ? "CLOSE" : "UNSELECT");
}

static void cmd_expunge(Sess *s, PC *pc, const char *tag)
{
    (void)pc;
    if (s->state < 2) {
        write_fmt(s->fd, "%s BAD No mailbox selected\r\n", tag);
        return;
    }
    if (s->readonly) {
        write_fmt(s->fd, "%s NO Mailbox is read-only\r\n", tag);
        return;
    }
    /* emit in descending original sequence numbers, then rebuild the array */
    for (int i = s->nmsgs - 1; i >= 0; i--) {
        if (s->msgs[i].flags & MF_DELETED) {
            if (maildir_expunge_base(s->maildir, s->msgs[i].base) == 0)
                write_fmt(s->fd, "* %d EXPUNGE\r\n", i + 1);
        }
    }
    int w = 0;
    for (int i = 0; i < s->nmsgs; i++)
        if (!(s->msgs[i].flags & MF_DELETED))
            s->msgs[w++] = s->msgs[i];
    s->nmsgs = w;
    write_fmt(s->fd, "%s OK EXPUNGE completed\r\n", tag);
}

/* UID EXPUNGE (RFC 4315, advertised via UIDPLUS): permanently remove the
 * messages that are BOTH flagged \Deleted AND inside the given UID set —
 * unlike plain EXPUNGE this cannot race another client's \Deleted marks.
 * With the retention soft-delete the underlying files move to the audit
 * area rather than being unlinked. */
static void cmd_uid_expunge(Sess *s, PC *pc, const char *tag)
{
    if (s->state < 2) {
        write_fmt(s->fd, "%s BAD No mailbox selected\r\n", tag);
        return;
    }
    if (s->readonly) {
        write_fmt(s->fd, "%s NO Mailbox is read-only\r\n", tag);
        return;
    }
    pc_skipsp(pc);
    char *set = pc_astring(pc, NULL);
    long nmax = uidmax_of(s);
    char *mask = malloc((size_t)nmax + 2);
    if (!set || !mask || parse_seqset(set, nmax, mask) < 0) {
        free(set);
        free(mask);
        write_fmt(s->fd, "%s BAD Bad UID EXPUNGE sequence set\r\n", tag);
        return;
    }
    free(set);
    /* descending original sequence numbers so client-side renumbering works */
    for (int i = s->nmsgs - 1; i >= 0; i--) {
        long key = s->msgs[i].uid;
        if (key < 1 || key > nmax || !mask[key])
            continue;
        if (s->msgs[i].flags & MF_DELETED) {
            if (maildir_expunge_base(s->maildir, s->msgs[i].base) == 0)
                write_fmt(s->fd, "* %d EXPUNGE\r\n", i + 1);
        }
    }
    int w = 0;
    for (int i = 0; i < s->nmsgs; i++)
        if (!(s->msgs[i].flags & MF_DELETED))
            s->msgs[w++] = s->msgs[i];
    s->nmsgs = w;
    write_fmt(s->fd, "%s OK UID EXPUNGE completed\r\n", tag);
}

/* ------------------------------------------------------------------ */
/* folder management                                                   */
/* ------------------------------------------------------------------ */
static void cmd_create(Sess *s, PC *pc, const char *tag)
{
    char *folder = pc_astring(pc, NULL);
    if (folder)
        folder_norm(&folder);
    if (!folder || !valid_foldername(folder) || !strcasecmp(folder, "INBOX")) {
        pc_free(folder);
        write_fmt(s->fd, "%s NO Invalid or reserved mailbox name\r\n", tag);
        return;
    }
    char md[1100];
    if (maildir_folder_path(s->cfg, s->user, folder, md, sizeof md) < 0) {
        pc_free(folder);
        write_fmt(s->fd, "%s NO Invalid mailbox name\r\n", tag);
        return;
    }
    if (maildir_folder_exists(md)) {
        pc_free(folder);
        write_fmt(s->fd, "%s NO Mailbox already exists\r\n", tag);
        return;
    }
    int rc = maildir_ensure(md);
    pc_free(folder);
    write_fmt(s->fd, "%s %s CREATE completed\r\n", tag, rc == 0 ? "OK" : "NO");
}

static void cmd_delete(Sess *s, PC *pc, const char *tag)
{
    char *folder = pc_astring(pc, NULL);
    if (folder)
        folder_norm(&folder);
    if (!folder || !strcasecmp(folder, "INBOX")) {
        pc_free(folder);
        write_fmt(s->fd, "%s NO INBOX cannot be deleted\r\n", tag);
        return;
    }
    char md[1100];
    if (maildir_folder_path(s->cfg, s->user, folder, md, sizeof md) < 0 ||
        !maildir_folder_exists(md)) {
        pc_free(folder);
        write_fmt(s->fd, "%s NO No such mailbox\r\n", tag);
        return;
    }
    int rc = rmtree(md);
    pc_free(folder);
    write_fmt(s->fd, "%s %s DELETE completed\r\n", tag, rc == 0 ? "OK" : "NO");
}

static void cmd_rename(Sess *s, PC *pc, const char *tag)
{
    char *oldf = pc_astring(pc, NULL);
    char *newf = pc_astring(pc, NULL);
    if (oldf)
        folder_norm(&oldf);
    if (newf)
        folder_norm(&newf);
    if (!oldf || !newf || !strcasecmp(oldf, "INBOX")) {
        pc_free(oldf);
        pc_free(newf);
        write_fmt(s->fd, "%s NO Cannot rename INBOX\r\n", tag);
        return;
    }
    char omd[1100], nmd[1100];
    if (maildir_folder_path(s->cfg, s->user, oldf, omd, sizeof omd) < 0 ||
        maildir_folder_path(s->cfg, s->user, newf, nmd, sizeof nmd) < 0 ||
        !maildir_folder_exists(omd) || maildir_folder_exists(nmd)) {
        pc_free(oldf);
        pc_free(newf);
        write_fmt(s->fd, "%s NO Invalid mailbox names\r\n", tag);
        return;
    }
    /* ensure parent dirs of the new name exist */
    char parent[1100];
    snprintf(parent, sizeof parent, "%s", nmd);
    char *slash = strrchr(parent, '/');
    if (slash) {
        *slash = 0;
        mkdir_p(parent);
    }
    int rc = rename(omd, nmd);
    pc_free(oldf);
    pc_free(newf);
    write_fmt(s->fd, "%s %s RENAME completed\r\n", tag, rc == 0 ? "OK" : "NO");
}

/* ------------------------------------------------------------------ */
/* authentication                                                      */
/* ------------------------------------------------------------------ */
/* C-7: a connection that keeps guessing passwords is hung up on after
 * this many failures; across connections the per-address counter in
 * authfail.c takes over (it is shared with POP3) */
#define MAX_AUTHFAILS_CONN 3

/* answer the tagged command with NO, say BYE and have the main loop close */
static void imap_refuse_and_close(Sess *s, const char *tag, const char *why)
{
    write_fmt(s->fd, "%s NO [AUTHENTICATIONFAILED] %s\r\n", tag, why);
    write_fmt(s->fd, "* BYE %s\r\n", why);
    s->close_now = 1;
}

static void imap_login_core(Sess *s, const char *tag, const char *user,
                            const char *pass)
{
    /* strip a local-domain suffix first: the maildir path and the session
     * user must use the bare username, not "user@domain" */
    char norm[256];
    const char *nu = auth_normalize_login(s->cfg, user, norm, sizeof norm);
    char u[128];
    snprintf(u, sizeof u, "%.127s", nu);
    str_lower(u);

    /* an address with too many recent failures is turned away before the
     * password is even looked at; the attempt is not counted either */
    int wait = authfail_blocked(s->cfg, s->peer);
    if (wait > 0) {
        log_msg(LOG_INFO, "imap: login for %s from %s blocked (%ds left)",
                u, s->peer, wait);
        char why[128];
        snprintf(why, sizeof why,
                 "Too many failed login attempts; try again in %d seconds", wait);
        imap_refuse_and_close(s, tag, why);
        return;
    }
    if (auth_check(s->cfg, u, pass)) {
        char md[1100];
        if (maildir_ensure_folder(s->cfg, u, "", md, sizeof md) < 0) {
            write_fmt(s->fd, "%s NO Storage failure\r\n", tag);
            return;
        }
        snprintf(s->user, sizeof s->user, "%s", u);
        s->state = 1;
        {
            /* provision RFC 6154 special folders once per login (idempotent) */
            char root[600];
            if (maildir_user_root(s->cfg, u, root, sizeof root) == 0)
                maildir_ensure_specials(root);
        }
        log_msg(LOG_INFO, "imap: %s logged in from %s", u, s->peer);
        char caps[256];
        build_caps(caps, sizeof caps);
        write_fmt(s->fd, "%s OK [CAPABILITY %s] LOGIN completed\r\n",
                  tag, caps);
    } else {
        authfail_record(s->cfg, s->peer);
        s->authfails++;
        log_msg(LOG_INFO, "imap: auth failure for %s from %s", u, s->peer);
        if (s->authfails >= MAX_AUTHFAILS_CONN)
            imap_refuse_and_close(s, tag, "Too many authentication failures");
        else
            write_fmt(s->fd, "%s NO [AUTHENTICATIONFAILED] Invalid credentials\r\n",
                      tag);
    }
}

static void cmd_login(Sess *s, PC *pc, const char *tag)
{
    char *user = pc_astring(pc, NULL);
    char *pass = pc_astring(pc, NULL);
    if (!user || !pass) {
        pc_free(user);
        pc_free(pass);
        write_fmt(s->fd, "%s BAD LOGIN requires username and password\r\n", tag);
        return;
    }
    imap_login_core(s, tag, user, pass);
    pc_free(user);
    pc_free(pass);
}

static void cmd_authenticate(Sess *s, PC *pc, const char *tag)
{
    char mech[32];
    if (!pc_word(pc, mech, sizeof mech)) {
        write_fmt(s->fd, "%s BAD Missing mechanism\r\n", tag);
        return;
    }
    str_upper(mech);
    if (strcmp(mech, "PLAIN")) {
        write_fmt(s->fd, "%s NO Only PLAIN authentication is supported\r\n", tag);
        return;
    }
    char b64[1200];
    pc_skipsp(pc);
    if (!pc_end(pc)) {
        char *tok = pc_astring(pc, NULL);
        if (!tok) {
            write_fmt(s->fd, "%s BAD Bad credentials\r\n", tag);
            return;
        }
        snprintf(b64, sizeof b64, "%s", tok);
        pc_free(tok);
    } else {
        write_str(s->fd, "+ \r\n");
        char line[1200];
        if (rbuf_readline(&s->rb, line, sizeof line) < 0)
            return;
        if (!strcmp(line, "*")) {
            write_fmt(s->fd, "%s NO Authentication cancelled\r\n", tag);
            return;
        }
        snprintf(b64, sizeof b64, "%s", line);
    }
    char dec[900];
    int dl = base64_decode(b64, strlen(b64), dec, sizeof dec - 1);
    if (dl < 0) {
        write_fmt(s->fd, "%s BAD Invalid base64\r\n", tag);
        return;
    }
    dec[dl] = 0;
    char *authcid = NULL, *pass = NULL;
    for (int i = 0; i < dl; i++) {
        if (dec[i] == 0) {
            if (!authcid) {
                authcid = dec + i + 1;
            } else {
                pass = dec + i + 1;
                break;
            }
        }
    }
    if (!authcid || !pass || !*authcid) {
        write_fmt(s->fd, "%s NO Bad PLAIN response\r\n", tag);
        return;
    }
    imap_login_core(s, tag, authcid, pass);
}

/* ------------------------------------------------------------------ */
/* main loop                                                           */
/* ------------------------------------------------------------------ */
void imap_serve(int fd, const Config *cfg, int implicit_tls)
{
    set_sock_timeouts(fd, 1800);
    tls_conn_reset();
    Sess s;
    memset(&s, 0, sizeof s);
    s.fd = fd;
    s.cfg = cfg;
    rbuf_init(&s.rb, fd);
    struct sockaddr_in sa;
    socklen_t sl = sizeof sa;
    if (getpeername(fd, (struct sockaddr *)&sa, &sl) == 0)
        inet_ntop(AF_INET, &sa.sin_addr, s.peer, sizeof s.peer);
    log_msg(LOG_INFO, "imap: connection from %s%s", s.peer,
            implicit_tls ? " (implicit TLS)" : "");

    if (implicit_tls) {
        if (tls_accept_conn(fd) != 0)
            return;
        log_msg(LOG_INFO, "imap: TLS session from %s", s.peer);
    }

    char caps[256];
    build_caps(caps, sizeof caps);
    write_fmt(fd, "* OK [CAPABILITY %s] cmail IMAP4rev1 server ready\r\n",
              caps);

    Buf cmd = {0};
    int quit = 0;
    while (!quit) {
        int rc = read_command(&s, &cmd);
        if (rc == -2) {
            write_str(fd, "* BYE Message too large\r\n");
            break;
        }
        if (rc < 0)
            break;
        PC pc = { cmd.d, cmd.len, 0 };
        char tag[128], name[32];
        if (!pc_word(&pc, tag, sizeof tag)) {
            write_str(fd, "* BAD Missing tag\r\n");
            continue;
        }
        if (!pc_word(&pc, name, sizeof name)) {
            write_fmt(fd, "%s BAD Missing command\r\n", tag);
            continue;
        }
        str_upper(name);
        /* command trace: makes client-sync problems diagnosable from the
         * journal alone (which commands each session actually issues).
         * LOGIN/AUTHENTICATE arguments are credentials — never logged. */
        if (strcmp(name, "LOGIN") && strcmp(name, "AUTHENTICATE"))
            log_msg(LOG_DEBUG, "imap: %s cmd %s %s %.200s",
                    s.user[0] ? s.user : "(pre-auth)", tag, name,
                    pc.len > pc.pos ? pc.s + pc.pos : "");
        else
            log_msg(LOG_DEBUG, "imap: %s cmd %s %s",
                    s.user[0] ? s.user : "(pre-auth)", tag, name);

        if (!strcmp(name, "CAPABILITY")) {
            char caps2[256];
            build_caps(caps2, sizeof caps2);
            write_fmt(fd, "* CAPABILITY %s\r\n%s OK CAPABILITY completed\r\n",
                      caps2, tag);
        } else if (!strcmp(name, "NOOP")) {
            /* RFC 3501 5.4: NOOP is the vehicle for pending untagged
             * responses. Clients that hold a long session with NOOP
             * keepalives (Outlook without IDLE) rely on it to notice
             * new or removed mail without a re-SELECT. Diff the selected
             * mailbox against the session view: report vanished messages
             * as EXPUNGE (highest sequence first) and growth as
             * EXISTS/RECENT. */
            if (s.state == 2 && !s.readonly) {
                MailMsg *msgs = NULL;
                int nn = 0;
                if (maildir_scan_ex(s.maildir, &msgs, &nn, 0, NULL, NULL) == 0) {
                    int gone = 0, added = 0;
                    for (int i = 0; i < s.nmsgs; i++) {
                        int found = 0;
                        for (int j = 0; j < nn; j++)
                            if (!strcmp(msgs[j].base, s.msgs[i].base)) {
                                found = 1;
                                break;
                            }
                        if (!found)
                            gone++;
                    }
                    for (int j = 0; j < nn; j++) {
                        int found = 0;
                        for (int i = 0; i < s.nmsgs; i++)
                            if (!strcmp(msgs[i].base, s.msgs[j].base)) {
                                found = 1;
                                break;
                            }
                        if (!found)
                            added++;
                    }
                    if (gone || added) {
                        for (int i = s.nmsgs - 1; i >= 0; i--) {
                            int found = 0;
                            for (int j = 0; j < nn; j++)
                                if (!strcmp(msgs[j].base, s.msgs[i].base)) {
                                    found = 1;
                                    break;
                                }
                            if (!found)
                                write_fmt(s.fd, "* %d EXPUNGE\r\n", i + 1);
                        }
                        int rec = 0;
                        for (int j = 0; j < nn; j++)
                            if (msgs[j].recent)
                                rec++;
                        write_fmt(s.fd, "* %d EXISTS\r\n", nn);
                        write_fmt(s.fd, "* %d RECENT\r\n", rec);
                        maildir_free_msgs(s.msgs);
                        s.msgs = msgs;
                        s.nmsgs = nn;
                    } else {
                        maildir_free_msgs(msgs);
                    }
                }
            }
            write_fmt(fd, "%s OK NOOP completed\r\n", tag);
        } else if (!strcmp(name, "LOGOUT")) {
            write_fmt(fd, "* BYE cmail IMAP server logging out\r\n");
            write_fmt(fd, "%s OK LOGOUT completed\r\n", tag);
            quit = 1;
        } else if (!strcmp(name, "ID")) {
            write_fmt(fd, "* ID NIL\r\n%s OK ID completed\r\n", tag);
        } else if (!strcmp(name, "NAMESPACE")) {
            write_fmt(fd, "* NAMESPACE ((\"\" \".\")) NIL NIL\r\n"
                          "%s OK NAMESPACE completed\r\n", tag);
        } else if (!strcmp(name, "STARTTLS")) {
            if (tls_conn_active()) {
                write_fmt(fd, "%s BAD TLS already active\r\n", tag);
            } else if (!tls_ready()) {
                write_fmt(fd, "%s NO TLS not available\r\n", tag);
            } else {
                write_fmt(fd, "%s OK Begin TLS negotiation now\r\n", tag);
                if (tls_accept_conn(fd) != 0) {
                    quit = 1; /* handshake broken: close the connection */
                } else {
                    rbuf_discard_buffered(&s.rb);
                    log_msg(LOG_INFO, "imap: STARTTLS established from %s",
                            s.peer);
                }
            }
        } else if (!strcmp(name, "LOGIN")) {
            cmd_login(&s, &pc, tag);
        } else if (!strcmp(name, "AUTHENTICATE")) {
            cmd_authenticate(&s, &pc, tag);
        } else if (s.state == 0) {
            write_fmt(fd, "%s NO Please authenticate first\r\n", tag);
        } else if (!strcmp(name, "SELECT")) {
            cmd_select(&s, &pc, tag, 0);
        } else if (!strcmp(name, "EXAMINE")) {
            cmd_select(&s, &pc, tag, 1);
        } else if (!strcmp(name, "LIST") || !strcmp(name, "LSUB")) {
            cmd_list(&s, &pc, tag);
        } else if (!strcmp(name, "STATUS")) {
            cmd_status(&s, &pc, tag);
        } else if (!strcmp(name, "CREATE")) {
            cmd_create(&s, &pc, tag);
        } else if (!strcmp(name, "DELETE")) {
            cmd_delete(&s, &pc, tag);
        } else if (!strcmp(name, "RENAME")) {
            cmd_rename(&s, &pc, tag);
        } else if (!strcmp(name, "SUBSCRIBE") || !strcmp(name, "UNSUBSCRIBE")) {
            write_fmt(fd, "%s OK %s completed\r\n", tag, name);
        } else if (!strcmp(name, "APPEND")) {
            cmd_append(&s, &pc, tag);
        } else if (!strcmp(name, "UID")) {
            char sub[32];
            if (!pc_word(&pc, sub, sizeof sub)) {
                write_fmt(fd, "%s BAD Missing UID subcommand\r\n", tag);
            } else {
                str_upper(sub);
                if (!strcmp(sub, "FETCH"))
                    cmd_fetch(&s, &pc, tag, 1);
                else if (!strcmp(sub, "STORE"))
                    cmd_store(&s, &pc, tag, 1);
                else if (!strcmp(sub, "SEARCH"))
                    cmd_search(&s, &pc, tag, 1);
                else if (!strcmp(sub, "COPY"))
                    cmd_copy(&s, &pc, tag, 1, 0);
                else if (!strcmp(sub, "MOVE"))
                    cmd_copy(&s, &pc, tag, 1, 1);
                else if (!strcmp(sub, "EXPUNGE"))
                    cmd_uid_expunge(&s, &pc, tag);
                else
                    write_fmt(fd, "%s BAD Unknown UID subcommand\r\n", tag);
            }
        } else if (s.state < 2) {
            write_fmt(fd, "%s BAD No mailbox selected\r\n", tag);
        } else if (!strcmp(name, "FETCH")) {
            cmd_fetch(&s, &pc, tag, 0);
        } else if (!strcmp(name, "STORE")) {
            cmd_store(&s, &pc, tag, 0);
        } else if (!strcmp(name, "SEARCH")) {
            cmd_search(&s, &pc, tag, 0);
        } else if (!strcmp(name, "COPY")) {
            cmd_copy(&s, &pc, tag, 0, 0);
        } else if (!strcmp(name, "MOVE")) {
            cmd_copy(&s, &pc, tag, 0, 1);
        } else if (!strcmp(name, "EXPUNGE")) {
            cmd_expunge(&s, &pc, tag);
        } else if (!strcmp(name, "CLOSE")) {
            cmd_close(&s, &pc, tag, 1);
        } else if (!strcmp(name, "UNSELECT")) {
            cmd_close(&s, &pc, tag, 0);
        } else {
            write_fmt(fd, "%s BAD Unknown command\r\n", tag);
        }
        if (s.close_now)   /* e.g. too many failed logins on this connection */
            break;
    }
    if (s.msgs)
        maildir_free_msgs(s.msgs);
    buf_free(&cmd);
    tls_conn_close();
    log_msg(LOG_INFO, "imap: connection from %s closed", s.peer);
}
