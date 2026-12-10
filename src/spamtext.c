/* spamtext.c - the readable text of a message, for the decision model.
 *
 * spam_classify() used to hand the API the raw message truncated to 16 KiB.
 * Bodies stayed base64 / quoted-printable encoded — a model can decode
 * them, but it spends its thinking time on that — an 8-bit body in a legacy
 * charset was not even valid JSON input, and a mail whose attachment
 * precedes its text part showed the API nothing but attachment bytes: a
 * normal mail with a 12 KB picture was judged "junk" for it.
 *
 * spam_text_extract() builds what a mail client displays instead:
 *   - a header block: Subject/From/To/... first with their RFC 2047 words
 *     decoded, then the remaining headers except signatures and transport
 *     encoding, bounded to 4 KiB;
 *   - the text/plain parts, decoded and converted to UTF-8 — or the
 *     text/html parts with the markup stripped when there is no plain one;
 *   - one closing line naming the attachments that were left out.
 * The result is at most `cap` bytes, valid UTF-8 and free of NUL bytes: it
 * travels inside a JSON string. (From a cap of 64 bytes up; a smaller one,
 * or a message that cannot be parsed, gets its raw prefix, the way every
 * message used to.)
 *
 * spam_fields_extract() hands the same message over as separate fields —
 * subject, from, body, the line naming the attachments — for a server
 * that reads a structured state and tokenizes it to a fixed context: the
 * Jev-compatible protocol. The fields together are kept to an estimated
 * ST_STATE_TOKENS tokens, so that the server need not cut the state.
 */
#include "common.h"
#include <iconv.h>

#define ST_HDR_MAX      4096   /* header block budget when the cap allows      */
#define ST_HDR_VAL_MAX   500   /* one Subject/From/... value (bytes)           */
#define ST_HDR_LINE_MAX  300   /* one remaining header line (bytes)            */
#define ST_NOTE_RESERVE  300   /* kept free for the "attachments not shown" line */
#define ST_NOTE_ITEMS      5   /* attachments named in that line               */
#define ST_FIELDS_MAX     96   /* header fields kept for the secondary pass    */
#define ST_FIELD_VAL_MAX 1024  /* one unfolded header value                    */
#define ST_WORD_MAX      600   /* text of one RFC 2047 encoded word            */
#define ST_TAG_SCAN     2048   /* longest markup tag still taken as a tag      */
#define ST_RAW_MIN        64   /* below this cap the raw prefix is returned    */

/* the structured state of the Jev-compatible protocol (spam_fields_extract)
 * and what it may cost the server in tokens. laya-multilingual reads 1024
 * tokens and its longest question here takes 58 of them; the rest is
 * estimated below, because the server cuts what does not fit — silently,
 * as far as this side can tell */
#define ST_STATE_TOKENS   900   /* the whole state, in estimated tokens      */
#define ST_STATE_FIXED     25   /* of which: the JSON keys and punctuation   */
#define ST_JEV_FIELD_MAX   240   /* the subject and the from field (bytes)    */
#define ST_JEV_ATT_MAX     300   /* the attachment line (bytes)               */
#define ST_ADDR_CHAR        45   /* an address or a link: a token for a digit  */
#define ST_ADDR_FIXED      200   /* in it, this for any other character and    */
                                 /* this much for the whole of it              */
#define ST_RUN_MIN          12   /* from this length on, a run without a space */
                                 /* that mixes letters and digits is an id     */
/* the most bytes the body may take at that budget: Latin text, the kind
 * that costs the most tokens a byte */
#define ST_JEV_BODY_BYTES (ST_STATE_TOKENS * 100 / 28 + 8)

/* ------------------------------------------------------------------ */
/* output buffer with a hard cap                                       */
/* ------------------------------------------------------------------ */
typedef struct { char *d; size_t cap, used; } Out;

static void out_put(Out *o, const char *s, size_t n)
{
    for (size_t i = 0; i < n && o->used < o->cap; i++) {
        unsigned char c = (unsigned char)s[i];
        /* a NUL would end the JSON string this text travels in; the other
         * control characters carry nothing a classifier can read */
        if (!c || (c < 0x20 && c != '\t' && c != '\n' && c != '\r'))
            continue;
        o->d[o->used++] = (char)c;
    }
}

static void out_puts(Out *o, const char *s) { out_put(o, s, strlen(s)); }

static void out_fmt(Out *o, const char *fmt, ...)
{
    char s[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(s, sizeof s, fmt, ap);
    va_end(ap);
    out_puts(o, s);
}

/* ------------------------------------------------------------------ */
/* UTF-8                                                               */
/* ------------------------------------------------------------------ */

/* length of the valid UTF-8 sequence starting at s[0] (1..4), 0 when the
 * bytes there do not form one (bad lead byte, truncated, overlong,
 * surrogate, beyond U+10FFFF) */
static int utf8_len(const char *s, size_t avail)
{
    const unsigned char *p = (const unsigned char *)s;
    unsigned long cp;
    int n;
    if (avail == 0)
        return 0;
    if (p[0] < 0x80)
        return 1;
    if ((p[0] & 0xE0) == 0xC0) { n = 2; cp = p[0] & 0x1F; }
    else if ((p[0] & 0xF0) == 0xE0) { n = 3; cp = p[0] & 0x0F; }
    else if ((p[0] & 0xF8) == 0xF0) { n = 4; cp = p[0] & 0x07; }
    else
        return 0;
    if (avail < (size_t)n)
        return 0;
    for (int i = 1; i < n; i++) {
        if ((p[i] & 0xC0) != 0x80)
            return 0;
        cp = (cp << 6) | (p[i] & 0x3F);
    }
    if ((n == 2 && cp < 0x80) || (n == 3 && cp < 0x800) || (n == 4 && cp < 0x10000) ||
        cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
        return 0;
    return n;
}

static int utf8_valid(const char *s, size_t n)
{
    size_t i = 0;
    while (i < n) {
        int k = utf8_len(s + i, n - i);
        if (!k)
            return 0;
        i += (size_t)k;
    }
    return 1;
}

/* copy the valid sequences, one '?' per byte that does not start one */
static size_t utf8_fix(const char *in, size_t n, char *out, size_t cap)
{
    size_t i = 0, o = 0;
    while (i < n) {
        int k = utf8_len(in + i, n - i);
        if (k == 0) {
            if (o >= cap)
                break;
            out[o++] = '?';
            i++;
            continue;
        }
        if (o + (size_t)k > cap)
            break;
        memcpy(out + o, in + i, (size_t)k);
        o += (size_t)k;
        i += (size_t)k;
    }
    return o;
}

/* cut position n back to the start of the character it would split */
static size_t utf8_cut(const char *s, size_t n)
{
    while (n > 0 && (((unsigned char)s[n] & 0xC0) == 0x80))
        n--;
    return n;
}

/* drop a character cut in half when the cap ended the buffer (returns the
 * new length) */
static size_t utf8_tail(const char *s, size_t n)
{
    size_t k = n, cont = 0;
    while (k > 0 && (((unsigned char)s[k - 1] & 0xC0) == 0x80)) {
        k--;
        cont++;
    }
    if (k == 0)
        return cont ? 0 : n;
    unsigned char lead = (unsigned char)s[k - 1];
    size_t need = lead >= 0xF0 ? 3 : lead >= 0xE0 ? 2 : lead >= 0xC0 ? 1 : 0;
    if (need && cont < need)
        return k - 1;
    return n;
}

/* UTF-8 for one code point; out needs 4 bytes */
static size_t utf8_put(unsigned long cp, char *out)
{
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

/* decode one character: its length — 1 for a byte that starts no sequence
 * — and its code point (0xFFFD for such a byte) */
static int utf8_next(const char *s, size_t avail, unsigned long *cp)
{
    int n = utf8_len(s, avail);
    const unsigned char *p = (const unsigned char *)s;
    unsigned long v;
    if (!n) {
        *cp = 0xFFFD;
        return 1;
    }
    v = n == 2 ? (p[0] & 0x1F) : n == 3 ? (p[0] & 0x0F) : n == 4 ? (p[0] & 0x07) : p[0];
    for (int i = 1; i < n; i++)
        v = (v << 6) | (p[i] & 0x3F);
    *cp = v;
    return n;
}

/* CJK ideographs, kana and Hangul: scripts whose characters cost about one
 * token each, where Latin text costs about one token per four bytes */
static int is_cjk(unsigned long cp)
{
    return (cp >= 0x2E80 && cp <= 0x9FFF) || (cp >= 0xAC00 && cp <= 0xD7AF) ||
           (cp >= 0xF900 && cp <= 0xFAFF) || (cp >= 0xFF00 && cp <= 0xFFEF) ||
           (cp >= 0x20000 && cp <= 0x3FFFF);
}

static int is_digit(char c)
{
    return c >= '0' && c <= '9';
}

static int is_letter(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static int is_run_char(char c)
{
    return c > 0x20 && c < 0x7f;            /* ASCII, and no space */
}

/* the separators and signs of dates, times, card and order numbers, amounts:
 * next to a digit each is a token of its own */
#define ST_NUM_PUNCT " \n-:./,%+#()$"

/* one character. The numbers are what the tokenizer laya-multilingual ships
 * with was measured to charge, rounded up:
 *   - a CJK character 0.38-0.86 (zh 0.66, ja 0.38, ko 0.63), a symbol or
 *     punctuation of the same width (U+2000-U+2BFF: dashes, quotes, arrows,
 *     stars) about 0.88, a digit 0.97 — digits form no words — cost one
 *     token each, and so does every separator next to a digit;
 *   - a line break one token, two when another one follows it (two cost 3,
 *     five cost 9); the first space between two words is absorbed by the
 *     word after it, each further one is a token, as is a tab after a tab
 *     and a space at the end of a line;
 *   - any other byte 0.28 (Latin prose takes 0.17-0.18, the other scripts at
 *     most 0.78 of that); the byte a JSON string escape adds to a quote or
 *     a backslash is counted too */
static size_t char_cost100(const char *s, size_t n, size_t i)
{
    unsigned char c = (unsigned char)s[i];
    if (c >= 0x80) {
        unsigned long cp;
        int k = utf8_next(s + i, n - i, &cp);
        return k == 3 && (is_cjk(cp) || (cp >= 0x2000 && cp <= 0x2BFF)) ? 100
                                                                       : (size_t)k * 28;
    }
    if (is_digit(s[i]))
        return 100;
    if (strchr(ST_NUM_PUNCT, c) &&
        ((i > 0 && is_digit(s[i - 1])) || (i + 1 < n && is_digit(s[i + 1]))))
        return 100;
    switch (c) {
    case '\n':
        return i + 1 < n && s[i + 1] == '\n' ? 200 : 100;
    case '\r':
        return 100;
    case '\t':
        return i > 0 && (s[i - 1] == ' ' || s[i - 1] == '\t') ? 200 : 100;
    case ' ':
        return (i > 0 && (s[i - 1] == ' ' || s[i - 1] == '\t')) ||
                       (i + 1 < n && s[i + 1] == '\n')
                   ? 100 : 28;
    case '"':
    case '\\':
        return 56;
    }
    return 28;
}

/* a run of ASCII characters without a space while it is being measured:
 * what it holds so far — its length, its digits, what its characters cost
 * one by one (sum), and how many groups of letters and digits or of signs
 * it has — and what that makes it */
typedef struct {
    size_t r, digits, sum, groups;
    int letter, at, link, prev;
} Run;

/* the next character of the run, at k */
static void run_add(Run *u, const char *s, size_t n, size_t k)
{
    int alnum = is_digit(s[k]) || is_letter(s[k]);
    u->digits += (size_t)is_digit(s[k]);
    u->letter |= is_letter(s[k]);
    u->at |= s[k] == '@';
    u->sum += char_cost100(s, n, k);
    u->groups += (size_t)(u->r == 0 || alnum != u->prev);
    u->prev = alnum;
    u->r++;
    /* a link: a scheme, or "www." at the start */
    u->link |= (u->r >= 3 && s[k] == '/' && s[k - 1] == '/' && s[k - 2] == ':') ||
               (u->r == 4 && !strncasecmp(s + k - 3, "www.", 4));
}

/* what the run costs. The numbers are what the tokenizer laya-multilingual
 * ships with was measured to charge, rounded up:
 *   - an address, or a link: a digit one token, any other character 0.45,
 *     and two tokens for the whole of it (an address takes 0.37-0.56 a
 *     character, a link without digits 0.31-0.39, one with a number in it
 *     more — a forwarded header line full of addresses costs half as much
 *     again as prose);
 *   - a run of ST_RUN_MIN or more characters that mixes letters and digits
 *     and is neither — a tracking or order number, a key — a token a
 *     character, the most a character can cost (measured 0.69-0.90);
 *   - any other run its characters one by one (char_cost100), and at least
 *     one token for every group of letters and digits and every group of
 *     signs in it: "OK", ">" or "&nbsp;" between two spaces is one token,
 *     "e.g." four; a sign right after a word costs nothing more, and so does
 *     one long line of signs */
static size_t run_cost100(const Run *u)
{
    if (u->at || u->link)
        return u->digits * 100 + (u->r - u->digits) * ST_ADDR_CHAR + ST_ADDR_FIXED;
    if (u->r >= ST_RUN_MIN && u->digits && u->letter)
        return u->r * 100;
    return u->sum > u->groups * 100 ? u->sum : u->groups * 100;
}

/* the next piece of s at i: *len its length, the return value its cost in
 * hundredths of a token — a run as run_cost100 says, a character outside a
 * run (all its bytes) as char_cost100 */
static size_t piece_cost100(const char *s, size_t n, size_t i, int *len)
{
    if (is_run_char(s[i]) && (i == 0 || !is_run_char(s[i - 1]))) {
        Run u = { 0, 0, 0, 0, 0, 0, 0, 0 };
        size_t j = i;
        while (j < n && is_run_char(s[j]))
            run_add(&u, s, n, j++);
        *len = (int)u.r;
        return run_cost100(&u);
    }
    *len = 1;
    if ((unsigned char)s[i] >= 0x80) {      /* one character, all its bytes */
        unsigned long cp;
        *len = utf8_next(s + i, n - i, &cp);
    }
    return char_cost100(s, n, i);
}

static size_t est100(const char *s, size_t n)
{
    size_t t = 0;
    for (size_t i = 0; i < n; ) {
        int k;
        t += piece_cost100(s, n, i, &k);
        i += (size_t)k;
    }
    return t;
}

/* the longest prefix of s that costs at most budget100 hundredths of a
 * token, cut after a whole character; what is kept never costs more than
 * est100() then says it does */
static size_t fit_tokens(const char *s, size_t n, size_t budget100)
{
    size_t i = 0, t = 0;
    while (i < n) {
        int k;
        size_t c = piece_cost100(s, n, i, &k);
        if (t + c > budget100) {
            /* a piece that does not fit whole. Of a run, the stump of it that
             * does: from here on the stump is the end of the text — a few
             * letters of a word are one token, the start of an address two
             * more — so it grows only while it fits at that price, with its
             * last character seeing nothing after it and the one before it
             * seeing the new last one. Anything else is left out whole */
            Run u = { 0, 0, 0, 0, 0, 0, 0, 0 };
            for (; i < n && is_run_char(s[i]); i++) {
                Run v = u;
                if (v.r)
                    v.sum += char_cost100(s, n, i - 1) - char_cost100(s, i, i - 1);
                run_add(&v, s, i + 1, i);
                if (t + run_cost100(&v) > budget100)
                    break;
                u = v;
            }
            break;
        }
        t += c;
        i += (size_t)k;
    }
    return i;
}

#ifdef SPAMTEXT_TEST
/* the estimate itself, for the harness tests/test_spamtext.py builds */
size_t spamtext_est100(const char *s, size_t n) { return est100(s, n); }
size_t spamtext_fit(const char *s, size_t n, size_t budget100)
{
    return fit_tokens(s, n, budget100);
}
#endif

/* ------------------------------------------------------------------ */
/* charsets                                                            */
/* ------------------------------------------------------------------ */

/* lower-case, without quotes and whitespace; stops at the RFC 2231
 * language tag ("utf-8*en") and at a following parameter */
static void charset_norm(const char *cs, char *out, size_t cap)
{
    size_t o = 0;
    for (; *cs && o + 1 < cap; cs++) {
        unsigned char c = (unsigned char)*cs;
        if (c == '"' || c == '\'' || c == ' ' || c == '\t')
            continue;
        if (c == '*' || c == ';')
            break;
        out[o++] = (char)tolower(c);
    }
    out[o] = 0;
}

/* charsets that need no conversion */
static int is_utf8(const char *cs)
{
    return !strcmp(cs, "utf-8") || !strcmp(cs, "utf8");
}

/* charsets that need no iconv: ASCII and Latin-1 mapped byte for byte
 * (see utf8_or_latin1) */
static int is_latin1_family(const char *cs)
{
    static const char *const names[] = {
        "", "us-ascii", "ascii", "iso-8859-1", "iso8859-1", "iso_8859-1",
        "latin1", "latin-1", "ansi_x3.4-1968", "cp819", "ibm819", NULL
    };
    for (int i = 0; names[i]; i++)
        if (!strcmp(cs, names[i]))
            return 1;
    return 0;
}

/* what iconv calls a few labels that need a superset to accept what real
 * mailers put under them (NULL: the name as given) */
static const char *iconv_alias(const char *cs)
{
    static const struct { const char *label, *name; } a[] = {
        /* labelled GB2312, holding GBK or GB18030 characters */
        { "gb2312", "GB18030" },   { "gbk", "GB18030" },
        { "gb_2312-80", "GB18030" }, { "csgb2312", "GB18030" },
        { "iso-ir-58", "GB18030" }, { "cp936", "GB18030" },
        { "ks_c_5601-1987", "EUC-KR" }, { "ks_c_5601", "EUC-KR" },
        { "ksc5601", "EUC-KR" },   { "iso-ir-149", "EUC-KR" },
        { "windows-31j", "CP932" }, { "ms_kanji", "SHIFT_JIS" },
        { "x-sjis", "SHIFT_JIS" },
        { "unicode-1-1-utf-8", "UTF-8" }, { "unicode-2-0-utf-8", "UTF-8" },
    };
    for (size_t i = 0; i < sizeof a / sizeof a[0]; i++)
        if (!strcmp(cs, a[i].label))
            return a[i].name;
    return NULL;
}

/* UTF-8 declared as ASCII / Latin-1 is common (mailers that leave the
 * charset out, or label 8-bit UTF-8 "ISO-8859-1"): keep it when it is valid
 * UTF-8, map the rest as Latin-1 like the charset says */
static size_t utf8_or_latin1(const char *in, size_t n, char *out, size_t cap)
{
    if (utf8_valid(in, n))
        return utf8_fix(in, n, out, cap);
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c < 0x80) {
            if (o >= cap)
                break;
            out[o++] = (char)c;
        } else {
            if (o + 2 > cap)
                break;
            out[o++] = (char)(0xC0 | (c >> 6));
            out[o++] = (char)(0x80 | (c & 0x3F));
        }
    }
    return o;
}

/* convert n bytes declared in `charset` to UTF-8 (at most cap bytes, always
 * ending on a character boundary). An unknown charset keeps whatever is
 * valid UTF-8 already; a byte the source charset rejects becomes '?'. */
static size_t to_utf8(const char *charset, const char *in, size_t n,
                      char *out, size_t cap)
{
    char cs[80];
    charset_norm(charset, cs, sizeof cs);
    if (is_utf8(cs))
        return utf8_fix(in, n, out, cap);
    if (is_latin1_family(cs))
        return utf8_or_latin1(in, n, out, cap);

    const char *alias = iconv_alias(cs);
    iconv_t cd = iconv_open("UTF-8", alias ? alias : cs);
    if (cd == (iconv_t)-1 && alias)
        cd = iconv_open("UTF-8", cs);
    if (cd == (iconv_t)-1)
        return utf8_fix(in, n, out, cap);

    char *ip = (char *)in, *op = out;
    size_t left = n, room = cap;
    while (left && room) {
        if (iconv(cd, &ip, &left, &op, &room) != (size_t)-1)
            break;
        if (errno != EILSEQ)
            break;                   /* E2BIG: out full · EINVAL: truncated tail */
        *op++ = '?';
        room--;
        ip++;
        left--;
    }
    iconv_close(cd);
    return (size_t)(op - out);
}

/* ------------------------------------------------------------------ */
/* transfer encodings and RFC 2047 words                               */
/* ------------------------------------------------------------------ */

static int st_b64val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int st_hexval(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    return (tolower(c) - 'a') + 10;
}

/* undo the transfer encoding of a part's body: at most `cap` bytes */
static size_t decode_te(const MimeNode *n, const char *base, char *out, size_t cap)
{
    const unsigned char *src = (const unsigned char *)base + n->body_off;
    size_t len = n->body_len, o = 0, i = 0;
    if (!strcmp(n->encoding, "BASE64")) {
        unsigned acc = 0;
        int bits = 0;
        for (; i < len && o < cap; i++) {
            if (src[i] == '=')
                break;                       /* padding */
            int v = st_b64val(src[i]);
            if (v < 0)
                continue;                    /* line breaks, stray bytes */
            acc = (acc << 6) | (unsigned)v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out[o++] = (char)((acc >> bits) & 0xFF);
            }
        }
    } else if (!strcmp(n->encoding, "QUOTED-PRINTABLE")) {
        for (; i < len && o < cap; i++) {
            unsigned char c = src[i];
            if (c == '=' && i + 1 < len) {
                if (src[i + 1] == '\r' && i + 2 < len && src[i + 2] == '\n') {
                    i += 2;                  /* soft line break */
                    continue;
                }
                if (src[i + 1] == '\n' || src[i + 1] == '\r') {
                    i += 1;
                    continue;
                }
                if (i + 2 < len && isxdigit(src[i + 1]) && isxdigit(src[i + 2])) {
                    c = (unsigned char)((st_hexval(src[i + 1]) << 4) | st_hexval(src[i + 2]));
                    i += 2;
                }
            }
            out[o++] = (char)c;
        }
    } else {                                 /* 7BIT / 8BIT / anything else: as is */
        size_t cpy = len < cap ? len : cap;
        memcpy(out, src, cpy);
        o = cpy;
    }
    return o;
}

/* decode one "=?charset?B|Q?text?=" word to UTF-8; 0 when it is malformed */
static size_t decode_word(const char *cs, size_t cslen, char enc, const char *txt,
                          size_t tlen, char *out, size_t cap)
{
    char csb[80], norm[80], raw[ST_WORD_MAX + 4];
    size_t rn = 0;
    if (cslen == 0 || cslen >= sizeof csb || tlen > ST_WORD_MAX)
        return 0;
    memcpy(csb, cs, cslen);
    csb[cslen] = 0;
    if (enc == 'B' || enc == 'b') {
        unsigned acc = 0;
        int bits = 0;
        for (size_t i = 0; i < tlen; i++) {
            if (txt[i] == '=')
                break;                       /* padding */
            int v = st_b64val((unsigned char)txt[i]);
            if (v < 0)
                continue;                    /* a folded word leaves a space here */
            acc = (acc << 6) | (unsigned)v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                raw[rn++] = (char)((acc >> bits) & 0xFF);
            }
        }
    } else if (enc == 'Q' || enc == 'q') {
        for (size_t i = 0; i < tlen; i++) {
            char c = txt[i];
            if (c == '_')
                c = ' ';
            else if (c == '=' && i + 2 < tlen && isxdigit((unsigned char)txt[i + 1]) &&
                     isxdigit((unsigned char)txt[i + 2])) {
                c = (char)((st_hexval((unsigned char)txt[i + 1]) << 4) |
                           st_hexval((unsigned char)txt[i + 2]));
                i += 2;
            }
            raw[rn++] = c;
        }
    } else {
        return 0;
    }
    charset_norm(csb, norm, sizeof norm);
    return to_utf8(norm, raw, rn, out, cap);
}

/* decode the RFC 2047 encoded words of a header value (unfolded, NUL-
 * terminated) into valid UTF-8 */
static void rfc2047_decode(const char *in, char *out, size_t cap)
{
    size_t n = strlen(in), i = 0, o = 0;
    while (i < n && o + 4 < cap) {
        if (in[i] == '=' && i + 1 < n && in[i + 1] == '?') {
            /* =?charset?B|Q?text?= — Outlook folds a word before its final
             * "?=", so whitespace is allowed in between */
            const char *q1 = memchr(in + i + 2, '?', n - i - 2);
            const char *enc = q1 ? q1 + 1 : NULL;
            const char *txt = (enc && enc + 1 < in + n && enc[1] == '?') ? enc + 2 : NULL;
            const char *close = NULL, *eq = NULL;   /* the "?" and "=" that end the word */
            for (const char *q = txt; q && q + 1 < in + n; q++) {
                if (q[0] != '?')
                    continue;
                const char *e = q + 1;
                while (e < in + n && (*e == ' ' || *e == '\t'))
                    e++;
                if (e < in + n && *e == '=') {
                    close = q;
                    eq = e;
                    break;
                }
            }
            if (close) {
                char word[ST_WORD_MAX * 3 + 8];
                size_t wn = decode_word(in + i + 2, (size_t)(q1 - (in + i + 2)), *enc,
                                        txt, (size_t)(close - txt), word, sizeof word);
                if (wn) {
                    if (o + wn < cap) {
                        memcpy(out + o, word, wn);
                        o += wn;
                    }
                    i = (size_t)(eq - in) + 1;
                    /* whitespace between two encoded words is not text
                     * (RFC 2047 6.2) */
                    size_t s = i;
                    while (s < n && (in[s] == ' ' || in[s] == '\t'))
                        s++;
                    if (s + 1 < n && in[s] == '=' && in[s + 1] == '?')
                        i = s;
                    continue;
                }
            }
        }
        int k = utf8_len(in + i, n - i);
        if (k == 0) {
            out[o++] = '?';
            i++;
            continue;
        }
        if (o + (size_t)k >= cap)
            break;
        memcpy(out + o, in + i, (size_t)k);
        o += (size_t)k;
        i += (size_t)k;
    }
    out[o] = 0;
}

/* ------------------------------------------------------------------ */
/* headers                                                             */
/* ------------------------------------------------------------------ */

typedef struct {
    char name[64];
    char value[ST_FIELD_VAL_MAX];   /* unfolded, truncated */
} HField;

static void field_append(HField *f, const char *s, size_t n)
{
    size_t have = strlen(f->value);
    if (have + 1 >= sizeof f->value)
        return;
    f->value[have++] = ' ';
    snprintf(f->value + have, sizeof f->value - have, "%.*s", (int)n, s);
}

/* the fields of a header block [0, hlen), each with its continuation lines
 * joined by one space */
static int parse_fields(const char *h, size_t hlen, HField *fl, int maxf)
{
    int n = 0, cur = -1;
    size_t i = 0;
    while (i < hlen && n < maxf) {
        size_t e = i;
        while (e < hlen && h[e] != '\n')
            e++;
        size_t le = e;                      /* end of the line, CRLF excluded */
        if (le > i && h[le - 1] == '\r')
            le--;
        if (le == i)
            break;                          /* blank line: end of the block */
        if (h[i] == ' ' || h[i] == '\t') {  /* continuation */
            if (cur >= 0)
                field_append(&fl[cur], h + i, le - i);
            i = e + 1;
            continue;
        }
        cur = -1;
        const char *colon = memchr(h + i, ':', le - i);
        if (colon) {
            size_t nl = (size_t)(colon - (h + i));
            if (nl > 0 && nl < sizeof fl[0].name) {
                size_t vs = i + nl + 1;
                while (vs < le && (h[vs] == ' ' || h[vs] == '\t'))
                    vs++;
                cur = n++;
                memcpy(fl[cur].name, h + i, nl);
                fl[cur].name[nl] = 0;
                /* a field name is an ASCII token; anything else a damaged
                 * message put there would leave the text invalid UTF-8 */
                for (size_t k = 0; k < nl; k++) {
                    unsigned char c = (unsigned char)fl[cur].name[k];
                    if (c < 0x21 || c > 0x7E)
                        fl[cur].name[k] = '?';
                }
                snprintf(fl[cur].value, sizeof fl[cur].value, "%.*s", (int)(le - vs), h + vs);
            }
        }
        i = e + 1;
    }
    return n;
}

static void emit_headers(Out *o, const HField *fl, int nf)
{
    /* the headers a reader looks at first */
    static const struct { const char *name; size_t vmax; } prio[] = {
        { "Subject", ST_HDR_VAL_MAX }, { "From", ST_HDR_VAL_MAX },
        { "Reply-To", ST_HDR_VAL_MAX }, { "To", ST_HDR_VAL_MAX },
        { "Cc", ST_HDR_VAL_MAX }, { "Date", 120 }, { "Message-ID", 120 },
        { "X-Mailer", 120 }, { "User-Agent", 160 },
    };
    /* signatures nobody can check here, transport bookkeeping, and the
     * headers that describe the encodings this module undoes */
    static const char *const skip[] = {
        "DKIM-Signature", "DomainKey-Signature", "ARC-Seal",
        "ARC-Message-Signature", "ARC-Authentication-Results", "Return-Path",
        "MIME-Version", "Content-Type", "Content-Transfer-Encoding",
        "Content-Disposition", "Content-ID", NULL
    };
    char dec[ST_HDR_VAL_MAX * 3 + 8];

    for (size_t p = 0; p < sizeof prio / sizeof prio[0] && o->used < o->cap; p++) {
        for (int i = 0; i < nf; i++) {
            if (strcasecmp(fl[i].name, prio[p].name))
                continue;
            rfc2047_decode(fl[i].value, dec, sizeof dec);
            size_t vn = strlen(dec);
            if (vn > prio[p].vmax)
                vn = utf8_cut(dec, prio[p].vmax);
            out_fmt(o, "%s: ", prio[p].name);
            out_put(o, dec, vn);
            out_put(o, "\n", 1);
            break;
        }
    }

    /* the rest in their original order; of the Received chain the two hops
     * closest to this server are enough to show where the mail came from */
    int received = 0;
    for (int i = 0; i < nf; i++) {
        const HField *f = &fl[i];
        int listed = 0;
        for (size_t p = 0; p < sizeof prio / sizeof prio[0] && !listed; p++)
            listed = !strcasecmp(f->name, prio[p].name);
        for (int s = 0; skip[s] && !listed; s++)
            listed = !strcasecmp(f->name, skip[s]);
        if (listed)
            continue;
        if (!strcasecmp(f->name, "Received") && ++received > 2)
            continue;
        rfc2047_decode(f->value, dec, sizeof dec);
        size_t vn = strlen(dec);
        if (vn > ST_HDR_LINE_MAX)
            vn = utf8_cut(dec, ST_HDR_LINE_MAX);
        if (o->used + strlen(f->name) + vn + 3 > o->cap)
            continue;                 /* no room for the whole line */
        out_fmt(o, "%s: ", f->name);
        out_put(o, dec, vn);
        out_put(o, "\n", 1);
    }
}

/* one header field as a single line: its RFC 2047 words decoded, line ends
 * and tabs turned into spaces, both ends trimmed, at most cap bytes */
static void field_text(const HField *fl, int nf, const char *name,
                       char *out, size_t cap)
{
    Out o = { out, cap, 0 };
    for (int i = 0; i < nf; i++) {
        if (strcasecmp(fl[i].name, name))
            continue;
        char dec[ST_HDR_VAL_MAX * 3 + 8];
        rfc2047_decode(fl[i].value, dec, sizeof dec);
        for (const char *p = dec; *p; p++) {
            char c = *p == '\r' || *p == '\n' || *p == '\t' ? ' ' : *p;
            out_put(&o, &c, 1);
        }
        break;
    }
    o.used = utf8_tail(o.d, o.used);
    size_t b0 = 0;
    while (b0 < o.used && (o.d[b0] == ' ' || o.d[b0] == '\t'))
        b0++;
    while (o.used > b0 && (o.d[o.used - 1] == ' ' || o.d[o.used - 1] == '\t'))
        o.used--;
    memmove(o.d, o.d + b0, o.used - b0);
    o.d[o.used] = 0;
}

/* ------------------------------------------------------------------ */
/* body text                                                           */
/* ------------------------------------------------------------------ */

static int ci_neq(const char *a, size_t n, const char *b)
{
    return strlen(b) == n && !strncasecmp(a, b, n);
}

/* value of `key` in the "; k=v; k2="v2"" tail of a Content-Type /
 * Content-Disposition value */
static void param_get(const char *v, const char *key, char *out, size_t cap)
{
    out[0] = 0;
    const char *p = strchr(v, ';');
    size_t kl = strlen(key);
    while (p && p[1]) {
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            p++;
        const char *eq = strchr(p, '=');
        if (!eq)
            return;
        const char *end = eq + 1;
        int quoted = 0;
        while (*end) {
            if (*end == '"' && (end == eq + 1 || end[-1] != '\\'))
                quoted = !quoted;
            else if (*end == ';' && !quoted)
                break;
            end++;
        }
        if ((size_t)(eq - p) == kl && ci_neq(p, kl, key)) {
            const char *a = eq + 1, *z = end;
            while (z > a && (z[-1] == ' ' || z[-1] == '\t' || z[-1] == '\r' || z[-1] == '\n'))
                z--;
            if (z > a + 1 && *a == '"' && z[-1] == '"') {
                a++;
                z--;
            }
            snprintf(out, cap, "%.*s", (int)(z - a), a);
            return;
        }
        p = *end ? end : NULL;        /* on past the ';' */
    }
}

static void header_param(const char *base, const MimeNode *n, const char *header,
                         const char *key, char *out, size_t cap)
{
    char v[1024];
    mime_header_get(base, n->hdr_off, n->hdr_len, header, v, sizeof v);
    param_get(v, key, out, cap);
}

/* emit one byte of visible text: source whitespace becomes one space, and
 * never two line breaks in a row */
static void put_ws(char *out, size_t cap, size_t *o, char *last, char c)
{
    if (*o >= cap)
        return;
    if (c == ' ') {
        if (*last == ' ' || *last == '\n')
            return;
    } else if (c == '\n') {
        if (*last == '\n')
            return;
        if (*last == ' ')
            (*o)--;                   /* no space before a line break */
    }
    out[(*o)++] = c;
    *last = (unsigned char)c >= 0x80 ? 'x' : c;
}

static int is_block_tag(const char *s, size_t n)
{
    static const char *const tags[] = {
        "br", "p", "div", "tr", "td", "th", "li", "table", "ul", "ol",
        "blockquote", "hr", "dd", "dt", "pre", "title", "head", "body", "html",
        NULL
    };
    for (int i = 0; tags[i]; i++)
        if (ci_neq(s, n, tags[i]))
            return 1;
    return n == 2 && tolower((unsigned char)s[0]) == 'h' && s[1] >= '1' && s[1] <= '6';
}

/* the character(s) an HTML entity stands for; <0 when it is not one */
static int entity(const char *name, char *rep /* 4 bytes */)
{
    static const struct { const char *name; unsigned long cp; } tab[] = {
        { "amp", '&' },  { "lt", '<' },   { "gt", '>' },   { "quot", '"' },
        { "apos", '\'' }, { "nbsp", ' ' }, { "ensp", ' ' }, { "emsp", ' ' },
        { "thinsp", ' ' },
        { "copy", 0xA9 }, { "reg", 0xAE }, { "trade", 0x2122 },
        { "hellip", 0x2026 }, { "ldots", 0x2026 },
        { "mdash", 0x2014 }, { "ndash", 0x2013 },
        { "lsquo", 0x2018 }, { "rsquo", 0x2019 },
        { "ldquo", 0x201C }, { "rdquo", 0x201D },
        { "laquo", 0xAB }, { "raquo", 0xBB }, { "middot", 0xB7 },
        { "bull", 0x2022 }, { "deg", 0xB0 }, { "plusmn", 0xB1 },
        { "times", 0xD7 }, { "divide", 0xF7 }, { "euro", 0x20AC },
        { "pound", 0xA3 }, { "yen", 0xA5 }, { "cent", 0xA2 },
        { "sect", 0xA7 }, { "para", 0xB6 }, { "dagger", 0x2020 },
        { "permil", 0x2030 },
        { "zwnj", 0 }, { "zwj", 0 }, { "lrm", 0 }, { "rlm", 0 },
    };
    if (name[0] == '#') {
        char *end;
        int hex = name[1] == 'x' || name[1] == 'X';
        unsigned long cp = strtoul(name + (hex ? 2 : 1), &end, hex ? 16 : 10);
        if (*end || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
            return -1;
        return (int)utf8_put(cp, rep);
    }
    for (size_t i = 0; i < sizeof tab / sizeof tab[0]; i++)
        if (!strcasecmp(name, tab[i].name))
            return tab[i].cp ? (int)utf8_put(tab[i].cp, rep) : 0;
    return -1;
}

/* the visible text of an HTML document (UTF-8 in and out) */
static size_t html_to_text(const char *in, size_t n, char *out, size_t cap)
{
    size_t i = 0, o = 0;
    char last = 0;
    while (i < n && o < cap) {
        char c = in[i];
        if (c == '<') {
            if (n - i >= 4 && !strncasecmp(in + i, "<!--", 4)) {    /* comment */
                size_t j = i + 4;
                while (j + 2 < n && strncmp(in + j, "-->", 3))
                    j++;
                i = j + 2 < n ? j + 3 : n;
                continue;
            }
            size_t a = i + 1;
            int closing = a < n && in[a] == '/';
            if (closing)
                a++;
            size_t b = a;
            while (b < n && isalnum((unsigned char)in[b]))
                b++;
            size_t nm = b - a;
            /* "<3", "<https://…>": markup starts with a letter and has a
             * delimiter after its name */
            if (!nm || !isalpha((unsigned char)in[a]) ||
                (b < n && !strchr("> \t\r\n/", in[b]))) {
                put_ws(out, cap, &o, &last, '<');
                i++;
                continue;
            }
            size_t lim = b + ST_TAG_SCAN < n ? b + ST_TAG_SCAN : n;
            const char *gt = memchr(in + b, '>', lim - b);
            if (!gt) {                      /* no '>' in sight: plain text */
                put_ws(out, cap, &o, &last, '<');
                i++;
                continue;
            }
            i = (size_t)(gt - in) + 1;
            /* what script and style elements contain is not text either */
            if (!closing && nm && (ci_neq(in + a, nm, "script") ||
                                   ci_neq(in + a, nm, "style"))) {
                for (size_t j = i; j + 2 + nm <= n; j++) {
                    if (in[j] != '<' || in[j + 1] != '/' ||
                        strncasecmp(in + j + 2, in + a, nm))
                        continue;
                    size_t c2 = j + 2 + nm;
                    if (c2 < n && !strchr("> \t\r\n/", in[c2]))
                        continue;
                    size_t l2 = c2 + ST_TAG_SCAN < n ? c2 + ST_TAG_SCAN : n;
                    const char *g2 = memchr(in + c2, '>', l2 - c2);
                    if (g2)
                        i = (size_t)(g2 - in) + 1;
                    break;
                }
                continue;
            }
            if (is_block_tag(in + a, nm))
                put_ws(out, cap, &o, &last, '\n');
            continue;
        }
        if (c == '&') {
            char name[16], rep[4];
            size_t k = 0;
            int rl = -1;
            while (k < sizeof name - 1 && i + 1 + k < n && in[i + 1 + k] != ';' &&
                   !isspace((unsigned char)in[i + 1 + k]) && in[i + 1 + k] != '&')
                k++;
            if (k > 0 && i + 1 + k < n && in[i + 1 + k] == ';') {
                memcpy(name, in + i + 1, k);
                name[k] = 0;
                rl = entity(name, rep);
                if (rl >= 0)
                    i += k + 2;             /* "&" name ";" */
            }
            if (rl < 0) {                   /* a plain ampersand */
                rep[0] = '&';
                rl = 1;
                i++;
            }
            for (int t = 0; t < rl; t++)
                put_ws(out, cap, &o, &last, rep[t]);
            continue;
        }
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            put_ws(out, cap, &o, &last, ' ');
            i++;
            continue;
        }
        put_ws(out, cap, &o, &last, c);    /* UTF-8 bytes pass one by one */
        i++;
    }
    return o;
}

/* plain text as is, with line ends unified and at most one blank line in a
 * row; spaces are held back until something follows them, so none is left
 * at the end of a line */
static size_t plain_to_text(const char *in, size_t n, char *out, size_t cap)
{
    size_t i = 0, o = 0, pending = 0;
    int nl = 0;                            /* line breaks emitted in a row */
    for (; i < n && o < cap; i++) {
        char c = in[i];
        if (c == '\r')
            continue;                      /* CRLF and a lone CR both end a line */
        if (c == '\n') {
            pending = 0;
            if (nl < 2)
                out[o++] = '\n';
            nl++;
            continue;
        }
        if (c == ' ' || c == '\t') {
            if (pending < 32)
                pending++;
            continue;
        }
        for (; pending && o < cap; pending--)
            out[o++] = ' ';
        if (o >= cap)
            break;
        out[o++] = c;
        nl = 0;
    }
    return o;
}

static int has_text(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)s[i] > ' ')
            return 1;
    return 0;
}

/* ------------------------------------------------------------------ */
/* the MIME tree                                                       */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *base;
    Out *out;                 /* the body text */
    int html;                 /* pass 2: take the text/html parts instead */
    int nparts;               /* text parts written */
    int natt, natt_more;      /* attachments left out of the text */
    char items[ST_NOTE_ITEMS][240];
} Walk;

/* keep only what can be shown in the attachment line: for a MIME type the
 * token characters, for a file name anything but controls and brackets */
static void token_clean(char *s, size_t n, int is_name)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (is_name) {
            if (c >= 0x80)
                continue;                  /* a name may be UTF-8 */
            if (c < 0x20 || c == 0x7f || c == '"' || c == '[' || c == ']' || c == ';')
                s[i] = '_';
        } else if (!isalnum(c) && !strchr(".+-/", c)) {
            s[i] = '_';
        }
    }
}

static void human_size(size_t n, char *out, size_t cap)
{
    if (n < 1024)
        snprintf(out, cap, "%u B", (unsigned)n);
    else if (n < 1024U * 1024)
        snprintf(out, cap, "%u KB", (unsigned)((n + 512) / 1024));
    else
        snprintf(out, cap, "%u.%u MB", (unsigned)(n / (1024U * 1024)),
                 (unsigned)((n % (1024U * 1024)) * 10 / (1024U * 1024)));
}

static void note_attachment(const MimeNode *n, Walk *w)
{
    if (n->content_id[0])                 /* inline resource of the HTML part */
        return;
    if (w->natt >= ST_NOTE_ITEMS) {
        w->natt_more++;
        return;
    }
    char name[160], dec[ST_HDR_VAL_MAX * 3 + 8], type[132], size[24], nm[64];
    header_param(w->base, n, "Content-Disposition", "filename", name, sizeof name);
    if (!name[0])
        header_param(w->base, n, "Content-Type", "name", name, sizeof name);
    rfc2047_decode(name, dec, sizeof dec);
    size_t ln = strlen(dec);
    if (ln > 60)
        ln = utf8_cut(dec, 60);
    memcpy(nm, dec, ln);
    nm[ln] = 0;
    snprintf(type, sizeof type, "%s/%s", n->type, n->subtype);
    token_clean(type, strlen(type), 0);
    token_clean(nm, ln, 1);
    size_t bytes = n->body_len;
    /* the line break in front of the next boundary is not attachment data */
    if (bytes && w->base[n->body_off + bytes - 1] == '\n')
        bytes--;
    if (bytes && w->base[n->body_off + bytes - 1] == '\r')
        bytes--;
    if (!strcmp(n->encoding, "BASE64"))
        bytes = bytes * 3 / 4;            /* what the attachment decodes to */
    human_size(bytes, size, sizeof size);
    snprintf(w->items[w->natt], sizeof w->items[0], "%s%s%s (%s)",
             type, ln ? " " : "", nm, size);
    w->natt++;
}

/* decode one text part (transfer encoding, charset, whitespace or markup)
 * and append it to the body text */
static void emit_part(const MimeNode *n, Walk *w)
{
    size_t cap = w->out->cap - w->out->used;
    if (cap < 16)
        return;                           /* nothing worth starting */
    char *raw = malloc(cap), *utf = malloc(cap * 3 + 8), *txt = malloc(cap);
    if (raw && utf && txt) {
        char cs[80];
        size_t rn = decode_te(n, w->base, raw, cap);
        header_param(w->base, n, "Content-Type", "charset", cs, sizeof cs);
        size_t un = to_utf8(cs, raw, rn, utf, cap * 3 + 8);
        size_t tn = w->html ? html_to_text(utf, un, txt, cap)
                            : plain_to_text(utf, un, txt, cap);
        tn = utf8_tail(txt, tn);          /* the cap may have cut a character */
        if (has_text(txt, tn)) {
            if (w->nparts++)
                out_put(w->out, "\n\n", 2);
            out_put(w->out, txt, tn);
        }
    }
    free(raw);
    free(utf);
    free(txt);
}

static void walk(const MimeNode *n, Walk *w)
{
    if (n->is_multipart) {
        for (int i = 0; i < n->nchildren; i++)
            walk(n->children[i], w);
        return;
    }
    if (n->child) {                        /* message/rfc822: a forwarded mail */
        walk(n->child, w);
        return;
    }
    int is_text = !strcasecmp(n->type, "text");
    int is_html = is_text && !strcasecmp(n->subtype, "html");
    if (is_text) {
        if (is_html == w->html)
            emit_part(n, w);
        return;
    }
    if (!w->html)
        note_attachment(n, w);             /* counted once, in the first pass */
}

/* the message as a MIME tree. One that starts with the blank line that
 * should end the headers has no headers at all: it is one text part, and
 * `*bare` is that part (nothing to free). Returns NULL when the message
 * cannot be parsed. */
static MimeNode *parse_message(const char *msg, size_t len, MimeNode *bare,
                               int *is_bare)
{
    *is_bare = 0;
    if (!len)
        return NULL;
    if (msg[0] == '\n' || (msg[0] == '\r' && len > 1 && msg[1] == '\n')) {
        memset(bare, 0, sizeof *bare);
        snprintf(bare->type, sizeof bare->type, "text");
        snprintf(bare->subtype, sizeof bare->subtype, "plain");
        snprintf(bare->encoding, sizeof bare->encoding, "7BIT");
        bare->body_off = msg[0] == '\r' ? 2 : 1;
        bare->body_len = len - bare->body_off;
        *is_bare = 1;
        return bare;
    }
    return mime_parse(msg, len, 0, len);
}

char *spam_text_extract(const char *msg, size_t len, size_t cap)
{
    char *out = malloc(cap + 1);
    if (!out)
        return NULL;
    /* below ST_RAW_MIN there is no room to structure anything */
    MimeNode bare;
    int is_bare = 0;
    MimeNode *root = cap >= ST_RAW_MIN ? parse_message(msg, len, &bare, &is_bare)
                                       : NULL;
    if (!root) {
        size_t n = len < cap ? len : cap;  /* not parseable: the raw prefix, as before */
        size_t k = 0;
        for (; k < n && msg[k]; k++)
            out[k] = msg[k];               /* a NUL would cut the JSON string short */
        out[k] = 0;
        return out;
    }
    Out o = { out, cap, 0 };
    Walk w;
    memset(&w, 0, sizeof w);
    w.base = msg;

    /* 1. the header block */
    char hbuf[ST_HDR_MAX];
    size_t hmax = cap / 2 < ST_HDR_MAX ? cap / 2 : ST_HDR_MAX;
    HField *fl = calloc(ST_FIELDS_MAX, sizeof *fl);
    if (fl) {
        Out ho = { hbuf, hmax, 0 };
        emit_headers(&ho, fl, parse_fields(msg, root->hdr_len, fl, ST_FIELDS_MAX));
        out_put(&o, hbuf, utf8_tail(hbuf, ho.used));   /* its cap may cut a character */
        free(fl);
    }
    out_put(&o, "\n", 1);

    /* 2. the body: the decoded text parts, in what the header block and the
     *    closing attachment line leave of the cap */
    size_t room = cap > o.used + ST_NOTE_RESERVE + 16
                      ? cap - o.used - ST_NOTE_RESERVE - 16 : 0;
    char *body = room ? malloc(room) : NULL;
    if (body) {
        Out bo = { body, room, 0 };
        w.out = &bo;
        walk(root, &w);
        if (!w.nparts) {                   /* no plain text anywhere: the HTML then */
            w.html = 1;
            walk(root, &w);
        }
        size_t b0 = 0;
        while (b0 < bo.used && (body[b0] == ' ' || body[b0] == '\t' ||
                                body[b0] == '\n' || body[b0] == '\r'))
            b0++;
        /* its cap may have cut a character */
        out_put(&o, body + b0, utf8_tail(body, bo.used) - b0);
        free(body);
    }
    if (root != &bare)
        mime_free(root);

    /* 3. what was left out */
    if (w.natt) {
        out_puts(&o, "\n[attachments not shown: ");
        for (int i = 0; i < w.natt; i++) {
            if (i)
                out_puts(&o, "; ");
            out_puts(&o, w.items[i]);
        }
        if (w.natt_more)
            out_fmt(&o, "; +%d more", w.natt_more);
        out_puts(&o, "]\n");
    }
    o.used = utf8_tail(o.d, o.used);
    o.d[o.used] = 0;
    return o.d;
}

/* ------------------------------------------------------------------ */
/* the message as fields (the Jev-compatible state)                    */
/* ------------------------------------------------------------------ */

int spam_fields_extract(const char *msg, size_t len,
                        char **osubject, char **ofrom, char **obody, char **oatts)
{
    *osubject = *ofrom = *obody = *oatts = NULL;
    char sub[ST_JEV_FIELD_MAX + 1], frm[ST_JEV_FIELD_MAX + 1];
    char att[ST_JEV_ATT_MAX + 1];
    sub[0] = frm[0] = att[0] = 0;
    char *raw = malloc(ST_JEV_BODY_BYTES + 1);
    if (!raw)
        return -1;
    Out ro = { raw, ST_JEV_BODY_BYTES, 0 };

    MimeNode bare;
    int is_bare = 0;
    MimeNode *root = parse_message(msg, len, &bare, &is_bare);
    Walk w;
    memset(&w, 0, sizeof w);
    w.base = msg;
    w.out = &ro;
    if (root) {
        HField *fl = calloc(ST_FIELDS_MAX, sizeof *fl);
        if (fl) {
            int nf = parse_fields(msg, root->hdr_len, fl, ST_FIELDS_MAX);
            field_text(fl, nf, "Subject", sub, sizeof sub - 1);
            field_text(fl, nf, "From", frm, sizeof frm - 1);
            free(fl);
        }
        walk(root, &w);
        if (!w.nparts) {                   /* no plain text anywhere: the HTML then */
            w.html = 1;
            walk(root, &w);
        }
        if (!is_bare)
            mime_free(root);
    } else {
        /* not parseable: the raw prefix is all there is. A byte that starts
         * no character becomes '?', so the state stays valid UTF-8 */
        for (size_t i = 0; i < len && ro.used < ro.cap && msg[i]; ) {
            int k = utf8_len(msg + i, len - i);
            if (k) {
                out_put(&ro, msg + i, (size_t)k);
                i += (size_t)k;
            } else {
                out_put(&ro, "?", 1);
                i++;
            }
        }
    }

    /* what was left out of the text */
    if (w.natt) {
        Out ao = { att, sizeof att - 1, 0 };
        out_puts(&ao, "[attachments not shown: ");
        for (int i = 0; i < w.natt; i++) {
            if (i)
                out_puts(&ao, "; ");
            out_puts(&ao, w.items[i]);
        }
        if (w.natt_more)
            out_fmt(&ao, "; +%d more", w.natt_more);
        out_puts(&ao, "]");
        ao.used = utf8_tail(ao.d, ao.used);
        ao.d[ao.used] = 0;
    }

    /* the body takes what the other fields leave of the budget */
    size_t budget = ST_STATE_TOKENS * 100 - ST_STATE_FIXED * 100
                  - est100(sub, strlen(sub)) - est100(frm, strlen(frm))
                  - est100(att, strlen(att));
    if (budget < 200 * 100)
        budget = 200 * 100;
    ro.used = utf8_tail(ro.d, ro.used);    /* the buffer cap may cut a character */
    size_t b0 = 0;                         /* no leading or trailing whitespace */
    while (b0 < ro.used && (raw[b0] == ' ' || raw[b0] == '\t' ||
                            raw[b0] == '\n' || raw[b0] == '\r'))
        b0++;
    while (ro.used > b0 && (raw[ro.used - 1] == ' ' || raw[ro.used - 1] == '\t' ||
                            raw[ro.used - 1] == '\n' || raw[ro.used - 1] == '\r'))
        ro.used--;
    memmove(raw, raw + b0, ro.used - b0);
    ro.used -= b0;                        /* what moved is all there is */
    ro.used = fit_tokens(raw, ro.used, budget);
    raw[ro.used] = 0;

    *obody = raw;
    *osubject = strdup(sub);
    *ofrom = strdup(frm);
    *oatts = strdup(att);
    if (!*osubject || !*ofrom || !*oatts) {
        free(*osubject);
        free(*ofrom);
        free(raw);
        free(*oatts);
        *osubject = *ofrom = *obody = *oatts = NULL;
        return -1;
    }
    return 0;
}
