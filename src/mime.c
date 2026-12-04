/* mime.c - MIME structure parser used by IMAP BODYSTRUCTURE and BODY[part] fetch.
 *
 * A node covers a region of the original buffer. For multipart nodes the
 * body is split on the boundary and each part is parsed recursively; for
 * message/rfc822 the body is parsed as an embedded message (child).
 */
#include "common.h"

/* case-insensitive memcmp */
static int ci_eq(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i]))
            return 0;
    return 1;
}

/* Extract an unfolded header value from header region [hoff, hoff+hlen).
 * Continuation lines (leading space/tab) are joined with a single space. */
void mime_header_get(const char *base, size_t hoff, size_t hlen,
                     const char *name, char *out, size_t cap)
{
    out[0] = 0;
    if (cap == 0)
        return;
    size_t namelen = strlen(name);
    const char *h = base + hoff;
    size_t hl = hlen;
    size_t i = 0;
    int matched = 0;
    size_t have = 0;
    while (i < hl) {
        /* find end of this line */
        size_t e = i;
        while (e < hl && h[e] != '\n')
            e++;
        size_t linestart = i;
        size_t lineend = e;             /* exclusive of '\n' */
        if (lineend > linestart && h[lineend - 1] == '\r')
            lineend--;
        if (lineend == linestart) {     /* blank line = end of headers */
            i = e + 1;
            if (matched)
                break;
            matched = 0;
            continue;
        }
        if (!matched) {
            if (lineend - linestart > namelen &&
                ci_eq(h + linestart, name, namelen) &&
                h[linestart + namelen] == ':') {
                matched = 1;
                size_t vs = linestart + namelen + 1;
                while (vs < lineend && (h[vs] == ' ' || h[vs] == '\t'))
                    vs++;
                /* append value of this first line */
                size_t avail = cap - 1 - have;
                size_t vn = lineend - vs;
                if (vn > avail)
                    vn = avail;
                memcpy(out + have, h + vs, vn);
                have += vn;
                out[have] = 0;
            }
        } else if (h[linestart] == ' ' || h[linestart] == '\t') {
            /* continuation */
            size_t vs = linestart;
            while (vs < lineend && (h[vs] == ' ' || h[vs] == '\t'))
                vs++;
            size_t avail = cap - 2 - have;
            size_t vn = lineend - vs;
            if (vn > avail)
                vn = avail;
            if (have < cap - 1) {
                out[have++] = ' ';
                memcpy(out + have, h + vs, vn);
                have += vn;
                out[have] = 0;
            }
        } else {
            matched = 0;
        }
        i = e + 1;
    }
    str_trim(out);
}

/* parse "type/sub; k=v; k2="v2"" into node fields */
static void parse_content_type(const char *v, MimeNode *n)
{
    snprintf(n->type, sizeof n->type, "text");
    snprintf(n->subtype, sizeof n->subtype, "plain");
    n->boundary[0] = 0;
    if (!v || !*v)
        return;
    char buf[512];
    snprintf(buf, sizeof buf, "%s", v);
    char *semi = strchr(buf, ';');
    if (semi)
        *semi = 0;
    str_trim(buf);
    str_lower(buf);
    char *slash = strchr(buf, '/');
    if (slash) {
        *slash = 0;
        snprintf(n->subtype, sizeof n->subtype, "%.63s", slash + 1);
        str_trim(n->subtype);
    }
    snprintf(n->type, sizeof n->type, "%.63s", buf);
    str_trim(n->type);

    /* scan params for boundary */
    if (!semi)
        return;
    char *p = semi + 1;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        char *eq = strchr(p, '=');
        if (!eq)
            break;
        *eq = 0;
        char key[64];
        snprintf(key, sizeof key, "%s", p);
        str_trim(key);
        str_lower(key);
        char *val = eq + 1;
        char *end = val;
        int inq = 0;
        while (*end) {
            if (*end == '"' && (end == val || end[-1] != '\\'))
                inq = !inq;
            else if (*end == ';' && !inq)
                break;
            end++;
        }
        char vbuf[256] = {0};
        size_t vn = (size_t)(end - val);
        if (vn >= sizeof vbuf)
            vn = sizeof vbuf - 1;
        memcpy(vbuf, val, vn);
        vbuf[vn] = 0;
        /* strip quotes */
        char *a = vbuf;
        if (*a == '"')
            a++;
        char *z = a + strlen(a);
        if (z > a && z[-1] == '"')
            z[-1] = 0;
        if (strcmp(key, "boundary") == 0)
            snprintf(n->boundary, sizeof n->boundary, "%.255s", a);
        p = end + (*end ? 1 : 0);
    }
}

static long count_lines(const char *base, size_t off, size_t len)
{
    long lines = 0;
    for (size_t i = 0; i < len; i++)
        if (base[off + i] == '\n')
            lines++;
    if (len > 0 && base[off + len - 1] != '\n')
        lines++;
    return lines;
}

/* C-6: bound MIME recursion — a deeply nested message is treated as an
 * opaque leaf past this depth instead of exhausting the stack */
#define MIME_MAX_DEPTH 32

static MimeNode *mime_parse_d(const char *base, size_t blen, size_t off,
                              size_t rlen, int depth);

/* split a multipart body into child nodes */
static void split_multipart(MimeNode *n, const char *base, size_t blen, int depth)
{
    char db[300];
    snprintf(db, sizeof db, "--%s", n->boundary);
    size_t dlen = strlen(db);
    size_t off = n->body_off, end = n->body_off + n->body_len;
    int in_part = 0;
    size_t part_start = 0;

    size_t i = off;
    while (i < end) {
        size_t e = i;
        while (e < blen && base[e] != '\n')
            e++;
        size_t cs = i, ce = e;
        if (ce > cs && base[ce - 1] == '\r')
            ce--;
        size_t ll = ce - cs;
        if (ll >= dlen && memcmp(base + cs, db, dlen) == 0) {
            int is_end = 0;
            if (ll >= dlen + 2 && base[cs + dlen] == '-' && base[cs + dlen + 1] == '-')
                is_end = 1;
            if (in_part) {
                MimeNode *child = mime_parse_d(base, blen, part_start,
                                               (cs > part_start ? cs - part_start : 0),
                                               depth + 1);
                if (child) {
                    MimeNode **nc = realloc(n->children,
                                            ((size_t)n->nchildren + 1) * sizeof(MimeNode *));
                    if (nc) {
                        n->children = nc;
                        n->children[n->nchildren++] = child;
                    } else {
                        mime_free(child);
                    }
                }
                in_part = 0;
            }
            if (is_end)
                break;
            in_part = 1;
            part_start = e + 1;
        }
        if (e >= blen)
            break;
        i = e + 1;
    }
    if (in_part) {
        MimeNode *child = mime_parse_d(base, blen, part_start,
                                       (end > part_start ? end - part_start : 0),
                                       depth + 1);
        if (child) {
            MimeNode **nc = realloc(n->children,
                                    ((size_t)n->nchildren + 1) * sizeof(MimeNode *));
            if (nc) {
                n->children = nc;
                n->children[n->nchildren++] = child;
            } else {
                mime_free(child);
            }
        }
    }
}

MimeNode *mime_parse(const char *base, size_t blen, size_t off, size_t rlen)
{
    return mime_parse_d(base, blen, off, rlen, 0);
}

static MimeNode *mime_parse_d(const char *base, size_t blen, size_t off,
                              size_t rlen, int depth)
{
    MimeNode *n = calloc(1, sizeof *n);
    if (!n)
        return NULL;
    if (off + rlen > blen) {
        free(n);
        return NULL;
    }
    /* find_blank_line() reports its hit as an offset from the pointer it is
     * given (base+off). Convert to an ABSOLUTE offset once here: the older
     * code mixed the two frames (`hdr_len = body_start - off`, body_off
     * stored relative), which produced underflowed header lengths and
     * misplaced bodies for every node with off > 0 — i.e. every multipart
     * part and every nested message (found via an ASan heap overread). */
    size_t rel = rlen;
    size_t body_start = off + rlen;   /* fallback: headers only, no body */
    if (find_blank_line(base + off, rlen, &rel))
        body_start = off + rel;
    n->hdr_off = off;
    n->hdr_len = body_start - off;    /* includes terminating blank line */
    n->body_off = body_start;
    n->body_len = off + rlen - body_start;
    n->lines = n->body_len ? count_lines(base, n->body_off, n->body_len) : 0;

    char ct[512];
    mime_header_get(base, n->hdr_off, n->hdr_len, "Content-Type", ct, sizeof ct);
    parse_content_type(ct, n);
    mime_header_get(base, n->hdr_off, n->hdr_len, "Content-Transfer-Encoding",
                    n->encoding, sizeof n->encoding);
    str_trim(n->encoding);
    if (!*n->encoding)
        snprintf(n->encoding, sizeof n->encoding, "7BIT");
    else
        str_upper(n->encoding);
    mime_header_get(base, n->hdr_off, n->hdr_len, "Content-ID",
                    n->content_id, sizeof n->content_id);
    str_trim(n->content_id);

    if (depth >= MIME_MAX_DEPTH)
        return n;   /* opaque leaf: headers parsed, body not expanded */

    if (strcasecmp(n->type, "multipart") == 0 && n->boundary[0] && n->body_len > 0) {
        n->is_multipart = 1;
        split_multipart(n, base, blen, depth);
    } else if ((strcasecmp(n->type, "message") == 0 &&
                strcasecmp(n->subtype, "rfc822") == 0) && n->body_len > 0) {
        n->child = mime_parse_d(base, blen, n->body_off, n->body_len, depth + 1);
    }
    return n;
}

void mime_free(MimeNode *n)
{
    if (!n)
        return;
    for (int i = 0; i < n->nchildren; i++)
        mime_free(n->children[i]);
    free(n->children);
    mime_free(n->child);
    free(n);
}

MimeNode *mime_find_part(MimeNode *root, const int *path, int depth)
{
    MimeNode *cur = root;
    for (int i = 0; i < depth; i++) {
        int idx = path[i];
        if (idx < 1)
            return NULL;
        MimeNode *next = NULL;
        if (cur->is_multipart) {
            if (idx <= cur->nchildren)
                next = cur->children[idx - 1];
        } else if (cur->child) {
            if (idx == 1)
                next = cur->child;
        }
        if (!next)
            return NULL;
        cur = next;
    }
    return cur;
}

void mime_header_fields_filter(const char *base, size_t hoff, size_t hlen,
                               const char **fields, int nfields, int invert, Buf *out)
{
    const char *h = base + hoff;
    size_t hl = hlen;
    size_t i = 0;
    while (i < hl) {
        size_t e = i;
        while (e < hl && h[e] != '\n')
            e++;
        size_t linestart = i, lineend = e;
        if (lineend > linestart && h[lineend - 1] == '\r')
            lineend--;
        if (lineend == linestart) {
            /* blank line: stop (it is emitted by the caller) */
            break;
        }
        /* block = this line + continuations */
        size_t bend = e + 1; /* include newline */
        while (bend < hl && (h[bend] == ' ' || h[bend] == '\t')) {
            size_t e2 = bend;
            while (e2 < hl && h[e2] != '\n')
                e2++;
            bend = e2 + 1;
        }
        /* check match: field-name at line start followed by ':' */
        int match = 0;
        for (int f = 0; f < nfields && !match; f++) {
            size_t fl = strlen(fields[f]);
            if (lineend - linestart > fl &&
                ci_eq(h + linestart, fields[f], fl) &&
                h[linestart + fl] == ':')
                match = 1;
        }
        if (match != invert && bend > i) {
            buf_append(out, h + i, bend - i);
        }
        i = bend > i ? bend : e + 1;
    }
    buf_append(out, "\r\n", 2);
}
