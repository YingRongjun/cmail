/* util.c - sockets, strings, files, dates, base64, buffers */
#include "common.h"

/* ------------------------------------------------------------------ */
/* sockets / fds                                                       */
/* ------------------------------------------------------------------ */
int set_sock_timeouts(int fd, int sec)
{
    struct timeval tv;
    tv.tv_sec = sec;
    tv.tv_usec = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) < 0)
        return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) < 0)
        return -1;
    return 0;
}

int fd_write_all(int fd, const char *buf, size_t n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, buf + off, n - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

int write_all(int fd, const char *buf, size_t n)
{
    SSL *s = tls_current_ssl();
    if (s) { /* TLS connection: route through OpenSSL */
        size_t off = 0;
        while (off < n) {
            int w = SSL_write(s, buf + off, (int)(n - off));
            if (w <= 0)
                return -1;
            off += (size_t)w;
        }
        return 0;
    }
    size_t off = 0;
    while (off < n) {
        ssize_t w = send(fd, buf + off, n - off, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

int write_str(int fd, const char *s)
{
    return write_all(fd, s, strlen(s));
}

int write_fmt(int fd, const char *fmt, ...)
{
    char buf[16384];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0)
        return -1;
    if ((size_t)n >= sizeof buf)
        n = (int)sizeof buf - 1;
    return write_all(fd, buf, (size_t)n);
}

void rbuf_init(RBuf *r, int fd)
{
    r->fd = fd;
    r->len = r->pos = 0;
    r->eof = 0;
    r->ssl = NULL;
}

void rbuf_set_ssl(RBuf *r, SSL *ssl)
{
    r->ssl = ssl;
}

static int rbuf_fill(RBuf *r)
{
    if (r->pos < r->len)
        return 1;
    if (r->eof)
        return 0;
    ssize_t n;
    SSL *s = r->ssl ? r->ssl : tls_current_ssl();
    if (s) {
        int rn = SSL_read(s, r->buf, sizeof r->buf);
        if (rn <= 0) {
            r->eof = 1;
            return 0;
        }
        n = rn;
    } else {
        n = recv(r->fd, r->buf, sizeof r->buf, 0);
        if (n <= 0) {
            r->eof = 1;
            return 0;
        }
    }
    r->pos = 0;
    r->len = (size_t)n;
    return 1;
}

/* drop any buffered plaintext (used after a STARTTLS/STLS handshake, where
 * pipelined data from before the upgrade must be discarded) */
void rbuf_discard_buffered(RBuf *r)
{
    r->pos = r->len = 0;
    r->eof = 0;
}

int rbuf_readline(RBuf *r, char *out, size_t cap)
{
    size_t olen = 0;
    out[0] = 0;
    for (;;) {
        if (!rbuf_fill(r)) {
            if (olen > 0) {          /* final chunk without newline: accept it */
                out[olen] = 0;
                if (olen > 0 && out[olen - 1] == '\r')
                    out[--olen] = 0;
                return (int)olen;
            }
            return -1;
        }
        char *nl = memchr(r->buf + r->pos, '\n', r->len - r->pos);
        size_t take = nl ? (size_t)(nl - (r->buf + r->pos))
                         : r->len - r->pos;
        if (olen + take > cap - 1)
            return -2;
        memcpy(out + olen, r->buf + r->pos, take);
        olen += take;
        if (nl) {
            r->pos += take + 1;
            break;
        }
        r->pos = r->len = 0;
    }
    out[olen] = 0;
    if (olen > 0 && out[olen - 1] == '\r')
        out[--olen] = 0;
    return (int)olen;
}

int rbuf_readbytes(RBuf *r, char *out, size_t n)
{
    size_t got = 0;
    while (got < n) {
        if (r->pos >= r->len && !rbuf_fill(r))
            return -1;
        size_t take = r->len - r->pos;
        if (take > n - got)
            take = n - got;
        memcpy(out + got, r->buf + r->pos, take);
        r->pos += take;
        got += take;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* strings                                                             */
/* ------------------------------------------------------------------ */
void str_trim(char *s)
{
    size_t n = strlen(s), a = 0, b = n;
    while (a < b && isspace((unsigned char)s[a]))
        a++;
    while (b > a && isspace((unsigned char)s[b - 1]))
        b--;
    if (a > 0)
        memmove(s, s + a, b - a);
    s[b - a] = 0;
}

char *str_trim_copy(const char *s)
{
    char *t = strdup(s);
    if (t)
        str_trim(t);
    return t;
}

int str_ieq(const char *a, const char *b)
{
    return strcasecmp(a, b) == 0;
}

void str_lower(char *s)
{
    for (; *s; s++)
        *s = (char)tolower((unsigned char)*s);
}

void str_upper(char *s)
{
    for (; *s; s++)
        *s = (char)toupper((unsigned char)*s);
}

int wildmatch(const char *pat, const char *str, char delim)
{
    if (!*pat)
        return !*str;
    if (*pat == '*') {
        if (wildmatch(pat + 1, str, delim))
            return 1;
        if (!*str)
            return 0;
        return wildmatch(pat, str + 1, delim);
    }
    if (*pat == '%') {
        if (wildmatch(pat + 1, str, delim))
            return 1;
        if (!*str || *str == delim)
            return 0;
        return wildmatch(pat, str + 1, delim);
    }
    if (!*str)
        return 0;
    if (tolower((unsigned char)*pat) != tolower((unsigned char)*str))
        return 0;
    return wildmatch(pat + 1, str + 1, delim);
}

/* ------------------------------------------------------------------ */
/* files                                                               */
/* ------------------------------------------------------------------ */
int mkdir_p(const char *path)
{
    char tmp[1024];
    snprintf(tmp, sizeof tmp, "%s", path);
    size_t n = strlen(tmp);
    if (n == 0 || n >= sizeof tmp)
        return -1;
    for (size_t i = 1; i < n; i++) {
        if (tmp[i] == '/') {
            char c = tmp[i];
            tmp[i] = 0;
            if (mkdir(tmp, 0755) && errno != EEXIST)
                return -1;
            tmp[i] = c;
        }
    }
    if (mkdir(tmp, 0755) && errno != EEXIST)
        return -1;
    return 0;
}

static int rmtree_inner(char *path, size_t len, size_t cap)
{
    DIR *d = opendir(path);
    if (!d) {
        unlink(path);
        return 0;
    }
    struct dirent *e;
    int rc = 0;
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        size_t nl = strlen(e->d_name);
        if (len + 1 + nl + 1 > cap) { rc = -1; break; }
        path[len] = '/';
        memcpy(path + len + 1, e->d_name, nl + 1);
        struct stat st;
        if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode))
            rc = rmtree_inner(path, len + 1 + nl, cap);
        else
            rc = unlink(path);
        path[len] = 0;
        if (rc)
            break;
    }
    closedir(d);
    if (!rc)
        rc = rmdir(path);
    return rc;
}

int rmtree(const char *path)
{
    /* C-12: for a delete operation a truncated path is dangerous (it may
     * point at a wrong shorter prefix) — refuse instead */
    if (strlen(path) >= 700)
        return -1;
    char buf[1024];
    snprintf(buf, sizeof buf, "%s", path);
    return rmtree_inner(buf, strlen(buf), sizeof buf);
}

int file_write_atomic(const char *path, const char *data, size_t len)
{
    char tmp[1200];
    snprintf(tmp, sizeof tmp, "%s.tmp.%d", path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return -1;
    if (fd_write_all(fd, data, len) < 0) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    fsync(fd);
    close(fd);
    if (rename(tmp, path)) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

char *file_read_all(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) < 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    char *d = malloc((size_t)sz + 1);
    if (!d) { fclose(f); return NULL; }
    size_t rd = fread(d, 1, (size_t)sz, f);
    fclose(f);
    d[rd] = 0;
    if (len_out)
        *len_out = rd;
    return d;
}

/* ------------------------------------------------------------------ */
/* base64 / hex                                                        */
/* ------------------------------------------------------------------ */
static int b64val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int base64_decode(const char *in, size_t inlen, char *out, size_t outcap)
{
    size_t o = 0;
    unsigned acc = 0;
    int bits = 0;
    for (size_t i = 0; i < inlen; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '=')
            break;
        int v = b64val(c);
        if (v < 0)
            continue; /* skip CR/LF and anything else */
        acc = (acc << 6) | (unsigned)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= outcap)
                return -1;
            out[o++] = (char)((acc >> bits) & 0xFF);
        }
    }
    return (int)o;
}

int hex_encode(const unsigned char *in, size_t n, char *out)
{
    static const char hexd[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2]     = hexd[in[i] >> 4];
        out[i * 2 + 1] = hexd[in[i] & 0x0F];
    }
    out[n * 2] = 0;
    return 0;
}

/* ------------------------------------------------------------------ */
/* dates                                                               */
/* ------------------------------------------------------------------ */
void rfc5322_date(time_t t, char *out, size_t cap)
{
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(out, cap, "%a, %d %b %Y %H:%M:%S %z", &tm);
}

void imap_internaldate(time_t t, char *out, size_t cap)
{
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(out, cap, "%d-%b-%Y %H:%M:%S %z", &tm);
}

static int month_from_name(const char *m)
{
    static const char *mn[12] = { "Jan","Feb","Mar","Apr","May","Jun",
                                  "Jul","Aug","Sep","Oct","Nov","Dec" };
    if (strlen(m) < 3)
        return -1;
    for (int i = 0; i < 12; i++)
        if (strncasecmp(m, mn[i], 3) == 0)
            return i;
    return -1;
}

/* "22-Nov-2026 [10:00:00 [+/-hhmm]]" */
int parse_imap_datetime(const char *s, time_t *out)
{
    int day, year, mon;
    char mons[16] = {0};
    if (sscanf(s, "%d-%15[a-zA-Z]-%d", &day, mons, &year) != 3)
        return -1;
    mon = month_from_name(mons);
    if (mon < 0 || day < 1 || day > 31 || year < 1900)
        return -1;
    int hh = 0, mm = 0, ss = 0, sign = 1, oh = 0, om = 0;
    const char *sp = strchr(s, ' ');
    if (sp) {
        char *p = (char *)sp;
        while (*p == ' ') p++;
        if (isdigit((unsigned char)*p))
            sscanf(p, "%d:%d:%d", &hh, &mm, &ss);
        const char *z = strchr(sp, '+');
        if (!z) { z = strchr(sp, '-'); sign = -1; }
        if (z && isdigit((unsigned char)z[1])) {
            /* offsets are +HHMM per RFC 5322/3501 (no colon); accept +HH:MM */
            if (sscanf(z + 1, "%2d:%2d", &oh, &om) != 2)
                sscanf(z + 1, "%2d%2d", &oh, &om);
        }
    }
    struct tm tm;
    memset(&tm, 0, sizeof tm);
    tm.tm_mday = day;
    tm.tm_mon  = mon;
    tm.tm_year = year - 1900;
    tm.tm_isdst = 0;
    time_t g = timegm(&tm);
    if (g == (time_t)-1)
        return -1;
    *out = g - (time_t)(sign * (oh * 60 + om) * 60);
    return 0;
}

/* "Thu, 22 Nov 2026 10:00:00 +0800" */
int parse_rfc5322_date(const char *s, time_t *out)
{
    char buf[256];
    snprintf(buf, sizeof buf, "%s", s);
    char *p = strchr(buf, ',');
    p = p ? p + 1 : buf;
    while (*p == ' ')
        p++;
    int day = 0, year = 0, hh = 0, mm = 0, ss = 0, oh = 0, om = 0, sign = 1;
    char mons[16] = {0};
    int n = sscanf(p, "%d %15[a-zA-Z] %d %d:%d:%d",
                   &day, mons, &year, &hh, &mm, &ss);
    if (n < 3)
        return -1;
    int mon = month_from_name(mons);
    if (mon < 0)
        return -1;
    const char *z = strchr(p, '+');
    if (!z) { z = strchr(p, '-'); sign = -1; }
    if (z && isdigit((unsigned char)z[1])) {
        /* +HHMM per RFC 5322 (no colon); accept +HH:MM as well */
        if (sscanf(z + 1, "%2d:%2d", &oh, &om) != 2)
            sscanf(z + 1, "%2d%2d", &oh, &om);
    }
    struct tm tm;
    memset(&tm, 0, sizeof tm);
    tm.tm_mday = day;
    tm.tm_mon  = mon;
    tm.tm_year = year - 1900;
    tm.tm_isdst = 0;
    time_t g = timegm(&tm);
    if (g == (time_t)-1)
        return -1;
    *out = g - (time_t)(sign * (oh * 60 + om) * 60);
    return 0;
}

/* ------------------------------------------------------------------ */
/* dot-stuffing (POP3 RETR/TOP and SMTP-side helper)                   */
/* ------------------------------------------------------------------ */
void send_stuffed(int fd, const char *data, size_t len)
{
    size_t i = 0;
    while (i < len) {
        size_t e = i;
        while (e < len && data[e] != '\n')
            e++;
        size_t linestart = i;
        while (linestart < e && data[linestart] == '\r')
            linestart++; /* skip leading CRs for the dot check */
        if (linestart < e && data[linestart] == '.') {
            char dot = '.';
            write_all(fd, &dot, 1);
        }
        if (write_all(fd, data + i, e - i) < 0)
            return;
        if (e < len) {
            write_all(fd, "\n", 1);
            i = e + 1;
        } else {
            /* final line without newline: terminate it cleanly */
            write_all(fd, "\r\n", 2);
            i = e;
        }
    }
    if (len == 0)
        write_all(fd, "\r\n", 2);
}

int find_blank_line(const char *d, size_t len, size_t *body_start)
{
    for (size_t i = 0; i + 1 < len; i++) {
        if (d[i] == '\n' && d[i + 1] == '\n') {
            *body_start = i + 2;
            return 1;
        }
        if (d[i] == '\r' && d[i + 1] == '\n' &&
            i + 3 < len && d[i + 2] == '\r' && d[i + 3] == '\n') {
            *body_start = i + 4;
            return 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Buf                                                                 */
/* ------------------------------------------------------------------ */
int buf_append(Buf *b, const char *data, size_t n)
{
    if (b->len + n + 1 > b->cap) {
        size_t nc = b->cap ? b->cap : 4096;
        while (nc < b->len + n + 1)
            nc *= 2;
        char *nd = realloc(b->d, nc);
        if (!nd)
            return -1;
        b->d = nd;
        b->cap = nc;
    }
    memcpy(b->d + b->len, data, n);
    b->len += n;
    b->d[b->len] = 0;
    return 0;
}

int buf_appendf(Buf *b, const char *fmt, ...)
{
    char tmp[2048];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n < 0)
        return -1;
    if ((size_t)n >= sizeof tmp)
        n = (int)sizeof tmp - 1;
    return buf_append(b, tmp, (size_t)n);
}

void buf_free(Buf *b)
{
    free(b->d);
    b->d = NULL;
    b->len = b->cap = 0;
}
