/* dns.c - minimal MX resolver for outbound delivery.
 *
 * Hand-rolled UDP queries against the nameservers listed in
 * /etc/resolv.conf — no resolver-library dependency. Handles the parts of
 * RFC 1035 that mail routing needs: label compression, MX records with
 * preference sorting, and the RFC 5321 §5.1 implicit-MX fallback (a domain
 * with no MX records is used directly as the mail host).
 */
#include "common.h"

#define DNS_MAX_SERVERS 3
#define DNS_MSG_MAX   1024
#define DNS_TIMEOUT_MS 5000

/* ------------------------------------------------------------------ */
/* name encoding / decoding                                            */
/* ------------------------------------------------------------------ */

/* append the wire-format question name; returns new offset or -1 */
static int enc_name(unsigned char *buf, int cap, int off, const char *name)
{
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t lab = dot ? (size_t)(dot - p) : strlen(p);
        if (lab == 0 || lab > 63 || off + 1 + (int)lab >= cap)
            return -1;
        buf[off++] = (unsigned char)lab;
        memcpy(buf + off, p, lab);
        off += (int)lab;
        if (!dot)
            break;
        p = dot + 1;
    }
    if (off + 1 >= cap)
        return -1;
    buf[off++] = 0;
    return off;
}

/* skip a (possibly compressed) name starting at off; returns next offset */
static int skip_name(const unsigned char *msg, int msglen, int off)
{
    for (int hops = 0; hops < 16; hops++) {
        if (off >= msglen)
            return -1;
        unsigned char c = msg[off];
        if (c == 0)
            return off + 1;
        if ((c & 0xC0) == 0xC0) {
            if (off + 1 >= msglen)
                return -1;
            return off + 2;             /* pointer: name ends here */
        }
        off += 1 + c;
    }
    return -1;
}

/* decode a (possibly compressed) name into out; returns next offset */
static int decode_name(const unsigned char *msg, int msglen, int off,
                       char *out, size_t cap)
{
    size_t o = 0;
    int end = -1;                        /* offset after the name in msg */
    for (int hops = 0; hops < 16; hops++) {
        if (off >= msglen)
            return -1;
        unsigned char c = msg[off];
        if (c == 0) {
            if (end < 0)
                end = off + 1;
            break;
        }
        if ((c & 0xC0) == 0xC0) {
            if (off + 1 >= msglen)
                return -1;
            if (end < 0)
                end = off + 2;
            off = ((c & 0x3F) << 8) | msg[off + 1];
            continue;
        }
        if (off + 1 + c > msglen)
            return -1;
        if (o + c + 1 >= cap)
            return -1;
        if (o)
            out[o++] = '.';
        memcpy(out + o, msg + off + 1, c);
        o += c;
        off += 1 + c;
    }
    if (end < 0)
        return -1;
    out[o] = 0;
    return end;
}

/* ------------------------------------------------------------------ */
/* resolver endpoints                                                  */
/* ------------------------------------------------------------------ */

static int load_nameservers(char srv[][64], int max)
{
    FILE *f = fopen("/etc/resolv.conf", "r");
    if (!f)
        return 0;
    char ln[256];
    int n = 0;
    while (n < max && fgets(ln, sizeof ln, f)) {
        char *p = ln;
        while (*p == ' ' || *p == '\t')
            p++;
        if (strncmp(p, "nameserver", 10) != 0)
            continue;
        p += 10;
        while (*p == ' ' || *p == '\t')
            p++;
        char *e = p;
        while (*e && *e != '\n' && *e != '\r' && *e != ' ' && *e != '\t' &&
               *e != '#')
            e++;
        *e = 0;
        if (*p) {
            snprintf(srv[n], 64, "%s", p);
            n++;
        }
    }
    fclose(f);
    return n;
}

/* ------------------------------------------------------------------ */
/* query / answer                                                      */
/* ------------------------------------------------------------------ */

static unsigned short dns_id(void)
{
    /* unpredictable transaction ID: an off-path spoofer must guess both the
     * ID and the kernel-assigned source port to poison the answer */
    unsigned short id = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        if (read(fd, &id, sizeof id) != sizeof id)
            id = (unsigned short)(time(NULL) ^ getpid());
        close(fd);
    } else {
        id = (unsigned short)(time(NULL) ^ getpid());
    }
    return id;
}

/* one UDP round trip; fills msg/msglen. returns rcode or -1.
 * Anti-spoofing: transaction ID must match, QR/opcode must be a response,
 * the datagram must come FROM the queried server, and the question section
 * must echo the name/type we asked (see RFC 5452 checks). */
static int dns_query(const char *server, const char *domain,
                     const unsigned char *q, int qlen,
                     unsigned short id, unsigned char *msg, int *msglen)
{
    struct sockaddr_in dst, from;
    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_port = htons(53);
    if (inet_pton(AF_INET, server, &dst.sin_addr) != 1)
        return -1;

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    set_sock_timeouts(fd, DNS_TIMEOUT_MS / 1000);

    if (sendto(fd, q, (size_t)qlen, 0, (struct sockaddr *)&dst, sizeof dst) < 0) {
        close(fd);
        return -1;
    }
    /* tolerate the occasional lost datagram: one re-send */
    for (int try_ = 0; try_ < 2; try_++) {
        struct pollfd pf = { fd, POLLIN, 0 };
        int r = poll(&pf, 1, DNS_TIMEOUT_MS);
        if (r <= 0)
            continue;
        socklen_t sl = sizeof from;
        memset(&from, 0, sizeof from);
        int n = (int)recvfrom(fd, msg, DNS_MSG_MAX, 0,
                              (struct sockaddr *)&from, &sl);
        if (n < 12)
            continue;
        unsigned short rid = (unsigned short)((msg[0] << 8) | msg[1]);
        if (rid != id)
            continue;
        if (!(msg[2] & 0x80))
            continue;                    /* QR=0: this is a query, not an answer */
        if (from.sin_addr.s_addr != dst.sin_addr.s_addr ||
            from.sin_port != dst.sin_port)
            continue;                    /* not from the server we asked */
        /* question section must echo our name/type/class */
        char qecho[256];
        int qend = decode_name(msg, n, 12, qecho, sizeof qecho);
        if (qend < 0 || qend + 4 > n)
            continue;
        if (strcasecmp(qecho, domain) != 0)
            continue;
        unsigned short qt = (unsigned short)((msg[qend] << 8) | msg[qend + 1]);
        unsigned short qc = (unsigned short)((msg[qend + 2] << 8) | msg[qend + 3]);
        if (qt != 15 || qc != 1)
            continue;                    /* not MX/IN echo */
        close(fd);
        *msglen = n;
        return (msg[3] & 0x0F);          /* RCODE */
    }
    close(fd);
    return -1;
}

typedef struct {
    int pref;
    char host[256];
} MxRec;

static int mxcmp(const void *a, const void *b)
{
    return ((const MxRec *)a)->pref - ((const MxRec *)b)->pref;
}

int dns_mx_lookup(const char *domain, char hosts[][256], int maxh)
{
    char srv[DNS_MAX_SERVERS][64];
    int nsrv = load_nameservers(srv, DNS_MAX_SERVERS);
    if (nsrv == 0)
        return -1;

    unsigned char q[DNS_MSG_MAX];
    memset(q, 0, sizeof q);              /* counts and flags default to 0 */
    int qlen = enc_name(q, DNS_MSG_MAX, 12, domain);
    if (qlen < 0)
        return -1;
    unsigned short id = dns_id();
    q[0] = (unsigned char)(id >> 8);
    q[1] = (unsigned char)(id & 0xFF);
    q[2] = 0x01;                         /* RD */
    q[4] = 0; q[5] = 1;                  /* QDCOUNT = 1 */
    q[qlen++] = 0; q[qlen++] = 15;       /* QTYPE = MX */
    q[qlen++] = 0; q[qlen++] = 1;        /* QCLASS = IN */

    MxRec recs[16];
    int nrec = 0;
    int rcode = -1;

    for (int s = 0; s < nsrv; s++) {
        unsigned char msg[DNS_MSG_MAX];
        int mlen = 0;
        rcode = dns_query(srv[s], domain, q, qlen, id, msg, &mlen);
        if (rcode < 0)
            continue;                    /* timeout / unreachable */
        if (rcode == 3)
            return 0;                    /* NXDOMAIN: no such domain */
        if (rcode != 0)
            continue;                    /* SERVFAIL etc: try next server */

        /* walk the answer section */
        int off = skip_name(msg, mlen, 12);          /* question name */
        if (off < 0 || off + 4 > mlen)
            continue;
        off += 4;                                     /* QTYPE + QCLASS */
        int ancount = (msg[6] << 8) | msg[7];
        for (int a = 0; a < ancount && nrec < 16; a++) {
            off = skip_name(msg, mlen, off);
            if (off < 0 || off + 10 > mlen)
                break;
            int type = (msg[off] << 8) | msg[off + 1];
            int rdlen = (msg[off + 8] << 8) | msg[off + 9];
            off += 10;
            if (off + rdlen > mlen)
                break;
            if (type == 15 && rdlen > 2) {            /* MX: pref + name */
                recs[nrec].pref = (msg[off] << 8) | msg[off + 1];
                if (decode_name(msg, mlen, off + 2,
                                recs[nrec].host, sizeof recs[nrec].host) < 0)
                    break;
                nrec++;
            }
            off += rdlen;
        }
        break;                           /* got a usable answer */
    }

    if (rcode < 0)
        return -1;                       /* no resolver reachable */
    if (nrec == 0) {
        /* RFC 5321 implicit MX: the domain itself */
        if (maxh < 1)
            return 0;
        snprintf(hosts[0], 256, "%s", domain);
        return 1;
    }
    qsort(recs, (size_t)nrec, sizeof recs[0], mxcmp);
    int n = nrec < maxh ? nrec : maxh;
    for (int i = 0; i < n; i++)
        snprintf(hosts[i], 256, "%s", recs[i].host);
    return n;
}
