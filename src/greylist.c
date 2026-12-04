/* greylist.c - strict-tuple greylisting for inbound MX traffic.
 *
 * cmaild serves every connection in its own forked process, so the tuple
 * table lives in <data_dir>/greylist.tsv, one
 *   "<ip24> <sender> <rcpt> <first> <last> <passed>" line per tuple,
 * under an fcntl lock on <data_dir>/greylist.lock (same pattern as
 * authfail.c).
 *
 * Policy (strict tuple mode): the tuple is (IP /24, envelope sender,
 * recipient). An unknown tuple gets a temporary 450; a legitimate MTA
 * retries (RFC 5321 §4.5.4.1) after a few minutes and the tuple is
 * promoted to the whitelist. Spam-sending software mostly does not
 * retry and is filtered. Rules:
 *   - the retry must come at least GL_MIN_INTERVAL seconds after the
 *     first attempt (a retry arriving sooner resets nothing: the timer
 *     is anchored at the first attempt and cannot be reset by the client);
 *   - IP matching is relaxed to /24 so retries from another server of
 *     the same provider pool are recognized;
 *   - whitelisted tuples expire after GL_PASS_TTL without use;
 *     unretried pending tuples expire after GL_PENDING_TTL;
 *   - expired entries are dropped during the next lookup (no timer);
 *   - an empty MAIL FROM (<>, bounces) is greylisted like any sender;
 *   - fail-open everywhere (G-1/G-2 review): a full table, an unrecordable
 *     tuple (per-/24 pending cap) or a table I/O error all ACCEPT the mail
 *     — greylisting must never become a permanent mail blocker, and an
 *     unauthenticated client must not be able to fill the table to force
 *     it (per-/24 pending cap + oldest-pending eviction keep room).
 */
#include "common.h"
#include <sys/file.h>

#define GL_MIN_INTERVAL 300            /* seconds before a retry promotes */
#define GL_PASS_TTL     (60L * 24 * 3600)   /* whitelist entry lifetime  */
#define GL_PENDING_TTL  (7L * 24 * 3600)    /* unretried entry lifetime  */
#define GL_MAX_ENTRIES  2048
#define GL_MAX_PENDING_PER_IP 256   /* one /24 cannot fill the table alone */
#define GL_IP_LEN       64

typedef struct {
    char ip[GL_IP_LEN];
    char from[512];
    char rcpt[512];
    long first;
    long last;
    int passed;
} GlEnt;

typedef struct { char tbl[600]; char lock[600]; } GlPaths;

static void gl_paths(const Config *cfg, GlPaths *p)
{
    snprintf(p->tbl,  sizeof p->tbl,  "%s/greylist.tsv",  cfg->data_dir);
    snprintf(p->lock, sizeof p->lock, "%s/greylist.lock", cfg->data_dir);
}

/* exclusive lock with a bounded wait (~1s): mail flow must never hang on
 * a lock some other process is holding */
static int gl_lock(const char *path)
{
    int fd = open(path, O_CREAT | O_RDWR, 0600);
    if (fd < 0)
        return -1;
    struct flock fl;
    memset(&fl, 0, sizeof fl);
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    for (int i = 0; i < 50; i++) {
        if (flock(fd, LOCK_EX) == 0)
            return fd;
        if (errno != EACCES && errno != EAGAIN)
            break;
        usleep(20000);
    }
    close(fd);
    return -1;
}

static void gl_unlock(int fd)
{
    if (fd >= 0)
        flock(fd, LOCK_UN);
    close(fd);
}

/* load and prune: whitelisted tuples unused past GL_PASS_TTL and pending
 * tuples older than GL_PENDING_TTL are dropped; corrupt lines dropped.
 * An empty envelope sender is stored as "-" (a literal sender can never be
 * "-", MAIL FROM parses to a bare token). Returns 0 when the table is
 * usable (missing file = empty table on first run), -1 on I/O errors
 * (permission/disk) so callers can fail open. */
static int gl_load(const char *path, GlEnt *ents, int *n, time_t now)
{
    *n = 0;
    FILE *f = fopen(path, "r");
    if (!f)
        return (errno == ENOENT) ? 0 : -1;
    char line[1400];
    while (fgets(line, sizeof line, f)) {
        char ip[GL_IP_LEN], from[512], rcpt[512];
        long long first = 0, last = 0;
        int passed = 0;
        if (sscanf(line, "%63s %511s %511s %lld %lld %d",
                   ip, from, rcpt, &first, &last, &passed) != 6)
            continue;
        if (strcmp(from, "-") == 0)
            from[0] = 0;                 /* stored sentinel for <> sender */
        if (first <= 0 || first > (long long)now + 60)
            continue;
        if (passed) {
            if (now - (time_t)last >= GL_PASS_TTL)
                continue;                /* whitelist entry expired */
        } else {
            if (now - (time_t)first >= GL_PENDING_TTL)
                continue;                /* never retried: forget */
        }
        if (*n >= GL_MAX_ENTRIES)
            break;
        snprintf(ents[*n].ip, GL_IP_LEN, "%s", ip);
        snprintf(ents[*n].from, 512, "%s", from);
        snprintf(ents[*n].rcpt, 512, "%s", rcpt);
        ents[*n].first = (time_t)first;
        ents[*n].last = (time_t)last;
        ents[*n].passed = passed;
        (*n)++;
    }
    int read_err = ferror(f);            /* M-1: a half-read table (disk
                                            error) must fail the load */
    fclose(f);
    return read_err ? -1 : 0;
}

/* replace the table atomically (tmp + rename); throwaway state, no fsync */
static int gl_save(const char *path, const GlEnt *ents, int n)
{
    char tmp[640];
    snprintf(tmp, sizeof tmp, "%s.tmp.%d", path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return -1;
    int rc = 0;
    for (int i = 0; i < n && rc == 0; i++) {
        char line[1300];
        int len = snprintf(line, sizeof line, "%s %s %s %ld %ld %d\n",
                           ents[i].ip,
                           ents[i].from[0] ? ents[i].from : "-",
                           ents[i].rcpt,
                           ents[i].first, ents[i].last, ents[i].passed);
        if (len < 0 || fd_write_all(fd, line, (size_t)len) < 0)
            rc = -1;
    }
    close(fd);
    if (rc == 0 && rename(tmp, path) < 0)
        rc = -1;
    if (rc < 0)
        unlink(tmp);
    return rc;
}

/* mask an IPv4 address to its /24 network ("a.b.c.0"); anything that does
 * not parse as dotted quad is used verbatim */
static void gl_ip24(const char *ip, char *out, size_t cap)
{
    int a = -1, b = -1, c = -1, d = -1;
    if (sscanf(ip, "%d.%d.%d.%d", &a, &b, &c, &d) == 4 &&
        a >= 0 && a <= 255 && b >= 0 && b <= 255 &&
        c >= 0 && c <= 255 && d >= 0 && d <= 255)
        snprintf(out, cap, "%d.%d.%d.0", a, b, c);
    else
        snprintf(out, cap, "%s", ip);
}

/* look up (ip/24, sender, recipient). returns 1 = accept (known/promoted),
 * 0 = greylist (unknown or retried too early). Mutates the table:
 * unknown tuples are recorded, promotions and keep-alives are written.
 * Fail-open everywhere (G-1/G-2): when the table cannot be read, is full,
 * or the tuple cannot be recorded, the mail is ACCEPTED — greylisting
 * must never turn a temporary condition into permanent mail refusal,
 * and an attacker must not be able to fill the table to force it. */
int greylist_check(const Config *cfg, const char *peer_ip,
                   const char *sender, const char *rcpt)
{
    if (!cfg->greylist || !peer_ip || !*peer_ip || !rcpt || !*rcpt)
        return 1;                        /* disabled / bad args: fail open.
                                            NOTE: an empty MAIL FROM (<>)
                                            IS greylisted like any sender */

    char ip24[GL_IP_LEN], from[512], rcp[512];
    gl_ip24(peer_ip, ip24, sizeof ip24);
    snprintf(from, sizeof from, "%.511s", sender);
    snprintf(rcp, sizeof rcp, "%.511s", rcpt);
    str_lower(from);
    str_lower(rcp);

    GlPaths p;
    gl_paths(cfg, &p);
    time_t now = time(NULL);
    int lfd = gl_lock(p.lock);
    if (lfd < 0)
        return 1;                        /* fail open */

    static GlEnt ents[GL_MAX_ENTRIES];   /* single-threaded child process */
    int n = 0;
    if (gl_load(p.tbl, ents, &n, now) < 0) {
        /* G-2: I/O error (disk full, permissions) — failing closed here
         * would keep 450-ing every sender while the fault persists */
        gl_unlock(lfd);
        log_msg(LOG_ERROR, "greylist: cannot read %s, failing open", p.tbl);
        return 1;
    }

    int hit = -1;
    for (int i = 0; i < n; i++) {
        if (strcmp(ents[i].ip, ip24) == 0 && strcmp(ents[i].from, from) == 0 &&
            strcmp(ents[i].rcpt, rcp) == 0) {
            hit = i;
            break;
        }
    }

    int accept = 1;
    if (hit >= 0 && ents[hit].passed) {
        /* G-3: whitelist hit refreshes last, so the entry expires only
         * after 60 days of *disuse* (as documented), not 60 days after
         * promotion. L-2: throttled to one write per day per entry — a
         * busy MX must not rewrite the whole table on every hit. */
        if (now - ents[hit].last >= 86400) {
            ents[hit].last = now;
            if (gl_save(p.tbl, ents, n) < 0)
                log_msg(LOG_ERROR, "greylist: cannot refresh %s (mail "
                                   "accepted anyway)", p.tbl);
        }
    } else if (hit >= 0 && now - ents[hit].first >= GL_MIN_INTERVAL) {
        /* retried after the minimum interval: promote to whitelist.
         * M-1: if the promotion cannot be persisted, accept the mail
         * anyway — every subsequent retry would otherwise hit the same
         * unwritable table and 450 until the I/O fault clears. */
        ents[hit].passed = 1;
        ents[hit].last = now;
        if (gl_save(p.tbl, ents, n) < 0)
            log_msg(LOG_ERROR, "greylist: cannot save %s, accepting mail "
                               "but the promotion is not persisted "
                               "(will re-greylist)", p.tbl);
        accept = 1;
    } else if (hit >= 0) {
        /* too-early retry: keep the original first-attempt anchor (a client
         * cannot reset the timer by hammering), reject again */
        accept = 0;
    } else {
        /* unknown tuple: record it — unless the table is full, or this
         * source /24 already holds too many pending entries (an attacker
         * must not be able to fill the table and turn greylisting into a
         * permanent mail blocker). When we cannot record, fail open. */
        int recorded = 0;
        int pending_same_ip = 0;
        int victim = -1;
        for (int i = 0; i < n; i++) {
            if (!ents[i].passed) {
                /* count this /24's pending entries (per-/24 fill-rate cap)
                 * and remember the globally OLDEST pending entry: when the
                 * table is full it is evicted for the new tuple — whitelisted
                 * entries are never evicted */
                if (strcmp(ents[i].ip, ip24) == 0)
                    pending_same_ip++;
                if (victim < 0 || ents[i].first < ents[victim].first)
                    victim = i;
            }
        }
        if (n >= GL_MAX_ENTRIES && victim >= 0) {
            /* full: evict that oldest pending entry, reuse its slot */
            hit = victim;
            snprintf(ents[hit].ip, GL_IP_LEN, "%s", ip24);
            snprintf(ents[hit].from, 512, "%s", from);
            snprintf(ents[hit].rcpt, 512, "%s", rcp);
            ents[hit].first = now;
            ents[hit].last = now;
            ents[hit].passed = 0;
            recorded = (gl_save(p.tbl, ents, n) == 0);
        } else if (n < GL_MAX_ENTRIES &&
                   pending_same_ip < GL_MAX_PENDING_PER_IP) {
            hit = n++;
            snprintf(ents[hit].ip, GL_IP_LEN, "%s", ip24);
            snprintf(ents[hit].from, 512, "%s", from);
            snprintf(ents[hit].rcpt, 512, "%s", rcp);
            ents[hit].first = now;
            ents[hit].last = now;
            ents[hit].passed = 0;
            recorded = (gl_save(p.tbl, ents, n) == 0);
        }
        if (!recorded)
            log_msg(LOG_ERROR, "greylist: cannot record tuple from %s "
                               "(table state unchanged), failing open",
                    peer_ip);
        /* recorded → 450 (first attempt); cannot record → 250 (fail open,
         * G-1: the table must not become a permanent mail blocker) */
        accept = recorded ? 0 : 1;
    }

    gl_unlock(lfd);
    return accept;
}

/* operator override (cmailctl greylist allow): insert/promote a tuple
 * marked as passed — for legitimate senders that never retry */
int greylist_allow(const Config *cfg, const char *ip,
                   const char *sender, const char *rcpt)
{
    char ip24[GL_IP_LEN], from[512], rcp[512];
    gl_ip24(ip, ip24, sizeof ip24);
    snprintf(from, sizeof from, "%.511s", sender);
    snprintf(rcp, sizeof rcp, "%.511s", rcpt);
    str_lower(from);
    str_lower(rcp);

    GlPaths p;
    gl_paths(cfg, &p);
    time_t now = time(NULL);
    int lfd = gl_lock(p.lock);
    if (lfd < 0) {
        log_msg(LOG_ERROR, "greylist: cannot lock %s", p.lock);
        return -1;
    }
    static GlEnt ents[GL_MAX_ENTRIES];
    int n = 0;
    if (gl_load(p.tbl, ents, &n, now) < 0) {
        gl_unlock(lfd);
        return -1;
    }
    for (int i = 0; i < n; i++) {
        if (strcmp(ents[i].ip, ip24) == 0 && strcmp(ents[i].from, from) == 0 &&
            strcmp(ents[i].rcpt, rcp) == 0) {
            ents[i].passed = 1;
            ents[i].last = now;
            int w = gl_save(p.tbl, ents, n);
            gl_unlock(lfd);
            return w;
        }
    }
    int rc = -1;
    if (n < GL_MAX_ENTRIES) {
        int hit = n++;
        snprintf(ents[hit].ip, GL_IP_LEN, "%s", ip24);
        snprintf(ents[hit].from, 512, "%s", from);
        snprintf(ents[hit].rcpt, 512, "%s", rcp);
        ents[hit].first = now;
        ents[hit].last = now;
        ents[hit].passed = 1;
        rc = gl_save(p.tbl, ents, n);
    } else {
        /* table full of whitelist entries: evict the oldest pending, if
         * any; an all-whitelist table refuses the operator override */
        int victim = -1;
        for (int i = 0; i < n; i++)
            if (!ents[i].passed &&
                (victim < 0 || ents[i].first < ents[victim].first))
                victim = i;
        if (victim >= 0) {
            snprintf(ents[victim].ip, GL_IP_LEN, "%s", ip24);
            snprintf(ents[victim].from, 512, "%s", from);
            snprintf(ents[victim].rcpt, 512, "%s", rcp);
            ents[victim].first = now;
            ents[victim].last = now;
            ents[victim].passed = 1;
            rc = gl_save(p.tbl, ents, n);
        }
    }
    if (rc < 0)
        log_msg(LOG_ERROR, "greylist: cannot record allow entry (%s)",
                strerror(errno));
    gl_unlock(lfd);
    return rc;
}

int greylist_clear(const Config *cfg)
{
    GlPaths p;
    gl_paths(cfg, &p);
    int lfd = gl_lock(p.lock);
    if (lfd < 0) {
        /* L-1: without the lock a concurrent save could rename the table
         * right back after our unlink — refuse instead. Returns -1 so the
         * caller (cmailctl) reports the failure instead of a misleading
         * success (G-6 symmetry). */
        log_msg(LOG_ERROR, "greylist: cannot lock %s, clear refused", p.lock);
        return -1;
    }
    unlink(p.tbl);
    gl_unlock(lfd);
    return 0;
}

/* malloc'd human-readable listing (cmailctl greylist list) */
void greylist_list(const Config *cfg, char **out)
{
    GlPaths p;
    gl_paths(cfg, &p);
    time_t now = time(NULL);
    Buf b = {0};
    static GlEnt ents[GL_MAX_ENTRIES];
    int n = 0;
    int lfd = gl_lock(p.lock);
    gl_load(p.tbl, ents, &n, now);
    if (lfd >= 0)
        gl_unlock(lfd);
    for (int i = 0; i < n; i++) {
        char st[16];
        snprintf(st, sizeof st, "%s", ents[i].passed ? "whitelist" : "pending");
        buf_appendf(&b,
                    "%.64s  %.120s -> %.120s  %s  first=%ld last=%ld\n",
                    ents[i].ip, ents[i].from, ents[i].rcpt, st,
                    (long)ents[i].first, (long)ents[i].last);
    }
    if (n == 0)
        buf_appendf(&b, "(greylist table empty: %s)\n", p.tbl);
    *out = b.d ? b.d : strdup("");
}
