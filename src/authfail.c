/* authfail.c - authentication failure tracking shared by forked children.
 *
 * cmaild serves every connection in its own forked process, so a failure
 * counter cannot live in process memory. The table is kept in
 *   <data_dir>/authfail.tsv   one "<ip> <count> <first-failure>" line per
 *                             address (POP3 and IMAP count together)
 * and every access runs under an fcntl lock on <data_dir>/authfail.lock.
 *
 * Policy (C-7): an address is blocked once it has auth_fail_max failed
 * logins within auth_fail_window seconds. The window is anchored at the
 * first failure, so a block always lifts by itself when it lapses — there
 * is no unban bookkeeping and nothing an attacker can reset. In particular
 * a *successful* login does NOT clear the counter: otherwise anyone holding
 * one valid account could interleave a good login to keep guessing another
 * account's password.
 *
 * Blocked attempts are rejected before the password is checked and are not
 * counted. Any I/O problem fails OPEN: the login is evaluated normally.
 */
#include "common.h"

#define AF_MAX_ENTRIES 1024        /* bound on the table (and file) size */
#define AF_IP_LEN     64

typedef struct { char ip[AF_IP_LEN]; int count; time_t first; } AfEnt;

typedef struct {
    char tbl[600];
    char lock[600];
} AfPaths;

static int af_enabled(const Config *cfg)
{
    return cfg->auth_fail_max > 0 && cfg->auth_fail_window > 0;
}

static void af_paths(const Config *cfg, AfPaths *p)
{
    snprintf(p->tbl,  sizeof p->tbl,  "%s/authfail.tsv",  cfg->data_dir);
    snprintf(p->lock, sizeof p->lock, "%s/authfail.lock", cfg->data_dir);
}

/* exclusive lock with a bounded wait (~1s): authentication must never hang
 * on a lock some other process is holding */
static int af_lock(const char *path)
{
    int fd = open(path, O_CREAT | O_RDWR, 0600);
    if (fd < 0)
        return -1;
    struct flock fl;
    memset(&fl, 0, sizeof fl);
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    for (int i = 0; i < 50; i++) {
        if (fcntl(fd, F_SETLK, &fl) == 0)
            return fd;
        if (errno != EACCES && errno != EAGAIN)
            break;
        usleep(20000);
    }
    close(fd);
    return -1;
}

/* parse the table into ents. Entries whose window has lapsed and entries
 * with an impossible timestamp (corrupt line) are dropped. */
static void af_load(const char *path, AfEnt *ents, int *n, time_t now, long window)
{
    *n = 0;
    FILE *f = fopen(path, "r");
    if (!f)
        return;
    char line[256];
    while (fgets(line, sizeof line, f)) {
        char ip[AF_IP_LEN];
        long count = 0;
        long long first = 0;
        if (sscanf(line, "%63s %ld %lld", ip, &count, &first) != 3)
            continue;
        if (count <= 0 || first <= 0 || first > (long long)now + 60)
            continue;
        if (now - (time_t)first >= window)
            continue;
        if (*n >= AF_MAX_ENTRIES)
            break;
        snprintf(ents[*n].ip, AF_IP_LEN, "%s", ip);
        ents[*n].count = (int)count;
        ents[*n].first = (time_t)first;
        (*n)++;
    }
    fclose(f);
}

/* replace the table atomically (tmp + rename). No fsync: this is throwaway
 * state and a burst of failures must not turn into a burst of disk syncs. */
static int af_save(const char *path, const AfEnt *ents, int n)
{
    char tmp[640];
    snprintf(tmp, sizeof tmp, "%s.tmp.%d", path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return -1;
    int rc = 0;
    for (int i = 0; i < n && rc == 0; i++) {
        char line[200];
        int len = snprintf(line, sizeof line, "%s %d %ld\n",
                           ents[i].ip, ents[i].count, (long)ents[i].first);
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

int authfail_blocked(const Config *cfg, const char *ip)
{
    if (!af_enabled(cfg) || !ip || !*ip)
        return 0;
    static AfEnt ents[AF_MAX_ENTRIES];   /* single-threaded child process */
    AfPaths p;
    af_paths(cfg, &p);
    time_t now = time(NULL);
    int lfd = af_lock(p.lock);
    if (lfd < 0)
        return 0;                        /* fail open */
    int n = 0;
    af_load(p.tbl, ents, &n, now, cfg->auth_fail_window);
    close(lfd);
    for (int i = 0; i < n; i++) {
        if (strcmp(ents[i].ip, ip) == 0 && ents[i].count >= cfg->auth_fail_max) {
            long left = (long)cfg->auth_fail_window - (long)(now - ents[i].first);
            return left > 0 ? (int)left : 1;
        }
    }
    return 0;
}

void authfail_record(const Config *cfg, const char *ip)
{
    if (!af_enabled(cfg) || !ip || !*ip)
        return;
    static AfEnt ents[AF_MAX_ENTRIES];
    AfPaths p;
    af_paths(cfg, &p);
    time_t now = time(NULL);
    int lfd = af_lock(p.lock);
    if (lfd < 0)
        return;                          /* fail open, nothing counted */
    int n = 0;
    af_load(p.tbl, ents, &n, now, cfg->auth_fail_window); /* prunes expired */
    int hit = -1;
    for (int i = 0; i < n; i++) {
        if (strcmp(ents[i].ip, ip) == 0) {
            hit = i;
            break;
        }
    }
    if (hit < 0) {
        if (n < AF_MAX_ENTRIES) {
            hit = n++;
        } else {
            /* table full: recycle the entry closest to expiry */
            hit = 0;
            for (int i = 1; i < n; i++)
                if (ents[i].first < ents[hit].first)
                    hit = i;
            ents[hit].count = 0;
        }
        snprintf(ents[hit].ip, AF_IP_LEN, "%s", ip);
        ents[hit].first = now;
    }
    ents[hit].count++;
    if (af_save(p.tbl, ents, n) < 0)
        log_msg(LOG_ERROR, "authfail: cannot update %s (%s)", p.tbl, strerror(errno));
    close(lfd);
}
