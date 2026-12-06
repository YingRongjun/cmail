/* maildir.c - Maildir-style mailbox storage with IMAP UID management.
 *
 * Layout:
 *   <data_dir>/users/<user>/            INBOX
 *   <data_dir>/users/<user>/.<Folder>   folders (Maildir++ naming, '.' delimiter)
 *      new/  cur/  tmp/
 *      cmail-uidlist     "V<uidvalidity>", "U<uidnext>" (high-water mark),
 *                        then one "<uid> <base>" line per message
 *      cmail-keywords    "<char> <keyword>" lines for non-system flags
 */
#include "common.h"

static long g_deliver_seq = 0;

/* ------------------------------------------------------------------ */
/* paths                                                               */
/* ------------------------------------------------------------------ */
int maildir_user_root(const Config *cfg, const char *user, char *out, size_t cap)
{
    if (!valid_username(user))
        return -1;
    snprintf(out, cap, "%s/users/%s", cfg->data_dir, user);
    return 0;
}

int maildir_folder_path(const Config *cfg, const char *user, const char *folder,
                        char *out, size_t cap)
{
    /* empty name and "INBOX" (any case) map to the user's root Maildir */
    if (!folder || !*folder || !strcasecmp(folder, "INBOX"))
        return maildir_user_root(cfg, user, out, cap);
    if (!valid_foldername(folder))
        return -1;
    if (maildir_user_root(cfg, user, out, cap) < 0)
        return -1;
    size_t n = strlen(out);
    snprintf(out + n, cap - n, "/.%s", folder);
    return 0;
}

int maildir_ensure(const char *md)
{
    char p[1100];
    snprintf(p, sizeof p, "%s/new", md);
    if (mkdir_p(p) < 0)
        return -1;
    snprintf(p, sizeof p, "%s/cur", md);
    if (mkdir_p(p) < 0)
        return -1;
    snprintf(p, sizeof p, "%s/tmp", md);
    if (mkdir_p(p) < 0)
        return -1;
    return 0;
}

void maildir_ensure_specials(const char *user_root)
{
    /* zh-CN classic Outlook IMAP defaults — Chinese clients bind these
     * automatically; the SPECIAL-USE LIST attributes (imap.c) still cover
     * modern clients regardless of the actual names */
    static const char *const sp[] = {
        "已发送邮件",  /* 已发送邮件 */
        "草稿",                /* 草稿 */
        "垃圾邮件",  /* 垃圾邮件 */
        "已删除邮件",  /* 已删除邮件 */
    };
    for (size_t i = 0; i < sizeof sp / sizeof sp[0]; i++) {
        char md[1100];
        snprintf(md, sizeof md, "%.500s/.%.80s", user_root, sp[i]);
        maildir_ensure(md);              /* idempotent */
    }
}

int maildir_ensure_folder(const Config *cfg, const char *user, const char *folder,
                          char *mdout, size_t mdcap)
{
    if (maildir_folder_path(cfg, user, folder, mdout, mdcap) < 0)
        return -1;
    return maildir_ensure(mdout);
}

int maildir_folder_exists(const char *md)
{
    char p[1100];
    snprintf(p, sizeof p, "%s/cur", md);
    struct stat st;
    return stat(p, &st) == 0 && S_ISDIR(st.st_mode);
}

/* ------------------------------------------------------------------ */
/* keywords                                                            */
/* ------------------------------------------------------------------ */
int kw_load(const char *md, Keyword **out, int *n)
{
    *out = NULL;
    *n = 0;
    char p[1100];
    snprintf(p, sizeof p, "%s/cmail-keywords", md);
    size_t len = 0;
    char *content = file_read_all(p, &len);
    if (!content)
        return 0;
    Keyword *kw = NULL;
    int cnt = 0, cap = 0;
    char *iter = content, *ln;
    while ((ln = strtok_r(iter, "\n", &iter)) != NULL) {
        str_trim(ln);
        if (!*ln)
            continue;
        char ch = ln[0];
        char *nm = ln + 1;
        while (*nm == ' ')
            nm++;
        if (!ch || !*nm)
            continue;
        if (cnt == cap) {
            cap = cap ? cap * 2 : 8;
            kw = realloc(kw, (size_t)cap * sizeof(Keyword));
            if (!kw)
                break;
        }
        kw[cnt].ch = ch;
        snprintf(kw[cnt].name, sizeof kw[cnt].name, "%s", nm);
        cnt++;
    }
    free(content);
    *out = kw;
    *n = cnt;
    return 0;
}

int kw_save(const char *md, Keyword *kw, int n)
{
    Buf b = {0};
    char line[100];
    for (int i = 0; i < n; i++) {
        snprintf(line, sizeof line, "%c %s\n", kw[i].ch, kw[i].name);
        buf_append(&b, line, strlen(line));
    }
    char p[1100];
    snprintf(p, sizeof p, "%s/cmail-keywords", md);
    int rc = file_write_atomic(p, b.d ? b.d : "", b.len);
    buf_free(&b);
    return rc;
}

int kw_assign(Keyword **kw, int *n, const char *name)
{
    for (int i = 0; i < *n; i++)
        if (strcasecmp((*kw)[i].name, name) == 0)
            return (*kw)[i].ch;
    const char *used = "DFRST";
    for (char ch = 'a'; ch <= 'z'; ch++) {
        if (strchr(used, ch))
            continue;
        int taken = 0;
        for (int i = 0; i < *n; i++)
            if ((*kw)[i].ch == ch)
                taken = 1;
        if (taken)
            continue;
        Keyword *nk = realloc(*kw, ((size_t)*n + 1) * sizeof(Keyword));
        if (!nk)
            return 0;
        *kw = nk;
        (*kw)[*n].ch = ch;
        snprintf((*kw)[*n].name, sizeof (*kw)[*n].name, "%s", name);
        (*n)++;
        return ch;
    }
    return 0;
}

const char *kw_lookup(Keyword *kw, int n, char ch)
{
    for (int i = 0; i < n; i++)
        if (kw[i].ch == ch)
            return kw[i].name;
    return NULL;
}

static unsigned kw_index_bit(Keyword *kw, int n, char ch)
{
    if (!kw)
        return 0;
    for (int i = 0; i < n; i++)
        if (kw[i].ch == ch)
            return kwbit(i);
    return 0;
}

void maildir_flags_infostr(unsigned flags, Keyword *kw, int nkw, char *out, size_t cap)
{
    char tmp[128];
    int k = 0;
    if (flags & MF_DRAFT)    tmp[k++] = 'D';
    if (flags & MF_FLAGGED)  tmp[k++] = 'F';
    if (flags & MF_ANSWERED) tmp[k++] = 'R';
    if (flags & MF_SEEN)     tmp[k++] = 'S';
    if (flags & MF_DELETED)  tmp[k++] = 'T';
    for (int i = 0; kw && i < nkw; i++)
        if (flags & kwbit(i))
            tmp[k++] = kw[i].ch;
    tmp[k] = 0;
    /* Maildir requires ASCII-sorted flag characters */
    for (int i = 1; i < k; i++) {
        char c = tmp[i];
        int j = i - 1;
        while (j >= 0 && tmp[j] > c) {
            tmp[j + 1] = tmp[j];
            j--;
        }
        tmp[j + 1] = c;
    }
    snprintf(out, cap, "%s", tmp);
}

unsigned maildir_infostr_flags(const char *s, Keyword *kw, int nkw)
{
    unsigned f = 0;
    for (; *s; s++) {
        switch (*s) {
        case 'D': f |= MF_DRAFT;    break;
        case 'F': f |= MF_FLAGGED;  break;
        case 'R': f |= MF_ANSWERED; break;
        case 'S': f |= MF_SEEN;     break;
        case 'T': f |= MF_DELETED;  break;
        default:
            f |= kw_index_bit(kw, nkw, *s);
            break;
        }
    }
    return f;
}

/* ------------------------------------------------------------------ */
/* uidlist                                                             */
/* ------------------------------------------------------------------ */
/* One file per mailbox:
 *   V<uidvalidity>
 *   U<uidnext>        next UID to hand out; it never decreases, so a UID
 *                     is never reused after its message is expunged
 *   <uid> <base>      one line per message currently in the mailbox
 * Files written before the U line existed are upgraded on the first scan. */
typedef struct { long uid; char base[256]; } UidEnt;

typedef struct {
    long   validity;   /* 0 when the file carries no V line yet */
    long   uidnext;    /* 0 when the file carries no U line */
    int    n;
    int    cap;
    UidEnt *ents;
} UidList;

static void uidlist_free(UidList *ul)
{
    free(ul->ents);
    ul->ents = NULL;
    ul->n = 0;
}

static int uidlist_lock(const char *md)
{
    char p[1100];
    snprintf(p, sizeof p, "%s/cmail-uidlist.lock", md);
    int fd = open(p, O_CREAT | O_RDWR, 0600);
    if (fd < 0)
        return -1;
    struct flock fl;
    memset(&fl, 0, sizeof fl);
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    if (fcntl(fd, F_SETLKW, &fl) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* parse the file into *ul; a missing or unreadable file yields an empty
 * list (validity 0, uidnext 0) */
static void uidlist_read(const char *md, UidList *ul)
{
    memset(ul, 0, sizeof *ul);
    char p[1100];
    snprintf(p, sizeof p, "%s/cmail-uidlist", md);
    size_t len = 0;
    char *content = file_read_all(p, &len);
    if (!content)
        return;
    char *iter = content, *ln;
    while ((ln = strtok_r(iter, "\n", &iter)) != NULL) {
        str_trim(ln);
        if (!*ln)
            continue;
        if (ln[0] == 'V') {
            ul->validity = atol(ln + 1);
            continue;
        }
        if (ln[0] == 'U') {
            ul->uidnext = atol(ln + 1);
            continue;
        }
        char *sp = strchr(ln, ' ');
        if (!sp)
            continue;
        *sp = 0;
        long uid = atol(ln);
        if (uid <= 0 || !sp[1])
            continue;
        if (ul->n == ul->cap) {
            int ncap = ul->cap ? ul->cap * 2 : 16;
            UidEnt *na = realloc(ul->ents, (size_t)ncap * sizeof(UidEnt));
            if (!na)
                break;
            ul->ents = na;
            ul->cap = ncap;
        }
        ul->ents[ul->n].uid = uid;
        snprintf(ul->ents[ul->n].base, sizeof ul->ents[ul->n].base, "%s", sp + 1);
        ul->n++;
    }
    free(content);
}

static int uidlist_write(const char *md, const UidList *ul)
{
    Buf b = {0};
    char line[320];
    snprintf(line, sizeof line, "V%ld\nU%ld\n", ul->validity, ul->uidnext);
    buf_append(&b, line, strlen(line));
    for (int i = 0; i < ul->n; i++) {
        snprintf(line, sizeof line, "%ld %s\n", ul->ents[i].uid, ul->ents[i].base);
        buf_append(&b, line, strlen(line));
    }
    char p[1100];
    snprintf(p, sizeof p, "%s/cmail-uidlist", md);
    int rc = file_write_atomic(p, b.d ? b.d : "", b.len);
    buf_free(&b);
    return rc;
}

static int uident_cmp_base(const void *a, const void *b)
{
    return strcmp(((const UidEnt *)a)->base, ((const UidEnt *)b)->base);
}

static int uident_cmp_uid(const void *a, const void *b)
{
    long ua = ((const UidEnt *)a)->uid, ub = ((const UidEnt *)b)->uid;
    return ua < ub ? -1 : ua > ub ? 1 : 0;
}

/* mailbox header values consistent with the list just read: validity is
 * minted on first use and uidnext never drops below the highest recorded
 * UID + 1 */
static void uidlist_head(UidList *ul, int *had_v, int *had_u, long *uidnext)
{
    *had_v = ul->validity > 0;
    *had_u = ul->uidnext > 0;
    if (!*had_v)
        ul->validity = (long)time(NULL);
    long maxuid = 0;
    for (int j = 0; j < ul->n; j++)
        if (ul->ents[j].uid > maxuid)
            maxuid = ul->ents[j].uid;
    /* The high-water mark only moves forward: entries of expunged messages
     * are pruned from the file, but their UIDs are never handed out again. */
    *uidnext = ul->uidnext > maxuid + 1 ? ul->uidnext : maxuid + 1;
}

/* Assign (or look up) the UID of each message base name, touching only the
 * uidlist: one locked read-modify-write and no directory scan. uids[i]
 * receives the UID of bases[i]; uidvalidity / uidnext_after (either may be
 * NULL) report the mailbox values after the assignment. Returns 0, or -1
 * when the list could not be locked, read or written. */
int maildir_uid_assign(const char *md, const char *const *bases, int nbases,
                       long *uids, long *uidvalidity, long *uidnext_after)
{
    int lfd = uidlist_lock(md);
    if (lfd < 0)
        return -1;
    UidList ul;
    uidlist_read(md, &ul);
    int had_v, had_u;
    long uidnext = 0;
    uidlist_head(&ul, &had_v, &had_u, &uidnext);

    /* existing entries sorted by base for binary search; newly assigned
     * ones are appended past n0 and everything is sorted by UID on write */
    int n0 = ul.n;
    qsort(ul.ents, (size_t)n0, sizeof(UidEnt), uident_cmp_base);
    int changed = !had_v || !had_u;
    int rc = 0;
    for (int i = 0; i < nbases; i++) {
        uids[i] = 0;
        long uid = 0;
        int lo = 0, hi = n0 - 1;
        while (lo <= hi) {
            int mid = lo + (hi - lo) / 2;
            int c = strcmp(ul.ents[mid].base, bases[i]);
            if (c == 0) {
                uid = ul.ents[mid].uid;
                break;
            }
            if (c < 0)
                lo = mid + 1;
            else
                hi = mid - 1;
        }
        if (uid == 0) {
            if (ul.n == ul.cap) {
                int ncap = ul.cap ? ul.cap * 2 : 16;
                if (nbases > ncap)
                    ncap = nbases + 16;
                UidEnt *na = realloc(ul.ents, (size_t)ncap * sizeof(UidEnt));
                if (!na) {
                    rc = -1;
                    break;
                }
                ul.ents = na;
                ul.cap = ncap;
            }
            uid = uidnext++;
            ul.ents[ul.n].uid = uid;
            snprintf(ul.ents[ul.n].base, sizeof ul.ents[ul.n].base, "%s", bases[i]);
            ul.n++;
            changed = 1;
        }
        uids[i] = uid;
    }
    if (rc == 0 && changed) {
        qsort(ul.ents, (size_t)ul.n, sizeof(UidEnt), uident_cmp_uid);
        UidList out = { ul.validity, uidnext, ul.n, ul.cap, ul.ents };
        if (uidlist_write(md, &out) < 0)
            rc = -1;
    }
    if (rc == 0) {
        if (uidvalidity)
            *uidvalidity = ul.validity;
        if (uidnext_after)
            *uidnext_after = uidnext;
    }
    if (lfd >= 0)
        close(lfd);
    uidlist_free(&ul);
    return rc;
}

/* ------------------------------------------------------------------ */
/* delivery                                                            */
/* ------------------------------------------------------------------ */
/* total size of the message files of the user rooted at `root` (INBOX
 * plus every ".folder"; .retention has no new//cur/ and is skipped) */
static long usage_folder_msgs(const char *d)
{
    DIR *dp = opendir(d);
    if (!dp)
        return 0;
    long total = 0;
    struct dirent *e;
    struct stat st;
    char p[1700];
    while ((e = readdir(dp)) != NULL) {
        if (e->d_name[0] == '.')
            continue;
        snprintf(p, sizeof p, "%s/%s", d, e->d_name);
        if (stat(p, &st) == 0 && S_ISREG(st.st_mode))
            total += (long)st.st_size;
    }
    closedir(dp);
    return total;
}

/* user root behind a maildir path: INBOX's maildir IS the user root, a
 * folder maildir is <root>/.<name> — the basename tells which */
static void user_root_of(const char *md, char *out, size_t cap)
{
    const char *slash = strrchr(md, '/');
    const char *bn = slash ? slash + 1 : md;
    if (bn[0] == '.' && bn[1])
        snprintf(out, cap, "%.*s", (int)(slash - md), md);
    else
        snprintf(out, cap, "%s", md);
}

/* 1 when adding `incoming` bytes to the mailbox rooted at md would
 * exceed the configured per-user quota (0 = unlimited) */
int maildir_quota_exceeded(const Config *cfg, const char *md, size_t incoming)
{
    if (cfg->mailbox_quota <= 0)
        return 0;
    char root[1100];
    user_root_of(md, root, sizeof root);
    long total = 0;
    char d[1400];
    snprintf(d, sizeof d, "%s/new", root);
    total += usage_folder_msgs(d);
    snprintf(d, sizeof d, "%s/cur", root);
    total += usage_folder_msgs(d);
    DIR *dp = opendir(root);
    if (dp) {
        struct dirent *e;
        while ((e = readdir(dp)) != NULL) {
            if (e->d_name[0] != '.' || !e->d_name[1] ||
                !strcmp(e->d_name, "..") || !strcmp(e->d_name, ".retention"))
                continue;
            snprintf(d, sizeof d, "%s/%s/new", root, e->d_name);
            total += usage_folder_msgs(d);
            snprintf(d, sizeof d, "%s/%s/cur", root, e->d_name);
            total += usage_folder_msgs(d);
        }
        closedir(dp);
    }
    return total + (long)incoming > (long)cfg->mailbox_quota;
}

int maildir_deliver(const char *md, const char *data, size_t len, unsigned flags,
                    time_t idate, const char *hosttag, char *baseout, size_t bocap,
                    long quota)
{
    /* quota gate (only when a cap is configured; -2 = over quota) */
    if (quota > 0) {
        char root[1100];
        user_root_of(md, root, sizeof root);
        long used = 0;
        char qd[1400];
        snprintf(qd, sizeof qd, "%s/new", root);
        used += usage_folder_msgs(qd);
        snprintf(qd, sizeof qd, "%s/cur", root);
        used += usage_folder_msgs(qd);
        DIR *qp = opendir(root);
        if (qp) {
            struct dirent *qe;
            while ((qe = readdir(qp)) != NULL) {
                if (qe->d_name[0] != '.' || !qe->d_name[1] ||
                    !strcmp(qe->d_name, "..") || !strcmp(qe->d_name, ".retention"))
                    continue;
                snprintf(qd, sizeof qd, "%s/%s/new", root, qe->d_name);
                used += usage_folder_msgs(qd);
                snprintf(qd, sizeof qd, "%s/%s/cur", root, qe->d_name);
                used += usage_folder_msgs(qd);
            }
            closedir(qp);
        }
        if (used + (long)len > quota)
            return -2;
    }
    if (maildir_ensure(md) < 0)
        return -1;

    char host[128];
    if (!hosttag || !*hosttag) {
        if (gethostname(host, sizeof host - 1) != 0)
            snprintf(host, sizeof host, "localhost");
        hosttag = host;
    }
    struct timeval tv;
    gettimeofday(&tv, NULL);
    long seq = ++g_deliver_seq;
    char base[512];
    /* usec is zero-padded to 6 digits (Maildir spec) so that lexicographic
     * basename order equals chronological order */
    snprintf(base, sizeof base, "%ld.M%06ldP%dQ%ld.%s",
             (long)tv.tv_sec, (long)tv.tv_usec, (int)getpid(), seq, hosttag);

    char tpath[1200];
    snprintf(tpath, sizeof tpath, "%s/tmp/%s", md, base);
    int fd = open(tpath, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return -1;
    if (fd_write_all(fd, data, len) < 0) {
        close(fd);
        unlink(tpath);
        return -1;
    }
    fsync(fd);
    close(fd);

    char fpath[1200];
    if (flags) {
        Keyword *kw = NULL;
        int nkw = 0;
        kw_load(md, &kw, &nkw);
        char info[128];
        maildir_flags_infostr(flags, kw, nkw, info, sizeof info);
        free(kw);
        snprintf(fpath, sizeof fpath, "%s/cur/%s:2,%s", md, base, info);
    } else {
        snprintf(fpath, sizeof fpath, "%s/new/%s", md, base);
    }
    if (rename(tpath, fpath) < 0) {
        unlink(tpath);
        return -1;
    }
    log_msg(LOG_DEBUG, "maildir: delivered %s (%zu bytes) into %s", base, len, fpath);
    if (idate > 0) {
        struct timespec ts[2];
        ts[0].tv_sec = idate; ts[0].tv_nsec = 0;
        ts[1].tv_sec = idate; ts[1].tv_nsec = 0;
        utimensat(AT_FDCWD, fpath, ts, 0);
    }
    if (baseout)
        snprintf(baseout, bocap, "%s", base);
    return 0;
}

/* L-6: open the message by the path maildir_scan recorded in MailMsg.fname.
 * The old implementation rescanned cur/ for every message, making
 * FETCH 1:* / SEARCH / COPY quadratic in the mailbox size. */
int maildir_msg_read(const char *path, char **data, size_t *len)
{
    *data = file_read_all(path, len);
    return *data ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* scanning / UID resolution                                           */
/* ------------------------------------------------------------------ */
static int base_in_list(const char *base, char **names, int n)
{
    for (int i = 0; i < n; i++)
        if (strcmp(names[i], base) == 0)
            return 1;
    return 0;
}

static int msg_cmp_uid(const void *a, const void *b)
{
    const MailMsg *ma = a, *mb = b;
    return ma->uid < mb->uid ? -1 : ma->uid > mb->uid ? 1 : 0;
}

/* deterministic order for fresh UID assignment: the Maildir unique basename
 * starts with the epoch timestamp, so sorting by name sorts by creation
 * time (readdir() order is arbitrary and must not influence UIDs) */
static int msg_cmp_base(const void *a, const void *b)
{
    return strcmp(((const MailMsg *)a)->base, ((const MailMsg *)b)->base);
}

int maildir_scan_ex(const char *md, MailMsg **out, int *nout, int take_new,
                    long *uidvalidity, long *uidnext_out)
{
    *out = NULL;
    *nout = 0;
    if (maildir_ensure(md) < 0)
        return -1;

    Keyword *kw = NULL;
    int nkw = 0;
    kw_load(md, &kw, &nkw);

    /* pass 0: names currently in new/ */
    char **newnames = NULL;
    int nnew = 0, ncap = 0;
    char dir[1100];
    snprintf(dir, sizeof dir, "%s/new", md);
    DIR *d = opendir(dir);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (e->d_name[0] == '.')
                continue;
            if (nnew == ncap) {
                ncap = ncap ? ncap * 2 : 16;
                newnames = realloc(newnames, (size_t)ncap * sizeof(char *));
                if (!newnames)
                    break;
            }
            newnames[nnew] = strdup(e->d_name);
            if (newnames[nnew])
                nnew++;
        }
        closedir(d);
    }

    /* move new -> cur when the caller wants Maildir SELECT semantics */
    if (take_new) {
        for (int i = 0; i < nnew; i++) {
            char from[1300], to[1300];
            snprintf(from, sizeof from, "%s/new/%s", md, newnames[i]);
            snprintf(to, sizeof to, "%s/cur/%s:2,", md, newnames[i]);
            rename(from, to);
        }
    }

    /* pass 1: scan cur/ */
    MailMsg *msgs = NULL;
    int n = 0, mcap = 0;
    snprintf(dir, sizeof dir, "%s/cur", md);
    d = opendir(dir);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (e->d_name[0] == '.')
                continue;
            char *suffix = strstr(e->d_name, ":2,");
            if (!suffix)
                continue; /* malformed; skip */
            size_t bl = (size_t)(suffix - e->d_name);
            if (bl == 0 || bl >= sizeof((MailMsg *)0)->base)
                continue;
            if (n == mcap) {
                mcap = mcap ? mcap * 2 : 16;
                msgs = realloc(msgs, (size_t)mcap * sizeof(MailMsg));
                if (!msgs)
                    break;
            }
            MailMsg *m = &msgs[n];
            memset(m, 0, sizeof *m);
            memcpy(m->base, e->d_name, bl);
            m->base[bl] = 0;
            m->flags = maildir_infostr_flags(suffix + 3, kw, nkw);
            snprintf(m->fname, sizeof m->fname, "%s/cur/%s", md, e->d_name);
            struct stat st;
            if (stat(m->fname, &st) != 0)
                continue;
            m->size = st.st_size;
            m->idate = st.st_mtime;
            m->recent = base_in_list(m->base, newnames, nnew);
            n++;
        }
        closedir(d);
    }

    /* pass 2: when not taking new, also list new/ messages */
    if (!take_new) {
        for (int i = 0; i < nnew; i++) {
            if (n == mcap) {
                mcap = mcap ? mcap * 2 : 16;
                msgs = realloc(msgs, (size_t)mcap * sizeof(MailMsg));
                if (!msgs)
                    break;
            }
            MailMsg *m = &msgs[n];
            memset(m, 0, sizeof *m);
            snprintf(m->base, sizeof m->base, "%s", newnames[i]);
            snprintf(m->fname, sizeof m->fname, "%s/new/%s", md, newnames[i]);
            m->flags = 0;
            m->recent = 1;
            struct stat st;
            if (stat(m->fname, &st) != 0)
                continue;
            m->size = st.st_size;
            m->idate = st.st_mtime;
            n++;
        }
    }

    for (int i = 0; i < nnew; i++)
        free(newnames[i]);
    free(newnames);

    /* UID resolution under lock; sort first so fresh UIDs are assigned in
     * deterministic (creation-time) order regardless of readdir() order */
    if (n > 0)
        qsort(msgs, (size_t)n, sizeof(MailMsg), msg_cmp_base);
    int lfd = uidlist_lock(md);
    if (lfd < 0) {
        /* L-7: without the lock we must not write the uidlist, and serving
         * UIDs read while another process is rewriting it risks unstable
         * UIDs (RFC 3501) — fail the operation, the client will retry */
        log_msg(LOG_ERROR, "maildir: uidlist lock failed for %s", md);
        free(kw);
        free(msgs);   /* pass-1/2 array is already built — must not leak */
        *out = NULL;
        *nout = 0;
        return -1;
    }
    UidList ul;
    uidlist_read(md, &ul);
    int had_v, had_u;
    long uidnext = 0;
    uidlist_head(&ul, &had_v, &had_u, &uidnext);

    /* C-15: the file is rewritten only when its content really changes —
     * new UIDs assigned, entries of expunged messages to prune, or a header
     * that still lacks the validity / high-water mark. SELECT/STATUS on an
     * unchanged mailbox therefore no longer touch the disk. */
    int changed = !had_v || !had_u || (ul.n != n);

    /* msgs[] is sorted by base already; sort the uidlist the same way and
     * walk both in lockstep, instead of searching the whole list for every
     * message (quadratic on large mailboxes) */
    qsort(ul.ents, (size_t)ul.n, sizeof(UidEnt), uident_cmp_base);
    {
        int j = 0;
        for (int i = 0; i < n; i++) {
            MailMsg *m = &msgs[i];
            while (j < ul.n && strcmp(ul.ents[j].base, m->base) < 0)
                j++;
            if (j < ul.n && strcmp(ul.ents[j].base, m->base) == 0)
                m->uid = ul.ents[j].uid;
            else {
                m->uid = uidnext++;
                changed = 1;
            }
        }
    }

    if (changed) {
        size_t nent = n > 0 ? (size_t)n : 1;
        UidEnt *fresh = malloc(nent * sizeof(UidEnt));
        if (fresh) {
            for (int i = 0; i < n; i++) {
                fresh[i].uid = msgs[i].uid;
                snprintf(fresh[i].base, sizeof fresh[i].base, "%s", msgs[i].base);
            }
            /* sort fresh by uid */
            for (int i = 1; i < n; i++) {
                UidEnt t = fresh[i];
                int j = i - 1;
                while (j >= 0 && fresh[j].uid > t.uid) {
                    fresh[j + 1] = fresh[j];
                    j--;
                }
                fresh[j + 1] = t;
            }
            UidList nw = { ul.validity, uidnext, n, n, fresh };
            uidlist_write(md, &nw);
            free(fresh);
        }
    }
    if (uidvalidity)
        *uidvalidity = ul.validity;
    if (uidnext_out)
        *uidnext_out = uidnext;
    if (lfd >= 0)
        close(lfd);
    uidlist_free(&ul);

    if (n > 0)
        qsort(msgs, (size_t)n, sizeof(MailMsg), msg_cmp_uid);
    free(kw);
    *out = msgs;
    *nout = n;
    return 0;
}

int maildir_scan(const char *md, MailMsg **out, int *nout, int take_new)
{
    return maildir_scan_ex(md, out, nout, take_new, NULL, NULL);
}

void maildir_free_msgs(MailMsg *m)
{
    free(m);
}

/* ------------------------------------------------------------------ */
/* flag changes / expunging                                            */
/* ------------------------------------------------------------------ */
/* Set flags by renaming inside the Maildir. fname (MailMsg.fname, >=280
 * bytes) is updated with the new path on success — with L-6 the message is
 * read through this recorded path, so a stale name after the rename would
 * break later reads. */
int maildir_set_flags(const char *md, const char *base, unsigned newflags,
                      char *fname /* in/out, MailMsg.fname */)
{
    Keyword *kw = NULL;
    int nkw = 0;
    kw_load(md, &kw, &nkw);
    char info[128];
    maildir_flags_infostr(newflags, kw, nkw, info, sizeof info);
    free(kw);

    char dir[1100];
    snprintf(dir, sizeof dir, "%s/cur", md);
    DIR *d = opendir(dir);
    /* the new path is written into fname itself (MailMsg.fname, 280 bytes);
     * a path that would not fit is a hard error instead of a truncated name
     * pointing at a different file */
    if (d) {
        struct dirent *e;
        size_t bl = strlen(base);
        while ((e = readdir(d)) != NULL) {
            if (strncmp(e->d_name, base, bl) == 0 &&
                strncmp(e->d_name + bl, ":2,", 3) == 0) {
                char from[1300];
                snprintf(from, sizeof from, "%s/cur/%s", md, e->d_name);
                int n = snprintf(fname, 280, "%s/cur/%s:2,%s", md, base, info);
                closedir(d);
                if (n < 0 || (size_t)n >= 280)
                    return -1;
                if (strcmp(from, fname) == 0)
                    return 0;
                return rename(from, fname) == 0 ? 0 : -1;
            }
        }
        closedir(d);
    }
    /* maybe still in new/ */
    char from[1300];
    snprintf(from, sizeof from, "%s/new/%s", md, base);
    struct stat st;
    if (stat(from, &st) == 0) {
        int n = snprintf(fname, 280, "%s/cur/%s:2,%s", md, base, info);
        if (n < 0 || (size_t)n >= 280)
            return -1;
        return rename(from, fname) == 0 ? 0 : -1;
    }
    return -1;
}

/* Move an expunged message into the user's retention area instead of
 * unlinking it — deletions are kept for audit (留痕). Files land under
 * <user_root>/.retention/<folder-tag>/<epoch>_<maildir-name-with-flags>,
 * so the deletion-time flags and ordering are preserved. The retention
 * tree has no new/ or cur/, so maildir_list_folders never surfaces it
 * as a mailbox, and maildir scans skip it. All deletion paths route
 * through this single function: IMAP EXPUNGE / CLOSE, MOVE source
 * removal and POP3 DELE-on-QUIT. */
int maildir_expunge_base(const char *md, const char *base)
{
    char found[1300] = "";
    char dir[1100];
    snprintf(dir, sizeof dir, "%s/cur", md);
    DIR *d = opendir(dir);
    if (d) {
        struct dirent *e;
        size_t bl = strlen(base);
        while ((e = readdir(d)) != NULL) {
            if (strncmp(e->d_name, base, bl) == 0 &&
                strncmp(e->d_name + bl, ":2,", 3) == 0) {
                snprintf(found, sizeof found, "%s/cur/%s", md, e->d_name);
                break;
            }
        }
        closedir(d);
    }
    if (!found[0]) {
        snprintf(found, sizeof found, "%s/new/%s", md, base);
        struct stat st;
        if (stat(found, &st) != 0)
            return -1;
    }

    /* derive the user root and a folder tag from the maildir path:
     * INBOX's maildir IS the user root; folder maildirs are <root>/.<name> */
    char user_root[1100], tag[256];
    const char *slash = strrchr(md, '/');
    const char *bn = slash ? slash + 1 : md;
    if (bn[0] == '.' && bn[1]) {
        snprintf(user_root, sizeof user_root, "%.*s", (int)(slash - md), md);
        snprintf(tag, sizeof tag, "%s", bn + 1);
    } else {
        snprintf(user_root, sizeof user_root, "%s", md);
        snprintf(tag, sizeof tag, "INBOX");
    }

    char rroot[1300], rdir[1600];
    snprintf(rroot, sizeof rroot, "%s/.retention", user_root);
    if (mkdir(rroot, 0700) != 0 && errno != EEXIST)
        return -1;
    snprintf(rdir, sizeof rdir, "%s/%s", rroot, tag);
    if (mkdir(rdir, 0700) != 0 && errno != EEXIST)
        return -1;
    const char *fn = strrchr(found, '/');
    fn = fn ? fn + 1 : found;
    char dst[3200];
    snprintf(dst, sizeof dst, "%s/%ld_%s", rdir, (long)time(NULL), fn);
    if (rename(found, dst) != 0)
        return -1;
    log_msg(LOG_INFO, "maildir: deleted mail retained %s -> %s", found, dst);
    return 0;
}

/* uidvalidity / uidnext for a mailbox, from the uidlist file alone (messages
 * delivered since the last scan are not counted; use maildir_scan_ex for
 * values that include them) */
int maildir_uidmeta(const char *md, long *uidvalidity, long *uidnext)
{
    int lfd = uidlist_lock(md);
    UidList ul;
    uidlist_read(md, &ul);
    int had_v, had_u;
    long un = 0;
    uidlist_head(&ul, &had_v, &had_u, &un);
    *uidvalidity = ul.validity;
    *uidnext = un;
    uidlist_free(&ul);
    if (lfd >= 0)
        close(lfd);
    return 0;
}

/* ------------------------------------------------------------------ */
/* folder enumeration                                                  */
/* ------------------------------------------------------------------ */
static int cmp_str(const void *a, const void *b)
{
    return strcmp(*(const char **)a, *(const char **)b);
}

int maildir_list_folders(const Config *cfg, const char *user, char ***names, int *n)
{
    *names = NULL;
    *n = 0;
    char root[600];
    if (maildir_user_root(cfg, user, root, sizeof root) < 0)
        return -1;
    char **arr = NULL;
    int cnt = 0, cap = 0;

    /* INBOX always exists conceptually */
    cap = 8;
    arr = malloc((size_t)cap * sizeof(char *));
    if (!arr)
        return -1;
    arr[cnt] = strdup("INBOX");   /* C-16: check strdup results */
    if (!arr[cnt]) {
        free(arr);
        return -1;
    }
    cnt++;

    DIR *d = opendir(root);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            /* folder directories are named ".<name>"; "." and ".." must be
             * skipped — "." resolves to root/new (INBOX's own), which
             * exists and therefore produced a phantom empty-named folder
             * that clients saw as a mailbox named NIL */
            if (e->d_name[0] != '.' || !e->d_name[1] ||
                !strcmp(e->d_name, ".."))
                continue;
            char sub[1100];
            snprintf(sub, sizeof sub, "%s/%s/new", root, e->d_name);
            struct stat st;
            if (stat(sub, &st) != 0 || !S_ISDIR(st.st_mode))
                continue;
            if (cnt == cap) {
                cap *= 2;
                char **narr = realloc(arr, (size_t)cap * sizeof(char *));
                if (!narr)
                    break;
                arr = narr;
            }
            char *nm = strdup(e->d_name + 1); /* strip leading '.' */
            if (!nm)
                continue;
            arr[cnt++] = nm;
        }
        closedir(d);
    }
    qsort(arr + 1, (size_t)(cnt > 1 ? cnt - 1 : 0), sizeof(char *), cmp_str);
    *names = arr;
    *n = cnt;
    return 0;
}
