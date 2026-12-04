/* auth.c - user database: users.txt lines of  "user:salt_hex:sha256_hex"
 *
 * Password hash = SHA-256(salt_hex_string || password). The salt is 16 hex
 * chars from /dev/urandom. The file lives inside data_dir with 0600 perms.
 */
#include "common.h"
#include "sha256.h"

int valid_username(const char *u)
{
    if (!u || !*u)
        return 0;
    size_t n = strlen(u);
    if (n > 63)
        return 0;
    if (!isalnum((unsigned char)u[0]))
        return 0;
    for (size_t i = 0; i < n; i++) {
        char c = u[i];
        if (!(isalnum((unsigned char)c) || c == '.' || c == '-' || c == '_'))
            return 0;
        if (c == '.' && u[i + 1] == '.')
            return 0;
    }
    return 1;
}

int valid_foldername(const char *f)
{
    if (!f || !*f)
        return 0;
    if (!strcasecmp(f, "INBOX"))
        return 1;
    /* C-11: over-long names would be silently truncated by the path
     * snprintf later, producing a mailbox that differs from its name */
    if (strlen(f) > 128)
        return 0;
    if (strstr(f, ".."))
        return 0;
    if (f[0] == '.' || f[strlen(f) - 1] == '.')
        return 0;
    for (const char *p = f; *p; p++) {
        char c = *p;
        /* UTF-8 continuation/lead bytes pass through: CJK mailbox names
         * (e.g. created via IMAP modified UTF-7) are legitimate */
        if ((unsigned char)c >= 0x80)
            continue;
        if (!(isalnum((unsigned char)c) || c == '.' || c == '-' || c == '_' || c == ' '))
            return 0;
    }
    return 1;
}

/* users.txt lock: separate lock file so atomic rewrites stay safe */
static int users_lock(const Config *cfg)
{
    char path[600];
    snprintf(path, sizeof path, "%s.lock", cfg->users_file);
    /* a fresh installation has no data directory yet (the daemon creates it
     * at startup, but `cmailctl adduser` may well run before that) */
    char dir[600];
    snprintf(dir, sizeof dir, "%s", cfg->users_file);
    char *slash = strrchr(dir, '/');
    if (slash) {
        *slash = 0;
        mkdir_p(dir);
    }
    int fd = open(path, O_CREAT | O_RDWR, 0600);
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

static void users_unlock(int fd)
{
    close(fd);
}

/* find user; returns 1 with salt/hash filled, 0 when missing */
static int find_user(const char *usersfile, const char *user,
                     char salt[64], char hash[65])
{
    FILE *f = fopen(usersfile, "r");
    if (!f)
        return 0;
    char line[1024];
    int found = 0;
    while (fgets(line, sizeof line, f)) {
        str_trim(line);
        if (!*line || *line == '#')
            continue;
        char *c1 = strchr(line, ':');
        if (!c1)
            continue;
        *c1 = 0;
        char *c2 = strchr(c1 + 1, ':');
        if (!c2)
            continue;
        *c2 = 0;
        if (strcmp(line, user) == 0) {
            snprintf(salt, 64, "%s", c1 + 1);
            snprintf(hash, 65, "%s", c2 + 1);
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

static int verify_hash(const char *salt, const char *pass, const char *hash)
{
    char cat[512];
    char h[65];
    snprintf(cat, sizeof cat, "%s%s", salt, pass);
    sha256_hex(cat, strlen(cat), h);
    return strcmp(h, hash) == 0;
}

/* normalize a login name for lookup: mail clients commonly send the full
 * address as the login name (Outlook/Thunderbird default), so when it
 * carries the LOCAL mail domain suffix ("user@domain") strip it; anything
 * else is returned unchanged and rejected downstream if invalid.
 * Returns buf, or the original pointer when nothing needs stripping. */
const char *auth_normalize_login(const Config *cfg, const char *user,
                                 char *buf, size_t cap)
{
    const char *at = strrchr(user, '@');
    if (!at)
        return user;
    size_t ul = (size_t)(at - user);
    if (ul == 0 || ul >= cap || !str_ieq(at + 1, cfg->domain))
        return user;
    memcpy(buf, user, ul);
    buf[ul] = '\0';
    return buf;
}

int auth_check(const Config *cfg, const char *user, const char *pass)
{
    char norm[256];
    user = auth_normalize_login(cfg, user, norm, sizeof norm);
    if (!valid_username(user) || !pass)
        return 0;
    char salt[64], hash[65];
    if (!find_user(cfg->users_file, user, salt, hash))
        return 0;
    return verify_hash(salt, pass, hash);
}

int auth_exists(const Config *cfg, const char *user)
{
    if (!valid_username(user))
        return 0;
    char salt[64], hash[65];
    return find_user(cfg->users_file, user, salt, hash);
}

static void gen_salt(char out[17])
{
    /* C-9: /dev/urandom is essential for salt strength — no insecure
     * fallback; failing to read it is a hard error */
    unsigned char rnd[8];
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0 || read(fd, rnd, sizeof rnd) != (ssize_t)sizeof rnd) {
        if (fd >= 0)
            close(fd);
        fprintf(stderr, "fatal: cannot read /dev/urandom\n");
        exit(1);
    }
    close(fd);
    hex_encode(rnd, 8, out);
}

/* rewrite users.txt, calling modify cb per parsed line.
 * C-3: the callback must NOT modify the input buffer (it points into the
 * file content); to replace a line it returns a freshly malloc'd string
 * via *replacement, and sets *keep=0 to drop the line. */
static int users_rewrite(const Config *cfg,
                         int (*cb)(const char *line, void *ctx,
                                   char **replacement, int *keep),
                         void *ctx)
{
    char *content = NULL;
    size_t clen = 0;
    content = file_read_all(cfg->users_file, &clen);
    if (!content)
        content = strdup("");

    Buf newf = {0};
    char *save = strdup(content);
    free(content);
    if (!save)
        return -1;
    char *iter = save;
    char *ln;
    int rc = 0;
    while ((ln = strtok_r(iter, "\n", &iter)) != NULL) {
        str_trim(ln);
        if (!*ln || *ln == '#') {
            buf_append(&newf, ln, strlen(ln));
            buf_append(&newf, "\n", 1);
            continue;
        }
        int keep = 1;
        char *replacement = NULL;
        if (cb(ln, ctx, &replacement, &keep) != 0) {
            free(replacement);
            rc = -1;
            break;
        }
        if (keep) {
            if (replacement) {
                buf_append(&newf, replacement, strlen(replacement));
                buf_append(&newf, "\n", 1);
                free(replacement);
            } else {
                buf_append(&newf, ln, strlen(ln));
                buf_append(&newf, "\n", 1);
            }
        } else {
            free(replacement);
        }
    }
    free(save);
    if (rc == 0) {
        /* ensure data dir exists before rewriting */
        char dir[512];
        snprintf(dir, sizeof dir, "%s", cfg->users_file);
        char *slash = strrchr(dir, '/');
        if (slash) {
            *slash = 0;
            mkdir_p(dir);
        }
        if (file_write_atomic(cfg->users_file, newf.d ? newf.d : "", newf.len) < 0)
            rc = -1;
    }
    buf_free(&newf);
    return rc;
}

int auth_adduser(const Config *cfg, const char *user, const char *pass)
{
    if (!valid_username(user))
        return -3;
    if (!pass || !*pass || strlen(pass) > 200)
        return -3;

    /* C-10: check-then-append inside the lock (no TOCTOU window between
     * the duplicate check and the append); a failed lock is fatal */
    int lf = users_lock(cfg);
    if (lf < 0)
        return -1;
    char salt[64], hash[65];
    if (find_user(cfg->users_file, user, salt, hash)) {
        users_unlock(lf);
        return -2;
    }
    gen_salt(salt);
    char cat[512], hash2[65];
    snprintf(cat, sizeof cat, "%s%s", salt, pass);
    sha256_hex(cat, strlen(cat), hash2);
    char line[600];
    snprintf(line, sizeof line, "%s:%s:%s\n", user, salt, hash2);

    char dir[512];
    snprintf(dir, sizeof dir, "%s", cfg->users_file);
    char *slash = strrchr(dir, '/');
    if (slash) {
        *slash = 0;
        mkdir_p(dir);
    }
    int fd = open(cfg->users_file, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) {
        if (lf >= 0) users_unlock(lf);
        return -1;
    }
    int rc = fd_write_all(fd, line, strlen(line));
    fsync(fd);
    close(fd);
    if (lf >= 0)
        users_unlock(lf);
    return rc == 0 ? 0 : -1;
}

struct setctx { const char *user; const char *pass; int found; };

static int setpasscb(const char *line, void *v, char **replacement, int *keep)
{
    struct setctx *c = v;
    char tmp[600];
    snprintf(tmp, sizeof tmp, "%s", line);
    char *c1 = strchr(tmp, ':');
    if (!c1)
        return 0;
    *c1 = 0;
    if (strcmp(tmp, c->user) != 0)
        return 0;
    char salt[17];
    gen_salt(salt);
    char cat[512], hash[65];
    snprintf(cat, sizeof cat, "%s%s", salt, c->pass);
    sha256_hex(cat, strlen(cat), hash);
    char newline[1024];
    int n = snprintf(newline, sizeof newline, "%s:%s:%s", tmp, salt, hash);
    char *dup = malloc((size_t)n + 1);
    if (!dup)
        return -1;
    memcpy(dup, newline, (size_t)n + 1);
    *replacement = dup;
    c->found = 1;
    *keep = 1;
    return 0;
}

int auth_setpass(const Config *cfg, const char *user, const char *pass)
{
    struct setctx c = { user, pass, 0 };
    int rc = users_rewrite(cfg, setpasscb, &c);
    return rc == 0 ? (c.found ? 0 : -2) : rc;
}

struct delctx { const char *user; int found; };

static int delcb(const char *line, void *v, char **replacement, int *keep)
{
    struct delctx *c = v;
    (void)replacement;
    char tmp[600];
    snprintf(tmp, sizeof tmp, "%s", line);
    char *c1 = strchr(tmp, ':');
    if (c1)
        *c1 = 0;
    if (strcmp(tmp, c->user) == 0) {
        c->found = 1;
        *keep = 0;
    }
    return 0;
}

int auth_deluser(const Config *cfg, const char *user)
{
    struct delctx c = { user, 0 };
    int rc = users_rewrite(cfg, delcb, &c);
    return rc == 0 ? (c.found ? 0 : -2) : rc;
}

int auth_listusers(const Config *cfg, char **out)
{
    size_t len = 0;
    char *content = file_read_all(cfg->users_file, &len);
    if (!content) {
        *out = strdup("");
        return *out ? 0 : -1;
    }
    Buf b = {0};
    char *save = content;
    char *iter = content;
    char *ln;
    while ((ln = strtok_r(iter, "\n", &iter)) != NULL) {
        str_trim(ln);
        if (!*ln || *ln == '#')
            continue;
        char *c1 = strchr(ln, ':');
        if (c1)
            *c1 = 0;
        buf_append(&b, ln, strlen(ln));
        buf_append(&b, "\n", 1);
    }
    free(save);
    *out = b.d ? b.d : strdup("");
    return 0;
}
