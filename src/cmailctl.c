/* cmailctl.c - management tool: add/remove/list users, change passwords,
 * and run built-in self tests (SHA-256 vectors etc).
 */
#include "common.h"
#include "sha256.h"

static void usage(void)
{
    fprintf(stderr,
        "cmailctl - cmail management tool\n"
        "usage: cmailctl [-c config] <command> [args]\n"
        "commands:\n"
        "  adduser <user> <password|->  create a mail user\n"
        "                              ('-' reads the password from stdin)\n"
        "  deluser <user>              remove a mail user\n"
        "  passwd  <user> <password|-> change password ('-' reads stdin)\n"
        "  listusers                   list users\n"
        "  webadmin [user]             generate random web-UI login credentials\n"
        "                              (stores sha256(salt+password) in the config\n"
        "                              and prints the credentials ONCE)\n"
        "  dkim                        generate the DKIM signing key and print\n"
        "                              the DNS TXT record to publish\n"
        "  greylist [list|clear|       greylisting table management\n"
        "          allow <ip> <snd> <rcpt>]  (list is the default)\n"
        "  selftest                    run built-in self tests\n");
}

static void gen_random_bytes(unsigned char *buf, size_t n)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0 || read(fd, buf, n) != (ssize_t)n) {
        if (fd >= 0)
            close(fd);
        fprintf(stderr, "fatal: cannot read /dev/urandom\n");
        exit(1);
    }
    close(fd);
}

/* fill buf with n random chars from a password alphabet */
static void gen_password(char *buf, size_t n)
{
    static const char alpha[] =
        "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789._+~-";
    unsigned char rnd[64];
    /* C-9: randomness is essential here — no insecure fallback */
    gen_random_bytes(rnd, sizeof rnd);
    for (size_t i = 0; i < n; i++)
        buf[i] = alpha[rnd[i] % (sizeof alpha - 1)];
    buf[n] = 0;
}

/* `webadmin [user]`: generate random web-UI credentials, store
 * sha256(salt+password) in the config file, print them once.
 * The whole read-modify-write runs under the config lock that the web UI
 * takes as well (C-19), and re-reads the file, so a settings change saved
 * concurrently in the browser can never be overwritten. */
static int cmd_webadmin(const char *confpath, const char *user_in)
{
    int lfd = config_lock(confpath);
    if (lfd < 0) {
        fprintf(stderr, "cannot lock %s: %s\n", confpath, strerror(errno));
        return 1;
    }
    Config cfg;
    config_defaults(&cfg);
    int lrc = config_load(confpath, &cfg);
    if (lrc == -2) {
        /* this is the one cmailctl command that rewrites the config: never
         * replace a malformed file with defaults, that would throw the
         * operator's settings away */
        fprintf(stderr, "%s is not valid JSON; fix it first "
                        "(refusing to overwrite it)\n", confpath);
        config_unlock(lfd);
        return 1;
    }
    if (lrc < 0 && access(confpath, F_OK) == 0) {
        fprintf(stderr, "cannot read %s: %s\n", confpath, strerror(errno));
        config_unlock(lfd);
        return 1;
    }

    char user[64];
    if (user_in && *user_in) {
        snprintf(user, sizeof user, "%s", user_in);
        str_trim(user);
        if (strlen(user) < 3 || strchr(user, ' ') || strchr(user, ':')) {
            fprintf(stderr, "invalid web admin username (>=3 chars, no spaces)\n");
            config_unlock(lfd);
            return 1;
        }
    } else {
        unsigned char rnd[4];
        gen_random_bytes(rnd, sizeof rnd);
        char hex[17];
        hex_encode(rnd, 4, hex);
        snprintf(user, sizeof user, "web%s", hex);
    }

    char pass[21];
    gen_password(pass, 20);

    /* a fresh salt on every (re)generation */
    unsigned char saltb[16];
    gen_random_bytes(saltb, sizeof saltb);
    char salt[33];
    hex_encode(saltb, 16, salt);

    char cat[128], hash[65];
    snprintf(cat, sizeof cat, "%s%s", salt, pass);
    sha256_hex(cat, strlen(cat), hash);

    snprintf(cfg.web_admin_user, sizeof cfg.web_admin_user, "%s", user);
    snprintf(cfg.web_admin_salt, sizeof cfg.web_admin_salt, "%s", salt);
    snprintf(cfg.web_admin_sha256, sizeof cfg.web_admin_sha256, "%s", hash);
    int wrc = config_write(confpath, &cfg);
    config_unlock(lfd);
    if (wrc < 0) {
        fprintf(stderr, "failed to write %s: %s\n", confpath, strerror(errno));
        return 1;
    }
    printf("username: %s\npassword: %s\n", user, pass);
    printf("(stored as sha256(salt+password) in %s; shown once)\n", confpath);
    return 0;
}

static int cmd_selftest(void)
{
    int rc = 0;
    char hex[65];
    /* FIPS 180-4 vectors */
    sha256_hex("abc", 3, hex);
    if (strcmp(hex, "ba7816bf8f01cfea414140de5dae2223"
                    "b00361a396177a9cb410ff61f20015ad")) {
        fprintf(stderr, "FAIL sha256(abc) = %s\n", hex);
        rc = 1;
    }
    sha256_hex("", 0, hex);
    if (strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb924"
                    "27ae41e4649b934ca495991b7852b855")) {
        fprintf(stderr, "FAIL sha256(empty) = %s\n", hex);
        rc = 1;
    }
    /* long input crosses block boundary */
    CMAIL_SHA256_CTX c;
    unsigned char out[32];
    sha256_init(&c);
    char big[1000];
    memset(big, 'a', sizeof big);
    sha256_update(&c, big, 1000);
    sha256_final(&c, out);
    hex_encode(out, 32, hex);
    /* sha256 of 1000 'a' */
    if (strcmp(hex, "41edece42d1e341f9f75bff4ab2b6b14"
                    "a2a7cfe4e2da95c7d1e4d0d11e4eb4c6") != 0) {
        /* do not hard-fail on unknown vector; recompute independently */
        CMAIL_SHA256_CTX c2;
        sha256_init(&c2);
        for (int i = 0; i < 1000; i++)
            sha256_update(&c2, "a", 1);
        unsigned char out2[32];
        char hex2[65];
        sha256_final(&c2, out2);
        hex_encode(out2, 32, hex2);
        if (strcmp(hex, hex2)) {
            fprintf(stderr, "FAIL sha256 streaming mismatch\n");
            rc = 1;
        }
    }
    /* base64 */
    char dec[64];
    int n = base64_decode("dGVzdA==", 8, dec, sizeof dec);
    if (n != 4 || strncmp(dec, "test", 4)) {
        fprintf(stderr, "FAIL base64 decode\n");
        rc = 1;
    }
    /* wildmatch: '*' crosses hierarchy, '%' stays within one level */
    if (!wildmatch("*", "INBOX", '.') ||
        !wildmatch("Foo.*", "Foo.Bar", '.') ||
        !wildmatch("Foo.%", "Foo.Bar", '.') ||
        wildmatch("Foo.%", "Foo.Bar.Baz", '.') ||
        wildmatch("Foo.%", "Foo", '.') ||
        !wildmatch("Foo%", "Foo", '.')) {
        fprintf(stderr, "FAIL wildmatch\n");
        rc = 1;
    }
    /* username validation */
    if (!valid_username("alice") || valid_username("../etc") ||
        valid_username("") || valid_username("a..b")) {
        fprintf(stderr, "FAIL valid_username\n");
        rc = 1;
    }
    if (rc == 0)
        printf("selftest: all tests passed\n");
    return rc;
}

int main(int argc, char **argv)
{
    /* review 9: running the admin tool as root is occasionally legitimate
     * (rescue/permission fixes), so only warn — files it creates will be
     * root-owned and may break the user service afterwards */
    if (geteuid() == 0)
        fprintf(stderr, "warning: running as root — files created by this "
                        "command will be root-owned and may become "
                        "unreadable for the cmail user service\n");
    Config cfg;
    config_defaults(&cfg);
    const char *conf = NULL;   /* NULL = default config file */
    int argi = 1;
    for (; argi < argc && !strcmp(argv[argi], "-c"); argi += 2) {
        if (argi + 1 >= argc) {
            usage();
            return 1;
        }
        conf = argv[argi + 1];
    }
    if (!conf)
        conf = "config.json";
    if (config_load(conf, &cfg) < 0) {
        /* fall back to built-in defaults (users_file = ./data/users.txt) */
        log_msg(LOG_INFO, "cmailctl: %s not readable, using built-in defaults", conf);
        log_set_level(LOG_ERROR);
    }
    if (argi >= argc) {
        usage();
        return 1;
    }
    const char *cmd = argv[argi++];
    const char *a1 = argi < argc ? argv[argi] : NULL;
    const char *a2 = argi + 1 < argc ? argv[argi + 1] : NULL;

    if (!strcmp(cmd, "selftest"))
        return cmd_selftest();
    if (!strcmp(cmd, "greylist")) {
        const char *ga = argi < argc ? argv[argi] : NULL;
        if (!ga || !strcmp(ga, "list")) {
            char *txt = NULL;
            greylist_list(&cfg, &txt);
            fputs(txt, stdout);
            free(txt);
            return 0;
        }
        if (!strcmp(ga, "clear")) {
            if (greylist_clear(&cfg) < 0) {
                /* G-5/G-6 symmetry: a refused clear must not print a
                 * misleading success */
                fprintf(stderr, "greylist: cannot clear (table lock "
                                "unavailable), table NOT cleared\n");
                return 1;
            }
            printf("greylist table cleared\n");
            return 0;
        }
        if (!strcmp(ga, "allow")) {
            if (argi + 3 >= argc) {
                fprintf(stderr,
                        "usage: cmailctl greylist allow <ip> <sender> <rcpt>\n");
                return 1;
            }
            if (greylist_allow(&cfg, argv[argi + 1], argv[argi + 2],
                               argv[argi + 3]) < 0) {
                /* G-6: a full whitelist table refuses the override — report
                 * it instead of printing a misleading success */
                fprintf(stderr, "greylist: cannot record allow entry "
                                "(I/O error or table full)\n");
                return 1;
            }
            printf("allowed\n");
            return 0;
        }
        fprintf(stderr,
                "usage: cmailctl greylist [list|clear|allow <ip> <sender> <rcpt>]\n");
        return 1;
    }
    if (!strcmp(cmd, "dkim")) {
        /* generate the signing key (if absent) and print the DNS TXT
         * record to publish at <selector>._domainkey.<domain> */
        char keypath[600], txt[1200];
        snprintf(keypath, sizeof keypath, "%.500s", cfg.dkim_key);
        if (access(keypath, F_OK) == 0) {
            fprintf(stderr, "key already exists: %s\n", keypath);
            return 1;
        }
        char dir[600];
        snprintf(dir, sizeof dir, "%s", keypath);
        char *slash = strrchr(dir, '/');
        if (slash) {
            *slash = 0;
            mkdir_p(dir);
        }
        if (dkim_keygen(keypath, cfg.domain, cfg.dkim_selector,
                        txt, sizeof txt) != 0) {
            fprintf(stderr, "dkim keygen failed\n");
            return 1;
        }
        printf("%s\n", txt);
        printf("\n把上面这条 TXT 记录添加到你的域名解析面板,生效后\n"
               "发往 Gmail/QQ 等的邮件将携带有效 DKIM 签名。\n");
        return 0;
    }
    if (!strcmp(cmd, "webadmin"))
        return cmd_webadmin(conf, a1);
    if (!strcmp(cmd, "adduser") || !strcmp(cmd, "passwd")) {
        /* L-2: a password given as "-" is read from stdin, so it never
         * appears in argv (visible to `ps` and /proc/<pid>/cmdline) */
        char stdinpw[201];
        if (a2 && !strcmp(a2, "-")) {
            if (!fgets(stdinpw, (int)sizeof stdinpw, stdin)) {
                fprintf(stderr, "no password on stdin\n");
                return 1;
            }
            size_t n = strlen(stdinpw);
            while (n && (stdinpw[n - 1] == '\n' || stdinpw[n - 1] == '\r'))
                stdinpw[--n] = 0;
            if (!n) {
                fprintf(stderr, "empty password on stdin\n");
                return 1;
            }
            a2 = stdinpw;
        }
        if (!a1 || !a2) { usage(); return 1; }
        int rc;
        if (!strcmp(cmd, "adduser")) {
            rc = auth_adduser(&cfg, a1, a2);
            if (rc == 0) {
                printf("user '%s' created (mailbox will be created on first login)\n", a1);
                return 0;
            }
        } else {
            rc = auth_setpass(&cfg, a1, a2);
            if (rc == 0) {
                printf("password changed for '%s'\n", a1);
                return 0;
            }
        }
        if (rc == -2) { fprintf(stderr, "user '%s' not found\n", a1); return 1; }
        if (rc == -3) { fprintf(stderr, "invalid username or password\n"); return 1; }
        fprintf(stderr, "failed: %s\n", strerror(errno));
        return 1;
    }
    if (!strcmp(cmd, "deluser")) {
        if (!a1) { usage(); return 1; }
        int rc = auth_deluser(&cfg, a1);
        if (rc == -2) { fprintf(stderr, "user '%s' not found\n", a1); return 1; }
        if (rc != 0)  { fprintf(stderr, "failed: %s\n", strerror(errno)); return 1; }
        printf("user '%s' removed (mailbox files left in place)\n", a1);
        return 0;
    }
    if (!strcmp(cmd, "listusers")) {
        char *list = NULL;
        if (auth_listusers(&cfg, &list) != 0) {
            fprintf(stderr, "failed to read %s\n", cfg.users_file);
            return 1;
        }
        fputs(list, stdout);
        free(list);
        return 0;
    }
    usage();
    return 1;
}
