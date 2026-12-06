/* main.c - cmaild: runs SMTP/POP3/IMAP listeners, fork-per-connection.
 *
 * The daemon runs in the foreground; lifecycle management (backgrounding,
 * restart-on-crash, logging) is expected to be done by systemd user service
 * (see systemd/cmail.service). There is deliberately no -d option.
 *
 * Usage: cmaild [-c config.json] [--service smtp|pop3|imap]
 */
#include "common.h"
#include <sys/wait.h>   /* waitpid (connection child reaping) */

#define DEFAULT_CONFIG_FILE "config.json"

static volatile sig_atomic_t g_run = 1;

static void on_signal(int sig)
{
    (void)sig;
    g_run = 0;
}

/* ------------------------------------------------------------------ */
/* per-source and global connection limits (review round 4)            */
/*                                                                     */
/* fork-per-connection gives no per-peer accounting by itself, so the   */
/* parent tracks its connection children: g_conns maps pid -> peer      */
/* address, SIGCHLD reaping releases the slots. An address over         */
/* the per-source / global limits (g_max_per_ip / g_max_total, loaded   */
/* from config) are enforced right at accept() — before any protocol    */
/* data is read — which blunts connection floods and password sweeps    */
/* launched from a single host. Authfail (authfail.c) sits a layer      */
/* above and counts authentication failures per address.                */
/* ------------------------------------------------------------------ */
#define MAX_CONN_PER_IP    8
#define MAX_TRACKED_IPS  1024
#define MAX_ACTIVE_CONNS_CAP 2048   /* heap table ceiling (config max_conns_total) */

typedef struct { in_addr_t ip; int count; } IpConn;
typedef struct { pid_t pid; in_addr_t ip; } ChildEnt;

static IpConn   g_ipconn[MAX_TRACKED_IPS];
static int      g_ipconn_n;
static ChildEnt *g_child;           /* heap: sized from max_conns_total */
static int      g_child_n;
/* in-flight outbound delivery children (reaped in on_sigchld) */
static volatile sig_atomic_t g_out_n;
/* runtime limits, set from the loaded config in main() */
static int g_max_per_ip  = MAX_CONN_PER_IP;
static int g_max_total   = 64;

static int ipconn_find(in_addr_t ip)
{
    for (int i = 0; i < g_ipconn_n; i++)
        if (g_ipconn[i].ip == ip)
            return i;
    return -1;
}

static void ipconn_add(in_addr_t ip)
{
    int i = ipconn_find(ip);
    if (i < 0) {
        if (g_ipconn_n == MAX_TRACKED_IPS) {
            /* table full (only with >256 simultaneous source addresses):
             * recycle the slot with the fewest connections; per-IP counts
             * are approximate from here on, which still blunts floods */
            int victim = 0;
            for (int j = 1; j < g_ipconn_n; j++)
                if (g_ipconn[j].count < g_ipconn[victim].count)
                    victim = j;
            i = victim;
            g_ipconn[victim].count = 0;
        } else {
            i = g_ipconn_n++;
        }
        g_ipconn[i].ip = ip;
        g_ipconn[i].count = 0;
    }
    g_ipconn[i].count++;
}

static void ipconn_release(in_addr_t ip)
{
    int i = ipconn_find(ip);
    if (i >= 0 && g_ipconn[i].count > 0)
        g_ipconn[i].count--;
}

static int ipconn_count(in_addr_t ip)
{
    int i = ipconn_find(ip);
    return i >= 0 ? g_ipconn[i].count : 0;
}

/* async-signal-safe reaping: releases the child's connection slots.
 * Children not found in the table are outbound delivery workers. */
static void on_sigchld(int sig)
{
    (void)sig;
    int saved = errno;
    int st;
    pid_t p;
    while ((p = waitpid(-1, &st, WNOHANG)) > 0) {
        int known = 0;
        for (int i = 0; i < g_child_n; i++) {
            if (g_child[i].pid == p) {
                ipconn_release(g_child[i].ip);
                g_child[i] = g_child[g_child_n - 1];
                g_child_n--;
                known = 1;
                break;
            }
        }
        if (!known && g_out_n > 0)
            g_out_n--;
    }
    errno = saved;
}

typedef struct {
    int  port;
    int  implicit_tls;   /* handshake before the protocol greeting */
    void (*serve)(int fd, const Config *cfg, int implicit_tls);
} Service;

static int make_listener(const char *addr, int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (!addr[0] || !strcmp(addr, "0.0.0.0"))
        sa.sin_addr.s_addr = htonl(INADDR_ANY);
    else if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1) {
        close(fd);
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 256) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void usage(void)
{
    fprintf(stderr,
        "cmaild - SMTP/POP3/IMAP mail server\n"
        "usage: cmaild [-c config.json] [--service smtp|pop3|imap]\n"
        "              [--max-conns N]\n"
        "  -c <file>    configuration file (default: " DEFAULT_CONFIG_FILE ";\n"
        "               auto-generated with defaults if missing)\n"
        "  --service X  run only one service (smtp, pop3 or imap)\n"
        "  --max-conns N  test mode: serve connections sequentially in-process\n"
        "               (no fork) and exit after N; enables whole-process leak\n"
        "               checking under sanitizers\n"
        "  -h, --help   this help\n"
        "The daemon runs in the foreground; use the systemd user service\n"
        "(systemd/cmail.service) to manage it in the background.\n");
}

int main(int argc, char **argv)
{
    /* review 9: refuse to run a network-facing mail daemon as root — any
     * bug would become a full machine compromise, and root-created files
     * poison the user-owned maildirs. The systemd user service plus the
     * cap_net_bind_service file capability (scripts/grant_bind.sh) already
     * cover privileged ports, so root buys nothing here. */
    if (geteuid() == 0) {
        fprintf(stderr,
            "cmaild: refusing to run as root\n"
            "  a network-facing mail daemon must not run with full root\n"
            "  privileges. Use the systemd user service (systemd/cmail.service);\n"
            "  binding ports below 1024 is covered by the cap_net_bind_service\n"
            "  file capability (scripts/grant_bind.sh).\n");
        return 1;
    }
    Config cfg;
    config_defaults(&cfg);
    const char *conf = NULL;   /* NULL = default config file */
    const char *service = NULL;
    long max_conns = -1;       /* -1 = unlimited (fork-per-connection) */

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-c") && i + 1 < argc) {
            conf = argv[++i];
        } else if (!strcmp(argv[i], "--service") && i + 1 < argc) {
            service = argv[++i];
        } else if (!strcmp(argv[i], "--max-conns") && i + 1 < argc) {
            max_conns = atol(argv[++i]);
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            usage();
            return 0;
        } else {
            usage();
            return 1;
        }
    }
    if (!conf)
        conf = DEFAULT_CONFIG_FILE;
    int lrc = config_load(conf, &cfg);
    if (lrc < 0) {
        int missing = (lrc == -1 && access(conf, F_OK) != 0 && errno == ENOENT);
        if (missing && strcmp(conf, DEFAULT_CONFIG_FILE) == 0) {
            /* default config file does not exist yet: create it */
            log_msg(LOG_INFO, "config: %s not found, writing defaults", conf);
            if (config_write(conf, &cfg) < 0)
                fprintf(stderr, "cmaild: cannot create %s\n", conf);
        } else {
            /* an existing but unreadable or malformed config is never
             * overwritten: silently restarting from defaults would throw
             * away the operator's settings (and the web admin credentials) */
            if (lrc == -2)
                fprintf(stderr, "cmaild: config file '%s' is not valid JSON — "
                                "fix it (it will not be overwritten)\n", conf);
            else
                fprintf(stderr, "cmaild: cannot load config file '%s'\n", conf);
            return 1;
        }
    }
    /* security policy: plaintext CLIENT ports are forbidden outright.
     * smtp_port=25 is the one exception — MTA-to-MTA delivery from the
     * internet (MX records) only ever arrives on port 25, plain text with
     * opportunistic STARTTLS; cmail offers STARTTLS there when TLS is up.
     * Client protocols (POP3/IMAP) have no such requirement and stay TLS-only. */
    if (cfg.pop3_port > 0 || cfg.imap_port > 0) {
        fprintf(stderr,
            "cmaild: refusing to start — plaintext client ports are forbidden\n"
            "        (pop3_port=%d imap_port=%d; both must be 0).\n"
            "        Serve POP3S/IMAPS via pop3s_port/imaps_port.\n"
            "        smtp_port=25 is allowed as the MX reception port (STARTTLS).\n",
            cfg.pop3_port, cfg.imap_port);
        return 1;
    }
    log_set_level(cfg.verbose ? LOG_DEBUG : LOG_INFO);
    mkdir_p(cfg.data_dir);
    g_max_per_ip = cfg.max_conn_per_ip;
    g_max_total  = cfg.max_conns_total;
    /* clamp to the heap-table ceiling: the config may carry larger numbers,
     * but max_conns_total allocates the child table — cap it to keep memory
     * bounded (2048 entries x ~16 bytes is trivial, the point is a bound) */
    if (g_max_per_ip < 1 || g_max_per_ip > MAX_TRACKED_IPS)
        g_max_per_ip = MAX_TRACKED_IPS;
    if (g_max_total < 1 || g_max_total > MAX_ACTIVE_CONNS_CAP)
        g_max_total = 64;
    g_child = calloc((size_t)g_max_total, sizeof *g_child);
    if (!g_child) {
        fprintf(stderr, "cmaild: out of memory for %d connection slots\n",
                g_max_total);
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, on_sigchld);
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);

    int tls_ok = tls_global_init(&cfg);
    if (!tls_ok && (cfg.smtps_port > 0 || cfg.pop3s_port > 0 || cfg.imaps_port > 0))
        log_msg(LOG_ERROR, "tls: implicit TLS ports requested but the server "
                           "context is not available (check tls_cert/tls_key)");

    Service services[6];
    int ns = 0;
    int all = !service;
    if (all || !strcmp(service, "smtp")) {
        if (cfg.smtp_port > 0) { /* 0 = port disabled */
            services[ns].port = cfg.smtp_port;
            services[ns].implicit_tls = 0;
            services[ns].serve = smtp_serve;
            ns++;
        }
    }
    if (all || !strcmp(service, "pop3")) {
        if (cfg.pop3_port > 0) {
            services[ns].port = cfg.pop3_port;
            services[ns].implicit_tls = 0;
            services[ns].serve = pop3_serve;
            ns++;
        }
    }
    if (all || !strcmp(service, "imap")) {
        if (cfg.imap_port > 0) {
            services[ns].port = cfg.imap_port;
            services[ns].implicit_tls = 0;
            services[ns].serve = imap_serve;
            ns++;
        }
    }
    if (tls_ok) { /* implicit-TLS listeners, enabled when the port is set */
        if (cfg.smtps_port > 0) {
            services[ns].port = cfg.smtps_port;
            services[ns].implicit_tls = 1;
            services[ns].serve = smtp_serve;
            ns++;
        }
        if (cfg.pop3s_port > 0) {
            services[ns].port = cfg.pop3s_port;
            services[ns].implicit_tls = 1;
            services[ns].serve = pop3_serve;
            ns++;
        }
        if (cfg.imaps_port > 0) {
            services[ns].port = cfg.imaps_port;
            services[ns].implicit_tls = 1;
            services[ns].serve = imap_serve;
            ns++;
        }
    }
    if (service && strcmp(service, "smtp") && strcmp(service, "pop3") &&
        strcmp(service, "imap")) {
        fprintf(stderr, "cmaild: unknown service '%s'\n", service);
        return 1;
    }
    if (ns == 0) {
        fprintf(stderr, "cmaild: no ports configured to listen on "
                        "(smtp/pop3/imap/smtps/pop3s/imaps are all 0)\n");
        return 1;
    }

    int listeners[6];
    for (int i = 0; i < ns; i++) {
        listeners[i] = make_listener(cfg.listen_addr, services[i].port);
        if (listeners[i] < 0) {
            fprintf(stderr, "cmaild: cannot listen on %s:%d (%s)\n",
                    cfg.listen_addr, services[i].port, strerror(errno));
            for (int j = 0; j < i; j++)
                close(listeners[j]);
            return 1;
        }
    }

    struct sockaddr_in sa;
    socklen_t sl = sizeof sa;
    char ip[64] = "?";
    if (getsockname(listeners[0], (struct sockaddr *)&sa, &sl) == 0)
        inet_ntop(AF_INET, &sa.sin_addr, ip, sizeof ip);
    for (int i = 0; i < ns; i++)
        log_msg(LOG_INFO, "cmaild listening on %s:%d", ip, services[i].port);

    struct pollfd pfds[6];
    for (int i = 0; i < ns; i++) {
        pfds[i].fd = listeners[i];
        pfds[i].events = POLLIN;
    }

    long served = 0;
    time_t next_out_scan = 0;
    while (g_run) {
        int r = poll(pfds, (nfds_t)ns, 1000);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        /* outbound delivery runner: every 10s hand due queue items to
         * short-lived children (bounded) so a slow remote MX never blocks
         * the listeners */
        {
            time_t now = time(NULL);
            if (now >= next_out_scan) {
                next_out_scan = now + 10;
                int room = 4 - g_out_n;
                if (room > 0) {
                    char paths[8][512];
                    int nd = outbound_scan_due(&cfg, paths,
                                               room < 8 ? room : 8);
                    for (int i = 0; i < nd; i++) {
                        pid_t opid = fork();
                        if (opid < 0)
                            break;
                        if (opid == 0) {
                            for (int j = 0; j < ns; j++)
                                close(listeners[j]);
                            outbound_attempt(&cfg, paths[i]);
                            _exit(0);
                        }
                        g_out_n++;
                    }
                }
            }
        }
        for (int i = 0; i < ns; i++) {
            if (!(pfds[i].revents & POLLIN))
                continue;
            struct sockaddr_in ca;
            socklen_t cl = sizeof ca;
            /* block SIGCHLD so its handler cannot mutate the connection
             * tables while the main flow reads/updates them */
            sigset_t chld_set, chld_old;
            sigemptyset(&chld_set);
            sigaddset(&chld_set, SIGCHLD);
            sigprocmask(SIG_BLOCK, &chld_set, &chld_old);
            int cfd = accept(listeners[i], (struct sockaddr *)&ca, &cl);
            if (cfd < 0) {
                sigprocmask(SIG_SETMASK, &chld_old, NULL);
                continue;
            }
            if (max_conns >= 0) {
                /* test mode: sequential in-process serving (no fork) so a
                 * sanitizer can leak-check the whole accumulated process */
                sigprocmask(SIG_SETMASK, &chld_old, NULL);
                services[i].serve(cfd, &cfg, services[i].implicit_tls);
                close(cfd);
                served++;
                if (served >= max_conns)
                    g_run = 0;
                continue;
            }
            in_addr_t rip = ca.sin_addr.s_addr;
            if (g_child_n >= g_max_total ||
                ipconn_count(rip) >= g_max_per_ip) {
                /* review round 4: per-source / global concurrency limit —
                 * dropped at accept(), before any protocol data is read */
                sigprocmask(SIG_SETMASK, &chld_old, NULL);
                close(cfd);
                continue;
            }
            ipconn_add(rip);
            pid_t pid = fork();
            if (pid < 0) {
                ipconn_release(rip);
                sigprocmask(SIG_SETMASK, &chld_old, NULL);
                close(cfd);
                continue;
            }
            if (pid == 0) {
                /* child: handle exactly one connection */
                sigprocmask(SIG_SETMASK, &chld_old, NULL);
                for (int j = 0; j < ns; j++)
                    close(listeners[j]);
                services[i].serve(cfd, &cfg, services[i].implicit_tls);
                close(cfd);
#ifdef __SANITIZE_ADDRESS__
                /* LeakSanitizer hooks exit(); _exit() would skip the check */
                exit(0);
#else
                _exit(0);
#endif
            }
            g_child[g_child_n].pid = pid;
            g_child[g_child_n].ip = rip;
            g_child_n++;
            sigprocmask(SIG_SETMASK, &chld_old, NULL);
            close(cfd);
        }
    }
    for (int i = 0; i < ns; i++)
        close(listeners[i]);
    log_msg(LOG_INFO, "cmaild stopped");
    return 0;
}
