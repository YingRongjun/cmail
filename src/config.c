/* config.c - JSON configuration file, parsed and serialized with cJSON
 * (third_party/cjson, MIT license, see that directory).
 *
 * Schema (all keys optional; missing keys keep the built-in defaults):
 * {
 *   "hostname":        "rj103",
 *   "domain":          "cmail.local",
 *   "data_dir":        "./data",
 *   "users_file":      "./data/users.txt",
 *   "listen_addr":     "0.0.0.0",
 *   "smtp_port":       0,              MX reception port (25, STARTTLS); 0 = closed
 *   "pop3_port":       0,              plaintext client ports are forbidden (0 only)
 *   "imap_port":       0,
 *   "smtps_port":      465,
 *   "pop3s_port":      995,
 *   "imaps_port":      993,
 *   "tls_cert":        "./certs/server.crt",
 *   "tls_key":         "./certs/server.key",
 *   "max_mail_size":   10485760,      largest accepted mail: bytes, or a
 *                                     K/M/G/T string ("10M", "512K"); the
 *                                     text is kept when the config is written
 *   "verbose":         1,
 *   "auth_fail_max":   10,            failed logins per window before a block
 *   "auth_fail_window": 600,          seconds (0/0 disables the throttle)
 *   "web_session_ttl": 28800,         web login lifetime, seconds
 *   "max_conn_per_ip": 8,             concurrent connections from one address
 *   "max_conns_total": 64,            whole-daemon connection cap
 *   "dkim_selector":   "mail",        DKIM selector (dns/txt publishing)
 *   "dkim_key":        "./certs/dkim.key",  missing key -> outbound unsigned
 *   "greylist":        0,             greylist inbound MX mail (1 = on;
 *                                     off by default, enable explicitly)
 *   "spam_filter":     0,             external spam classifier (opt-in)
 *   "spam_api_protocol": "openai",    "openai" (chat/completions) or "jev"
 *                                     (Jev-compatible /v1/systemone)
 *   "spam_filter_level": "balanced",  how readily the jev protocol files a
 *                                     mail as junk: "strict" (0.30),
 *                                     "balanced" (0.50) or "lenient" (0.70)
 *   "spam_junk_delivery": "folder",   where junk and spam go, under either
 *                                     protocol: the "垃圾邮件" mailbox
 *                                     ("folder") or the INBOX, the X-Spam
 *                                     headers only ("inbox" — for POP3
 *                                     clients, which see no folders)
 *   "spam_api_url":    "",            e.g. http://127.0.0.1:8000/v1/chat/completions
 *                                     or http://127.0.0.1:8000/v1/systemone
 *   "spam_api_key":    "",            bearer token, if the API needs one;
 *                                     empty under "jev": the default key
 *                                     SPAM_JEV_DEFAULT_KEY is sent
 *   "spam_api_model":  "laya",        model id at the API (jev: "" = the
 *                                     server picks its checkpoint itself)
 *   "spam_api_timeout": 20,           seconds; failures deliver to INBOX
 *   "server_ip":       "",            邮箱服务器公网 IP (DNS guide prefill)
 *   "web_admin_user":  "",            set by `cmailctl webadmin`
 *   "web_admin_salt":  "",
 *   "web_admin_sha256": ""
 * }
 */
#include "common.h"
#include "cJSON.h"
#include <sys/file.h>

void config_defaults(Config *cfg)
{
    memset(cfg, 0, sizeof *cfg);
    if (gethostname(cfg->hostname, sizeof cfg->hostname - 1) != 0)
        snprintf(cfg->hostname, sizeof cfg->hostname, "cmail");
    snprintf(cfg->domain,      sizeof cfg->domain,      "cmail.local");
    snprintf(cfg->data_dir,    sizeof cfg->data_dir,    "./data");
    snprintf(cfg->users_file,  sizeof cfg->users_file,  "./data/users.txt");
    snprintf(cfg->listen_addr, sizeof cfg->listen_addr, "0.0.0.0");
    /* plaintext ports are forbidden: default 0, and main() refuses to run
     * when a non-zero plaintext port is configured */
    cfg->smtp_port      = 0;
    cfg->pop3_port      = 0;
    cfg->imap_port      = 0;
    cfg->max_mail_size  = 10485760; /* 10 MiB */
    cfg->max_mail_size_raw[0] = 0;  /* original text, preserved on write */
    cfg->verbose        = 1;
    snprintf(cfg->tls_cert, sizeof cfg->tls_cert, "./certs/server.crt");
    snprintf(cfg->tls_key,  sizeof cfg->tls_key,  "./certs/server.key");
    cfg->smtps_port     = 465; /* standard implicit-TLS ports */
    cfg->pop3s_port     = 995;
    cfg->imaps_port     = 993;
    cfg->auth_fail_max    = 10;    /* failed logins per window before a block */
    cfg->auth_fail_window = 600;   /* seconds */
    cfg->web_session_ttl  = 28800; /* web login lifetime, seconds (8 h) */
    cfg->max_conn_per_ip  = 8;     /* concurrent connections from one address */
    cfg->max_conns_total  = 256;   /* whole-daemon cap (heap table, max 2048) */
    cfg->mailbox_quota    = 0;     /* per-user mailbox cap, bytes; 0 = unlimited */
    cfg->mailbox_quota_raw[0] = 0; /* original text, preserved on write */
    snprintf(cfg->dkim_selector, sizeof cfg->dkim_selector, "mail");
    snprintf(cfg->dkim_key, sizeof cfg->dkim_key, "./certs/dkim.key");
    /* G-4 (review 8): greylisting is opt-in — a default-on feature broke
     * `make test` and the deploy self-check, which run default configs
     * with unauthenticated SMTP clients that would hit the 450 */
    cfg->greylist       = 0;
    /* spam classifier: opt-in, empty url disables (mail never rejected) */
    cfg->spam_filter    = 0;
    snprintf(cfg->spam_api_protocol, sizeof cfg->spam_api_protocol,
             SPAM_PROTO_OPENAI);
    snprintf(cfg->spam_filter_level, sizeof cfg->spam_filter_level,
             SPAM_LEVEL_BALANCED);
    snprintf(cfg->spam_junk_delivery, sizeof cfg->spam_junk_delivery,
             SPAM_JUNK_FOLDER);
    cfg->spam_api_url[0]    = 0;
    cfg->spam_api_key[0]    = 0;
    snprintf(cfg->spam_api_model, sizeof cfg->spam_api_model, "laya");
    cfg->spam_api_timeout = SPAM_API_TIMEOUT_DEFAULT;
    cfg->server_ip[0]   = 0;    /* 邮箱服务器公网 IP, DNS 指南预填用 */
}

static void cfg_str(char *dst, size_t cap, const cJSON *root, const char *key)
{
    const cJSON *it = cJSON_GetObjectItem(root, key);
    if (it && cJSON_IsString(it) && it->valuestring)
        snprintf(dst, cap, "%s", it->valuestring);
}

static void cfg_int(int *dst, const cJSON *root, const char *key)
{
    const cJSON *it = cJSON_GetObjectItem(root, key);
    if (it && cJSON_IsNumber(it))
        *dst = (int)it->valuedouble;
}

/* size setting: a plain byte count, or a K/M/G/T suffixed string
 * ("512K", "5M", "2G", "1T", "5GB" — case-insensitive, optional B).
 * *val gets the byte count; raw[] keeps the original text so config_write()
 * round-trips it. An unparseable or absurd string falls back to dflt
 * (an absent key leaves the default from config_defaults() in place). */
static void cfg_size(long *val, char *raw, size_t rawcap, const cJSON *root,
                     const char *key, long dflt, const char *dfltname)
{
    const cJSON *it = cJSON_GetObjectItem(root, key);
    if (!it)
        return;
    if (cJSON_IsNumber(it)) {
        *val = (long)it->valuedouble;
        snprintf(raw, rawcap, "%ld", *val);
        return;
    }
    if (!cJSON_IsString(it) || !it->valuestring)
        return;
    const char *s = it->valuestring;
    char *end;
    double v = strtod(s, &end);
    long mult = 1;
    while (*end == ' ')
        end++;
    switch (toupper((unsigned char)*end)) {
    case 'T': mult = 1024L * 1024 * 1024 * 1024; end++; break;
    case 'G': mult = 1024L * 1024 * 1024; end++; break;
    case 'M': mult = 1024L * 1024; end++; break;
    case 'K': mult = 1024L; end++; break;
    case 'B': break;              /* plain bytes, optional suffix */
    default: break;
    }
    if (*end == 'B' || *end == 'b')
        end++;
    snprintf(raw, rawcap, "%.28s", s);
    if (end == s || v < 0 || (double)mult > 9.2e18 / (v > 1 ? v : 1)) {
        /* unparseable/absurd: fall back to the built-in default */
        *val = dflt;
        log_msg(LOG_ERROR, "config: %s \"%s\" unparseable, using %s default",
                key, s, dfltname);
    } else {
        *val = (long)(v * (double)mult);
    }
}

int config_load(const char *path, Config *cfg)
{
    size_t len = 0;
    char *content = file_read_all(path, &len);
    if (!content)
        return -1;
    cJSON *root = cJSON_Parse(content);
    if (!root) {
        log_msg(LOG_ERROR, "config: invalid JSON in %s", path);
        free(content);
        return -2;
    }
    cfg_str(cfg->hostname,     sizeof cfg->hostname,     root, "hostname");
    cfg_str(cfg->domain,       sizeof cfg->domain,       root, "domain");
    cfg_str(cfg->data_dir,     sizeof cfg->data_dir,     root, "data_dir");
    cfg_str(cfg->users_file,   sizeof cfg->users_file,   root, "users_file");
    cfg_str(cfg->listen_addr,  sizeof cfg->listen_addr,  root, "listen_addr");
    cfg_int(&cfg->smtp_port,     root, "smtp_port");
    cfg_int(&cfg->pop3_port,     root, "pop3_port");
    cfg_int(&cfg->imap_port,     root, "imap_port");
    cfg_size(&cfg->max_mail_size, cfg->max_mail_size_raw,
             sizeof cfg->max_mail_size_raw, root, "max_mail_size",
             10485760L, "10M");
    cfg_int(&cfg->verbose,       root, "verbose");
    cfg_str(cfg->tls_cert,     sizeof cfg->tls_cert,     root, "tls_cert");
    cfg_str(cfg->tls_key,      sizeof cfg->tls_key,      root, "tls_key");
    cfg_int(&cfg->smtps_port,    root, "smtps_port");
    cfg_int(&cfg->pop3s_port,    root, "pop3s_port");
    cfg_int(&cfg->imaps_port,    root, "imaps_port");
    cfg_str(cfg->web_admin_user,  sizeof cfg->web_admin_user,  root, "web_admin_user");
    cfg_str(cfg->web_admin_salt,  sizeof cfg->web_admin_salt,  root, "web_admin_salt");
    cfg_str(cfg->web_admin_sha256, sizeof cfg->web_admin_sha256, root, "web_admin_sha256");
    cfg_int(&cfg->auth_fail_max,     root, "auth_fail_max");
    cfg_int(&cfg->auth_fail_window,  root, "auth_fail_window");
    cfg_int(&cfg->web_session_ttl,   root, "web_session_ttl");
    cfg_int(&cfg->max_conn_per_ip,   root, "max_conn_per_ip");
    cfg_int(&cfg->max_conns_total,   root, "max_conns_total");
    /* mailbox_quota shares the size syntax; unparseable -> 1G default */
    cfg_size(&cfg->mailbox_quota, cfg->mailbox_quota_raw,
             sizeof cfg->mailbox_quota_raw, root, "mailbox_quota",
             1073741824L, "1G");
    cfg_str(cfg->dkim_selector, sizeof cfg->dkim_selector, root, "dkim_selector");
    cfg_str(cfg->dkim_key,      sizeof cfg->dkim_key,      root, "dkim_key");
    cfg_int(&cfg->greylist,      root, "greylist");
    cfg_int(&cfg->spam_filter,     root, "spam_filter");
    cfg_str(cfg->spam_api_protocol, sizeof cfg->spam_api_protocol, root,
            "spam_api_protocol");
    /* anything but the two known names means the default (the web UI
     * validates the field; hand-edited config.json gets the same here) */
    if (strcmp(cfg->spam_api_protocol, SPAM_PROTO_JEV))
        snprintf(cfg->spam_api_protocol, sizeof cfg->spam_api_protocol,
                 SPAM_PROTO_OPENAI);
    cfg_str(cfg->spam_filter_level, sizeof cfg->spam_filter_level, root,
            "spam_filter_level");
    /* the same for the three names of the filter level */
    if (strcmp(cfg->spam_filter_level, SPAM_LEVEL_STRICT) &&
        strcmp(cfg->spam_filter_level, SPAM_LEVEL_LENIENT))
        snprintf(cfg->spam_filter_level, sizeof cfg->spam_filter_level,
                 SPAM_LEVEL_BALANCED);
    /* and only "inbox" keeps junk out of the Junk mailbox: anything else,
     * the key left out included, is the default */
    cfg_str(cfg->spam_junk_delivery, sizeof cfg->spam_junk_delivery, root,
            "spam_junk_delivery");
    if (strcmp(cfg->spam_junk_delivery, SPAM_JUNK_INBOX))
        snprintf(cfg->spam_junk_delivery, sizeof cfg->spam_junk_delivery,
                 SPAM_JUNK_FOLDER);
    cfg_str(cfg->spam_api_url,   sizeof cfg->spam_api_url,   root, "spam_api_url");
    cfg_str(cfg->spam_api_key,   sizeof cfg->spam_api_key,   root, "spam_api_key");
    cfg_str(cfg->spam_api_model, sizeof cfg->spam_api_model, root, "spam_api_model");
    cfg_int(&cfg->spam_api_timeout, root, "spam_api_timeout");
    /* clamp: 0 would make SO_RCVTIMEO/SO_SNDTIMEO {0,0} = never time out,
     * wedging the SMTP child forever on a stalled API (web UI validates
     * 1-60; hand-edited config.json gets the same clamp here) */
    if (cfg->spam_api_timeout < 1)
        cfg->spam_api_timeout = SPAM_API_TIMEOUT_DEFAULT;
    if (cfg->spam_api_timeout > 60)
        cfg->spam_api_timeout = 60;
    cfg_str(cfg->server_ip,      sizeof cfg->server_ip,      root, "server_ip");
    cJSON_Delete(root);
    free(content);

    /* hostname may be left empty: derive "mail.<domain>" so the EHLO /
     * greeting / Received identity always matches the DNS guide. An
     * explicitly configured hostname wins (non-empty entries untouched). */
    if (cfg->hostname[0] == 0 && cfg->domain[0] &&
        (size_t)snprintf(cfg->hostname, sizeof cfg->hostname, "mail.%s",
                         cfg->domain) >= sizeof cfg->hostname)
        log_msg(LOG_ERROR, "config: derived hostname truncated");
    return 0;
}

int config_lock(const char *path)
{
    char lock[600];
    snprintf(lock, sizeof lock, "%s.lock", path);
    int fd = open(lock, O_CREAT | O_RDWR, 0600);
    if (fd < 0) {
        /* a fresh installation: the config's directory may not exist yet */
        char dir[600];
        snprintf(dir, sizeof dir, "%s", path);
        char *slash = strrchr(dir, '/');
        if (slash) {
            *slash = 0;
            mkdir_p(dir);
        }
        fd = open(lock, O_CREAT | O_RDWR, 0600);
        if (fd < 0)
            return -1;
    }
    /* flock(2), not fcntl locks: the web UI (Go) takes the same lock with
     * syscall.Flock, and the two lock families are independent on Linux */
    if (flock(fd, LOCK_EX) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

void config_unlock(int fd)
{
    if (fd >= 0) {
        flock(fd, LOCK_UN);
        close(fd);
    }
}

int config_write(const char *path, const Config *cfg)
{
    cJSON *root = cJSON_CreateObject();
    if (!root)
        return -1;
    cJSON_AddStringToObject(root, "hostname",     cfg->hostname);
    cJSON_AddStringToObject(root, "domain",       cfg->domain);
    cJSON_AddStringToObject(root, "data_dir",     cfg->data_dir);
    cJSON_AddStringToObject(root, "users_file",   cfg->users_file);
    cJSON_AddStringToObject(root, "listen_addr",  cfg->listen_addr);
    cJSON_AddNumberToObject(root, "smtp_port",    (double)cfg->smtp_port);
    cJSON_AddNumberToObject(root, "pop3_port",    (double)cfg->pop3_port);
    cJSON_AddNumberToObject(root, "imap_port",    (double)cfg->imap_port);
    if (cfg->max_mail_size_raw[0])
        cJSON_AddStringToObject(root, "max_mail_size", cfg->max_mail_size_raw);
    else
        cJSON_AddNumberToObject(root, "max_mail_size",
                                (double)cfg->max_mail_size);
    cJSON_AddNumberToObject(root, "verbose",      (double)cfg->verbose);
    cJSON_AddStringToObject(root, "tls_cert",     cfg->tls_cert);
    cJSON_AddStringToObject(root, "tls_key",      cfg->tls_key);
    cJSON_AddNumberToObject(root, "smtps_port",   (double)cfg->smtps_port);
    cJSON_AddNumberToObject(root, "pop3s_port",   (double)cfg->pop3s_port);
    cJSON_AddNumberToObject(root, "imaps_port",   (double)cfg->imaps_port);
    cJSON_AddStringToObject(root, "web_admin_user",  cfg->web_admin_user);
    cJSON_AddStringToObject(root, "web_admin_salt",  cfg->web_admin_salt);
    cJSON_AddStringToObject(root, "web_admin_sha256", cfg->web_admin_sha256);
    cJSON_AddNumberToObject(root, "auth_fail_max",    (double)cfg->auth_fail_max);
    cJSON_AddNumberToObject(root, "auth_fail_window", (double)cfg->auth_fail_window);
    cJSON_AddNumberToObject(root, "web_session_ttl",  (double)cfg->web_session_ttl);
    cJSON_AddNumberToObject(root, "max_conn_per_ip",  (double)cfg->max_conn_per_ip);
    cJSON_AddNumberToObject(root, "max_conns_total",  (double)cfg->max_conns_total);
    if (cfg->mailbox_quota_raw[0])
        cJSON_AddStringToObject(root, "mailbox_quota", cfg->mailbox_quota_raw);
    else
        cJSON_AddNumberToObject(root, "mailbox_quota",
                                (double)cfg->mailbox_quota);
    cJSON_AddStringToObject(root, "dkim_selector",    cfg->dkim_selector);
    cJSON_AddStringToObject(root, "dkim_key",         cfg->dkim_key);
    cJSON_AddNumberToObject(root, "greylist",         (double)cfg->greylist);
    cJSON_AddNumberToObject(root, "spam_filter",      (double)cfg->spam_filter);
    cJSON_AddStringToObject(root, "spam_api_protocol", cfg->spam_api_protocol);
    cJSON_AddStringToObject(root, "spam_filter_level", cfg->spam_filter_level);
    cJSON_AddStringToObject(root, "spam_junk_delivery", cfg->spam_junk_delivery);
    cJSON_AddStringToObject(root, "spam_api_url",   cfg->spam_api_url);
    cJSON_AddStringToObject(root, "spam_api_key",   cfg->spam_api_key);
    cJSON_AddStringToObject(root, "spam_api_model", cfg->spam_api_model);
    cJSON_AddNumberToObject(root, "spam_api_timeout", (double)cfg->spam_api_timeout);
    cJSON_AddStringToObject(root, "server_ip",        cfg->server_ip);

    char *s = cJSON_Print(root); /* pretty-printed, malloc'd */
    int rc = s ? file_write_atomic(path, s, strlen(s)) : -1;
    free(s);
    cJSON_Delete(root);
    return rc;
}
