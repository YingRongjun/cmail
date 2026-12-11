/* tls.c - OpenSSL-backed TLS support for the mail protocols.
 *
 * The daemon holds one SSL_CTX (created in the parent before listeners).
 * Each connection runs in its own forked child, so a per-connection SSL*
 * stored in this translation unit is process-local and safe. Once the
 * handshake completes, every read/write helper in util.c goes through
 * SSL transparently (see tls_current_ssl()).
 *
 * Modes:
 *   - implicit TLS  : handshake before the protocol greeting (SMTPS/POP3S/IMAPS)
 *   - STARTTLS/STLS : plaintext first, handshake after the upgrade command
 */
#include "common.h"
#include <openssl/ssl.h>
#include <openssl/err.h>

static SSL_CTX *g_ctx = NULL;
static SSL     *g_conn = NULL;   /* per-connection (fork-per-connection) */

static void tls_log_error(const char *what)
{
    unsigned long e = ERR_get_error();
    char buf[256];
    ERR_error_string_n(e, buf, sizeof buf);
    log_msg(LOG_ERROR, "tls: %s failed: %s", what, buf);
}

/* the peer went away while the handshake was under way: it closed the
 * connection (after nothing at all, or in the middle of a record), sent
 * its close_notify, or reset. Nothing is wrong at this end: the console's
 * status table makes such a connection to every port each time a page is
 * shown, and so does every scanner on the internet — an ERROR line for
 * each of them drowned the real ones. Call it right after the failed
 * SSL_accept, before anything else could touch errno */
static int tls_peer_closed(SSL *s, int ret)
{
    int err = SSL_get_error(s, ret);
    if (err == SSL_ERROR_ZERO_RETURN)
        return 1;
    if (err == SSL_ERROR_SYSCALL)      /* EOF before OpenSSL 3, a reset */
        return errno == 0 || errno == EPIPE || errno == ECONNRESET;
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
    if (err == SSL_ERROR_SSL) {
        unsigned long e = ERR_peek_error();
        return ERR_GET_LIB(e) == ERR_LIB_SSL &&
               ERR_GET_REASON(e) == SSL_R_UNEXPECTED_EOF_WHILE_READING;
    }
#endif
    return 0;
}

/* load cert/key and prepare the server context; returns 1 when TLS is
 * usable, 0 when disabled or misconfigured (server keeps running plain) */
int tls_global_init(const Config *cfg)
{
    if (!cfg->tls_cert[0] || !cfg->tls_key[0])
        return 0;
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    if (!c) {
        tls_log_error("SSL_CTX_new");
        return 0;
    }
    SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
    SSL_CTX_set_options(c, SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);
    if (SSL_CTX_use_certificate_chain_file(c, cfg->tls_cert) != 1) {
        tls_log_error("load certificate");
        SSL_CTX_free(c);
        return 0;
    }
    if (SSL_CTX_use_PrivateKey_file(c, cfg->tls_key, SSL_FILETYPE_PEM) != 1) {
        tls_log_error("load private key");
        SSL_CTX_free(c);
        return 0;
    }
    if (SSL_CTX_check_private_key(c) != 1) {
        tls_log_error("private key check");
        SSL_CTX_free(c);
        return 0;
    }
    g_ctx = c;
    log_msg(LOG_INFO, "tls: server context ready (cert=%s)", cfg->tls_cert);
    return 1;
}

int tls_ready(void)
{
    return g_ctx != NULL;
}

int tls_conn_active(void)
{
    return g_conn != NULL;
}

/* clear per-connection TLS state (called at the start of each serve()) */
void tls_conn_reset(void)
{
    g_conn = NULL;
}

/* blocking handshake on fd; on success all I/O goes through SSL.
 * returns 0 ok, -1 on failure (caller should close the connection). */
int tls_accept_conn(int fd)
{
    if (!g_ctx)
        return -1;
    SSL *s = SSL_new(g_ctx);
    if (!s) {
        tls_log_error("SSL_new");
        return -1;
    }
    SSL_set_fd(s, fd);
    int r = SSL_accept(s);
    if (r <= 0) {
        if (tls_peer_closed(s, r)) {
            log_msg(LOG_INFO,
                    "tls: peer closed the connection during the handshake");
            ERR_clear_error();
        } else {
            tls_log_error("SSL_accept");
            ERR_clear_error();
        }
        SSL_free(s);
        return -1;
    }
    g_conn = s;
    log_msg(LOG_INFO, "tls: handshake ok (%s, %s)",
            SSL_get_version(s), SSL_get_cipher_name(s));
    return 0;
}

void tls_conn_close(void)
{
    if (g_conn) {
        SSL_shutdown(g_conn);
        SSL_free(g_conn);
        g_conn = NULL;
    }
}

SSL *tls_current_ssl(void)
{
    return g_conn;
}
