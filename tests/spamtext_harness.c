/* spamtext_harness.c - the extraction module straight on message files:
 * the block tests/test_spamtext.py builds and runs under ASan/UBSan.
 *
 *   spamtext_harness <cap> <message>...      spam_text_extract()
 *   spamtext_harness --fields <message>...   spam_fields_extract()
 *
 * For every message one record goes to stdout, each value as 8 decimal
 * digits of length followed by the value itself (a length prefix, so a
 * message can contain any byte without confusing the reader): the text;
 * or, with --fields, subject, from, body and the attachment line.
 */
#include "common.h"

/* the only symbol util.c takes from the daemon's TLS module; extracting
 * text never touches a connection */
SSL *tls_current_ssl(void) { return NULL; }

static int put(const char *s)
{
    size_t n = strlen(s);
    printf("%08zu", n);
    fwrite(s, 1, n, stdout);
    return ferror(stdout) ? -1 : 0;
}

int main(int argc, char **argv)
{
    if (argc < 2)
        return 2;
    int fields = !strcmp(argv[1], "--fields");
    /* <cap> <message>... */
    size_t cap = fields ? 0 : (size_t)strtoul(argv[1], NULL, 10);
    for (int i = 2; i < argc; i++) {
        size_t len = 0;
        char *msg = file_read_all(argv[i], &len);
        if (fields) {
            char *subject = NULL, *from = NULL, *body = NULL, *atts = NULL;
            if (!msg || spam_fields_extract(msg, len, &subject, &from, &body, &atts) != 0)
                return 2;
            int bad = put(subject) || put(from) || put(body) || put(atts);
            free(subject);
            free(from);
            free(body);
            free(atts);
            free(msg);
            if (bad)
                return 2;
            continue;
        }
        char *text = msg ? spam_text_extract(msg, len, cap) : NULL;
        free(msg);
        if (!text)
            return 2;
        int bad = put(text);
        free(text);
        if (bad)
            return 2;
    }
    return 0;
}
