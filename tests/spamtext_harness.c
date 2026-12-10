/* spamtext_harness.c - the extraction module straight on message files:
 * the block tests/test_spamtext.py builds and runs under ASan/UBSan.
 *
 *   spamtext_harness <cap> <message>...      spam_text_extract()
 *   spamtext_harness --fields <message>...   spam_fields_extract()
 *   spamtext_harness --est <budget> <text>...  the token estimate itself
 *                                              (built with -DSPAMTEXT_TEST):
 *                                              per text file one line, what
 *                                              it costs in hundredths of a
 *                                              token and how many bytes of
 *                                              it fit the budget
 *
 * For every message one record goes to stdout, each value as 8 decimal
 * digits of length followed by the value itself (a length prefix, so a
 * message can contain any byte without confusing the reader): the text;
 * or, with --fields, subject, from, body and the attachment line.
 */
#include "common.h"

#ifdef SPAMTEXT_TEST
size_t spamtext_est100(const char *s, size_t n);
size_t spamtext_fit(const char *s, size_t n, size_t budget100);
#endif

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
#ifdef SPAMTEXT_TEST
    int est = !strcmp(argv[1], "--est");
#endif
    /* <cap> <message>... */
    size_t cap = fields ? 0 : (size_t)strtoul(argv[1], NULL, 10);
    int first = 2;
#ifdef SPAMTEXT_TEST
    size_t budget = 0;
    if (est) {
        if (argc < 3)
            return 2;
        budget = (size_t)strtoul(argv[2], NULL, 10);
        first = 3;
    }
#endif
    for (int i = first; i < argc; i++) {
        size_t len = 0;
        char *msg = file_read_all(argv[i], &len);
#ifdef SPAMTEXT_TEST
        if (est) {
            if (!msg)
                return 2;
            printf("%zu %zu\n", spamtext_est100(msg, len), spamtext_fit(msg, len, budget));
            free(msg);
            continue;
        }
#endif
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
