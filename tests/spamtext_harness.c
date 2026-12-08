/* spamtext_harness.c - spam_text_extract() straight on message files: the
 * block tests/test_spamtext.py builds and runs under ASan/UBSan.
 *
 *   spamtext_harness <cap> <message>...
 *
 * For every message one record goes to stdout: the text length as 8 decimal
 * digits, then the text itself (a length prefix, so a message can contain
 * any byte without confusing the reader).
 */
#include "common.h"

/* the only symbol util.c takes from the daemon's TLS module; extracting
 * text never touches a connection */
SSL *tls_current_ssl(void) { return NULL; }

int main(int argc, char **argv)
{
    if (argc < 2)
        return 2;
    size_t cap = (size_t)strtoul(argv[1], NULL, 10);
    for (int i = 2; i < argc; i++) {
        size_t len = 0;
        char *msg = file_read_all(argv[i], &len);
        char *text = msg ? spam_text_extract(msg, len, cap) : NULL;
        free(msg);
        if (!text)
            return 2;
        size_t tn = strlen(text);
        printf("%08zu", tn);
        fwrite(text, 1, tn, stdout);
        free(text);
    }
    return 0;
}
