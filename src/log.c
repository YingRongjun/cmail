/* log.c - simple timestamped stderr logging */
#include "common.h"

static int g_level = LOG_INFO;

void log_set_level(int lvl) { g_level = lvl; }

void log_msg(int lvl, const char *fmt, ...)
{
    if (lvl > g_level)
        return;
    char ts[64];
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tm);

    char msg[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);

    const char *lv = lvl == LOG_ERROR ? "ERROR" : lvl == LOG_DEBUG ? "DEBUG" : "INFO ";
    fprintf(stderr, "%s [%s] %s\n", ts, lv, msg);
    fflush(stderr);
}
