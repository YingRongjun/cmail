/* LSan-in-forked-child experiment: does an explicit __lsan_do_leak_check()
 * work in a forked child? (not part of the server) */
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__has_include)
#if __has_include(<sanitizer/lsan_interface.h>)
#include <sanitizer/lsan_interface.h>
#define HAVE_LSAN_IFACE 1
#endif
#endif

int main(void)
{
    pid_t p = fork();
    if (p == 0) {
        void *x = malloc(4321);
        (void)x;
#ifdef HAVE_LSAN_IFACE
        fprintf(stderr, "child: running explicit leak check\n");
        __lsan_do_leak_check();
#endif
        exit(0);
    }
    int st;
    waitpid(p, &st, 0);
    if (WIFEXITED(st))
        printf("child exited with %d\n", WEXITSTATUS(st));
    return 0;
}
