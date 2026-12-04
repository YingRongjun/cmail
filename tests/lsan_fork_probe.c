/* Does LeakSanitizer report an UNREACHABLE leak in a forked child that
 * calls exit()? (Re-check of an earlier experiment whose pointer was still
 * live on the stack, i.e. reachable, which LSan never reports.) */
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

static void *volatile g_probe;

int main(void)
{
    pid_t p = fork();
    if (p == 0) {
        g_probe = malloc(4321);
        g_probe = NULL;          /* the only reference is gone: unreachable */
        printf("child: about to exit\n");
        fflush(stdout);
        exit(0);
    }
    int st;
    waitpid(p, &st, 0);
    if (WIFEXITED(st))
        printf("parent: child exit code %d (23 = LeakSanitizer found leaks)\n",
               WEXITSTATUS(st));
    else
        printf("parent: child did not exit normally\n");
    return 0;
}
