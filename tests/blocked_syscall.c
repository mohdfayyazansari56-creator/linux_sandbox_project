/* blocked_syscall.c - calls mount(), which the seccomp filter forbids. */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>

int main(void)
{
    printf("Calling mount(\"none\", \"/tmp\", \"tmpfs\") ...\n");
    fflush(stdout);
    if (mount("none", "/tmp", "tmpfs", 0, NULL) < 0)
        printf("mount() failed: %s\n", strerror(errno));
    printf("Still alive - so the seccomp filter is OFF.\n");
    return 0;
}
