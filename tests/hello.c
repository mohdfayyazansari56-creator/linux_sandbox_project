/* hello.c - prints what the program can see about itself and the system. */
#define _GNU_SOURCE
#include <dirent.h>
#include <limits.h>
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    char host[256] = "", cwd[PATH_MAX] = "";
    DIR *d;
    struct dirent *e;

    gethostname(host, sizeof host);
    if (!getcwd(cwd, sizeof cwd))
        cwd[0] = '\0';

    printf("Hello from inside the sandbox!\n");
    printf("  PID      : %d (parent %d)\n", getpid(), getppid());
    printf("  UID/GID  : %d/%d\n", getuid(), getgid());
    printf("  Hostname : %s\n", host);
    printf("  CWD      : %s\n", cwd);
    printf("  / holds  :");
    if ((d = opendir("/"))) {
        while ((e = readdir(d)))
            if (e->d_name[0] != '.')
                printf(" %s", e->d_name);
        closedir(d);
    }
    printf("\n");
    return 0;
}
