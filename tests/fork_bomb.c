/* fork_bomb.c - a *bounded* fork bomb: tries to start 200 processes
 * (tests the process limit). Every child exits after 3 seconds. */
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
    int ok = 0, refused = 0;

    printf("Trying to create 200 processes...\n");
    fflush(stdout);
    for (int i = 0; i < 200; i++) {
        pid_t p = fork();
        if (p == 0) {
            sleep(3);
            _exit(0);
        }
        if (p < 0)
            refused++;
        else
            ok++;
    }
    printf("created %d processes, %d fork() calls refused\n", ok, refused);
    while (wait(NULL) > 0)
        ;
    return refused ? 1 : 0;
}
