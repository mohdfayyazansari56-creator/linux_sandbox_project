/* infinite_loop.c - never finishes on its own (tests the wall-clock limit). */
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    for (int i = 1;; i++) {
        printf("still running... %d s\n", i);
        fflush(stdout);
        sleep(1);
    }
}
