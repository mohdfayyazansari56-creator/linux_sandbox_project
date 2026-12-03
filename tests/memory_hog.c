/* memory_hog.c - keeps allocating memory (tests the memory limit). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    const size_t chunk = 16u << 20;   /* 16 MB */
    size_t total = 0;

    for (int i = 0; i < 128; i++) {
        char *p = malloc(chunk);
        if (!p) {
            printf("malloc failed after %zu MB\n", total >> 20);
            return 1;
        }
        memset(p, 0xAB, chunk);           /* touch it so it is really used */
        total += chunk;
        printf("allocated %zu MB\n", total >> 20);
        fflush(stdout);
    }
    printf("done: %zu MB allocated\n", total >> 20);
    return 0;
}
