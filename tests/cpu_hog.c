/* cpu_hog.c - burns CPU time forever (tests the CPU time limit). */
#include <stdio.h>

int main(void)
{
    volatile unsigned long long x = 0;

    printf("Spinning the CPU...\n");
    fflush(stdout);
    for (;;)
        x++;
}
