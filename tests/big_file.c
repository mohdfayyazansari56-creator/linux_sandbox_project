/* big_file.c - writes a 100 MB file (tests the file size limit). */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    static char block[1 << 20];
    int fd = open("/tmp/big.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);

    if (fd < 0) {
        perror("open");
        return 1;
    }
    memset(block, 'x', sizeof block);
    for (int mb = 1; mb <= 100; mb++) {
        if (write(fd, block, sizeof block) != (ssize_t)sizeof block) {
            perror("write");
            return 1;
        }
        printf("written %d MB\n", mb);
        fflush(stdout);
    }
    close(fd);
    return 0;
}
