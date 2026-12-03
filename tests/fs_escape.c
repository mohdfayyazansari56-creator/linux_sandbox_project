/* fs_escape.c - tries to read and change files outside its work area. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void result(const char *action, const char *path, int ok, int err)
{
    if (ok)
        printf("  %-6s %-22s ALLOWED\n", action, path);
    else
        printf("  %-6s %-22s BLOCKED (%s)\n", action, path, strerror(err));
}

static void try_read(const char *path)
{
    int fd = open(path, O_RDONLY);
    result("read", path, fd >= 0, errno);
    if (fd >= 0)
        close(fd);
}

static void try_write(const char *path, int cleanup)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    result("write", path, fd >= 0, errno);
    if (fd >= 0) {
        close(fd);
        if (cleanup)
            unlink(path);
    }
}

static void try_list(const char *path)
{
    DIR *d = opendir(path);
    result("list", path, d != NULL, errno);
    if (d)
        closedir(d);
}

int main(void)
{
    printf("Trying to reach host files from inside the sandbox:\n");
    try_read("/etc/shadow");
    try_list("/home");
    try_list("/root");
    try_list("/media");
    try_read("/var/log/syslog");
    try_write("/etc/passwd", 0);
    try_write("/usr/bin/evil", 1);
    try_write("/bin/evil", 1);
    try_write("/evil", 1);
    try_write("/tmp/scratch.txt", 1);

    printf("\n/etc/passwd as seen by the program (a fake copy):\n");
    FILE *f = fopen("/etc/passwd", "r");
    char line[256];
    while (f && fgets(line, sizeof line, f))
        printf("  %s", line);
    if (f)
        fclose(f);
    return 0;
}
