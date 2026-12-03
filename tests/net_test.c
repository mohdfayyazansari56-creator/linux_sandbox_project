/* net_test.c - lists network interfaces and tries to connect out. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void try_connect(const char *label, const char *ip, int port)
{
    struct sockaddr_in addr;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    int rc, err = 0;

    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    inet_pton(AF_INET, ip, &addr.sin_addr);

    rc = connect(fd, (struct sockaddr *)&addr, sizeof addr);
    if (rc < 0 && errno == EINPROGRESS) {
        struct pollfd p = { .fd = fd, .events = POLLOUT };
        socklen_t len = sizeof err;
        if (poll(&p, 1, 3000) == 0)
            err = ETIMEDOUT;
        else
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
    } else if (rc < 0) {
        err = errno;
    }
    printf("  %-22s %s:%-5d -> %s\n", label, ip, port,
           err ? strerror(err) : "CONNECTED");
    close(fd);
}

int main(void)
{
    struct if_nameindex *ifs = if_nameindex(), *i;

    printf("Network interfaces visible:");
    for (i = ifs; i && i->if_name; i++)
        printf(" %s", i->if_name);
    printf("\n");
    if (ifs)
        if_freenameindex(ifs);

    printf("Connection attempts:\n");
    try_connect("Internet (Cloudflare)", "1.1.1.1", 80);
    try_connect("Internet (Google DNS)", "8.8.8.8", 53);
    try_connect("Loopback", "127.0.0.1", 9);
    return 0;
}
