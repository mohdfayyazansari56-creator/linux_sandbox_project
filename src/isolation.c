/*
 * isolation.c - runs inside the cloned child process.
 *
 * The child is created by clone() with new PID, mount, UTS, IPC and
 * (optionally) network and user namespaces. Before executing the target
 * program it:
 *
 *   1. sets the sandbox hostname                  (UTS namespace)
 *   2. builds a private root filesystem           (mount namespace)
 *        - empty tmpfs as the new root
 *        - /bin /lib /usr ... bind-mounted READ-ONLY
 *        - a fake minimal /etc
 *        - only harmless device nodes in /dev
 *        - private tmpfs /tmp, the work directory at /work
 *        - a new /proc that only shows sandbox processes (PID namespace)
 *        - pivot_root() into it and detach the host filesystem
 *   3. brings up the loopback interface           (network namespace)
 *   4. drops privileges: setuid(nobody), empty capability sets
 *   5. applies resource limits (setrlimit)
 *   6. sets no_new_privs and installs the seccomp filter
 *   7. execve()s the program
 *
 * Any failure is written to err_fd so the parent can report it.
 */
#include "sandbox.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <net/if.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>

static int g_err_fd = -1;

/* Send an error message to the parent and terminate the child. */
static void fatal(int code, int err, const char *fmt, ...)
    __attribute__((noreturn, format(printf, 3, 4)));

static void fatal(int code, int err, const char *fmt, ...)
{
    char msg[512];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    if (err) {
        size_t len = strlen(msg);
        snprintf(msg + len, sizeof msg - len, ": %s", strerror(err));
    }
    if (g_err_fd >= 0) {
        ssize_t w = write(g_err_fd, msg, strlen(msg));
        (void)w;
    }
    _exit(code);
}

#define SETUP_FAIL(...) fatal(SB_EXIT_SETUP, errno, __VA_ARGS__)

static void path_join(char *out, size_t n, const char *a, const char *b)
{
    if ((size_t)snprintf(out, n, "%s/%s", a, b) >= n)
        fatal(SB_EXIT_SETUP, 0, "path too long: %s/%s", a, b);
}

static void make_dir(const char *path, mode_t mode)
{
    if (mkdir(path, mode) < 0 && errno != EEXIST)
        SETUP_FAIL("mkdir %s", path);
}

static void write_text(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        SETUP_FAIL("create %s", path);
    size_t len = strlen(text);
    if (write(fd, text, len) != (ssize_t)len)
        SETUP_FAIL("write %s", path);
    close(fd);
}

static void copy_if_exists(const char *src, const char *dst)
{
    char buf[8192];
    ssize_t n;
    int in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0)
        return;
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out < 0)
        SETUP_FAIL("create %s", dst);
    while ((n = read(in, buf, sizeof buf)) > 0)
        if (write(out, buf, (size_t)n) != n)
            SETUP_FAIL("copy %s", src);
    close(in);
    close(out);
}

/*
 * Mount flags that are "locked" on a mount we did not create. Inside a user
 * namespace a remount must keep them, otherwise the kernel says EPERM.
 */
static unsigned long locked_flags(const char *path)
{
    struct statvfs sv;
    unsigned long f = 0;

    if (statvfs(path, &sv) < 0)
        return 0;
    if (sv.f_flag & ST_NOSUID)     f |= MS_NOSUID;
    if (sv.f_flag & ST_NODEV)      f |= MS_NODEV;
    if (sv.f_flag & ST_NOEXEC)     f |= MS_NOEXEC;
#ifdef ST_NOATIME
    if (sv.f_flag & ST_NOATIME)    f |= MS_NOATIME;
#endif
#ifdef ST_NODIRATIME
    if (sv.f_flag & ST_NODIRATIME) f |= MS_NODIRATIME;
#endif
#ifdef ST_RELATIME
    if (sv.f_flag & ST_RELATIME)   f |= MS_RELATIME;
#endif
    return f;
}

/* Bind-mount a host directory into the sandbox, always nosuid. */
static void bind_mount(const char *src, const char *dst, int readonly)
{
    if (mount(src, dst, NULL, MS_BIND | MS_REC, NULL) < 0)
        SETUP_FAIL("bind-mount %s on %s", src, dst);

    unsigned long flags = MS_BIND | MS_REMOUNT | MS_NOSUID | locked_flags(dst);
    if (readonly)
        flags |= MS_RDONLY;
    if (mount(NULL, dst, NULL, flags, NULL) < 0)
        SETUP_FAIL("remount %s%s", dst, readonly ? " read-only" : "");
}

/* Make a single host device node (e.g. /dev/null) available. */
static void bind_dev(const char *root, const char *name)
{
    char src[64], dst[512];

    snprintf(src, sizeof src, "/dev/%s", name);
    if (access(src, F_OK) < 0)
        return;
    snprintf(dst, sizeof dst, "%s/dev/%s", root, name);
    int fd = open(dst, O_WRONLY | O_CREAT | O_CLOEXEC, 0666);
    if (fd < 0)
        SETUP_FAIL("create %s", dst);
    close(fd);
    if (mount(src, dst, NULL, MS_BIND, NULL) < 0)
        SETUP_FAIL("bind-mount %s", src);
}

static void setup_etc(const struct sb_config *cfg, const char *root)
{
    char dir[512], file[600], text[512];

    path_join(dir, sizeof dir, root, "etc");
    make_dir(dir, 0755);

    /* Fake account database: the host's users are not visible. */
    path_join(file, sizeof file, dir, "passwd");
    write_text(file,
        "root:x:0:0:root:/work:/bin/sh\n"
        "nobody:x:65534:65534:nobody:/work:/bin/sh\n");
    path_join(file, sizeof file, dir, "group");
    write_text(file, "root:x:0:\nnogroup:x:65534:\n");

    path_join(file, sizeof file, dir, "hostname");
    snprintf(text, sizeof text, "%s\n", cfg->hostname);
    write_text(file, text);

    path_join(file, sizeof file, dir, "hosts");
    snprintf(text, sizeof text, "127.0.0.1\tlocalhost %s\n::1\tlocalhost\n",
             cfg->hostname);
    write_text(file, text);

    path_join(file, sizeof file, dir, "nsswitch.conf");
    write_text(file, "passwd: files\ngroup: files\nhosts: files\n");

    /* The dynamic linker's cache, so programs start quickly. */
    path_join(file, sizeof file, dir, "ld.so.cache");
    copy_if_exists("/etc/ld.so.cache", file);

    /* Debian/Ubuntu/Kali link many commands through /etc/alternatives. */
    struct stat st;
    if (stat("/etc/alternatives", &st) == 0 && S_ISDIR(st.st_mode)) {
        path_join(file, sizeof file, dir, "alternatives");
        make_dir(file, 0755);
        bind_mount("/etc/alternatives", file, 1);
    }
}

static void setup_dev(const char *root)
{
    static const char *nodes[] = { "null", "zero", "full", "random",
                                   "urandom", "tty", NULL };
    static const struct { const char *target, *link; } links[] = {
        { "/proc/self/fd",   "fd"     },
        { "/proc/self/fd/0", "stdin"  },
        { "/proc/self/fd/1", "stdout" },
        { "/proc/self/fd/2", "stderr" },
    };
    char dir[512], path[600];

    path_join(dir, sizeof dir, root, "dev");
    make_dir(dir, 0755);
    for (int i = 0; nodes[i]; i++)
        bind_dev(root, nodes[i]);
    for (size_t i = 0; i < sizeof links / sizeof links[0]; i++) {
        path_join(path, sizeof path, dir, links[i].link);
        if (symlink(links[i].target, path) < 0)
            SETUP_FAIL("symlink %s", path);
    }
}

static void setup_filesystem(const struct sb_config *cfg)
{
    static const char *sysdirs[] = { "bin", "sbin", "lib", "lib32", "lib64",
                                     "libx32", "usr", NULL };
    const char *root = cfg->rootfs;
    char path[512], opts[64];

    /* 1. Mount events inside the sandbox must never reach the host. */
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0)
        SETUP_FAIL("make / private");

    /* 2. An empty tmpfs becomes the new root directory. */
    if (mount("sandbox-root", root, "tmpfs", MS_NOSUID | MS_NODEV,
              "size=8m,mode=0755") < 0)
        SETUP_FAIL("mount tmpfs root on %s", root);

    /* 3. System directories: programs and libraries, read-only. */
    for (int i = 0; sysdirs[i]; i++) {
        char host[64];
        struct stat st;

        snprintf(host, sizeof host, "/%s", sysdirs[i]);
        if (lstat(host, &st) < 0)
            continue;
        path_join(path, sizeof path, root, sysdirs[i]);
        if (S_ISLNK(st.st_mode)) {          /* e.g. /bin -> usr/bin */
            char target[256];
            ssize_t n = readlink(host, target, sizeof target - 1);
            if (n < 0)
                SETUP_FAIL("readlink %s", host);
            target[n] = '\0';
            if (symlink(target, path) < 0)
                SETUP_FAIL("symlink %s", path);
        } else if (S_ISDIR(st.st_mode)) {
            make_dir(path, 0755);
            bind_mount(host, path, 1);
        }
    }

    /* 4. /etc, /dev */
    setup_etc(cfg, root);
    setup_dev(root);

    /* 5. Private, size-limited /tmp. */
    path_join(path, sizeof path, root, "tmp");
    make_dir(path, 01777);
    snprintf(opts, sizeof opts, "size=%ldm,mode=1777",
             cfg->tmp_mb > 0 ? cfg->tmp_mb : 16);
    if (mount("sandbox-tmp", path, "tmpfs", MS_NOSUID | MS_NODEV, opts) < 0)
        SETUP_FAIL("mount /tmp");

    /* 6. The only host directory the program may use: /work. */
    path_join(path, sizeof path, root, "work");
    make_dir(path, 0755);
    bind_mount(cfg->workdir, path, cfg->work_readonly);

    /* 7. A new /proc. Because we are PID 1 of a new PID namespace it only
     *    lists processes that belong to the sandbox. */
    path_join(path, sizeof path, root, "proc");
    make_dir(path, 0555);
    if (mount("proc", path, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
        SETUP_FAIL("mount /proc");

    /* 8. Switch root and throw the host filesystem away. */
    if (chdir(root) < 0)
        SETUP_FAIL("chdir %s", root);
    if (syscall(SYS_pivot_root, ".", ".") < 0)
        SETUP_FAIL("pivot_root");
    if (umount2(".", MNT_DETACH) < 0)
        SETUP_FAIL("detach old root");
    if (chdir("/") < 0)
        SETUP_FAIL("chdir /");

    /* 9. Now that it is populated, the root itself becomes read-only. */
    if (mount(NULL, "/", NULL,
              MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) < 0)
        SETUP_FAIL("remount / read-only");

    if (chdir("/work") < 0)
        SETUP_FAIL("chdir /work");
}

/* In a new network namespace even "lo" starts down; bring it up. */
static void loopback_up(void)
{
    struct ifreq ifr;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

    if (fd < 0)
        SETUP_FAIL("socket");
    memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0)
        SETUP_FAIL("get flags of lo");
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0)
        SETUP_FAIL("bring up lo");
    close(fd);
}

static void drop_privileges(const struct sb_config *cfg)
{
    /* Empty the bounding set first: nothing executed later can regain a
     * capability, not even a set-uid-root binary or uid 0 in a user ns. */
    if (sb_drop_bounding_set() < 0)
        SETUP_FAIL("drop capability bounding set");

    if (!cfg->rootless) {
        if (setgroups(0, NULL) < 0)
            SETUP_FAIL("setgroups");
        if (setresgid(SB_NOBODY_GID, SB_NOBODY_GID, SB_NOBODY_GID) < 0)
            SETUP_FAIL("setresgid nobody");
        if (setresuid(SB_NOBODY_UID, SB_NOBODY_UID, SB_NOBODY_UID) < 0)
            SETUP_FAIL("setresuid nobody");
    }
}

static void reset_signals(void)
{
    sigset_t none;

    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, NULL);
    for (int s = 1; s < NSIG; s++)
        if (s != SIGKILL && s != SIGSTOP)
            signal(s, SIG_DFL);
}

static void clean_environment(void)
{
    const char *term = getenv("TERM");
    char term_buf[64];

    snprintf(term_buf, sizeof term_buf, "%s", term ? term : "xterm");
    clearenv();
    setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);
    setenv("HOME", "/work", 1);
    setenv("TERM", term_buf, 1);
    setenv("LANG", "C.UTF-8", 1);
    setenv("SANDBOX", "1", 1);
}

int sb_child_main(void *arg)
{
    struct sb_child_args *a = arg;
    struct sb_config *cfg = a->cfg;
    char err[256];
    char go;

    g_err_fd = a->err_fd;
    for (int i = 0; i < 3; i++)
        if (a->close_fds[i] >= 0)
            close(a->close_fds[i]);
    reset_signals();

    /* Wait until the parent has written our uid map / cgroup membership. */
    if (read(a->go_fd, &go, 1) != 1)
        _exit(SB_EXIT_SETUP);
    close(a->go_fd);

    /* If the sandbox monitor dies, take the program down with it. */
    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

    if (sethostname(cfg->hostname, strlen(cfg->hostname)) < 0)
        SETUP_FAIL("sethostname");

    setup_filesystem(cfg);

    if (cfg->net == SB_NET_NONE)
        loopback_up();

    drop_privileges(cfg);

    if (sb_apply_rlimits(cfg, err, sizeof err) < 0)
        SETUP_FAIL("%s", err);

    if (sb_clear_capabilities() < 0)
        SETUP_FAIL("clear capabilities");

    /* execve() can never grant new privileges (set-uid bits are ignored). */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
        SETUP_FAIL("PR_SET_NO_NEW_PRIVS");

    /* Program output goes to the parent through a pipe. */
    if (a->out_fd >= 0) {
        if (dup2(a->out_fd, STDOUT_FILENO) < 0 || dup2(a->out_fd, STDERR_FILENO) < 0)
            SETUP_FAIL("redirect output");
        close(a->out_fd);
    }

    /* Do not leak any other inherited file descriptor into the sandbox. */
    for (int fd = 3; fd < 1024; fd++)
        if (fd != g_err_fd)
            close(fd);

    clean_environment();

    /* The filter must be the very last step: it forbids mount() etc. */
    if (cfg->seccomp && sb_install_seccomp() < 0)
        SETUP_FAIL("install seccomp filter");

    execvp(cfg->argv[0], cfg->argv);
    fatal(SB_EXIT_EXEC, errno, "cannot execute '%s'", cfg->argv[0]);
}
