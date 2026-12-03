/*
 * main.c - command line handling and the parent ("monitor") process.
 *
 *   sandbox [options] -- PROGRAM [ARGS...]
 *
 * Flow:
 *   1. parse options, prepare the work directory and the cgroup
 *   2. clone() a child in new PID/mount/UTS/IPC/network(/user) namespaces
 *   3. write the child's uid/gid map (rootless) and put it in the cgroup
 *   4. tell the child to continue; it builds the sandbox and execs PROGRAM
 *   5. monitor: forward its output, enforce the wall-clock limit, handle
 *      Ctrl+C, collect the exit status and resource usage with wait4()
 *   6. read the cgroup counters, clean up, detect violations, write report
 */
#include "sandbox.h"

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <getopt.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>

#define STACK_SIZE (1024 * 1024)

static volatile sig_atomic_t g_stop;

static void on_stop(int sig)
{
    (void)sig;
    g_stop = 1;
}

static void usage(FILE *out, const char *prog)
{
    fprintf(out,
"Usage: %s [options] -- PROGRAM [ARGS...]\n"
"\n"
"Run PROGRAM inside an isolated Linux sandbox (PID, mount, network, UTS and\n"
"IPC namespaces) with resource limits, then write an execution report.\n"
"\n"
"Resource limits (0 = unlimited):\n"
"  -t, --time SEC       wall-clock time limit          (default 10)\n"
"  -c, --cpu SEC        CPU time limit                 (default 5)\n"
"  -m, --memory MB      memory limit                   (default 128)\n"
"  -p, --procs N        maximum number of processes    (default 32)\n"
"  -f, --fsize MB       largest file it may write      (default 10)\n"
"  -o, --files N        maximum open file descriptors  (default 64)\n"
"      --tmp MB         size of the private /tmp       (default 16)\n"
"\n"
"Isolation:\n"
"  -w, --workdir DIR    host directory mounted at /work (default: new empty dir)\n"
"      --ro-work        mount /work read-only\n"
"  -n, --net MODE       none = loopback only (default), host = share host network\n"
"  -H, --hostname NAME  hostname inside the sandbox    (default sandbox)\n"
"      --no-seccomp     do not install the system-call filter\n"
"\n"
"Other:\n"
"  -r, --report FILE    report file (default reports/report_<date>_<time>.txt)\n"
"  -i, --interactive    do not capture output (needed for shells)\n"
"  -q, --quiet          do not print the banner and summary\n"
"  -h, --help           show this help\n"
"  -V, --version        show the version\n"
"\n"
"Run with sudo for full isolation (cgroups and privilege drop). Without root\n"
"the sandbox uses a user namespace and rlimits instead.\n"
"\n"
"Examples:\n"
"  sudo %s -- ps aux\n"
"  sudo %s -t 3 -w build/tests -- /work/infinite_loop\n"
"  sudo %s -i -- /bin/bash\n",
        prog, prog, prog, prog);
}

static long parse_num(const char *s, const char *what)
{
    char *end;
    long v;

    errno = 0;
    v = strtol(s, &end, 10);
    if (errno || end == s || *end || v < 0 || v > 1000000000L) {
        fprintf(stderr, "sandbox: invalid value for %s: '%s'\n", what, s);
        exit(2);
    }
    return v;
}

static int write_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, text, strlen(text));
    int saved = errno;
    close(fd);
    errno = saved;
    return n == (ssize_t)strlen(text) ? 0 : -1;
}

/* Map uid/gid 0 inside the new user namespace to our real ids. */
static int write_id_maps(pid_t pid)
{
    char path[64], map[64];

    snprintf(path, sizeof path, "/proc/%d/setgroups", (int)pid);
    if (write_file(path, "deny") < 0 && errno != ENOENT)
        return -1;
    snprintf(path, sizeof path, "/proc/%d/uid_map", (int)pid);
    snprintf(map, sizeof map, "0 %d 1\n", (int)getuid());
    if (write_file(path, map) < 0)
        return -1;
    snprintf(path, sizeof path, "/proc/%d/gid_map", (int)pid);
    snprintf(map, sizeof map, "0 %d 1\n", (int)getgid());
    return write_file(path, map);
}

/* Compare /proc/self/ns/X (host) with /proc/PID/ns/X (sandbox). */
static void record_namespaces(struct sb_result *res, pid_t pid)
{
    static const char *names[SB_NS_COUNT] = { "pid", "mnt", "net", "uts", "ipc", "user" };
    char path[64];
    struct stat st;

    for (int i = 0; i < SB_NS_COUNT; i++) {
        struct sb_ns_info *ns = &res->ns[i];
        ns->name = names[i];
        snprintf(path, sizeof path, "/proc/self/ns/%s", names[i]);
        ns->host_inode = stat(path, &st) == 0 ? (unsigned long)st.st_ino : 0;
        snprintf(path, sizeof path, "/proc/%d/ns/%s", (int)pid, names[i]);
        ns->sandbox_inode = stat(path, &st) == 0 ? (unsigned long)st.st_ino : 0;
    }
    res->ns_count = SB_NS_COUNT;
}

static void tail_append(struct sb_result *r, const char *buf, size_t n)
{
    r->output_bytes += n;
    if (n >= SB_TAIL_SIZE) {
        memcpy(r->tail, buf + n - SB_TAIL_SIZE, SB_TAIL_SIZE);
        r->tail_len = SB_TAIL_SIZE;
        return;
    }
    if (r->tail_len + n > SB_TAIL_SIZE) {
        size_t drop = r->tail_len + n - SB_TAIL_SIZE;
        memmove(r->tail, r->tail + drop, r->tail_len - drop);
        r->tail_len -= drop;
    }
    memcpy(r->tail + r->tail_len, buf, n);
    r->tail_len += n;
}

static double elapsed(const struct timespec *a, const struct timespec *b)
{
    return (double)(b->tv_sec - a->tv_sec) + (double)(b->tv_nsec - a->tv_nsec) / 1e9;
}

/*
 * The monitor loop: copy program output to the terminal (and keep the
 * tail for the report), kill the program when the wall-clock limit expires
 * or when the user presses Ctrl+C, and reap it with wait4() to get its exit
 * status and resource usage.
 */
static void monitor(const struct sb_config *cfg, struct sb_result *res, int out_fd)
{
    struct rusage ru;
    struct timespec now;
    int status = 0, reaped = 0, out_open = out_fd >= 0;
    char buf[4096];

    memset(&ru, 0, sizeof ru);
    while (!reaped || out_open) {
        if (!reaped) {
            pid_t r = wait4(res->pid, &status, WNOHANG, &ru);
            if (r == res->pid || (r < 0 && errno == ECHILD))
                reaped = 1;
        }
        if (!reaped) {
            clock_gettime(CLOCK_MONOTONIC, &now);
            if (cfg->wall_time > 0 && !res->timed_out && !res->interrupted &&
                elapsed(&res->t_start, &now) >= cfg->wall_time) {
                res->timed_out = 1;
                /* PID 1 of the namespace: killing it kills every process
                 * in the sandbox. */
                kill(res->pid, SIGKILL);
            }
            if (g_stop && !res->interrupted && !res->timed_out) {
                res->interrupted = 1;
                kill(res->pid, SIGKILL);
            }
        }
        if (out_open) {
            struct pollfd p = { .fd = out_fd, .events = POLLIN };
            int pr = poll(&p, 1, reaped ? 200 : 50);
            if (pr > 0) {
                ssize_t n = read(out_fd, buf, sizeof buf);
                if (n > 0) {
                    ssize_t w = write(STDOUT_FILENO, buf, (size_t)n);
                    (void)w;
                    tail_append(res, buf, (size_t)n);
                } else if (n == 0 || (errno != EINTR && errno != EAGAIN)) {
                    out_open = 0;
                }
            } else if (pr == 0 && reaped) {
                out_open = 0;
            }
        } else if (!reaped) {
            struct timespec ts = { 0, 50 * 1000 * 1000 };
            nanosleep(&ts, NULL);
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &res->t_end);
    res->ended_at = time(NULL);
    res->wall_secs = elapsed(&res->t_start, &res->t_end);
    if (WIFEXITED(status)) {
        res->exited = 1;
        res->exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        res->signaled = 1;
        res->signal = WTERMSIG(status);
    }
    res->user_secs = ru.ru_utime.tv_sec + ru.ru_utime.tv_usec / 1e6;
    res->sys_secs = ru.ru_stime.tv_sec + ru.ru_stime.tv_usec / 1e6;
    res->max_rss_kb = ru.ru_maxrss;
}

static int remove_entry(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
    (void)st; (void)flag; (void)ftw;
    remove(path);
    return 0;
}

static void cleanup(struct sb_config *cfg)
{
    sb_cgroup_cleanup(cfg);
    if (cfg->rootfs[0])
        rmdir(cfg->rootfs);
    if (cfg->created_workdir)
        nftw(cfg->workdir_buf, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
}

/* Give a report written under sudo back to the user who ran sudo. */
static void give_back(const char *path)
{
    const char *u = getenv("SUDO_UID"), *g = getenv("SUDO_GID");
    if (geteuid() == 0 && u && g) {
        if (chown(path, (uid_t)atoi(u), (gid_t)atoi(g)) < 0) {
            /* not important */
        }
    }
}

static void print_banner(const struct sb_config *cfg)
{
    int color = isatty(STDERR_FILENO);
    const char *c = color ? "\033[1;36m" : "", *off = color ? "\033[0m" : "";

    fprintf(stderr, "%s[sandbox]%s running:", c, off);
    for (char **a = cfg->argv; *a; a++)
        fprintf(stderr, " %s", *a);
    fprintf(stderr, "\n%s[sandbox]%s namespaces: pid mnt uts ipc%s%s | ", c, off,
            cfg->net == SB_NET_NONE ? " net" : "", cfg->rootless ? " user" : "");
    fprintf(stderr, "limits: wall %ds, cpu %ds, mem %ldMB, procs %d, fsize %ldMB%s\n",
            cfg->wall_time, cfg->cpu_time, cfg->memory_mb, cfg->max_procs,
            cfg->fsize_mb, cfg->seccomp ? " | seccomp on" : " | seccomp OFF");
    fprintf(stderr, "%s[sandbox]%s ------------------------ program output ------------------------\n",
            c, off);
}

int main(int argc, char **argv)
{
    enum { OPT_TMP = 1000, OPT_RO_WORK, OPT_NO_SECCOMP };
    static const struct option opts[] = {
        { "time",        required_argument, NULL, 't' },
        { "cpu",         required_argument, NULL, 'c' },
        { "memory",      required_argument, NULL, 'm' },
        { "procs",       required_argument, NULL, 'p' },
        { "fsize",       required_argument, NULL, 'f' },
        { "files",       required_argument, NULL, 'o' },
        { "tmp",         required_argument, NULL, OPT_TMP },
        { "workdir",     required_argument, NULL, 'w' },
        { "ro-work",     no_argument,       NULL, OPT_RO_WORK },
        { "net",         required_argument, NULL, 'n' },
        { "hostname",    required_argument, NULL, 'H' },
        { "no-seccomp",  no_argument,       NULL, OPT_NO_SECCOMP },
        { "report",      required_argument, NULL, 'r' },
        { "interactive", no_argument,       NULL, 'i' },
        { "quiet",       no_argument,       NULL, 'q' },
        { "help",        no_argument,       NULL, 'h' },
        { "version",     no_argument,       NULL, 'V' },
        { NULL, 0, NULL, 0 }
    };
    struct sb_config cfg;
    struct sb_result *res;
    char report_path[PATH_MAX];
    int c;

    memset(&cfg, 0, sizeof cfg);
    cfg.wall_time = 10;
    cfg.cpu_time = 5;
    cfg.memory_mb = 128;
    cfg.max_procs = 32;
    cfg.fsize_mb = 10;
    cfg.max_files = 64;
    cfg.tmp_mb = 16;
    cfg.net = SB_NET_NONE;
    cfg.seccomp = 1;
    cfg.hostname = "sandbox";

    while ((c = getopt_long(argc, argv, "+t:c:m:p:f:o:w:n:H:r:iqhV", opts, NULL)) != -1) {
        switch (c) {
        case 't': cfg.wall_time = (int)parse_num(optarg, "--time"); break;
        case 'c': cfg.cpu_time = (int)parse_num(optarg, "--cpu"); break;
        case 'm': cfg.memory_mb = parse_num(optarg, "--memory"); break;
        case 'p': cfg.max_procs = (int)parse_num(optarg, "--procs"); break;
        case 'f': cfg.fsize_mb = parse_num(optarg, "--fsize"); break;
        case 'o': cfg.max_files = (int)parse_num(optarg, "--files"); break;
        case OPT_TMP: cfg.tmp_mb = parse_num(optarg, "--tmp"); break;
        case 'w': cfg.workdir = optarg; break;
        case OPT_RO_WORK: cfg.work_readonly = 1; break;
        case 'n':
            if (strcmp(optarg, "none") == 0)
                cfg.net = SB_NET_NONE;
            else if (strcmp(optarg, "host") == 0)
                cfg.net = SB_NET_HOST;
            else {
                fprintf(stderr, "sandbox: --net must be 'none' or 'host'\n");
                return 2;
            }
            break;
        case 'H': cfg.hostname = optarg; break;
        case OPT_NO_SECCOMP: cfg.seccomp = 0; break;
        case 'r': cfg.report_path = optarg; break;
        case 'i': cfg.interactive = 1; break;
        case 'q': cfg.quiet = 1; break;
        case 'h': usage(stdout, argv[0]); return 0;
        case 'V': printf("sandbox %s\n", SB_VERSION); return 0;
        default:  usage(stderr, argv[0]); return 2;
        }
    }
    if (optind >= argc) {
        usage(stderr, argv[0]);
        return 2;
    }
    cfg.argv = &argv[optind];
    if (strlen(cfg.hostname) == 0 || strlen(cfg.hostname) > 63) {
        fprintf(stderr, "sandbox: hostname must be 1-63 characters\n");
        return 2;
    }

    res = calloc(1, sizeof *res);
    if (!res) {
        perror("sandbox: calloc");
        return 1;
    }
    cfg.rootless = geteuid() != 0;

    /* ---- work directory ------------------------------------------------ */
    if (cfg.workdir) {
        struct stat st;
        if (!realpath(cfg.workdir, cfg.workdir_buf) ||
            stat(cfg.workdir_buf, &st) < 0 || !S_ISDIR(st.st_mode)) {
            fprintf(stderr, "sandbox: work directory '%s' is not a directory\n", cfg.workdir);
            return 2;
        }
    } else {
        snprintf(cfg.workdir_buf, sizeof cfg.workdir_buf, "/tmp/sandbox-work.XXXXXX");
        if (!mkdtemp(cfg.workdir_buf)) {
            perror("sandbox: mkdtemp");
            return 1;
        }
        chmod(cfg.workdir_buf, 01777);
        cfg.created_workdir = 1;
    }
    cfg.workdir = cfg.workdir_buf;

    /* ---- mount point for the new root ---------------------------------- */
    snprintf(cfg.rootfs, sizeof cfg.rootfs, "/tmp/sandbox-root.XXXXXX");
    if (!mkdtemp(cfg.rootfs)) {
        perror("sandbox: mkdtemp");
        cfg.rootfs[0] = '\0';
        cleanup(&cfg);
        return 1;
    }

    /* ---- report file name --------------------------------------------- */
    if (cfg.report_path) {
        snprintf(report_path, sizeof report_path, "%s", cfg.report_path);
    } else {
        char ts[32];
        time_t now = time(NULL);
        strftime(ts, sizeof ts, "%Y%m%d_%H%M%S", localtime(&now));
        if (mkdir("reports", 0755) == 0)
            give_back("reports");
        snprintf(report_path, sizeof report_path, "reports/report_%s_%d.txt", ts, (int)getpid());
    }

    /* ---- cgroup -------------------------------------------------------- */
    if (!cfg.rootless) {
        char warn[256];
        if (sb_cgroup_setup(&cfg, warn, sizeof warn) < 0) {
            sb_add_warning(res, "%s", warn);
            fprintf(stderr, "sandbox: warning: %s\n", warn);
        }
    } else {
        sb_add_warning(res, "not running as root: user namespace + rlimits only "
                            "(no cgroups); run with sudo for full isolation");
        if (!cfg.quiet)
            fprintf(stderr, "sandbox: warning: not running as root - using a user "
                            "namespace and rlimits only (run with sudo for cgroups)\n");
    }

    /* ---- pipes and clone ------------------------------------------------ */
    int go[2], errp[2], outp[2] = { -1, -1 };
    if (pipe2(go, O_CLOEXEC) < 0 || pipe2(errp, O_CLOEXEC) < 0 ||
        (!cfg.interactive && pipe2(outp, O_CLOEXEC) < 0)) {
        perror("sandbox: pipe");
        cleanup(&cfg);
        return 1;
    }

    struct sb_child_args ca = {
        .cfg = &cfg, .go_fd = go[0], .err_fd = errp[1], .out_fd = outp[1],
        .close_fds = { go[1], errp[0], outp[0] },
    };
    char *stack = malloc(STACK_SIZE);
    if (!stack) {
        perror("sandbox: malloc");
        cleanup(&cfg);
        return 1;
    }

    int flags = CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | SIGCHLD;
    if (cfg.net == SB_NET_NONE)
        flags |= CLONE_NEWNET;
    if (cfg.rootless)
        flags |= CLONE_NEWUSER;

    if (!cfg.quiet)
        print_banner(&cfg);

    pid_t pid = clone(sb_child_main, stack + STACK_SIZE, flags, &ca);
    if (pid < 0) {
        perror("sandbox: clone");
        if (cfg.rootless)
            fprintf(stderr, "sandbox: creating namespaces without root failed - "
                            "run the sandbox with sudo\n");
        cleanup(&cfg);
        return 1;
    }
    res->pid = pid;
    close(go[0]);
    close(errp[1]);
    if (outp[1] >= 0)
        close(outp[1]);

    record_namespaces(res, pid);

    int prep_failed = 0;
    if (cfg.rootless && write_id_maps(pid) < 0) {
        perror("sandbox: writing uid/gid map");
        prep_failed = 1;
    }
    if (!prep_failed && cfg.use_cgroup && sb_cgroup_add_pid(&cfg, pid) < 0) {
        perror("sandbox: adding the process to its cgroup");
        prep_failed = 1;
    }
    if (prep_failed) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        cleanup(&cfg);
        return 1;
    }

    /* ---- signals: Ctrl+C stops the program, not the monitor ------------ */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_stop;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    if (cfg.interactive) {
        signal(SIGINT, SIG_IGN);     /* the shell inside handles Ctrl+C */
        signal(SIGQUIT, SIG_IGN);
    } else {
        sigaction(SIGINT, &sa, NULL);
    }
    signal(SIGPIPE, SIG_IGN);

    /* ---- go! ------------------------------------------------------------ */
    if (write(go[1], "1", 1) != 1) {
        perror("sandbox: starting child");
        kill(pid, SIGKILL);
    }
    close(go[1]);

    /* The error pipe closes when execve() succeeds; if the child failed
     * while building the sandbox it sends a message first. */
    size_t elen = 0;
    for (;;) {
        ssize_t n = read(errp[0], res->error_msg + elen, sizeof res->error_msg - 1 - elen);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        elen += (size_t)n;
        if (elen >= sizeof res->error_msg - 1)
            break;
    }
    res->error_msg[elen] = '\0';
    close(errp[0]);

    clock_gettime(CLOCK_MONOTONIC, &res->t_start);
    res->started_at = time(NULL);

    monitor(&cfg, res, outp[0]);
    if (outp[0] >= 0)
        close(outp[0]);

    if (elen > 0) {
        if (res->exited && res->exit_code == SB_EXIT_EXEC)
            res->exec_failed = 1;
        else
            res->setup_failed = 1;
    }

    /* ---- results ------------------------------------------------------- */
    sb_cgroup_collect(&cfg, res);
    sb_analyze(&cfg, res);

    int report_ok = sb_write_report(&cfg, res, report_path) == 0;
    if (report_ok)
        give_back(report_path);
    else
        fprintf(stderr, "sandbox: could not write report %s: %s\n", report_path, strerror(errno));
    cleanup(&cfg);

    if (!cfg.quiet)
        sb_print_summary(&cfg, res, report_ok ? report_path : NULL);

    free(stack);
    if (res->setup_failed)
        c = 125;
    else if (res->exec_failed)
        c = 127;
    else if (res->signaled)
        c = 128 + res->signal;
    else
        c = res->exit_code;
    free(res);
    return c;
}
