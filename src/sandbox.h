/*
 * Linux-Based Application Sandbox Using Process and Namespace Isolation
 * CSET-213 Linux & Shell Programming - Bennett University
 *
 * sandbox.h - shared types and the interface between the modules:
 *
 *   main.c       command line, parent/monitor process, timing, clean-up
 *   isolation.c  child process: namespaces, filesystem, network, hostname
 *   limits.c     resource limits (setrlimit) and cgroup v2 limits
 *   security.c   capability dropping and the seccomp system-call filter
 *   report.c     violation detection and the execution report
 */
#ifndef SANDBOX_H
#define SANDBOX_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stddef.h>
#include <time.h>
#include <sys/types.h>
#include <sys/resource.h>

#define SB_VERSION        "1.0"
#define SB_NOBODY_UID     65534
#define SB_NOBODY_GID     65534
#define SB_EXIT_SETUP     126   /* child failed while building the sandbox */
#define SB_EXIT_EXEC      127   /* execve() of the target program failed   */
#define SB_MAX_VIOLATIONS 16
#define SB_MAX_WARNINGS   4
#define SB_TAIL_SIZE      4096  /* bytes of program output kept for the report */
#define SB_NS_COUNT       6

enum sb_net_mode { SB_NET_NONE = 0, SB_NET_HOST = 1 };

/* Everything the user configured, plus a few values filled in at runtime. */
struct sb_config {
    char       **argv;          /* program to run and its arguments       */
    int          wall_time;     /* seconds of real time, 0 = unlimited    */
    int          cpu_time;      /* seconds of CPU time, 0 = unlimited     */
    long         memory_mb;     /* memory limit in MB, 0 = unlimited      */
    int          max_procs;     /* process limit, 0 = unlimited           */
    long         fsize_mb;      /* largest file that may be written (MB)  */
    int          max_files;     /* open file descriptors                  */
    long         tmp_mb;        /* size of the private /tmp               */
    const char  *workdir;       /* host directory mounted at /work        */
    int          work_readonly;
    enum sb_net_mode net;
    int          seccomp;       /* 1 = install the system-call filter     */
    const char  *hostname;
    const char  *report_path;
    int          interactive;   /* 1 = do not capture the program output  */
    int          quiet;

    /* runtime */
    int          rootless;      /* 1 = not root, use a user namespace     */
    int          use_cgroup;    /* 1 = cgroup v2 limits are active        */
    char         cgroup_path[256];
    char         rootfs[256];   /* mount point of the new root filesystem */
    char         workdir_buf[4096];
    int          created_workdir;
};

struct sb_ns_info {
    const char   *name;
    unsigned long host_inode;
    unsigned long sandbox_inode;
};

/* What happened while the program ran. */
struct sb_result {
    pid_t     pid;              /* host PID of the sandboxed process      */
    int       setup_failed;
    int       exec_failed;
    char      error_msg[512];

    int       exited, exit_code;
    int       signaled, signal;
    int       timed_out, interrupted;

    struct timespec t_start, t_end;
    time_t    started_at, ended_at;
    double    wall_secs, user_secs, sys_secs;
    long      max_rss_kb;

    long long cg_mem_peak;          /* bytes, -1 if unknown              */
    long long cg_oom_kills;         /* processes killed by the OOM killer */
    long long cg_pids_max_events;   /* fork() calls refused by pids.max  */
    long long cg_pids_peak;

    struct sb_ns_info ns[SB_NS_COUNT];
    int       ns_count;

    char      violations[SB_MAX_VIOLATIONS][256];
    int       nviolations;
    char      warnings[SB_MAX_WARNINGS][256];
    int       nwarnings;

    char      tail[SB_TAIL_SIZE];   /* last bytes of program output      */
    size_t    tail_len;
    size_t    output_bytes;
};

/* Passed from the parent to the cloned child. */
struct sb_child_args {
    struct sb_config *cfg;
    int go_fd;          /* read end: parent writes one byte when ready   */
    int err_fd;         /* write end: setup errors (closed on exec)      */
    int out_fd;         /* write end: program stdout/stderr, -1 = none   */
    int close_fds[3];   /* parent-side pipe ends the child must close    */
};

/* isolation.c */
int  sb_child_main(void *arg);

/* limits.c */
int  sb_apply_rlimits(const struct sb_config *cfg, char *err, size_t errlen);
int  sb_cgroup_setup(struct sb_config *cfg, char *warn, size_t warnlen);
int  sb_cgroup_add_pid(const struct sb_config *cfg, pid_t pid);
void sb_cgroup_collect(const struct sb_config *cfg, struct sb_result *res);
void sb_cgroup_cleanup(struct sb_config *cfg);

/* security.c */
int         sb_drop_bounding_set(void);
int         sb_clear_capabilities(void);
int         sb_install_seccomp(void);
size_t      sb_seccomp_blocked_count(void);
const char *sb_seccomp_blocked_name(size_t i);

/* report.c */
void        sb_add_warning(struct sb_result *res, const char *fmt, ...)
                __attribute__((format(printf, 2, 3)));
void        sb_analyze(const struct sb_config *cfg, struct sb_result *res);
int         sb_write_report(const struct sb_config *cfg,
                            const struct sb_result *res, const char *path);
void        sb_print_summary(const struct sb_config *cfg,
                             const struct sb_result *res, const char *path);
const char *sb_signal_name(int sig);
const char *sb_status_text(const struct sb_result *res);

#endif /* SANDBOX_H */
