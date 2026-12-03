/*
 * limits.c - resource limits.
 *
 * Two kernel mechanisms are used:
 *
 *  - setrlimit(2)  per-process limits, applied inside the child:
 *        RLIMIT_CPU    CPU seconds       -> SIGXCPU, then SIGKILL
 *        RLIMIT_FSIZE  largest file      -> SIGXFSZ
 *        RLIMIT_NOFILE open descriptors  -> open() fails with EMFILE
 *        RLIMIT_CORE   0 (no core dumps)
 *        RLIMIT_AS     memory  } only when cgroups are not available
 *        RLIMIT_NPROC  processes }   (rootless mode)
 *
 *  - cgroup v2     limits for the whole group of sandbox processes,
 *                  configured by the parent (needs root):
 *        memory.max / memory.swap.max  -> OOM killer
 *        pids.max                      -> fork() fails with EAGAIN
 *    The event counters (memory.events, pids.events) tell us afterwards
 *    whether a limit was hit, which is how violations are detected.
 */
#include "sandbox.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CG_ROOT "/sys/fs/cgroup"

int sb_apply_rlimits(const struct sb_config *cfg, char *err, size_t errlen)
{
    const rlim_t MB = 1024 * 1024;
    struct {
        int resource;
        const char *name;
        rlim_t soft, hard;
        int enabled;
    } lim[] = {
        { RLIMIT_CPU,    "RLIMIT_CPU",
          (rlim_t)cfg->cpu_time, (rlim_t)cfg->cpu_time + 1, cfg->cpu_time > 0 },
        { RLIMIT_FSIZE,  "RLIMIT_FSIZE",
          (rlim_t)cfg->fsize_mb * MB, (rlim_t)cfg->fsize_mb * MB, cfg->fsize_mb > 0 },
        { RLIMIT_NOFILE, "RLIMIT_NOFILE",
          (rlim_t)cfg->max_files, (rlim_t)cfg->max_files, cfg->max_files > 0 },
        { RLIMIT_CORE,   "RLIMIT_CORE", 0, 0, 1 },
        { RLIMIT_AS,     "RLIMIT_AS",
          (rlim_t)cfg->memory_mb * MB, (rlim_t)cfg->memory_mb * MB,
          cfg->memory_mb > 0 && !cfg->use_cgroup },
        { RLIMIT_NPROC,  "RLIMIT_NPROC",
          (rlim_t)cfg->max_procs, (rlim_t)cfg->max_procs,
          cfg->max_procs > 0 && !cfg->use_cgroup },
    };

    for (size_t i = 0; i < sizeof lim / sizeof lim[0]; i++) {
        struct rlimit cur, want;

        if (!lim[i].enabled)
            continue;
        want.rlim_cur = lim[i].soft;
        want.rlim_max = lim[i].hard;
        /* An unprivileged process may only lower its hard limit. */
        if (getrlimit(lim[i].resource, &cur) == 0 && cur.rlim_max != RLIM_INFINITY) {
            if (want.rlim_max > cur.rlim_max)
                want.rlim_max = cur.rlim_max;
            if (want.rlim_cur > want.rlim_max)
                want.rlim_cur = want.rlim_max;
        }
        if (setrlimit(lim[i].resource, &want) < 0) {
            snprintf(err, errlen, "setrlimit(%s)", lim[i].name);
            return -1;
        }
    }
    return 0;
}

static int write_str(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, s, strlen(s));
    int saved = errno;
    close(fd);
    errno = saved;
    return n == (ssize_t)strlen(s) ? 0 : -1;
}

static int cg_write(const struct sb_config *cfg, const char *file, const char *val)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", cfg->cgroup_path, file);
    return write_str(path, val);
}

/* Read a number from a cgroup file. With key, read the "key value" line. */
static long long cg_read(const char *dir, const char *file, const char *key)
{
    char path[512], line[256];
    long long v = -1;
    FILE *f;

    snprintf(path, sizeof path, "%s/%s", dir, file);
    if (!(f = fopen(path, "re")))
        return -1;
    while (fgets(line, sizeof line, f)) {
        if (!key) {
            v = atoll(line);
            break;
        }
        size_t kl = strlen(key);
        if (strncmp(line, key, kl) == 0 && line[kl] == ' ') {
            v = atoll(line + kl + 1);
            break;
        }
    }
    fclose(f);
    return v;
}

int sb_cgroup_setup(struct sb_config *cfg, char *warn, size_t warnlen)
{
    char val[64];
    const char *what = NULL;

    if (access(CG_ROOT "/cgroup.controllers", F_OK) < 0) {
        snprintf(warn, warnlen,
                 "cgroup v2 is not mounted at " CG_ROOT "; using rlimits only");
        return -1;
    }

    /* Make sure the controllers we need are enabled for child groups.
     * (Usually already true on systemd systems; errors are harmless.) */
    write_str(CG_ROOT "/cgroup.subtree_control", "+memory");
    write_str(CG_ROOT "/cgroup.subtree_control", "+pids");

    snprintf(cfg->cgroup_path, sizeof cfg->cgroup_path,
             CG_ROOT "/sandbox-%d", (int)getpid());
    if (mkdir(cfg->cgroup_path, 0755) < 0) {
        snprintf(warn, warnlen, "cannot create %s: %s; using rlimits only",
                 cfg->cgroup_path, strerror(errno));
        cfg->cgroup_path[0] = '\0';
        return -1;
    }

    if (cfg->memory_mb > 0) {
        snprintf(val, sizeof val, "%lld", (long long)cfg->memory_mb * 1024 * 1024);
        if (cg_write(cfg, "memory.max", val) < 0) {
            what = "memory.max";
            goto fail;
        }
        cg_write(cfg, "memory.swap.max", "0");   /* no escaping into swap */
        cg_write(cfg, "memory.oom.group", "1");  /* OOM kills the whole group */
    }
    if (cfg->max_procs > 0) {
        snprintf(val, sizeof val, "%d", cfg->max_procs);
        if (cg_write(cfg, "pids.max", val) < 0) {
            what = "pids.max";
            goto fail;
        }
    }
    cfg->use_cgroup = 1;
    return 0;

fail:
    snprintf(warn, warnlen, "cannot set %s in %s: %s; using rlimits only",
             what, cfg->cgroup_path, strerror(errno));
    rmdir(cfg->cgroup_path);
    cfg->cgroup_path[0] = '\0';
    return -1;
}

int sb_cgroup_add_pid(const struct sb_config *cfg, pid_t pid)
{
    char val[32];
    snprintf(val, sizeof val, "%d", (int)pid);
    return cg_write(cfg, "cgroup.procs", val);
}

void sb_cgroup_collect(const struct sb_config *cfg, struct sb_result *res)
{
    res->cg_mem_peak = res->cg_oom_kills = -1;
    res->cg_pids_max_events = res->cg_pids_peak = -1;
    if (!cfg->use_cgroup)
        return;
    res->cg_mem_peak        = cg_read(cfg->cgroup_path, "memory.peak", NULL);
    res->cg_oom_kills       = cg_read(cfg->cgroup_path, "memory.events", "oom_kill");
    res->cg_pids_max_events = cg_read(cfg->cgroup_path, "pids.events", "max");
    res->cg_pids_peak       = cg_read(cfg->cgroup_path, "pids.peak", NULL);
}

void sb_cgroup_cleanup(struct sb_config *cfg)
{
    struct timespec ts = { 0, 50 * 1000 * 1000 };

    if (!cfg->cgroup_path[0])
        return;
    /* The group can only be removed once the kernel has reaped every
     * process in it, which may take a moment after a kill. */
    for (int i = 0; i < 40; i++) {
        if (rmdir(cfg->cgroup_path) == 0 || errno != EBUSY)
            break;
        nanosleep(&ts, NULL);
    }
    cfg->cgroup_path[0] = '\0';
}
