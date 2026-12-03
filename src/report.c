/*
 * report.c - violation detection and the execution report.
 *
 * After the program has finished, the parent knows:
 *   - how it ended (exit code or the signal that killed it, from wait4)
 *   - how much CPU time and memory it used (struct rusage)
 *   - whether the monitor killed it for running too long
 *   - the cgroup event counters (OOM kills, refused forks)
 * sb_analyze() turns these facts into a list of violations, and
 * sb_write_report() writes everything to a plain-text report.
 */
#include "sandbox.h"

#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/utsname.h>

#define LINE "======================================================================"
#define SUB  "----------------------------------------------------------------------"

const char *sb_signal_name(int sig)
{
    switch (sig) {
    case SIGHUP:  return "SIGHUP";
    case SIGINT:  return "SIGINT";
    case SIGQUIT: return "SIGQUIT";
    case SIGILL:  return "SIGILL";
    case SIGTRAP: return "SIGTRAP";
    case SIGABRT: return "SIGABRT";
    case SIGBUS:  return "SIGBUS";
    case SIGFPE:  return "SIGFPE";
    case SIGKILL: return "SIGKILL";
    case SIGUSR1: return "SIGUSR1";
    case SIGSEGV: return "SIGSEGV";
    case SIGUSR2: return "SIGUSR2";
    case SIGPIPE: return "SIGPIPE";
    case SIGALRM: return "SIGALRM";
    case SIGTERM: return "SIGTERM";
    case SIGXCPU: return "SIGXCPU";
    case SIGXFSZ: return "SIGXFSZ";
    case SIGSYS:  return "SIGSYS";
    default:      return "SIG?";
    }
}

static void add_violation(struct sb_result *res, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

static void add_violation(struct sb_result *res, const char *fmt, ...)
{
    va_list ap;
    if (res->nviolations >= SB_MAX_VIOLATIONS)
        return;
    va_start(ap, fmt);
    vsnprintf(res->violations[res->nviolations++], sizeof res->violations[0], fmt, ap);
    va_end(ap);
}

void sb_add_warning(struct sb_result *res, const char *fmt, ...)
{
    va_list ap;
    if (res->nwarnings >= SB_MAX_WARNINGS)
        return;
    va_start(ap, fmt);
    vsnprintf(res->warnings[res->nwarnings++], sizeof res->warnings[0], fmt, ap);
    va_end(ap);
}

void sb_analyze(const struct sb_config *cfg, struct sb_result *res)
{
    double cpu = res->user_secs + res->sys_secs;
    int already_explained = 0;

    if (res->setup_failed || res->exec_failed)
        return;

    if (res->interrupted) {
        add_violation(res, "INTERRUPTED: the sandbox was stopped by the user "
                           "and the program was killed");
        already_explained = 1;
    }
    if (res->timed_out) {
        add_violation(res, "TIME LIMIT EXCEEDED: still running after %d s of "
                           "wall-clock time, killed with SIGKILL", cfg->wall_time);
        already_explained = 1;
    }
    if (res->cg_oom_kills > 0) {
        add_violation(res, "MEMORY LIMIT EXCEEDED: the kernel OOM killer stopped "
                           "%lld process(es) at the %ld MB limit (cgroup memory.max)",
                      res->cg_oom_kills, cfg->memory_mb);
        already_explained = 1;
    }
    if (res->cg_pids_max_events > 0)
        add_violation(res, "PROCESS LIMIT REACHED: %lld fork()/clone() call(s) were "
                           "refused at the %d-process limit (cgroup pids.max)",
                      res->cg_pids_max_events, cfg->max_procs);

    if (!res->signaled)
        return;

    int s = res->signal;
    if (s == SIGXCPU ||
        (s == SIGKILL && !already_explained && cfg->cpu_time > 0 &&
         cpu >= cfg->cpu_time - 0.1)) {
        add_violation(res, "CPU TIME LIMIT EXCEEDED: used %.2f s of CPU time "
                           "(limit %d s, RLIMIT_CPU)", cpu, cfg->cpu_time);
    } else if (s == SIGXFSZ) {
        add_violation(res, "FILE SIZE LIMIT EXCEEDED: tried to write a file larger "
                           "than %ld MB (RLIMIT_FSIZE)", cfg->fsize_mb);
    } else if (s == SIGSYS) {
        add_violation(res, "SECURITY VIOLATION: called a blocked system call and "
                           "was killed by the seccomp filter (SIGSYS)");
    } else if (s == SIGKILL && already_explained) {
        /* the kill was ours (timeout / Ctrl+C) or the OOM killer's */
    } else if (s == SIGSEGV || s == SIGBUS || s == SIGABRT || s == SIGILL || s == SIGFPE) {
        add_violation(res, "ABNORMAL TERMINATION: crashed with %s (%s)%s",
                      sb_signal_name(s), strsignal(s),
                      (cfg->memory_mb > 0 && !cfg->use_cgroup)
                          ? " - possibly caused by the memory limit (RLIMIT_AS)" : "");
    } else {
        add_violation(res, "ABNORMAL TERMINATION: killed by %s (%s)",
                      sb_signal_name(s), strsignal(s));
    }
}

const char *sb_status_text(const struct sb_result *res)
{
    if (res->setup_failed)
        return "ERROR - sandbox setup failed";
    if (res->exec_failed)
        return "ERROR - program could not be started";
    if (res->nviolations > 0)
        return "VIOLATION DETECTED";
    if (res->exited && res->exit_code == 0)
        return "COMPLETED SUCCESSFULLY";
    return "COMPLETED WITH NON-ZERO EXIT CODE";
}

static void describe_exit(char *buf, size_t n, const struct sb_result *r)
{
    if (r->exited)
        snprintf(buf, n, "exited with code %d", r->exit_code);
    else if (r->signaled)
        snprintf(buf, n, "killed by signal %d %s (%s)", r->signal,
                 sb_signal_name(r->signal), strsignal(r->signal));
    else
        snprintf(buf, n, "unknown");
}

static void describe_memory(char *buf, size_t n, const struct sb_result *r)
{
    if (r->cg_mem_peak > 0)
        snprintf(buf, n, "%.1f MB (cgroup memory.peak, all processes)",
                 r->cg_mem_peak / 1048576.0);
    else
        snprintf(buf, n, "%.1f MB (max resident set size)", r->max_rss_kb / 1024.0);
}

static void limit_str(char *buf, size_t n, long v, const char *unit)
{
    if (v > 0)
        snprintf(buf, n, "%ld %s", v, unit);
    else
        snprintf(buf, n, "unlimited");
}

static void print_tail(FILE *f, const struct sb_result *r, int max_lines)
{
    size_t len = r->tail_len, start;
    int lines = 0;

    while (len > 0 && r->tail[len - 1] == '\n')
        len--;
    if (len == 0) {
        fprintf(f, "  (no output)\n");
        return;
    }
    start = len;
    while (start > 0) {
        if (r->tail[start - 1] == '\n' && ++lines >= max_lines)
            break;
        start--;
    }
    if (start > 0 || r->output_bytes > r->tail_len)
        fprintf(f, "  | ... (earlier output omitted)\n");
    fputs("  | ", f);
    for (size_t i = start; i < len; i++) {
        char c = r->tail[i];
        if (c == '\n')
            fputs("\n  | ", f);
        else if (c != '\r')
            fputc(c, f);
    }
    fputc('\n', f);
}

#define KV(label, ...) do { fprintf(f, "  %-18s: ", label); fprintf(f, __VA_ARGS__); fputc('\n', f); } while (0)

int sb_write_report(const struct sb_config *cfg, const struct sb_result *res,
                    const char *path)
{
    FILE *f = fopen(path, "w");
    struct utsname u;
    char started[64] = "-", ended[64] = "-", buf[256];

    if (!f)
        return -1;
    if (uname(&u) < 0)
        memset(&u, 0, sizeof u);
    if (res->started_at)
        strftime(started, sizeof started, "%Y-%m-%d %H:%M:%S", localtime(&res->started_at));
    if (res->ended_at)
        strftime(ended, sizeof ended, "%Y-%m-%d %H:%M:%S", localtime(&res->ended_at));

    fprintf(f, LINE "\n");
    fprintf(f, "        LINUX APPLICATION SANDBOX - EXECUTION REPORT  (v%s)\n", SB_VERSION);
    fprintf(f, LINE "\n");
    fprintf(f, "Command           : ");
    for (char **a = cfg->argv; *a; a++)
        fprintf(f, "%s%s", *a, a[1] ? " " : "\n");
    fprintf(f, "Host              : %s %s %s (%s)\n", u.sysname, u.release, u.machine, u.nodename);
    if (cfg->rootless)
        fprintf(f, "Sandbox mode      : rootless - user namespace, rlimits only\n");
    else
        fprintf(f, "Sandbox mode      : root - cgroups v2 + privilege drop to 'nobody'\n");
    fprintf(f, "Report written    : %s\n", ended);

    /* ---------------------------------------------------------------- */
    fprintf(f, "\n[1] ISOLATION\n" SUB "\n");
    fprintf(f, "  Namespace   Host inode     Sandbox inode  Result\n");
    for (int i = 0; i < res->ns_count; i++) {
        const struct sb_ns_info *ns = &res->ns[i];
        const char *state;
        if (!ns->sandbox_inode)
            state = "unknown";
        else if (ns->host_inode != ns->sandbox_inode)
            state = "ISOLATED";
        else
            state = "shared with host";
        fprintf(f, "  %-10s  %-13lu  %-13lu  %s\n", ns->name, ns->host_inode,
                ns->sandbox_inode, state);
    }
    fputc('\n', f);
    KV("Hostname", "%s (UTS namespace)", cfg->hostname);
    KV("Root filesystem", "private tmpfs, read-only, entered with pivot_root()");
    KV("System dirs", "/bin /sbin /lib* /usr bind-mounted read-only");
    KV("/etc", "minimal fake copy (host users and passwords hidden)");
    KV("/work", "%s (%s)", cfg->workdir, cfg->work_readonly ? "read-only" : "read-write");
    KV("/tmp", "private tmpfs, %ld MB", cfg->tmp_mb);
    KV("/proc", "new procfs - only sandbox processes are visible");
    KV("Network", "%s", cfg->net == SB_NET_NONE
           ? "isolated - only loopback (lo), no route to the outside"
           : "HOST NETWORK SHARED (--net host), not isolated");
    if (cfg->rootless)
        KV("Runs as", "uid 0 inside a user namespace = host uid %d (no real privileges)",
           (int)getuid());
    else
        KV("Runs as", "nobody (uid %d, gid %d)", SB_NOBODY_UID, SB_NOBODY_GID);
    KV("Capabilities", "all dropped (bounding, ambient, effective, permitted)");
    KV("no_new_privs", "enabled - set-uid programs cannot gain privileges");
    if (cfg->seccomp) {
        KV("Seccomp filter", "enabled - %zu system calls blocked:", sb_seccomp_blocked_count());
        int col = 4;
        fprintf(f, "    ");
        for (size_t i = 0; i < sb_seccomp_blocked_count(); i++) {
            const char *name = sb_seccomp_blocked_name(i);
            if (col + (int)strlen(name) + 2 > 72) {
                fprintf(f, "\n    ");
                col = 4;
            }
            col += fprintf(f, "%s%s", name, i + 1 < sb_seccomp_blocked_count() ? ", " : "");
        }
        fputc('\n', f);
    } else {
        KV("Seccomp filter", "DISABLED (--no-seccomp)");
    }

    /* ---------------------------------------------------------------- */
    fprintf(f, "\n[2] RESOURCE LIMITS\n" SUB "\n");
    limit_str(buf, sizeof buf, cfg->wall_time, "s");
    KV("Wall-clock time", "%s (enforced by the sandbox monitor)", buf);
    limit_str(buf, sizeof buf, cfg->cpu_time, "s");
    KV("CPU time", "%s (RLIMIT_CPU)", buf);
    limit_str(buf, sizeof buf, cfg->memory_mb, "MB");
    KV("Memory", "%s (%s)", buf, cfg->use_cgroup
           ? "cgroup memory.max, swap disabled" : "RLIMIT_AS, virtual memory");
    limit_str(buf, sizeof buf, cfg->max_procs, "processes");
    KV("Processes", "%s (%s)", buf, cfg->use_cgroup ? "cgroup pids.max" : "RLIMIT_NPROC");
    limit_str(buf, sizeof buf, cfg->fsize_mb, "MB");
    KV("File size", "%s (RLIMIT_FSIZE)", buf);
    limit_str(buf, sizeof buf, cfg->max_files, "descriptors");
    KV("Open files", "%s (RLIMIT_NOFILE)", buf);
    KV("Core dumps", "disabled (RLIMIT_CORE = 0)");
    if (cfg->use_cgroup)
        KV("cgroup", "%s (removed after the run)", cfg->cgroup_path);

    /* ---------------------------------------------------------------- */
    fprintf(f, "\n[3] EXECUTION RESULT\n" SUB "\n");
    KV("Status", "%s", sb_status_text(res));
    if (res->setup_failed || res->exec_failed) {
        KV("Error", "%s", res->error_msg);
    } else {
        describe_exit(buf, sizeof buf, res);
        KV("Exit", "%s", buf);
        KV("Started", "%s", started);
        KV("Ended", "%s", ended);
        KV("Wall time used", "%.3f s", res->wall_secs);
        KV("CPU time used", "%.3f s (user %.3f s + system %.3f s)",
           res->user_secs + res->sys_secs, res->user_secs, res->sys_secs);
        describe_memory(buf, sizeof buf, res);
        KV("Peak memory", "%s", buf);
        if (res->cg_pids_peak >= 0)
            KV("Peak processes", "%lld", res->cg_pids_peak);
        if (!cfg->interactive)
            KV("Output produced", "%zu bytes", res->output_bytes);
    }

    /* ---------------------------------------------------------------- */
    fprintf(f, "\n[4] VIOLATIONS\n" SUB "\n");
    if (res->setup_failed || res->exec_failed)
        fprintf(f, "  Not evaluated - the program did not run.\n");
    else if (res->nviolations == 0)
        fprintf(f, "  None detected - the program stayed within all limits.\n");
    for (int i = 0; i < res->nviolations; i++)
        fprintf(f, "  %d. %s\n", i + 1, res->violations[i]);

    if (res->nwarnings > 0) {
        fprintf(f, "\n  Warnings:\n");
        for (int i = 0; i < res->nwarnings; i++)
            fprintf(f, "  - %s\n", res->warnings[i]);
    }

    /* ---------------------------------------------------------------- */
    fprintf(f, "\n[5] PROGRAM OUTPUT (last 20 lines)\n" SUB "\n");
    if (cfg->interactive)
        fprintf(f, "  (not captured - interactive mode)\n");
    else
        print_tail(f, res, 20);

    fprintf(f, "\n" LINE "\n");
    return fclose(f);
}

void sb_print_summary(const struct sb_config *cfg, const struct sb_result *res,
                      const char *path)
{
    int color = isatty(STDERR_FILENO);
    const char *bold = color ? "\033[1m" : "";
    const char *red = color ? "\033[1;31m" : "";
    const char *green = color ? "\033[1;32m" : "";
    const char *yellow = color ? "\033[1;33m" : "";
    const char *off = color ? "\033[0m" : "";
    const char *st_color;
    char buf[256];

    if (res->setup_failed || res->exec_failed || res->nviolations > 0)
        st_color = red;
    else if (res->exited && res->exit_code == 0)
        st_color = green;
    else
        st_color = yellow;

    fprintf(stderr, "\n%s---------------------- SANDBOX SUMMARY ----------------------%s\n",
            bold, off);
    fprintf(stderr, " Status     : %s%s%s\n", st_color, sb_status_text(res), off);
    if (res->setup_failed || res->exec_failed) {
        fprintf(stderr, " Error      : %s\n", res->error_msg);
        if (res->setup_failed && cfg->rootless)
            fprintf(stderr, " Hint       : unprivileged user namespaces may be restricted "
                            "on this system - try again with sudo\n");
    } else {
        describe_exit(buf, sizeof buf, res);
        fprintf(stderr, " Exit       : %s\n", buf);
        fprintf(stderr, " Time       : %.2f s wall, %.2f s CPU\n", res->wall_secs,
                res->user_secs + res->sys_secs);
        describe_memory(buf, sizeof buf, res);
        fprintf(stderr, " Memory     : %s\n", buf);
        if (res->nviolations == 0)
            fprintf(stderr, " Violations : none\n");
        for (int i = 0; i < res->nviolations; i++)
            fprintf(stderr, " %s %s%s%s\n", i == 0 ? "Violations :" : "            ",
                    red, res->violations[i], off);
    }
    if (path)
        fprintf(stderr, " Report     : %s\n", path);
    fprintf(stderr, "%s-------------------------------------------------------------%s\n",
            bold, off);
}
