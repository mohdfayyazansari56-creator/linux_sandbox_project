/*
 * security.c - privilege reduction.
 *
 *  - Capabilities: the bounding, ambient, effective, permitted and
 *    inheritable sets are emptied, so the program has no special powers
 *    even if it runs as uid 0 inside a user namespace.
 *
 *  - seccomp: a small BPF filter kills the process (SIGSYS) when it calls
 *    a system call that a normal program never needs and that could be
 *    used to break out of the sandbox or attack the kernel. The parent sees
 *    the SIGSYS and reports a security violation.
 */
#include "sandbox.h"

#include <errno.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#endif
#ifndef PR_CAP_AMBIENT_CLEAR_ALL
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

#if defined(__x86_64__)
#  define SB_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#  define SB_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__i386__)
#  define SB_AUDIT_ARCH AUDIT_ARCH_I386
#elif defined(__arm__)
#  define SB_AUDIT_ARCH AUDIT_ARCH_ARM
#else
#  error "seccomp filter: unsupported CPU architecture"
#endif

/* ----------------------------------------------------------------------- */
/* Capabilities                                                            */
/* ----------------------------------------------------------------------- */

int sb_drop_bounding_set(void)
{
    for (int cap = 0; cap < 64; cap++) {
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) < 0) {
            if (errno == EINVAL)        /* past the last capability */
                break;
            return -1;
        }
    }
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
    return 0;
}

int sb_clear_capabilities(void)
{
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[2];

    memset(&hdr, 0, sizeof hdr);
    memset(data, 0, sizeof data);
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    return (int)syscall(SYS_capset, &hdr, data);
}

/* ----------------------------------------------------------------------- */
/* seccomp                                                                 */
/* ----------------------------------------------------------------------- */

struct blocked_syscall {
    long nr;
    const char *name;
};

#define SC(x) { __NR_##x, #x }

static const struct blocked_syscall blocked[] = {
    /* changing the filesystem layout / escaping the new root */
    SC(mount),
#ifdef __NR_umount2
    SC(umount2),
#endif
#ifdef __NR_umount
    SC(umount),
#endif
#ifdef __NR_pivot_root
    SC(pivot_root),
#endif
#ifdef __NR_chroot
    SC(chroot),
#endif
#ifdef __NR_fsopen
    SC(fsopen),
#endif
#ifdef __NR_fsmount
    SC(fsmount),
#endif
#ifdef __NR_fsconfig
    SC(fsconfig),
#endif
#ifdef __NR_fspick
    SC(fspick),
#endif
#ifdef __NR_move_mount
    SC(move_mount),
#endif
#ifdef __NR_open_tree
    SC(open_tree),
#endif
#ifdef __NR_mount_setattr
    SC(mount_setattr),
#endif
#ifdef __NR_open_by_handle_at
    SC(open_by_handle_at),
#endif
#ifdef __NR_name_to_handle_at
    SC(name_to_handle_at),
#endif
    /* leaving / creating namespaces */
#ifdef __NR_unshare
    SC(unshare),
#endif
#ifdef __NR_setns
    SC(setns),
#endif
    /* inspecting or modifying other processes */
    SC(ptrace),
#ifdef __NR_process_vm_readv
    SC(process_vm_readv),
#endif
#ifdef __NR_process_vm_writev
    SC(process_vm_writev),
#endif
    /* kernel and machine administration */
    SC(reboot),
#ifdef __NR_kexec_load
    SC(kexec_load),
#endif
#ifdef __NR_kexec_file_load
    SC(kexec_file_load),
#endif
#ifdef __NR_init_module
    SC(init_module),
#endif
#ifdef __NR_finit_module
    SC(finit_module),
#endif
#ifdef __NR_delete_module
    SC(delete_module),
#endif
#ifdef __NR_swapon
    SC(swapon),
#endif
#ifdef __NR_swapoff
    SC(swapoff),
#endif
#ifdef __NR_acct
    SC(acct),
#endif
#ifdef __NR_quotactl
    SC(quotactl),
#endif
#ifdef __NR_syslog
    SC(syslog),
#endif
#ifdef __NR_settimeofday
    SC(settimeofday),
#endif
#ifdef __NR_clock_settime
    SC(clock_settime),
#endif
#ifdef __NR_clock_adjtime
    SC(clock_adjtime),
#endif
#ifdef __NR_adjtimex
    SC(adjtimex),
#endif
#ifdef __NR_sethostname
    SC(sethostname),
#endif
#ifdef __NR_setdomainname
    SC(setdomainname),
#endif
#ifdef __NR_iopl
    SC(iopl),
#endif
#ifdef __NR_ioperm
    SC(ioperm),
#endif
    /* frequently abused kernel attack surface */
#ifdef __NR_bpf
    SC(bpf),
#endif
#ifdef __NR_perf_event_open
    SC(perf_event_open),
#endif
#ifdef __NR_userfaultfd
    SC(userfaultfd),
#endif
#ifdef __NR_keyctl
    SC(keyctl),
#endif
#ifdef __NR_add_key
    SC(add_key),
#endif
#ifdef __NR_request_key
    SC(request_key),
#endif
};

#define N_BLOCKED (sizeof blocked / sizeof blocked[0])

size_t sb_seccomp_blocked_count(void)
{
    return N_BLOCKED;
}

const char *sb_seccomp_blocked_name(size_t i)
{
    return i < N_BLOCKED ? blocked[i].name : NULL;
}

/*
 * Filter layout:
 *     load arch;  if arch != ours -> kill
 *     load syscall number
 *     (x86_64)    if nr >= 0x40000000 (x32 ABI) -> kill
 *     for each blocked syscall: if nr == X -> kill
 *     allow
 */
int sb_install_seccomp(void)
{
    struct sock_filter *f = calloc(8 + 2 * N_BLOCKED, sizeof *f);
    size_t i = 0;

    if (!f)
        return -1;

    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                                          offsetof(struct seccomp_data, arch));
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SB_AUDIT_ARCH, 1, 0);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                                          offsetof(struct seccomp_data, nr));
#ifdef __x86_64__
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
#endif
    for (size_t k = 0; k < N_BLOCKED; k++) {
        f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                              (unsigned int)blocked[k].nr, 0, 1);
        f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    }
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    struct sock_fprog prog = { .len = (unsigned short)i, .filter = f };
    int rc = prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0);
    int saved = errno;
    free(f);
    errno = saved;
    return rc;
}
