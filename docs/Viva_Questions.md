# Viva Preparation: Likely Questions and Answers

**1. What is a namespace?**
A kernel feature that gives a group of processes their own private copy of a
global resource. Linux has PID, mount, network, UTS (hostname), IPC, user,
cgroup and time namespaces. Each process's namespaces appear in
`/proc/PID/ns/` as links with an inode number. If the number is the same as the
host's, the namespace is shared; if it differs, it is isolated. Our report
prints exactly this comparison.

**2. Why is the program PID 1 inside the sandbox?**
`clone(CLONE_NEWPID)` puts the child into a new PID namespace, and the first
process in it gets PID 1. We mount a new `/proc`, so tools like `ps` read only
that namespace's processes. When PID 1 dies, the kernel kills every other
process in the namespace, so one `SIGKILL` cleans up everything, fork bombs
included.

**3. `chroot` vs. `pivot_root`?**
`chroot` only changes how paths are resolved for one process, and a privileged
process can escape it. `pivot_root` swaps the root mount of the whole mount
namespace. After that we detach the old root with `umount2(MNT_DETACH)`, so the
host filesystem is no longer reachable at all.

**4. Why `MS_PRIVATE` first?**
On systemd systems `/` is a *shared* mount. Without making it private, mounts
made inside the sandbox would propagate back to the host.

**5. How is the network disabled?**
A new network namespace contains only a loopback interface, and it starts
down. We bring `lo` up with `ioctl(SIOCSIFFLAGS)`, so local connections work.
There is no other interface or route, so `connect()` to the internet fails
with `ENETUNREACH`.

**6. cgroups vs. rlimits?**
`setrlimit` limits apply to each process separately (or each user, for
`RLIMIT_NPROC`). cgroup limits apply to the whole group of processes together
and keep event counters (`memory.events`, `pids.events`), which is how we
detect violations. cgroups need root, so the rootless mode falls back to rlimits.

**7. How do you know which limit was violated?**
- the signal that killed the program: `SIGXCPU` = CPU, `SIGXFSZ` = file size,
  `SIGSYS` = seccomp
- the cgroup counters: `oom_kill` = memory, `max` = processes
- our own timer for wall-clock time

**8. Why both a CPU limit and a wall-clock limit?**
A program that sleeps or waits uses no CPU, so only a wall-clock limit stops
it. A busy loop is caught faster by the CPU limit, and it is enforced by the
kernel.

**9. What is seccomp?**
Secure computing mode: a BPF program checked on every system call. Our filter
first verifies the CPU architecture, then compares the system-call number
against about 45 dangerous calls (`mount`, `ptrace`, `reboot`, `unshare`,
`setns`, `bpf`, kernel modules, ...). A match kills the process with
`SIGSYS`. `PR_SET_NO_NEW_PRIVS` must be set before an unprivileged process may
install a filter.

**10. What are capabilities and why drop them?**
Root's powers are split into about 40 capabilities (`CAP_SYS_ADMIN`,
`CAP_NET_ADMIN`, ...). We empty the bounding set, so no later `execve()` can
gain any of them, and we clear the current sets. Even uid 0 inside a user
namespace then has no special powers.

**11. Why run as `nobody`?**
So that even inside the sandbox the program has no file permissions beyond
"others", and it cannot use root-owned resources.

**12. How does the parent know whether setup failed or the program ran?**
Through the error pipe, which has `O_CLOEXEC`. If `execve()` succeeds the kernel
closes it, and the parent's `read()` returns 0. If setup fails, the child
writes a message first and exits with 126; if `execvp` fails, it exits with 127.

**13. What happens on Ctrl+C?**
The parent's `SIGINT` handler sets a flag. The monitor loop then kills the
sandbox, records "INTERRUPTED" and still writes the report. Ctrl+C reaches the
child too, but a PID-1 process ignores signals it has no handler for, so the
parent's kill is what stops it.

**14. Difference from Docker?**
Docker uses the same kernel features. On top of them it adds images and layered
filesystems (overlayfs), virtual networking (veth and bridges), a daemon, an
API and an allow-list seccomp profile. Our project is the minimal educational
core.

**15. Which shell utilities did you use and where?**
- `check_system.sh`: `uname`, `stat`, `grep`, `ulimit`, `unshare`
- `inspect.sh`: `pgrep`, `ps`, `readlink`, `lsns`, `nsenter`, `ip`, `awk`
- `summarize_reports.sh`: `grep`, `awk`, `sed`, `sort`, `uniq`, `head`
- `demo.sh`: `journalctl`
