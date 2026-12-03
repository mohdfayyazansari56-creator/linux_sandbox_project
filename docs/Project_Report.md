# Linux-Based Application Sandbox Using Process and Namespace Isolation

**Project Report** for the partial fulfilment of the course
**Linux & Shell Programming (CSET-213)**, Academic Year 2026-27 (Odd Semester)

**Submitted by:** Trisha Verma (S25CSEU0942), Kanishka Sharma (S25CSEU0728), Mohd Shad (S25CSEU1339)
**Under the supervision of:** Nitin Shukla
School of Computer Science Engineering & Technology, Bennett University, Greater Noida

---

## Abstract

Running an untrusted or experimental program directly on a Linux host exposes
the host's files, processes and network. The program can also use as much CPU,
memory and as many processes as it wants. This project implements `sandbox`, a
command-line application written in C. It runs a program inside an isolated
environment built only from Linux kernel mechanisms:

- PID, mount, UTS, IPC and network namespaces
- `pivot_root` onto a private read-only root filesystem
- cgroup v2 and `setrlimit` resource limits
- capability dropping and a seccomp system-call filter

After the program finishes, the sandbox detects any limit or security
violation and writes a plain-text execution report. Bash scripts using
standard Linux utilities check the system, demonstrate and test every
feature, inspect a running sandbox and summarize the reports.

## 1. Introduction

Containers such as Docker are built from a small set of kernel features. This
project rebuilds the core of that idea from first principles, so the
mechanisms can be studied directly instead of being treated as a black box.
The user gives the sandbox a program. The sandbox:

1. creates the isolated environment,
2. applies the selected restrictions,
3. runs and monitors the program,
4. explains in a report what happened.

## 2. Objectives (status)

| # | Objective | Status |
|---|---|---|
| 1 | Execute programs inside a controlled sandbox | Implemented (`sandbox` CLI) |
| 2 | Isolate processes using PID namespaces | Implemented: the program is PID 1 and sees only its own processes |
| 3 | Restricted filesystem view with mount namespaces | Implemented: private tmpfs root, read-only system dirs, fake `/etc`, private `/tmp` |
| 4 | Control/disable network access with network namespaces | Implemented: loopback only (`--net none`) or host network (`--net host`) |
| 5 | Process, memory and time limits | Implemented: wall time, CPU time, memory, processes, file size, open files |
| 6 | Detect and report violations | Implemented: 7 kinds of violation detected |
| 7 | Generate an execution report | Implemented: text report and Bash statistics script |
| 8 | Demonstrate processes, namespaces, signals, permissions, file handling | See section 5 |

## 3. System Design

### 3.1 Architecture

The application has two processes: a **parent (monitor)**, which stays on the
host, and a **child**, which becomes the sandboxed program.

```
+------------------------------- HOST --------------------------------+
|  sandbox (monitor)                                                   |
|    parse options -> create cgroup -> clone() -> uid map / cgroup.procs|
|    -> "go" -> forward output, wall-clock timer, Ctrl+C -> wait4()     |
|    -> read cgroup events -> analyze -> write report -> clean up       |
|                    |  pipes: go / error / output                     |
|  +-----------------v---------------- SANDBOX ----------------------+ |
|  | child = PID 1 (new PID, mount, UTS, IPC, net namespaces)         | |
|  |   hostname -> new root fs -> pivot_root -> lo up -> setuid nobody| |
|  |   -> setrlimit -> drop capabilities -> no_new_privs -> seccomp   | |
|  |   -> execvp(PROGRAM)                                             | |
|  +------------------------------------------------------------------+ |
+----------------------------------------------------------------------+
```

The two processes talk through three pipes:

- **go pipe:** the child waits until the parent has finished preparing it. In
  rootless mode the parent writes the uid map; as root it adds the child to
  the cgroup.
- **error pipe:** has the `O_CLOEXEC` flag. If setup fails, the child writes a
  message into it. If `execve()` succeeds, the pipe closes with no data, which
  tells the parent the program has started.
- **output pipe:** carries the program's stdout and stderr. The parent copies
  them to the terminal and keeps the last 4 KB for the report.

### 3.2 Filesystem inside the sandbox

| Path | Source | Access |
|---|---|---|
| `/` | new tmpfs (8 MB) | read-only after setup |
| `/bin /sbin /lib* /usr` | host, bind mount | read-only, nosuid |
| `/etc` | generated: fake `passwd`, `group`, `hosts`, `hostname`; `ld.so.cache` | read-only |
| `/dev` | only `null zero full random urandom tty` | – |
| `/proc` | new procfs for the new PID namespace | – |
| `/tmp` | private tmpfs (16 MB) | read-write |
| `/work` | `--workdir` directory or a new empty one | read-write (or `--ro-work`) |

After `pivot_root()` the old root is detached with `umount2(MNT_DETACH)`. No
path leads back to the host's `/home`, `/root`, `/var` or real `/etc`.

### 3.3 Modules

| Module | Responsibility |
|---|---|
| `main.c` | command line (`getopt_long`), temp directories, `clone()`, uid/gid map, signal handling, monitor loop (`poll`, `wait4`, `kill`), exit code |
| `isolation.c` | child setup: `sethostname`, `mount`, `pivot_root`, `umount2`, loopback `ioctl`, `setresuid`, `execvp` |
| `limits.c` | `setrlimit` (CPU, FSIZE, NOFILE, CORE, AS, NPROC); cgroup v2: `memory.max`, `memory.swap.max`, `memory.oom.group`, `pids.max`, event counters |
| `security.c` | `PR_CAPBSET_DROP`, `capset`, seccomp BPF filter with about 45 blocked system calls |
| `report.c` | violation analysis, report file, colored summary |

## 4. Implementation Highlights

**Process creation.** `clone()` is called with `CLONE_NEWPID | CLONE_NEWNS |
CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET`. Without root, `CLONE_NEWUSER` is
added. The child is PID 1 of the new PID namespace. When it dies, the kernel
kills every other process in the namespace, so one `kill(pid, SIGKILL)` stops
the whole sandbox.

**Mount propagation.** `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)` makes
sure that nothing mounted inside the sandbox appears on the host.

**Privilege drop.** The order matters:

1. empty the capability bounding set (needs `CAP_SETPCAP`),
2. `setresgid` and `setresuid` to `nobody`,
3. `setrlimit`,
4. clear all capability sets,
5. `PR_SET_NO_NEW_PRIVS`,
6. install the seccomp filter last, because it forbids the `mount` calls used
   earlier.

**Wall-clock limit.** The monitor loop polls the output pipe in 50 ms steps,
checks `CLOCK_MONOTONIC`, and sends `SIGKILL` when the limit is exceeded.
`SIGINT`, `SIGTERM` and `SIGHUP` handlers set a flag, so Ctrl+C kills the
program and still produces a report.

**Violation detection.** `wait4()` returns the termination status and
`struct rusage`. The table below maps each termination cause to its report
entry:

| Termination cause | Report entry |
|---|---|
| `SIGXCPU` | CPU limit exceeded |
| `SIGXFSZ` | file size limit exceeded |
| `SIGSYS` | seccomp security violation |
| `memory.events: oom_kill` | memory limit exceeded |
| `pids.events: max` | process limit reached |
| killed by the monitor's own timer | time limit exceeded |
| `SIGSEGV`, `SIGABRT`, ... | abnormal termination |

## 5. Linux Concepts Demonstrated

| Concept | Where |
|---|---|
| Process creation and execution | `clone`, `execvp`, `wait4`, exit codes |
| Namespaces | PID, mount, UTS, IPC, network, user; inode comparison of `/proc/PID/ns/*` |
| Filesystem isolation | tmpfs, bind mounts, read-only remount, `pivot_root`, `/proc` |
| Network isolation | network namespace, bringing up `lo` with `ioctl(SIOCSIFFLAGS)` |
| Signals | `SIGKILL`, `SIGXCPU`, `SIGXFSZ`, `SIGSYS`, `SIGINT` handler, `PR_SET_PDEATHSIG` |
| Permissions | `setuid` to `nobody`, capabilities, `no_new_privs`, file modes |
| Resource limits | `setrlimit`, cgroup v2 controllers |
| File handling | pipes, `poll`, report file, `/proc` and `/sys/fs/cgroup` files, `nftw` clean-up |
| Shell programming | `check_system.sh`, `demo.sh`, `run_tests.sh`, `inspect.sh`, `summarize_reports.sh` (functions, loops, `grep`/`awk`/`sort`/`uniq`/`head`, `nsenter`, `lsns`, `ip`, `journalctl`) |

## 6. Testing

`sudo ./scripts/run_tests.sh` runs 22 automated checks. Fill in the "Observed"
column, and attach screenshots, after running them on your machine.

| # | Test | Command | Expected result | Observed |
|---|---|---|---|---|
| 1 | Normal run | `sandbox -w build/tests -- /work/hello` | COMPLETED SUCCESSFULLY, PID 1, uid 65534, hostname `sandbox` | |
| 2 | PID isolation | `sandbox -- ps aux` | only 1 process listed (`ps` itself) | |
| 3 | Filesystem | `... /work/fs_escape` | `/etc/shadow`, `/home` not found; writes to `/usr`, `/etc`, `/` blocked; `/tmp` allowed | |
| 4 | Network | `... /work/net_test` | interfaces: `lo` only; internet "Network is unreachable" | |
| 5 | Wall time | `sandbox -t 3 ... /work/infinite_loop` | TIME LIMIT EXCEEDED after about 3 s | |
| 6 | CPU time | `sandbox -c 2 ... /work/cpu_hog` | CPU TIME LIMIT EXCEEDED (SIGXCPU) | |
| 7 | Memory | `sandbox -m 64 ... /work/memory_hog` | MEMORY LIMIT EXCEEDED (OOM kill) at about 64 MB | |
| 8 | Processes | `sandbox -p 20 ... /work/fork_bomb` | PROCESS LIMIT REACHED, about 19 created and the rest refused | |
| 9 | File size | `sandbox -f 5 ... /work/big_file` | FILE SIZE LIMIT EXCEEDED (SIGXFSZ) at 5 MB | |
| 10 | Seccomp | `... /work/blocked_syscall` | SECURITY VIOLATION (SIGSYS) | |
| 11 | No capabilities | `sandbox --no-seccomp ... /work/blocked_syscall` | `mount()` fails: Operation not permitted | |
| 12 | Bad program | `sandbox -- /does/not/exist` | ERROR - program could not be started | |

**Screenshots to include:** the output of `demo.sh` steps 2, 3, 4, 7 and 10; one
full report file; `inspect.sh` output; `summarize_reports.sh` output.

## 7. Gantt Chart (as executed)

| Activity | W1 | W2 | W3 | W4 | W5 |
|---|---|---|---|---|---|
| Problem identification & research | ✓ | | | | |
| Study Linux processes & namespaces | ✓ | ✓ | | | |
| Design & planning | | ✓ | | | |
| Sandbox core development | | ✓ | ✓ | | |
| Process, filesystem & network isolation | | | ✓ | ✓ | |
| Resource limits & security controls | | | ✓ | ✓ | |
| Testing & debugging | | | | ✓ | |
| Documentation & report | | | | ✓ | ✓ |
| Final testing & demonstration | | | | | ✓ |

## 8. Limitations and Future Scope

- The host's `/usr` is reused instead of a separate image. Future work: support a custom root filesystem directory (for example a debootstrap or Alpine minirootfs).
- The seccomp filter is a deny-list. An allow-list per program profile would be stronger.
- The network is either fully off or fully shared. Future work: a `veth` pair with NAT and per-port rules.
- Rootless mode cannot use cgroups unless systemd delegation is used.
- Possible additions: a CPU share limit (`cpu.max`), JSON reports, and a TUI or web dashboard.

## 9. Conclusion

The project shows that a working application sandbox can be built entirely
from standard Linux kernel interfaces: namespaces for isolation, cgroups and
rlimits for resource control, capabilities and seccomp for security, and
signals and `wait4()` for monitoring. Putting them together in one tool with a
readable report makes each mechanism visible and testable. This fulfills the
educational goal set out in the proposal.

## 10. References

1. The Linux man-pages project: `namespaces(7)`, `clone(2)`, `pivot_root(2)`, `mount(2)`, `setrlimit(2)`, `cgroups(7)`, `seccomp(2)`, `capabilities(7)`, `user_namespaces(7)`.
2. Linux Kernel Documentation: *Control Group v2*; *Seccomp BPF*.
3. Ubuntu Documentation: command-line and system administration.
4. M. Kerrisk, *The Linux Programming Interface*, No Starch Press.
5. W. Shotts, *The Linux Command Line*, No Starch Press.
