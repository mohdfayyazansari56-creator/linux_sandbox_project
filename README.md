# Linux-Based Application Sandbox Using Process and Namespace Isolation

**Course:** Linux & Shell Programming (CSET-213), Bennett University, 2026-27 (Odd Semester)
**Team:** Trisha Verma (S25CSEU0942), Kanishka Sharma (S25CSEU0728), Mohd Shad (S25CSEU1339)
**Supervisor:** Nitin Shukla

`sandbox` runs a program inside an isolated environment built from Linux kernel
features. It gives the program its own process tree, filesystem view, network
stack and hostname. It also enforces time, CPU, memory, process and file-size
limits, blocks dangerous system calls, and writes a text report of what happened.

```
$ sudo ./build/sandbox -t 3 -w build/tests -- /work/infinite_loop
[sandbox] running: /work/infinite_loop
[sandbox] namespaces: pid mnt uts ipc net | limits: wall 3s, cpu 5s, mem 128MB, procs 32, fsize 10MB | seccomp on
still running... 1 s
still running... 2 s
still running... 3 s

---------------------- SANDBOX SUMMARY ----------------------
 Status     : VIOLATION DETECTED
 Exit       : killed by signal 9 SIGKILL (Killed)
 Violations : TIME LIMIT EXCEEDED: still running after 3 s of wall-clock time, killed with SIGKILL
 Report     : reports/report_20260915_101500_4242.txt
```
*(Example output: exact numbers and file names will differ.)*

---

## 1. Requirements

- **Linux.** Ubuntu 22.04+, Debian 12+ or Kali work. A VirtualBox or VMware VM is fine. **It does not run on macOS or Windows**, because namespaces and cgroups are Linux kernel features.
- Kernel 5.x or newer with cgroup v2 (the default on current Ubuntu, Debian and Kali).
- `gcc`, `make`, and the usual tools:

```bash
sudo apt update && sudo apt install -y build-essential util-linux iproute2 procps
```

## 2. Build and check

```bash
cd linux-sandbox
./scripts/check_system.sh     # checks tools, namespaces, cgroups, seccomp
make                          # builds build/sandbox and build/tests/*
```

> If you copied the folder from a Mac or Windows machine and the scripts say
> "permission denied", run `chmod +x scripts/*.sh` once.

## 3. Usage

```
sudo ./build/sandbox [options] -- PROGRAM [ARGS...]
```

| Option | Meaning | Default |
|---|---|---|
| `-t, --time SEC` | wall-clock time limit | 10 |
| `-c, --cpu SEC` | CPU time limit | 5 |
| `-m, --memory MB` | memory limit | 128 |
| `-p, --procs N` | maximum number of processes | 32 |
| `-f, --fsize MB` | largest file the program may write | 10 |
| `-o, --files N` | maximum open file descriptors | 64 |
| `--tmp MB` | size of the private `/tmp` | 16 |
| `-w, --workdir DIR` | host directory mounted at `/work` | new empty temp dir |
| `--ro-work` | mount `/work` read-only | off |
| `-n, --net none\|host` | `none` = only loopback, `host` = share the host network | none |
| `-H, --hostname NAME` | hostname inside the sandbox | sandbox |
| `--no-seccomp` | turn off the system-call filter | on |
| `-r, --report FILE` | where to write the report | `reports/report_<date>_<time>_<pid>.txt` |
| `-i, --interactive` | don't capture output (use this for shells) | off |
| `-q, --quiet` | no banner or summary | off |

A value of `0` means unlimited. Examples:

```bash
sudo ./build/sandbox -- ps aux                          # only sandbox processes are visible
sudo ./build/sandbox -w build/tests -- /work/hello      # run a program from build/tests
sudo ./build/sandbox -m 64 -w build/tests -- /work/memory_hog
sudo ./build/sandbox -t 120 -i -- /bin/bash             # an interactive shell inside the sandbox
```

The exit code is the program's own exit code. If a signal killed the program,
it is 128 + the signal number. If setup failed, it is 125. If the program could
not be started, it is 127.

**Root vs. rootless.** With `sudo`, the sandbox uses cgroups v2 for the memory
and process limits, and the program runs as the user `nobody`. Without root,
it falls back to a user namespace and uses `setrlimit` for those limits. Some
systems restrict this mode (Ubuntu 24.04 does). **Use sudo for the demo.**

## 4. Demonstration and tests

```bash
sudo ./scripts/demo.sh            # guided demo, pauses before each step (-y = no pauses)
sudo ./scripts/run_tests.sh       # 22 automated PASS/FAIL checks
./scripts/summarize_reports.sh    # table and statistics of all reports (grep/awk/sort/uniq/head)
```

To look inside a running sandbox from the host (namespaces, `nsenter`, `lsns`,
`ip`, cgroup values, `/proc/PID/limits`, capabilities):

```bash
# terminal 1
sudo ./build/sandbox -t 120 -i -- /bin/bash
# terminal 2
sudo ./scripts/inspect.sh
```

| Test program (`tests/`) | What it does | Expected sandbox result |
|---|---|---|
| `hello` | prints its PID, UID, hostname and what is in `/` | PID 1, uid 65534, hostname `sandbox` |
| `fs_escape` | tries to read `/etc/shadow` and `/home`, and to write to `/usr`, `/etc`, `/` | all blocked, only `/tmp` writable |
| `net_test` | lists the network interfaces and connects to 1.1.1.1 and 8.8.8.8 | only `lo`, "Network is unreachable" |
| `infinite_loop` | never ends | TIME LIMIT EXCEEDED |
| `cpu_hog` | busy loop | CPU TIME LIMIT EXCEEDED |
| `memory_hog` | allocates 16 MB at a time | MEMORY LIMIT EXCEEDED |
| `fork_bomb` | tries to start 200 processes (bounded, so it is safe) | PROCESS LIMIT REACHED |
| `big_file` | writes a 100 MB file | FILE SIZE LIMIT EXCEEDED |
| `blocked_syscall` | calls `mount()` | SECURITY VIOLATION (SIGSYS) |

## 5. How it works

```
 sandbox (parent / monitor, runs on the host)
   |  1. create cgroup /sys/fs/cgroup/sandbox-<pid>  (memory.max, pids.max)
   |  2. clone(CLONE_NEWPID | NEWNS | NEWUTS | NEWIPC | NEWNET [| NEWUSER])
   |  3. add the child to the cgroup, then send it "go" through a pipe
   |  5. monitor: forward output, enforce the wall-clock limit, handle Ctrl+C,
   |     wait4() -> exit status + rusage; read the cgroup counters
   |  6. detect violations -> write the report -> remove the cgroup and temp dirs
   v
 child = PID 1 in the new PID namespace
      4a. sethostname("sandbox")                              UTS namespace
      4b. mount / private; tmpfs new root; bind /bin /lib /usr read-only;
          fake /etc; /dev/null etc.; tmpfs /tmp; /work; new /proc;
          pivot_root() + detach the old root; make / read-only     mount namespace
      4c. bring up loopback only                              network namespace
      4d. drop capabilities, setuid(nobody), setrlimit(...)
      4e. PR_SET_NO_NEW_PRIVS + seccomp filter (blocks mount, ptrace, ...)
      4f. execvp(PROGRAM)
```

| File | Purpose |
|---|---|
| `src/main.c` | option parsing, `clone()`, uid map, monitor loop, `wait4()`, clean-up |
| `src/isolation.c` | everything that runs in the child: hostname, root filesystem, `pivot_root`, loopback, privilege drop, `execvp` |
| `src/limits.c` | `setrlimit()` limits, and cgroup v2 setup, counters and removal |
| `src/security.c` | capability dropping, the seccomp BPF filter (about 45 blocked system calls) |
| `src/report.c` | violation detection, the text report, the terminal summary |
| `scripts/*.sh` | system check, demo, automated tests, live inspection, report statistics |

### How violations are detected

| Violation | Kernel mechanism | How the sandbox notices |
|---|---|---|
| Wall-clock time | monitor loop + `kill(SIGKILL)` | its own timer |
| CPU time | `RLIMIT_CPU` | program dies with `SIGXCPU` |
| Memory | cgroup `memory.max` (`RLIMIT_AS` when rootless) | `memory.events` → `oom_kill` > 0 |
| Processes | cgroup `pids.max` (`RLIMIT_NPROC` when rootless) | `pids.events` → `max` > 0 |
| File size | `RLIMIT_FSIZE` | program dies with `SIGXFSZ` |
| Forbidden system call | seccomp `SECCOMP_RET_KILL_PROCESS` | program dies with `SIGSYS` |
| Crash | – | `SIGSEGV`, `SIGABRT`, ... from `wait4()` |

## 6. Mapping to the project objectives

| Objective (from the proposal) | Where it is implemented |
|---|---|
| Execute programs inside a controlled sandbox | `main.c`, `isolation.c` |
| Isolate processes with PID namespaces | `CLONE_NEWPID` + new `/proc` |
| Restricted filesystem view with mount namespaces | `CLONE_NEWNS`, tmpfs root, read-only binds, `pivot_root` |
| Control or disable network access | `CLONE_NEWNET` (loopback only), `--net host` |
| Process, memory and time limits | cgroups v2, `setrlimit`, monitor timer |
| Detect and report violations | `sb_analyze()` in `report.c` |
| Generate an execution report | `sb_write_report()`, `summarize_reports.sh` |
| Use processes, namespaces, signals, permissions, file handling | throughout: `clone`, `wait4`, `kill`, signal handlers, `setuid`, capabilities, pipes, `/proc` |

Linux utilities from the proposal used by the scripts: `unshare`, `nsenter`,
`lsns`, `mount` (via `/proc/PID/mounts`), `ip`, `kill`, `ps`, `grep`, `awk`,
`sort`, `uniq`, `head`, `uname`, `journalctl`, `ulimit`, and cgroups.

## 7. Suggested work split

| Member | Part |
|---|---|
| Trisha Verma | namespaces and the filesystem/network isolation (`isolation.c`) |
| Kanishka Sharma | resource limits, cgroups and reports (`limits.c`, `report.c`, `summarize_reports.sh`) |
| Mohd Shad | security (`security.c`), test programs and scripts (`tests/`, `run_tests.sh`, `demo.sh`, `inspect.sh`) |

## 8. Limitations

This is an educational sandbox, not a production container runtime. It has no
image or layered filesystem; it reuses the host's `/usr`. The seccomp filter is
a deny-list, not an allow-list. Rootless mode cannot use cgroups. Use it in a VM
for anything you do not trust.
