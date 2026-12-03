#!/usr/bin/env bash
# demo.sh - guided demonstration of every sandbox feature.
#   sudo ./scripts/demo.sh        pause before each step
#   sudo ./scripts/demo.sh -y     run everything without pausing
set -u
cd "$(dirname "$0")/.." || exit 1

SB=./build/sandbox
T=build/tests
AUTO=0
[[ ${1:-} == -y ]] && AUTO=1

B=$'\e[1m'; C=$'\e[1;36m'; Y=$'\e[1;33m'; R=$'\e[0m'

if [[ $EUID -ne 0 ]]; then
    echo "Please run with sudo:  sudo $0"
    exit 1
fi
[[ -x $SB ]] || make || exit 1

step() {
    local title=$1; shift
    echo
    echo "${C}================================================================${R}"
    echo "${B}${title}${R}"
    echo "${Y}\$ $*${R}"
    if (( ! AUTO )); then read -rp "Press Enter to run... " _; fi
    "$@"
    echo "(sandbox exit code: $?)"
}

echo "${B}Linux-Based Application Sandbox - demonstration${R}"
echo "Kernel: $(uname -sr)   Host processes: $(ps -e --no-headers | wc -l)"

step "1. Basic run - what does a program see inside the sandbox?" \
     $SB -w $T -- /work/hello

step "2. PID isolation - ps only lists sandbox processes (it is PID 1)" \
     $SB -- ps aux
echo "For comparison, the host is running $(ps -e --no-headers | wc -l) processes."

step "3. Filesystem isolation - attempts to read/modify host files" \
     $SB -w $T -- /work/fs_escape

step "4. Network isolation - only loopback exists, internet unreachable" \
     $SB -w $T -- /work/net_test

step "4b. Same program with --net host (isolation turned off, for comparison)" \
     $SB -n host -w $T -- /work/net_test

step "5. Wall-clock time limit (3 s) on a program that never ends" \
     $SB -t 3 -w $T -- /work/infinite_loop

step "6. CPU time limit (2 s) on a CPU-burning program" \
     $SB -c 2 -w $T -- /work/cpu_hog

step "7. Memory limit (64 MB) on a program that keeps allocating" \
     $SB -m 64 -w $T -- /work/memory_hog

step "8. Process limit (20) against a fork bomb" \
     $SB -p 20 -w $T -- /work/fork_bomb

step "9. File size limit (5 MB) on a program writing 100 MB" \
     $SB -f 5 -w $T -- /work/big_file

step "10. Security - a forbidden system call (mount) is blocked by seccomp" \
     $SB -w $T -- /work/blocked_syscall
if command -v journalctl >/dev/null; then
    echo "Kernel audit log entry for the blocked call:"
    journalctl -k --no-pager -n 200 2>/dev/null | grep -i 'seccomp' | tail -n 1 || true
fi

step "10b. Same program with --no-seccomp: mount() still fails (no capabilities)" \
     $SB --no-seccomp -w $T -- /work/blocked_syscall

step "11. Summary of all execution reports" \
     ./scripts/summarize_reports.sh

echo
echo "Demo finished. Reports are in ./reports/"
echo "Tip: start '$SB -t 120 -i -- /bin/bash' in one terminal and run"
echo "     'sudo ./scripts/inspect.sh' in another to look inside it from the host."
