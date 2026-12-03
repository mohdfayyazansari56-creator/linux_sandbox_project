#!/usr/bin/env bash
# check_system.sh - checks that this Linux machine has everything the
# sandbox needs: tools, namespaces, cgroup v2, seccomp.
set -u

ok()   { printf '  \e[32m[ OK ]\e[0m %s\n' "$1"; }
warn() { printf '  \e[33m[WARN]\e[0m %s\n' "$1"; }
bad()  { printf '  \e[31m[FAIL]\e[0m %s\n' "$1"; FAILED=1; }
FAILED=0

echo "System: $(uname -srm)"
if [[ $(uname -s) != Linux ]]; then
    bad "This is not Linux - run the project inside Ubuntu/Kali (VM is fine)"
    exit 1
fi
[[ -r /etc/os-release ]] && echo "Distro: $(. /etc/os-release; echo "$PRETTY_NAME")"

echo
echo "Tools:"
for cmd in gcc make unshare nsenter lsns ip ps grep awk sort head; do
    if command -v "$cmd" >/dev/null 2>&1; then
        ok "$cmd"
    else
        bad "$cmd missing  (sudo apt install build-essential util-linux iproute2 procps)"
    fi
done

echo
echo "Namespaces (/proc/self/ns):"
for ns in pid mnt net uts ipc user cgroup; do
    if [[ -e /proc/self/ns/$ns ]]; then ok "$ns namespace"; else bad "$ns namespace not supported"; fi
done

echo
echo "Control groups:"
fs=$(stat -fc %T /sys/fs/cgroup 2>/dev/null || echo none)
if [[ $fs == cgroup2fs ]]; then
    ok "cgroup v2 mounted at /sys/fs/cgroup"
    for ctl in memory pids; do
        if grep -qw "$ctl" /sys/fs/cgroup/cgroup.controllers; then
            ok "$ctl controller available"
        else
            warn "$ctl controller missing - the sandbox will fall back to rlimits"
        fi
    done
else
    warn "cgroup v2 not found ($fs) - memory/process limits will use rlimits"
fi

echo
echo "Security features:"
if grep -q '^Seccomp:' /proc/self/status; then ok "seccomp supported"; else bad "seccomp not supported"; fi
if [[ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]] &&
   [[ $(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns) == 1 ]]; then
    warn "unprivileged user namespaces are restricted (Ubuntu 24.04+): run the sandbox with sudo"
elif [[ -r /proc/sys/kernel/unprivileged_userns_clone ]] &&
     [[ $(cat /proc/sys/kernel/unprivileged_userns_clone) == 0 ]]; then
    warn "unprivileged user namespaces disabled: run the sandbox with sudo"
else
    ok "unprivileged user namespaces allowed (rootless mode possible)"
fi

echo
echo "Current shell limits (ulimit):"
ulimit -a | grep -Ei 'cpu time|file size|max user processes|open files|virtual memory' | sed 's/^/  /'

if [[ $EUID -eq 0 ]]; then
    echo
    echo "Quick namespace test with unshare:"
    n=$(unshare --pid --fork --mount-proc ps -e --no-headers | wc -l)
    ok "a new PID namespace sees $n process(es); the host sees $(ps -e --no-headers | wc -l)"
fi

echo
if (( FAILED )); then
    echo "Some checks failed - fix them before building."
    exit 1
fi
echo "All required features are available. Next: make && sudo ./scripts/demo.sh"
