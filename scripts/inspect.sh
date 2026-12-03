#!/usr/bin/env bash
# inspect.sh - look at a RUNNING sandbox from the host with standard Linux
# tools (ps, readlink, lsns, nsenter, ip, /proc, cgroups).
#
#   terminal 1:  sudo ./build/sandbox -t 120 -i -- /bin/bash
#   terminal 2:  sudo ./scripts/inspect.sh
set -u

if [[ $EUID -ne 0 ]]; then
    echo "Please run with sudo:  sudo $0"
    exit 1
fi

SB_PID=$(pgrep -x sandbox | head -n 1)
if [[ -z $SB_PID ]]; then
    echo "No running sandbox found. Start one first, for example:"
    echo "  sudo ./build/sandbox -t 120 -i -- /bin/bash"
    exit 1
fi
CHILD=$(ps -o pid= --ppid "$SB_PID" | head -n 1 | tr -d ' ')
if [[ -z $CHILD ]]; then
    echo "The sandbox (PID $SB_PID) has no child process yet."
    exit 1
fi

title() { printf '\n\e[1;36m--- %s ---\e[0m\n' "$1"; }

echo "Sandbox monitor PID   : $SB_PID"
echo "Sandboxed program PID : $CHILD  (as seen from the host; inside it is PID 1)"
echo "Command               : $(tr '\0' ' ' < /proc/"$CHILD"/cmdline)"

title "Namespaces: host vs. sandbox"
for ns in pid mnt net uts ipc user cgroup; do
    h=$(readlink /proc/self/ns/$ns)
    s=$(readlink /proc/"$CHILD"/ns/$ns)
    if [[ $h == "$s" ]]; then state="shared"; else state="ISOLATED"; fi
    printf '  %-7s host=%-22s sandbox=%-22s %s\n' "$ns" "$h" "$s" "$state"
done

title "lsns (namespaces owned by the sandboxed process)"
lsns -p "$CHILD" 2>/dev/null | awk 'NR == 1 || $4 == '"$CHILD"''

title "Processes inside the sandbox (nsenter + ps)"
nsenter -t "$CHILD" -p -m ps -eo pid,user,stat,cmd

title "Hostname inside (nsenter --uts)"
nsenter -t "$CHILD" -u hostname

title "Network interfaces inside (nsenter --net + ip)"
nsenter -t "$CHILD" -n ip -brief address

title "Mounts inside the sandbox"
awk '{ printf "  %-14s %-10s %s\n", $2, $3, substr($4, 1, 40) }' /proc/"$CHILD"/mounts

title "cgroup limits and usage"
cg=$(awk -F'::' '/^0::/ { print $2 }' /proc/"$CHILD"/cgroup)
cgdir=/sys/fs/cgroup$cg
echo "  cgroup: $cgdir"
for f in memory.max memory.current pids.max pids.current; do
    [[ -r $cgdir/$f ]] && printf '  %-16s %s\n' "$f" "$(cat "$cgdir/$f")"
done

title "Resource limits of the process (/proc/PID/limits)"
grep -Ei 'cpu time|file size|processes|open files|address space|core' /proc/"$CHILD"/limits | sed 's/^/  /'

title "Credentials and security (/proc/PID/status)"
grep -E '^(Uid|Gid|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):' /proc/"$CHILD"/status | sed 's/^/  /'
