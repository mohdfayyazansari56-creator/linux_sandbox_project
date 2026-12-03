#!/usr/bin/env bash
# run_tests.sh - automated tests: each case runs a program in the sandbox
# and checks that the report contains the expected result.
#   sudo ./scripts/run_tests.sh
set -u
cd "$(dirname "$0")/.." || exit 1

SB=./build/sandbox
T=build/tests
OUT=$(mktemp -d /tmp/sandbox-tests.XXXXXX)
PASS=0
FAIL=0

if [[ $EUID -ne 0 ]]; then
    echo "Please run with sudo:  sudo $0"
    exit 1
fi
[[ -x $SB ]] || make || exit 1

# check NAME PATTERN SANDBOX-ARGS...
#   PATTERN is an extended regex that must appear in the report.
check() {
    local name=$1 pattern=$2; shift 2
    local report="$OUT/$name.txt"
    "$SB" -q -r "$report" "$@" >/dev/null 2>&1
    if grep -Eq -- "$pattern" "$report" 2>/dev/null; then
        printf '  \e[32mPASS\e[0m  %-22s %s\n' "$name" "$pattern"
        PASS=$((PASS + 1))
    else
        printf '  \e[31mFAIL\e[0m  %-22s expected: %s\n' "$name" "$pattern"
        printf '        report: %s\n' "$report"
        FAIL=$((FAIL + 1))
    fi
}

echo "Running sandbox tests..."
echo "-- process isolation"
check normal_run      "COMPLETED SUCCESSFULLY"        -w $T -- /work/hello
check pid_is_1        "PID +: 1 "                     -w $T -- /work/hello
check pid_namespace   "pid +[0-9]+ +[0-9]+ +ISOLATED" -w $T -- /work/hello
check hostname        "Hostname : sandbox"            -w $T -- /work/hello
check custom_hostname "Hostname : demo-box"           -H demo-box -w $T -- /work/hello
check runs_as_nobody  "UID/GID  : 65534/65534"        -w $T -- /work/hello

echo "-- filesystem isolation"
check shadow_hidden   "read +/etc/shadow +BLOCKED"    -w $T -- /work/fs_escape
check home_hidden     "list +/home +BLOCKED"          -w $T -- /work/fs_escape
check usr_readonly    "write +/usr/bin/evil +BLOCKED" -w $T -- /work/fs_escape
check root_readonly   "write +/evil +BLOCKED"         -w $T -- /work/fs_escape
check tmp_writable    "write +/tmp/scratch.txt +ALLOWED" -w $T -- /work/fs_escape

echo "-- network isolation"
check net_blocked     "1\.1\.1\.1:80 +-> Network is unreachable" -w $T -- /work/net_test
check only_loopback   "interfaces visible: lo$"       -w $T -- /work/net_test
check net_namespace   "net +[0-9]+ +[0-9]+ +ISOLATED" -w $T -- /work/net_test

echo "-- resource limits"
check wall_time       "TIME LIMIT EXCEEDED"           -t 2 -w $T -- /work/infinite_loop
check cpu_time        "CPU TIME LIMIT EXCEEDED"       -c 1 -w $T -- /work/cpu_hog
check memory          "MEMORY LIMIT EXCEEDED"         -m 32 -w $T -- /work/memory_hog
check processes       "PROCESS LIMIT REACHED"         -p 10 -w $T -- /work/fork_bomb
check file_size       "FILE SIZE LIMIT EXCEEDED"      -f 2 -w $T -- /work/big_file

echo "-- security"
check seccomp_kill    "SECURITY VIOLATION"            -w $T -- /work/blocked_syscall
check no_caps         "mount\(\) failed: Operation not permitted" --no-seccomp -w $T -- /work/blocked_syscall

echo "-- error handling"
check missing_program "program could not be started"  -- /does/not/exist

echo
echo "Result: $PASS passed, $FAIL failed   (reports in $OUT)"
(( FAIL == 0 ))
