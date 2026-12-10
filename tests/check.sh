#!/bin/sh
# Usage: check.sh <expected-status> <required text> <command...>
want=$1; text=$2; shift 2
out=$("$@" 2>&1); code=$?
echo "$out"
[ "$code" -eq 3 ] && [ "$want" -ne 3 ] && exit 3      # reported as skipped
[ "$code" -eq "$want" ] || { echo "FAIL: status $code, wanted $want"; exit 1; }
# No PID namespace here: the PID-namespace CPU test cannot run, so skip it.
[ "$text" = "pid ACTIVE" ] && echo "$out" | grep -qF "pid UNAVAILABLE" && exit 3
echo "$out" | grep -qF "$text" || { echo "FAIL: missing '$text'"; exit 1; }
echo "$out" | grep -qF "FAIL: allowed" && exit 1
if [ "$want" -eq 137 ]; then   # prove the kill came after the CPU time was used
    echo "$out" | grep -qF "killed by signal 9" || { echo "FAIL: no SIGKILL report"; exit 1; }
    ms=$(echo "$out" | sed -n 's/.*cpu_ms=\([0-9]*\).*/\1/p')
    [ "${ms:-0}" -ge 900 ] || { echo "FAIL: killed after only ${ms:-0} ms CPU"; exit 1; }
fi
exit 0
