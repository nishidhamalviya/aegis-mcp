#!/bin/sh
# Usage: test_sandbox.sh <path-to-sandbox>
out=$("$1" 2>&1); code=$?
echo "$out"
[ "$code" -eq 0 ] || { echo "FAIL: exit status $code"; exit 1; }
for want in "BLOCKED: getppid" "ALLOWED: getpid" "ALLOWED: write" \
            "child exited with status 0" "unrestricted: getppid still works"; do
    echo "$out" | grep -qF "$want" || { echo "FAIL: missing '$want'"; exit 1; }
done
echo "PASS"
