#!/usr/bin/env python3
"""End-to-end test of the aegis_gateway executable."""
import base64
import json
import os
import subprocess
import sys
import tempfile


def request(request_id, path):
    return json.dumps({
        "version": 1, "request_id": request_id, "agent_id": "agent-1",
        "tool": "filesystem.read", "arguments": {"path": path},
        "parent_context": {"type": "task", "id": "task-1"},
        "correlation_id": "corr-1"})


def check(condition, what):
    if not condition:
        sys.exit("FAIL: " + what)


def main():
    gateway = sys.argv[1]
    with tempfile.TemporaryDirectory() as tmp:
        root = os.path.realpath(tmp)
        scope, state = root + "/scope", root + "/state"
        os.mkdir(scope, 0o700)
        os.mkdir(state, 0o700)
        os.chmod(state, 0o700)
        data = bytes(range(256))
        with open(scope + "/a.bin", "wb") as f:
            f.write(data)
        policy = root + "/policy.json"
        with open(policy, "w") as f:
            json.dump({"version": 1, "filesystem": {"read_only": [scope]}}, f)
        os.chmod(policy, 0o600)

        def run(log, lines):
            done = subprocess.run(
                [gateway, "--policy", policy, "--audit-log", log,
                 "--request-state", state],
                input="".join(line + "\n" for line in lines),
                capture_output=True, text=True, timeout=30)
            return done.returncode, [json.loads(x) for x in done.stdout.splitlines()]

        log = root + "/audit.log"
        code, out = run(log, [request("r1", scope + "/a.bin"),
                              request("r2", "/etc/passwd")])
        check(code == 0, "exit status")
        check([r["status"] for r in out] == ["success", "denied"],
              "statuses: %r" % out)
        check(base64.b64decode(out[0]["content_base64"]) == data, "content")

        # A line beyond the protocol limit is a fatal framing error. The gateway
        # exits without draining the rest of the untrusted input stream.
        oversized = subprocess.run(
            [gateway, "--policy", policy, "--audit-log", log,
             "--request-state", state],
            input="x" * (2 * 1024 * 1024 + 1), capture_output=True, text=True, timeout=5)
        check(oversized.returncode == 4, "oversized line must terminate with I/O error")
        check(oversized.stdout == "", "oversized line must not produce a response")

        code, out = run(log, [request("r1", scope + "/a.bin")])
        check(out[0]["status"] == "duplicate_request", "duplicate after restart")

        code, out = run(scope + "/audit.log", [])
        check(code == 2, "log inside scope refused")
        check(not os.path.exists(scope + "/audit.log"), "log not created in scope")


if __name__ == "__main__":
    main()
