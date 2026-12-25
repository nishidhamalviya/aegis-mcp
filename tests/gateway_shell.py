#!/usr/bin/env python3
"""End-to-end CLI tests for shell.run through aegis_gateway."""
import base64
import json
import os
import resource
import shutil
import subprocess
import sys
import tempfile


def check(cond, msg):
    if not cond:
        sys.exit("FAIL: " + msg)


def sh_req(req_id, arguments, corr="corr-sh"):
    return json.dumps({
        "version": 1,
        "request_id": req_id,
        "agent_id": "agent-1",
        "tool": "shell.run",
        "arguments": arguments,
        "parent_context": {"type": "task", "id": "task-1"},
        "correlation_id": corr,
    })


def main():
    gateway = sys.argv[1]
    check(os.path.exists("/usr/bin/echo") and not os.path.islink("/usr/bin/echo"),
          "/usr/bin/echo must exist as a regular executable")

    with tempfile.TemporaryDirectory() as tmp:
        root = os.path.realpath(tmp)
        echo_path = root + "/echo"
        shutil.copy2("/usr/bin/echo", echo_path)
        os.chmod(echo_path, 0o700)

        policy_no_shell = root + "/policy_no_shell.json"
        with open(policy_no_shell, "w") as f:
            json.dump({"version": 1}, f)
        os.chmod(policy_no_shell, 0o600)

        policy_shell = root + "/policy_shell.json"
        with open(policy_shell, "w") as f:
            json.dump({
                "version": 1,
                "shell": {
                    "commands": [
                        {
                            "executable": echo_path,
                            "max_args": 2,
                            "allowed_args": ["hello", "world"],
                            "allow_stdin": False,
                        }
                    ]
                },
            }, f)
        os.chmod(policy_shell, 0o600)

        runs = [0]

        def run(policy, lines, preexec_fn=None):
            runs[0] += 1
            state = root + "/state%d" % runs[0]
            os.mkdir(state, 0o700)
            log = root + "/audit%d.log" % runs[0]
            done = subprocess.run(
                [gateway, "--policy", policy, "--audit-log", log,
                 "--request-state", state],
                input="".join(line + "\n" for line in lines),
                capture_output=True, text=True, timeout=30,
                preexec_fn=preexec_fn)
            events = []
            if os.path.exists(log):
                with open(log) as f:
                    events = [json.loads(x) for x in f if x.strip()]
            out = [json.loads(x) for x in done.stdout.splitlines() if x.strip()]
            return done.returncode, out, events, done.stderr

        # 1. Policy rejecting wildcard args and blocked interpreter basename at startup.
        wildcard_policy = root + "/policy_wildcard.json"
        with open(wildcard_policy, "w") as f:
            json.dump({"version": 1, "shell": {"commands": [
                {"executable": echo_path, "max_args": 2, "allowed_args": []}
            ]}}, f)
        os.chmod(wildcard_policy, 0o600)
        code, out, _, stderr = run(wildcard_policy, [])
        check(code == 2 and out == [], "wildcard policy must fail startup: %r %s" % (out, stderr))

        bash_copy = root + "/bash"
        shutil.copy2("/usr/bin/echo", bash_copy)
        os.chmod(bash_copy, 0o700)
        interp_policy = root + "/policy_interp.json"
        with open(interp_policy, "w") as f:
            json.dump({"version": 1, "shell": {"commands": [
                {"executable": bash_copy, "max_args": 0}
            ]}}, f)
        os.chmod(interp_policy, 0o600)
        code, out, _, stderr = run(interp_policy, [])
        check(code == 2 and out == [], "interpreter policy must fail startup: %r %s" % (out, stderr))

        # 2. Unconfigured shell policy denies cleanly (default-deny).
        code, out, _, _ = run(policy_no_shell, [sh_req("no-p", {"command": echo_path})])
        check(code == 0 and out[0]["status"] == "denied" and not out[0]["executed"],
              "missing shell policy: %r" % out)

        # 2. Malformed requests (env, cwd, control chars, unknown keys) rejected pre-policy.
        secret_stdin = "TOP-SECRET-SHELL-STDIN-999"
        malformed = [
            sh_req("m1", {"command": echo_path, "env": {"FOO": "bar"}}),
            sh_req("m2", {"command": echo_path, "cwd": "/tmp"}),
            sh_req("m3", {"command": echo_path, "stdin": secret_stdin, "extra": 1}),
            sh_req("m4", {"command": echo_path + "\n"}),
            sh_req("m5", {"command": "echo"}),
        ]
        code, out, events, stderr = run(policy_shell, malformed)
        check(code == 0 and [r["status"] for r in out] == ["invalid_request"] * len(malformed),
              "malformed: %r" % out)
        check(not any(r["executed"] for r in out), "malformed must not execute")
        check(secret_stdin not in json.dumps(events) + stderr, "malformed stdin leaked")

        # 3. Policy denials (unlisted executable, disallowed arg, disallowed stdin).
        denied = [
            sh_req("d1", {"command": "/usr/bin/id"}),
            sh_req("d2", {"command": echo_path, "args": ["--forbidden"]}),
            sh_req("d3", {"command": echo_path, "args": ["hello", "world", "hello"]}),
            sh_req("d4", {"command": echo_path, "stdin": secret_stdin}),
            sh_req("d5", {"command": echo_path, "args": ["hello; id"]}),
            sh_req("d6", {"command": echo_path, "args": ["/tmp/evil.sh"]}),
        ]
        code, out, events, stderr = run(policy_shell, denied)
        check(code == 0 and [r["status"] for r in out] == ["denied"] * len(denied),
              "policy denials: %r" % out)
        check(not any(r["executed"] for r in out), "denied must not execute")
        audit_text = json.dumps(events) + stderr
        check(secret_stdin not in audit_text and "--forbidden" not in audit_text,
              "denied args/stdin leaked")

        # 4. Execution attempt through production gateway (requires user namespaces).
        calls = [
            sh_req("s1", {"command": echo_path, "args": ["hello", "world"]}),
            sh_req("s1", {"command": echo_path, "args": ["hello"]}),
        ]
        code, out, events, stderr = run(policy_shell, calls)
        check(code == 0, "shell run exit %d %s" % (code, stderr))
        audit_text = json.dumps(events) + stderr
        check("world" not in audit_text and "hmac-sha256:" in audit_text,
              "audit leakage or missing digest: %s" % audit_text)
        if out[0]["status"] == "success":
            stdout_bytes = base64.b64decode(out[0]["shell"]["stdout_base64"])
            check(out[0]["shell"]["exit_code"] == 0 and stdout_bytes == b"hello world\n",
                  "s1 output: %r" % out[0])
            check(out[1]["status"] == "duplicate_request", "replay: %r" % out[1])
        else:
            # Restricted sandbox without unprivileged user namespaces must fail closed.
            check(out[0]["status"] == "execution_failed" and "shell" not in out[0],
                  "expected fail-closed execution_failed: %r" % out[0])
            check(out[1]["status"] == "duplicate_request", "replay: %r" % out[1])
            print("INFO: namespace-isolated shell E2E skipped/failed-closed on this host")

        # 5. policy.limits enforcement through gateway -> shell worker:
        #    required max_open_files exceeding inherited hard limit must fail closed
        #    with execution_failed and pending->failure audit events.
        policy_shell_lim = root + "/policy_shell_lim.json"
        lim_cfg = {
            "cpu_seconds": 2,
            "memory_mb": 128,
            "max_file_size_kb": 64,
            "max_open_files": 32,
        }
        if os.getuid() != 0:
            lim_cfg["max_processes"] = 4
        with open(policy_shell_lim, "w") as f:
            json.dump({
                "version": 1,
                "shell": {
                    "commands": [{
                        "executable": echo_path,
                        "max_args": 2,
                        "allowed_args": ["hello", "world"],
                        "allow_stdin": False,
                    }]
                },
                "limits": lim_cfg,
            }, f)
        os.chmod(policy_shell_lim, 0o600)

        def lower_nofile():
            resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))

        l_code, l_out, l_events, l_err = run(
            policy_shell_lim,
            [sh_req("lim-fail", {"command": echo_path, "args": ["hello"]})],
            preexec_fn=lower_nofile)
        check(l_code == 0 and l_out[0]["status"] == "execution_failed"
              and "shell" not in l_out[0],
              "exceeded hard limit must fail closed: %r %s" % (l_out, l_err))
        check([e["outcome"] for e in l_events] == ["pending", "failure"],
              "exceeded hard limit audit: %r" % l_events)

        l_code, l_out, _, l_err = run(
            policy_shell_lim,
            [sh_req("lim-ok", {"command": echo_path, "args": ["hello"]})])
        check(l_code == 0, "valid limits shell run exit %d %s" % (l_code, l_err))
        if out[0]["status"] == "success":
            check(l_out[0]["status"] == "success"
                  and base64.b64decode(l_out[0]["shell"]["stdout_base64"]) == b"hello\n",
                  "valid limits shell failed: %r" % l_out)


if __name__ == "__main__":
    main()
