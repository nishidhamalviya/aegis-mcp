#!/usr/bin/env python3
"""filesystem.stat and filesystem.list through the real executable and sandbox."""
import base64
import json
import os
import subprocess
import sys
import tempfile


def check(condition, what):
    if not condition:
        sys.exit("FAIL: " + what)


def request(number, tool, arguments):
    return json.dumps({
        "version": 1, "request_id": "r%d" % number, "agent_id": "agent-1",
        "tool": tool, "arguments": arguments,
        "parent_context": {"type": "task", "id": "task-1"}, "correlation_id": "c-1"})


def main():
    gateway, deny = sys.argv[1], sys.argv[2]
    with tempfile.TemporaryDirectory() as tmp:
        root = os.path.realpath(tmp)
        scope = root + "/scope"
        for path in (scope, scope + "/sub", scope + "/many", scope + "/empty", root + "/outside"):
            os.mkdir(path, 0o700)
        with open(scope + "/a.txt", "w") as f:
            f.write("hello")
        os.symlink(root + "/outside", scope + "/link")
        os.mkfifo(scope + "/pipe")
        open(os.fsencode(scope) + b"/bad\xff", "w").close()
        for i in range(1100):
            open(scope + "/many/f%04d" % i, "w").close()
        os.chmod(scope + "/sub", 0o1700)
        policy = root + "/policy.json"
        with open(policy, "w") as f:
            json.dump({"version": 1, "filesystem": {"read_only": [scope]}}, f)
        os.chmod(policy, 0o600)
        runs = [0]

        def run(calls, wrapper=()):
            runs[0] += 1
            state = root + "/state%d" % runs[0]
            os.mkdir(state, 0o700)
            log = root + "/audit%d.log" % runs[0]
            done = subprocess.run(
                [*wrapper, gateway, "--policy", policy, "--audit-log", log,
                 "--request-state", state],
                input="".join(request(i, t, a) + "\n" for i, (t, a) in enumerate(calls)),
                capture_output=True, text=True, timeout=30)
            check(done.returncode == 0, "exit %d %s" % (done.returncode, done.stderr))
            with open(log) as f:
                events = [json.loads(x) for x in f]
            return [json.loads(x) for x in done.stdout.splitlines()], events

        def both(path):
            return [("filesystem.stat", {"path": path}), ("filesystem.list", {"path": path})]

        out, events = run(both(scope) + [("filesystem.stat", {"path": scope + "/a.txt"}),
                                         ("filesystem.list", {"path": scope + "/many"})])
        check([r["status"] for r in out] == ["success"] * 4, "success: %r" % out[:3])
        check(out[0]["metadata"]["type"] == "directory", "scope type")
        entries = {base64.b64decode(e["name_base64"]): e["type"] for e in out[1]["entries"]}
        check(entries == {b"a.txt": "file", b"sub": "directory", b"many": "directory",
                          b"empty": "directory", b"link": "symlink", b"pipe": "other",
                          b"bad\xff": "file"},
              "entries: %r" % entries)
        check(out[2]["metadata"]["size"] == 5 and out[2]["metadata"]["type"] == "file", "stat")
        check(len(out[3]["entries"]) == 1000 and out[3]["truncated"] is True, "entry cap")
        check([e["outcome"] for e in events] == ["pending", "success"] * 4, "audit order")
        check(events[0]["resource_labels"] == ["filesystem.stat:" + scope], "label")

        out, _ = run([("filesystem.stat", {"path": scope + "/sub"}),
                      ("filesystem.list", {"path": scope + "/empty"})])
        check(out[0]["metadata"]["mode"] == 0o700, "mode is rwx bits only")
        check(out[1]["status"] == "success" and out[1]["entries"] == []
              and out[1]["truncated"] is False, "empty dir listing")

        # Replay protection for stat and list within one run (reused request_id).
        replay_state = root + "/state-replay"
        os.mkdir(replay_state, 0o700)
        replay_log = root + "/audit-replay.log"
        dup_input = "".join([
            request(10, "filesystem.stat", {"path": scope + "/a.txt"}) + "\n",
            request(10, "filesystem.stat", {"path": scope + "/a.txt"}) + "\n",
            request(11, "filesystem.list", {"path": scope + "/empty"}) + "\n",
            request(11, "filesystem.list", {"path": scope + "/empty"}) + "\n",
        ])
        replay_done = subprocess.run(
            [gateway, "--policy", policy, "--audit-log", replay_log,
             "--request-state", replay_state],
            input=dup_input, capture_output=True, text=True, timeout=30)
        check(replay_done.returncode == 0, "replay exit %d" % replay_done.returncode)
        out = [json.loads(x) for x in replay_done.stdout.splitlines()]
        check([r["status"] for r in out] == ["success", "duplicate_request",
                                             "success", "duplicate_request"],
              "replay protection: %r" % out)

        denied = (both(root + "/outside") + both("/etc") + both(scope + "/link")
                  + both(scope + "/sub/../..") + both(scope + "/missing")
                  + [("filesystem.stat", {"path": scope + "/pipe"}),
                     ("filesystem.list", {"path": scope + "/a.txt"}),
                     ("filesystem.stat", {"path": scope + "/link/x"})])
        out, events = run(denied)
        check([r["status"] for r in out] == ["denied"] * len(denied), "denied: %r" % out)
        check(not any(r["executed"] for r in out), "nothing executed")

        bad = []
        for tool in ("filesystem.stat", "filesystem.list"):
            bad += [(tool, {}), (tool, {"path": 1}), (tool, {"path": "relative"}),
                    (tool, {"path": scope, "recursive": True}), (tool, {"path": scope + "\n"})]
        out, _ = run(bad)
        check([r["status"] for r in out] == ["invalid_request"] * len(bad), "schema: %r" % out)

        # Sandbox setup or verification failures: no data, audited as failure.
        for mode in ("netns", "pidns", "landlock", "seccomp-fake", "pidfd"):
            calls = both(scope) + [("filesystem.read", {"path": scope + "/a.txt"})]
            out, events = run(calls, (deny, mode))
            check([r["status"] for r in out] == ["execution_failed"] * 3,
                  "%s: %r" % (mode, out))
            check(not any(k in r for r in out
                          for k in ("metadata", "entries", "content_base64")), mode + " data")
            check([e["outcome"] for e in events] == ["pending", "failure"] * 3, mode + " audit")


if __name__ == "__main__":
    main()
