"""Kill one level of a running sandbox and require everything below it to exit.

usage: lifecycle.py top|supervisor <command...>   (exit 3 = no PID namespace)
"""
import os, select, signal, subprocess, sys

target, command = sys.argv[1], sys.argv[2:]
want_pidns = "deny_features" not in command[0]

def child_of(parent):
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                with open(f"/proc/{name}/stat") as f:
                    if int(f.read().rsplit(")", 1)[1].split()[1]) == parent:
                        return int(name)
            except OSError:
                pass
    raise AssertionError(f"no child of {parent}")

def exited(pidfd):
    # Well under the 1 s CPU limit, so that limit cannot be what killed it.
    return bool(select.select([pidfd], [], [], 0.4)[0])

top = subprocess.Popen(command, stdout=subprocess.PIPE, bufsize=0)
seen = b""
while b"ALLOWED getpid and write" not in seen:
    line = top.stdout.readline()
    assert line, seen.decode()
    seen += line
if want_pidns and b"pid ACTIVE" not in seen:
    top.kill()
    sys.exit(3)
assert want_pidns or b"pid UNAVAILABLE" in seen, seen.decode()

supervisor = child_of(top.pid)
worker = child_of(supervisor)
fds = {"supervisor": os.pidfd_open(supervisor), "worker": os.pidfd_open(worker)}
try:
    if target == "top":
        top.kill()
        for name, fd in fds.items():
            assert exited(fd), f"{name} survived the top-level process"
    else:
        signal.pidfd_send_signal(fds["supervisor"], signal.SIGKILL)
        assert exited(fds["worker"]), "worker survived the supervisor"
        assert top.wait(timeout=5) == 137, top.returncode
finally:
    for fd in fds.values():
        try:
            signal.pidfd_send_signal(fd, signal.SIGKILL)
        except ProcessLookupError:
            pass
    top.kill()
    top.wait()
print("PASS")
