"""Whole sandbox runs with a policy file. Exit 3 = a required layer is missing (skip).

usage: config_run.py limits|filesystem|rejected|isolation <sandbox> <deny_features> <example>
"""
import ctypes, json, os, re, resource, shutil, subprocess, sys, tempfile

which, app, deny, example = sys.argv[1:]
root = os.getuid() == 0
MODES = ([], ["--best-effort"])
base = tempfile.mkdtemp(prefix="aegis-run-")
data = os.path.join(base, "data")
os.mkdir(data)

def landlock_missing():
    # Ask the kernel itself (create_ruleset, version query). Trusting the sandbox's
    # own message would turn broken enforcement into a skipped test.
    libc = ctypes.CDLL(None, use_errno=True)
    return libc.syscall(444, None, ctypes.c_size_t(0), 1) < 0

def config(policy):
    path = os.path.join(base, "policy.json")
    with open(path, "w") as f:
        f.write(policy if isinstance(policy, str) else json.dumps(policy))
    os.chmod(path, 0o600)
    return path

def run(*args, deny_mode=None, **kw):
    command = [deny, deny_mode, app, *args] if deny_mode else [app, *args]
    done = subprocess.run(command, capture_output=True, timeout=30, **kw)
    out = done.stdout.decode()
    print(f"$ {' '.join(command)}\n{out}-> {done.returncode}")
    return done.returncode, out

def refused(code, text, *args, **kw):
    status, out = run(*args, **kw)
    assert status == code and text in out, (status, code, text)
    assert "ALLOWED getpid" not in out and "[seccomp] BLOCKED" not in out, "workload ran"

def limits_policy(**values):
    return {"version": 1, "limits": values}

def limits():
    values = dict(cpu_seconds=2, memory_mb=128, max_file_size_kb=64, max_open_files=8)
    if not root:
        values["max_processes"] = 4
    path = config(limits_policy(**values))
    status, out = run("--best-effort", "--config", path)
    assert status == 0 and "[net] ACTIVE" in out and "[seccomp] ACTIVE" in out
    line = re.search(r"\[limits\] ACTIVE \(verified\): (.*)", out).group(1)
    effective = dict(item.split("=") for item in line.split())
    for key, value in values.items():
        assert effective[key] == str(value), (key, effective)
    # Above the old fixed 512 MiB memory probe, and the maximum.
    status, out = run("--best-effort", "--config", config(limits_policy(memory_mb=2048)))
    assert status == 0 and "memory_mb=2048" in out
    # The configured CPU time is really what stops the workload.
    status, out = run("--best-effort", "--cpu-burn", "--config", config(limits_policy(cpu_seconds=2)))
    assert status == 137, status
    assert int(re.search(r"cpu_ms=(\d+)", out).group(1)) >= 1900, out
    # Strict mode applies the same policy (3 if this host lacks a layer).
    status, out = run("--config", config(limits_policy(**values)))
    assert status in (0, 3), status
    assert status == 3 or "max_open_files=8" in out

def filesystem():
    policy = {"version": 1, "filesystem": {"read_only": [data]}}
    if landlock_missing():
        refused(3, "[fs] REJECTED", "--best-effort", "--config", config(policy))
        sys.exit(3)
    status, out = run("--best-effort", "--config", config(policy))
    assert status == 0 and f"[fs] allowed read-only: {data}\n" in out
    assert "[fs] landlock ACTIVE (verified)" in out
    status, out = run("--best-effort", "--config",
                      config({"version": 1, "filesystem": {"read_only": []}}))
    assert status == 0 and "[fs] landlock ACTIVE (verified)" in out and "allowed read-only" not in out
    # The shipped example works once its placeholder directory is replaced.
    with open(example) as f:
        sample = json.load(f)
    sample["filesystem"]["read_only"] = [data]
    if root:
        del sample["limits"]["max_processes"]
    status, out = run("--best-effort", "--config", config(sample))
    assert status == 0, status
    # No Landlock: a directory policy is never dropped, in either mode.
    for mode in MODES:
        status, out = run(*mode, "--config", config(policy), deny_mode="landlock")
        assert status == 3 and "ALLOWED getpid" not in out, (mode, status)
    refused(3, "[fs] REJECTED: required Landlock enforcement unavailable", "--best-effort", "--config",
            config(policy), deny_mode="landlock")
    # A policy without directories leaves best-effort behaviour as it was.
    status, out = run("--best-effort", "--config", config(limits_policy(cpu_seconds=1)),
                      deny_mode="landlock")
    assert status == 0 and "[fs] landlock UNAVAILABLE" in out
    # EPERM is an enforcement failure, even in best-effort mode.
    refused(3, "[fs] REJECTED: filesystem enforcement failed",
            "--best-effort", deny_mode="landlock-eperm")

def rejected():
    for mode in MODES:
        for bad in ("{", '{"version":1,"version":1}', '{"version":1,"extra":1}',
                    '{"version":1,"network":"host"}', '{"version":1,"limits":{"cpu_seconds":0}}',
                    '{"version":1,"filesystem":{"read_only":["/etc"]}}'):
            refused(2, "[config] REJECTED", *mode, "--config", config(bad))
        refused(2, "[config] REJECTED", *mode, "--config", os.path.join(base, "missing"))
        refused(2, "[config] REJECTED", *mode, "--config", "/dev/stdin", input=b'{"version":1}')
        good = config(limits_policy(cpu_seconds=1))
        for args in (["--config"], ["--config", good, "--config", good], [f"--config={good}"]):
            refused(2, "usage:", *mode, *args)
        # A directory cannot be checked for symlinks, so it is not trusted.
        refused(2, "[config] REJECTED", *mode, "--config",
                config({"version": 1, "filesystem": {"read_only": [data]}}), deny_mode="openat2")

        # A value the system cannot apply stops the run instead of being lowered.
        def low():
            resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
        path = config(limits_policy(max_open_files=64))
        status, out = run(*mode, "--config", path, preexec_fn=low)
        assert status in (2, 3) and "ALLOWED getpid" not in out, status
        if mode or "[limits]" in out:
            assert status == 2 and "max_open_files=64 exceeds the inherited hard limit" in out
        if root:
            refused(2, "cannot be enforced for root", *mode, "--config",
                    config(limits_policy(max_processes=4)))

def isolation():
    path = config({"version": 1, "network": "none", "filesystem": {"read_only": [data]},
                   "limits": {"cpu_seconds": 5}})
    for mode in MODES:
        args = [*mode, "--config", path]
        refused(3, "[net] REJECTED", *args, deny_mode="netns")
        refused(3, "[net] REJECTED", *args, deny_mode="netns-fake")
        status, out = run(*args, deny_mode="seccomp-fake")
        assert status in (2, 3) and "ALLOWED getpid" not in out, status
        if mode and "landlock ACTIVE" in out:
            assert status == 2 and "[seccomp] REJECTED" in out
    if landlock_missing():
        sys.exit(3)
    status, out = run("--best-effort", "--config", path)
    for line in ("[net] ACTIVE (verified in worker)", "[seccomp] ACTIVE (verified)",
                 "[seccomp] BLOCKED socket", "[seccomp] BLOCKED openat"):
        assert status == 0 and line in out, (status, line)

try:
    {"limits": limits, "filesystem": filesystem, "rejected": rejected, "isolation": isolation}[which]()
finally:
    shutil.rmtree(base)
print("PASS")
