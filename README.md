# Aegis sandbox, Milestone 2

## Layers
- seccomp: default EPERM; allows write (fd 1, 2), getpid, exit_group.
- namespaces: user, mount, PID, network. Needs no root.
- Landlock: read-only access to one temporary directory.
- rlimits: CPU, address space, processes, open files, file size, core.
  CPU is 1 s with soft == hard: SIGKILL (exit 137) with or without a PID namespace.
  This counts CPU time only, so a sleeping or blocked process is not stopped.

## Limitations
- Runs built-in probes only. It cannot exec real tools: execve is not allowed.
- Mount namespace alone hides nothing: no pivot_root, and /proc is not remounted.
- RLIMIT_NPROC counts per user and is not a reliable per-sandbox cap. Use cgroups v2 for that.
- No wall-clock timeout and no cgroups.
- Landlock does not control every operation (e.g. stat, chmod; truncate before ABI 3).
  seccomp blocks those here, so revisit this when widening the allowlist.
- seccomp does not stop kernel bugs. This is a learning sandbox, not an audited one.
- --best-effort runs with layers missing and must not be used for untrusted code.

## Test coverage
- strict: all layers active (skipped if one is unavailable).
- seccomp: blocked and allowed syscalls.
- cpu_limit_pidns: SIGKILL, at least 900 ms CPU, PID namespace active (skipped without one).
- cpu_limit_no_pidns: the same with namespaces and Landlock simulated as unavailable.
- fails_closed: strict mode exits 3 when layers are unavailable.
- degraded: --best-effort reports the missing layers and continues.
Probed: getppid, openat, socket, dup, write to fd 3, clone.
Not tested: network traffic, NPROC, NOFILE, FSIZE, partial namespace failure, other architectures.
