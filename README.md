# Aegis sandbox, Milestone 3.2

## Modes
| Protection | Strict | --best-effort |
|---|---|---|
| network namespace, seccomp, rlimits, descriptor cleanup | mandatory | mandatory |
| user namespace | mandatory | mandatory for non-root (networking depends on it) |
| Landlock, mount and PID namespaces | mandatory | optional, reported |

The supervisor and worker are killed when their parent dies (parent-death signal
plus pidfd check), in every mode. If either cannot be set up, nothing runs. A killed
top-level process cannot remove its /tmp/aegis-* directory.

stdin is /dev/null. stdout and stderr must each be a pipe, a pseudo-terminal, a
virtual console or /dev/null. Regular files, all sockets (including Unix sockets),
serial ports and other devices are rejected with exit 3. To log to a file, pipe:
`set -o pipefail; ./sandbox 2>&1 | tee run.log`. Programs that give children
sockets as stdio (Node.js does) need a pipe relay.

Whatever reads a pipe or terminal can still forward the output elsewhere.

## Network isolation
Mandatory in every mode. Nothing runs unless all of these hold:
1. The original network namespace identity can be read.
2. The supervisor creates a new network namespace and confirms its identity changed.
3. The worker confirms it differs from the original and that no interface is up.
4. The worker confirms stdin is /dev/null, stdout and stderr are allowed types, and
   no descriptor above 2 is open.
5. seccomp refuses a direct getppid and socket call.

## Build
    sudo apt install g++ cmake pkg-config python3 libseccomp-dev nlohmann-json3-dev
    cmake -S . -B build && cmake --build build
    ctest --test-dir build --output-on-failure

Run the tests as a normal user. Skipped tests are not passes: read CTest's list.

## Policy file
    mkdir -p ~/aegis-data
    cp config/policy.example.json policy.json   # set read_only to your directory
    chmod 644 policy.json
    ./build/sandbox --config policy.json

    {
      "version": 1,
      "network": "none",
      "filesystem": { "read_only": ["/home/you/aegis-data"] },
      "limits": { "cpu_seconds": 1, "memory_mb": 256, "max_processes": 32,
                  "max_file_size_kb": 1024, "max_open_files": 16 }
    }

| Key | Allowed | Default |
|---|---|---|
| version | 1 (required) | |
| network | "none" only | "none" |
| filesystem.read_only | up to 16 directories | a temporary directory |
| limits.cpu_seconds | 1-60 | 1 |
| limits.memory_mb | 64-2048 (address space) | 256 |
| limits.max_processes | 1-256, not as root | 32 |
| limits.max_file_size_kb | 1-102400 | 1024 |
| limits.max_open_files | 4-256 | 16 |

The ceilings let a policy loosen the defaults, within bounds.

**Rejected (exit 2, before any process or namespace is created):** malformed JSON,
comments, NUL bytes, duplicate or unknown keys, non-integers, out-of-range values and
files over 64 KiB. The file must be a regular file (not a symlink), owned by you or
root, not group- or world-writable, and outside every allowed directory. Files under
/mnt/c in WSL often look world-writable and are rejected.

**Directories** must be absolute, canonical (no `.`, `..`, `//` or trailing slash),
free of symlinks, owned by you, and not hidden. `/`, system paths, `/home`, `/tmp`,
`/mnt`, `/opt` and any directory containing your home directory are refused.

**Nothing requested is dropped.** A `filesystem` key makes Landlock mandatory, even
with --best-effort (exit 3). A listed limit above the inherited hard limit fails
(exit 2) instead of being lowered. Unlisted limits keep the defaults, lowered to the
hard limit if needed.

**Landlock compatibility:** This build requires Landlock ABI 5 or newer (introduced
in mainline Linux 6.10; vendor kernels may backport it). The runtime checks the ABI,
not the kernel version. An older ABI causes rejection (exit 3) in strict mode or
when a filesystem policy is requested, including with --best-effort. Without an
explicit filesystem policy, --best-effort may continue without Landlock filesystem
restrictions.

## Policy limitations
- Directories can only be read. There is no write access.
- The built-in probes cannot use them: seccomp blocks openat. The Landlock rules are
  applied and tested, but no real tool benefits until execve support exists.
- Everything beneath an allowed directory is readable, including hidden files and
  anything mounted there.
- Landlock does not hide names or metadata (stat) outside the allowed directories.
- max_processes is RLIMIT_NPROC: it is not enforced for root (such a run is rejected), and on kernels before
  5.14 it counts all your processes, not only the sandbox's. It is not a cgroup.
- memory_mb limits each process's address space, not total or resident memory.
- cpu_seconds is CPU time per process. There is no wall-clock timeout.
- Syscalls and namespaces are not configurable. Core dumps are always off.
- Parent directories of the policy file and of allowed directories are not checked
  for ownership or write permission.

## Namespace setup
Rejected in every mode (root too): incomplete UID/GID mapping, a new mount
namespace whose mounts cannot be made recursively private, or a user or mount
namespace that unshare() reported as created but cannot be verified. Only a
failed unshare() is tolerated by --best-effort. A worker in a PID
namespace must be PID 1 and differ from the original namespace.

## Layers
- seccomp: default EPERM; allows write (fd 1, 2), getpid, exit_group.
- namespaces: user, mount, PID, network. Needs no root.
- Landlock: read-only access to one temporary directory, or to the policy's directories.
- rlimits: CPU, address space, processes, open files, file size, core.
  CPU defaults to 1 s with soft == hard: SIGKILL (exit 137) with or without a PID namespace.
  This counts CPU time only, so a sleeping or blocked process is not stopped.

## Limitations
- Runs built-in probes only. It cannot exec real tools: execve is not allowed.
- Mount namespace alone hides nothing: no pivot_root, and /proc is not remounted.
- RLIMIT_NPROC is not a reliable per-sandbox cap (see Policy limitations). Use cgroups v2.
- No wall-clock timeout and no cgroups.
- Landlock does not control every operation (e.g. stat, chmod; truncate before ABI 3).
  seccomp blocks those here, so revisit this when widening the allowlist.
- seccomp does not stop kernel bugs. This is a learning sandbox, not an audited one.
- --best-effort runs with optional layers missing and must not be used for untrusted code.

## Test coverage
- strict: all layers active (skipped if one is unavailable).
- seccomp: blocked and allowed syscalls.
- cpu_limit_pidns: SIGKILL, at least 900 ms CPU, PID namespace active (skipped without one).
- cpu_limit_no_pidns: the same with only the PID namespace simulated as unavailable.
- fails_closed: strict mode exits 3 when layers are unavailable.
- degraded: --best-effort continues without Landlock, network isolation still active.
- net_fail_*, net_fake_*: namespace creation fails, or reports success but does nothing.
- userns_fail_best_effort (skipped as root), strict_no_landlock, seccomp_unverified.
- stdio_and_fds: accepted and rejected output types, and sockets above fd 2.
- mount_private_fail_*, idmap_fail_*, pid_fake_*: simulated setup failures.
- userns_fake_*, mntns_fake_*, mntns_fail_*: unverified versus failed creation.
- ns_id_maps, ns_mount_private, ns_pid_identity, ns_read_link, ns_put: the namespace helpers on their own.
- net_check: the worker's network check on its own.
- parent_death: a worker whose parent already died refuses to continue, with and
  without a PID namespace. It tests the helper, not the whole sandbox.
- lifecycle_*: kills the top-level process or supervisor of a running sandbox.
- pidfd_unavailable, pdeathsig_unavailable: setup fails closed.
- net_id_unreadable_*, net_worker_unverified, stdin_unverified_*: a network or stdin
  check cannot be completed (simulated).
- net_access_namespace: TCP and abstract Unix listeners reachable before isolation
  are unreachable after it.
- net_access_seccomp: socket, connection, namespace, io_uring and ptrace syscalls are
  refused; x32 socket does not succeed.
- config_owner_*: foreign-owned policy file; foreign-owned directory (root only).
- config_parse, config_directories, config_landlock: accepted and rejected policies;
  allowed, outside, write, symlink-escape and replaced-directory access under Landlock.
- limit_*: each limit exercised until the kernel refuses.
- config_run_*: whole runs with a policy, including rejection and isolation failures.

Probed: getppid, openat, socket, dup, write to fd 3, clone.
Not tested: external network traffic, partial namespace failure, other architectures.
