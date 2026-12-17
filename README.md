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

## Milestone 4 components and Gateway
The tool request parser, authorizer, security event recorder and Tool Gateway are
built and tested by CTest. The separate `aegis_gateway` executable provides the
production request-dispatch path; these components are **not linked into `sandbox`**.
The Gateway currently supports `filesystem.read`; `shell.run` and `database.query`
remain denied. The sandbox layers above (seccomp, Landlock, namespaces, rlimits)
are unchanged and remain independently effective.

**The Gateway owns the audit-before-execution invariant.** Its request flow claims
the request ID, validates and authorizes the request, durably records a Pending
event, and only then invokes the executor. If the Pending event cannot be recorded,
the executor is not called. If recording the outcome fails, the result is withheld.
Callers requiring this guarantee must submit requests through `Gateway::handle()`
or the `aegis_gateway` executable; they must not bypass the Gateway and invoke the
authorization or read functions directly.

**Authorization and execution are separate.** `authorize_tool()` never reads file
contents. An Allow means "this was a regular file reachable from a verified policy
directory without symlinks, `..` or mount crossings, at this moment", and it carries a
`ReadGrant`: a close-on-exec, read-only descriptor for the exact regular file
that was opened and verified during authorization. It also retains directory and
relative-path strings for audit labels only; those strings are not permissions.
The production executor forks an isolation supervisor, which launches a worker.
The worker uses the already-opened descriptor retained by the grant; it does not
reopen the pathname. Before reading, the worker verifies PID and network isolation,
closes unneeded file descriptors, applies resource limits, restricts filesystem
access, and installs a default-deny seccomp filter. That filter permits `pread64()`
only on the authorized file descriptor and `write()` only on the response pipe.
The worker reads through `read_bounded()` and returns a bounded binary response.
Renaming, unlinking or replacing the pathname therefore does not redirect an
existing grant to a different file. Denials share one reason, so they do not reveal
whether a name exists.

**Event recorder guarantees.** One JSON object per line. The log must be a regular
file owned by the current user, mode 0600, one hard link, in a directory owned by the
current user and not group/world-writable, reached without symlinks; opening never
blocks on FIFOs or devices. At startup, the recorder synchronizes the log file
and its parent directory. Each `record()` returns only after the whole line is
written and `fdatasync` succeeds. After a partial write, the recorder truncates
the partial record and synchronizes that rollback before remaining usable. If truncation
or rollback synchronization fails, it disables itself. If synchronization of a
complete record fails, that record's persistence is indeterminate and the recorder
also disables itself. Exactly one cooperating recorder may own a log at a time: a non-blocking exclusive `flock` is held for the descriptor's lifetime, while a mutex serializes threads sharing that recorder. A log whose last record is incomplete is refused at open. **This is not
tamper-proofing:** the same user or root can edit, truncate or replace the file.
Detecting that needs a hash chain anchored outside the file, or an append-only
attribute set by root; neither exists yet. A log directly under `/tmp` is refused.

**Known limitations.**
- The audit-before-execution guarantee belongs to the Gateway, not to the standalone
  authorization or read APIs. Direct calls to `authorize_tool()`, `read_bounded()`
  or `isolated_read_bounded()` do not create or verify a durable Pending audit event.
  Applications requiring audited execution must route requests through
  `Gateway::handle()` and must not expose a bypass around that dispatch path.
- A grant retains the already-opened authorized file descriptor. Renaming or replacing
  its pathname does not redirect the existing grant; new requests against a replaced
  policy directory are denied.
- Ancestors of the log directory and of policy directories are checked for symlinks
  but not for ownership.
- `RESOLVE_NO_XDEV` means a policy directory containing another mount (bind mount,
  separate subvolume) denies files on that mount.
- Request identifiers must start with a letter or digit; a UTF-8 BOM is rejected.
- `SecurityEvent` takes its timestamp when constructed, with one-second resolution.
- The `aegis_gateway` control process is not itself sandboxed. Only the
  filesystem-read worker receives the isolation controls described above.
  Deployment must run the Gateway under a dedicated unprivileged service
  identity with minimal filesystem access and no unrelated secrets, and expose
  it to agents only through a controlled stdin/stdout or IPC boundary. This
  repository does not currently enforce that deployment isolation.

**Running the Milestone 4 tests.** Run as a normal user.

    cmake -S . -B build && cmake --build build && ctest --test-dir build --output-on-failure
    cmake -S . -B build-rel -DCMAKE_BUILD_TYPE=Release && cmake --build build-rel
    ctest --test-dir build-rel --output-on-failure           # checks stay active: no assert()
    cmake -S . -B build-asan -DAEGIS_SANITIZE=address        # ASan + UBSan, M4 tests only
    cmake -S . -B build-tsan -DAEGIS_SANITIZE=thread         # ThreadSanitizer, M4 tests only

The tests use `CHECK()` from `tests/test_check.hpp` instead of `assert()`, so they keep
checking under `-DNDEBUG`. `check_macro` proves it by running with `NDEBUG` defined.
