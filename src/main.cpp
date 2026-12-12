#include "config.hpp"
#include "filesystem.hpp"
#include "limits.hpp"
#include "namespaces.hpp"
#include "parent_death.hpp"
#include "policy.hpp"
#include "report.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

// Exit codes: 0 ok, 1 check failed, 2 setup error, 3 isolation unavailable, 128+N signal.
namespace {
using aegis::say;

bool blocked(const char* name, long result) {
    const bool ok = result == -1 && errno == EPERM;
    char line[80];
    const int n = std::snprintf(line, sizeof line, "[seccomp] %s %s\n", ok ? "BLOCKED" : "FAIL: allowed", name);
    say({line, static_cast<size_t>(n)});
    return ok;
}

// A descriptor for the calling process, for its child to watch. -1 on failure.
int pidfd_self() { return static_cast<int>(syscall(__NR_pidfd_open, getpid(), 0)); }

// Mandatory in every mode: the caller must die when its parent does.
bool bound_to_parent(int parent_pidfd, const char* who) {
    if (aegis::die_with_parent(parent_pidfd)) return true;
    say(std::string("[lifecycle] REJECTED: cannot bind ") + who + " to its parent\n");
    return false;
}

// Landlock does not apply to descriptors opened before it, and sockets keep their
// original network namespace. So stdout/stderr are limited to an allowlist:
// pipes, pseudo-terminals, virtual consoles and /dev/null. Any error rejects.
bool safe_stream(int fd) {
    struct stat st{};
    if (fstat(fd, &st)) return false;
    if (S_ISFIFO(st.st_mode)) return true;
    if (!S_ISCHR(st.st_mode)) return false;  // files, sockets, block devices, ...
    const unsigned ma = major(st.st_rdev), mi = minor(st.st_rdev);
    if (ma == 1 && mi == 3) return true;  // /dev/null
    const bool pts = ma >= 136 && ma <= 143;
    const bool console = ma == 4 && mi >= 1 && mi <= 63;  // 64 and up are serial ports
    return (pts || console) && isatty(fd) == 1;
}

bool null_stdin() {
    const int fd = open("/dev/null", O_RDONLY);
    if (fd < 0) return false;
    if (fd == STDIN_FILENO) return true;
    const bool ok = dup2(fd, STDIN_FILENO) == STDIN_FILENO;
    close(fd);
    return ok;
}

// null_stdin() only redirects; this confirms what descriptor 0 actually is.
bool stdin_is_null() {
    struct stat st{};
    return !fstat(STDIN_FILENO, &st) && S_ISCHR(st.st_mode) &&
           major(st.st_rdev) == 1 && minor(st.st_rdev) == 3;
}

// Confirms that nothing above stderr is open.
bool only_std_fds() {
    DIR* d = opendir("/proc/self/fd");
    if (!d) return false;
    bool ok = true;
    errno = 0;
    while (const dirent* e = readdir(d)) {
        const int fd = e->d_name[0] == '.' ? 0 : std::atoi(e->d_name);
        if (fd > STDERR_FILENO && fd != dirfd(d)) ok = false;
    }
    if (errno) ok = false;
    closedir(d);
    return ok;
}

int worker(const char* dir, const aegis::Policy& policy, const std::string& host_net,
           const std::string& host_pid, int parent_pidfd, bool pid_ns, bool best_effort, bool burn) {
    if (!bound_to_parent(parent_pidfd, "worker")) return 2;
    say("[lifecycle] ACTIVE: worker dies with supervisor\n");
    if (pid_ns) {
        if (!aegis::pid_isolated(host_pid)) {
            say("[ns] REJECTED: pid namespace UNVERIFIED in worker\n");
            return 2;
        }
        say("[ns] pid ACTIVE (verified)\n");
    }
    // Drop every inherited descriptor and confirm it.
    if (syscall(__NR_close_range, 3U, ~0U, 0)) return 2;  // all of them, even above 1023
    if (!only_std_fds()) { say("[fd] REJECTED: descriptors above 2 still open\n"); return 2; }
    // Checked again here, at the boundary that matters.
    if (!stdin_is_null() || !safe_stream(STDOUT_FILENO) || !safe_stream(STDERR_FILENO)) {
        say("[io] REJECTED: unsafe standard stream in worker\n");
        return 3;
    }
    say("[fd] ACTIVE (verified): inherited descriptors closed, stdin is /dev/null\n");
    // Compared with the identity captured before any isolation.
    if (!aegis::network_isolated(host_net)) {
        say("[net] REJECTED: worker is not network-isolated\n");
        return 3;
    }
    say("[net] ACTIVE (verified in worker)\n");

    // A policy's directories replace the temporary directory, so dir/ok
    // must then be denied. Retain its descriptor to test seccomp independently.
    int metadata_fd = open((std::string(dir) + "/ok").c_str(),
                           O_RDONLY | O_CLOEXEC);
    if (metadata_fd < 0) return 2;
    const int retained_metadata_fd =
        fcntl(metadata_fd, F_DUPFD_CLOEXEC, 4);
    close(metadata_fd);
    if (retained_metadata_fd < 0) return 2;
    metadata_fd = retained_metadata_fd;

    const aegis::FsResult fs = policy.read_only
        ? aegis::restrict_filesystem(*policy.read_only,
                                     (std::string(dir) + "/ok").c_str())
        : aegis::restrict_filesystem(dir);

    if (fs.status == aegis::FsStatus::Applied) {
        say("[fs] landlock ACTIVE (verified)\n");
        for (const std::string& path : fs.applied)
            say("[fs] allowed read-only: " + aegis::printable(path) + "\n");
    } else if (fs.status == aegis::FsStatus::Unavailable) {
        say("[fs] landlock UNAVAILABLE: " +
            std::string(std::strerror(fs.error)) + "\n");

        if (policy.read_only || !best_effort) {
            say("[fs] REJECTED: required Landlock enforcement unavailable\n");
            return 3;
        }
    } else {
        say("[fs] landlock FAILED: " +
            std::string(std::strerror(fs.error)) + "\n");
        say("[fs] REJECTED: filesystem enforcement failed\n");
        return 3;
    }
    // A valid fd 3 (a copy of stdout) so the blocked-write probe is meaningful.
    if (dup2(STDOUT_FILENO, 3) != 3) return 2;
    std::string limits;
    if (!aegis::apply_limits(policy.limits, limits)) {
        say("[limits] FAILED: " + limits + "\n");
        return 2;
    }
    say("[limits] ACTIVE (verified): " + limits + "\n");
    if (const int rc = aegis::apply_policy(); rc < 0) {
        say("[seccomp] FAILED to load\n");
        return 2;
    }

    // Mandatory self-check before any workload: direct syscalls must be refused.
    errno = 0;
    if (syscall(SYS_getppid) != -1 || errno != EPERM) {
        say("[seccomp] REJECTED: UNVERIFIED, getppid was not refused\n");
        return 2;
    }
    errno = 0;
    if (syscall(SYS_socket, AF_INET, SOCK_STREAM, 0) != -1 || errno != EPERM) {
        say("[seccomp] REJECTED: UNVERIFIED, socket was not refused\n");
        return 2;
    }
    say("[seccomp] ACTIVE (verified)\n");

    // Workload.
    bool ok = true;
    ok &= blocked("getppid", syscall(SYS_getppid));
    ok &= blocked("fchmod (valid fd)", syscall(SYS_fchmod, metadata_fd, 0600));
    ok &= blocked("openat", syscall(SYS_openat, AT_FDCWD, "/", O_RDONLY));
    ok &= blocked("socket", syscall(SYS_socket, AF_UNIX, SOCK_STREAM, 0));
    ok &= blocked("dup", syscall(SYS_dup, 1));
    ok &= blocked("write to fd 3", syscall(SYS_write, 3, "x", 1));
    const long forked = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
    if (forked == 0) _exit(1);
    ok &= blocked("clone (fork)", forked);

    // Metadata-changing syscalls must remain denied by seccomp.
    const char* invalid_path = reinterpret_cast<const char*>(1);
    ok &= blocked("chmod", syscall(SYS_fchmodat, AT_FDCWD, invalid_path, 0600));
    ok &= blocked("chown", syscall(SYS_fchownat, AT_FDCWD, invalid_path, 0, 0, 0));
    ok &= blocked("setxattr",
                  syscall(SYS_setxattr, invalid_path, invalid_path,
                          invalid_path, 1, 0));
    ok &= blocked("utimensat",
                  syscall(SYS_utimensat, AT_FDCWD, invalid_path,
                          invalid_path, 0));

    if (getpid() <= 0) return 1;
    say("[seccomp] ALLOWED getpid and write\n");
    if (burn) for (volatile bool spin = true; spin;) {}
    return ok ? 0 : 1;
}

int wait_for(pid_t pid) {
    int status = 0;
    rusage use{};
    while (wait4(pid, &status, 0, &use) < 0)
        if (errno != EINTR) return 2;
    if (WIFSIGNALED(status)) {
        const long ms = (use.ru_utime.tv_sec + use.ru_stime.tv_sec) * 1000 +
                        (use.ru_utime.tv_usec + use.ru_stime.tv_usec) / 1000;
        say("[exit] killed by signal " + std::to_string(WTERMSIG(status)) +
            ", cpu_ms=" + std::to_string(ms) + "\n");
        return 128 + WTERMSIG(status);
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 2;
}

int supervisor(const char* dir, const aegis::Policy& policy, const std::string& host_net,
               const std::string& host_pid, int top_pidfd, bool best_effort, bool burn) {
    if (!bound_to_parent(top_pidfd, "supervisor")) return 2;
    const bool root = getuid() == 0;  // read before entering a user namespace
    const aegis::Namespaces ns = aegis::isolate();
    if (ns.mapping_failed) {
        say("[ns] REJECTED: UID/GID mapping failed; no worker started\n");
        return 3;
    }
    if (ns.private_failed) {
        say("[ns] REJECTED: cannot make mounts private; no worker started\n");
        return 3;
    }
    if (ns.unverified) {  // --best-effort tolerates failed creation only
        say("[ns] REJECTED: user or mount namespace created but unverified; no worker started\n");
        return 3;
    }
    // Non-root needs its own user namespace (created and ID-mapped) in every mode.
    if (!root && !ns.user) {
        say("[ns] REJECTED: non-root user namespace unavailable; no worker started\n");
        return 3;
    }
    // Mandatory in every mode: without it no worker is ever created.
    if (!ns.net) {
        say("[net] REJECTED: network isolation unavailable; no worker started\n");
        return 3;
    }
    if (!(ns.user && ns.mount && ns.pid) && !best_effort) {
        say("[ns] REJECTED: strict mode requires every namespace\n");
        return 3;
    }
    // Re-arm: namespace and credential changes can clear a parent-death signal.
    if (!bound_to_parent(top_pidfd, "supervisor")) return 2;
    say("[lifecycle] ACTIVE: supervisor dies with the top-level process\n");
    // Lets the worker detect that we died before it armed its death signal.
    const int self = pidfd_self();
    if (self < 0) { say("[lifecycle] REJECTED: pidfd unavailable\n"); return 2; }
    const pid_t pid = fork();
    if (pid < 0) return 2;
    if (pid == 0) _exit(worker(dir, policy, host_net, host_pid, self, ns.pid, best_effort, burn));
    return wait_for(pid);
}
}  // namespace

int main(int argc, char** argv) {
    bool best_effort = false, burn = false;
    const char* config = nullptr;
    for (int i = 1; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--best-effort")) best_effort = true;
        else if (!std::strcmp(argv[i], "--cpu-burn")) burn = true;
        else if (!std::strcmp(argv[i], "--config") && !config && i + 1 < argc) config = argv[++i];
        else { say("usage: sandbox [--best-effort] [--cpu-burn] [--config FILE]\n"); return 2; }
    }
    // Check the standard streams before writing to them.
    if (!safe_stream(STDOUT_FILENO) || !safe_stream(STDERR_FILENO)) {
        constexpr char msg[] = "[io] REJECTED: stdout and stderr must be a pipe, a terminal or /dev/null\n";
        if (safe_stream(STDERR_FILENO) && write(STDERR_FILENO, msg, sizeof msg - 1) < 0) return 3;
        return 3;
    }
    if (!null_stdin()) return 2;
    // Validated in full before any process is created or any isolation applied.
    aegis::Policy policy;
    if (config) {
        std::string error;
        if (!aegis::load_policy(config, policy, error)) {
            say("[config] REJECTED: " + error + "\n");
            return 2;
        }
        say("[config] LOADED: policy validated\n");
    }
    const std::string host_net = aegis::net_identity();  // before any isolation
    if (host_net.empty()) {
        say("[net] REJECTED: cannot read the original network namespace\n");
        return 3;
    }
    const std::string host_pid = aegis::pid_identity();
    if (host_pid.empty()) {
        say("[ns] REJECTED: cannot read the original PID namespace\n");
        return 3;
    }
    char dir[] = "/tmp/aegis-XXXXXX";
    if (!mkdtemp(dir)) return 2;
    const std::string file = std::string(dir) + "/ok";
    const int fd = open(file.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    int code = 2;
    if (fd >= 0) {
        close(fd);
        const int self = pidfd_self();
        if (self < 0) {
            say("[lifecycle] REJECTED: pidfd unavailable\n");
        } else {
            const pid_t pid = fork();
            if (pid == 0) _exit(supervisor(dir, policy, host_net, host_pid, self, best_effort, burn));
            if (pid > 0) code = wait_for(pid);
            close(self);
        }
    }
    unlink(file.c_str());
    rmdir(dir);
    say("[parent] sandbox exit status " + std::to_string(code) + "\n");
    return code;
}
