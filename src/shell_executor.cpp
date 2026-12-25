#include "shell_executor.hpp"

#include "database_types.hpp"
#include "namespaces.hpp"
#include "parent_death.hpp"
#include "shell_elf.hpp"

#include <linux/landlock.h>
#include <seccomp.h>

#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace aegis {
namespace {

using Clock = std::chrono::steady_clock;

constexpr std::uint64_t SHELL_STACK_BYTES = 8ULL * 1024ULL * 1024ULL;

constexpr std::uint32_t EXEC_STATUS_MAGIC = 0x53534541u;  // "AESS"
constexpr std::uint8_t PHASE_DUP_STDIO = 1;
constexpr std::uint8_t PHASE_NAMESPACES = 2;
constexpr std::uint8_t PHASE_PDEATHSIG = 3;
constexpr std::uint8_t PHASE_CLOSE_RANGE = 4;
constexpr std::uint8_t PHASE_SANDBOX = 5;
constexpr std::uint8_t PHASE_EXECVEAT = 6;

struct ExecStatusMessage {
    std::uint32_t magic = EXEC_STATUS_MAGIC;
    std::uint8_t phase = 0;
    std::uint8_t reserved[3] = {0, 0, 0};
    std::int32_t err = 0;
};
static_assert(sizeof(ExecStatusMessage) == 12);

constexpr std::uint64_t LL_FS_REFER = 1ULL << 13;
constexpr std::uint64_t LL_FS_TRUNCATE = 1ULL << 14;
constexpr std::uint64_t LL_FS_IOCTL_DEV = 1ULL << 15;
constexpr std::uint64_t LL_ABI5_RIGHTS =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
    LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
    LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
    LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
    LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
    LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
    LANDLOCK_ACCESS_FS_MAKE_SYM | LL_FS_REFER | LL_FS_TRUNCATE | LL_FS_IOCTL_DEV;

constexpr const char* TRUSTED_LIB_PREFIXES[] = {
    "/usr/lib/x86_64-linux-gnu/",
    "/lib/x86_64-linux-gnu/",
    "/usr/lib64/",
    "/lib64/"
};

ShellResult fail(ShellFailureKind kind, int err, std::string msg, int term_signal = 0) {
    ShellResult out;
    out.ok = false;
    out.error = err ? err : EIO;
    out.error_message = std::move(msg);
    out.failure_kind = kind;
    out.term_signal = term_signal;
    return out;
}

bool expired(Clock::time_point deadline) noexcept {
    return Clock::now() >= deadline;
}

int open_pidfd(pid_t pid) noexcept {
#ifdef __NR_pidfd_open
    return static_cast<int>(::syscall(__NR_pidfd_open, pid, 0));
#else
    (void)pid;
    errno = ENOSYS;
    return -1;
#endif
}

bool signal_pidfd(int pidfd, int sig) noexcept {
#ifdef __NR_pidfd_send_signal
    return ::syscall(__NR_pidfd_send_signal, pidfd, sig, nullptr, 0) == 0;
#else
    (void)pidfd;
    (void)sig;
    errno = ENOSYS;
    return false;
#endif
}

bool valid_exec_stat(const struct stat& st) noexcept {
    const uid_t uid = ::getuid();
    return S_ISREG(st.st_mode) &&
           st.st_nlink > 0 &&
           (st.st_uid == uid || st.st_uid == 0) &&
           (st.st_mode & (S_ISUID | S_ISGID)) == 0 &&
           (st.st_mode & (S_IWGRP | S_IWOTH)) == 0 &&
           (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0 &&
           st.st_size > 0;
}

// Checks whether uid 0 is mapped in the current user namespace.
// Defaults to true (strictest: refuse overflowuid) on any read/parse failure.
bool is_root_mapped_in_userns() noexcept {
    const int fd = ::open("/proc/self/uid_map", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return true;
    char buf[1024];
    const ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
    ::close(fd);
    if (n <= 0) return true;
    buf[n] = '\0';

    const char* p = buf;
    while (*p != '\0') {
        unsigned long inside = 0, outside = 0, length = 0;
        if (std::sscanf(p, "%lu %lu %lu", &inside, &outside, &length) == 3) {
            if (inside == 0 && length > 0) return true;
        }
        while (*p != '\0' && *p != '\n') ++p;
        if (*p == '\n') ++p;
    }
    return false;
}

bool is_trusted_lib_path(const std::string& resolved) noexcept {
    for (const char* prefix : TRUSTED_LIB_PREFIXES) {
        const std::size_t plen = std::strlen(prefix);
        if (resolved.size() > plen && resolved.compare(0, plen, prefix) == 0) {
            return true;
        }
    }
    return false;
}

bool is_trusted_lib_stat(const struct stat& st, bool root_mapped) noexcept {
    if (!S_ISREG(st.st_mode) || st.st_nlink == 0 || st.st_size <= 0) return false;
    if ((st.st_mode & (S_ISUID | S_ISGID | S_IWGRP | S_IWOTH)) != 0) return false;
    const uid_t uid = ::getuid();
    if (st.st_uid == 0 || st.st_uid == uid) return true;
    // When running inside a host sandbox that does not map uid 0 into the user
    // namespace, root-owned OS libraries appear as overflowuid (65534). Only
    // permit that inside hardcoded trusted OS library directories when uid 0
    // is verifiably unmapped.
    if (!root_mapped && st.st_uid == 65534) return true;
    return false;
}

bool open_trusted_system_lib(
    const std::string& candidate,
    bool root_mapped,
    int& out_fd,
    struct stat& out_st) noexcept {
    char resolved_buf[PATH_MAX];
    if (::realpath(candidate.c_str(), resolved_buf) == nullptr) return false;
    const std::string resolved(resolved_buf);
    if (!is_trusted_lib_path(resolved)) return false;

    const int fd = ::open(resolved.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !is_trusted_lib_stat(st, root_mapped)) {
        ::close(fd);
        return false;
    }
    out_fd = fd;
    out_st = st;
    return true;
}

bool apply_shell_limits(const Limits& limits) noexcept {
    errno = 0;
    LimitEnforcementOptions opts;
    opts.forbid_processes = true;
    opts.forbid_file_writes = true;
    opts.stack_bytes = SHELL_STACK_BYTES;
    std::string detail;
    if (!apply_limits(limits, opts, detail)) {
        if (errno == 0) errno = EPERM;
        return false;
    }
    return true;
}

// Least-privilege per-file Landlock ruleset:
// - Zero directory rules and zero READ_DIR permissions.
// - Static executables receive access ONLY to hi_exec.
// - Dynamic executables receive EXECUTE|READ_FILE ONLY on hi_exec, its verified
//   PT_INTERP loader, and its exact transitive DT_NEEDED system libraries under
//   hardcoded trusted OS library directories (DT_RPATH/DT_RUNPATH/DT_AUDIT denied).
bool apply_shell_landlock(int hi_exec, std::uint64_t exec_size, bool root_mapped) noexcept {
    ShellElfInfo root_elf;
    std::string elf_err;
    if (!parse_shell_elf64(hi_exec, exec_size, root_elf, elf_err)) {
        errno = ENOEXEC;
        return false;
    }

    const long abi = ::syscall(__NR_landlock_create_ruleset, nullptr, 0,
                               LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 5) {
        errno = ENOSYS;
        return false;
    }

    landlock_ruleset_attr attr{};
    attr.handled_access_fs = LL_ABI5_RIGHTS;
    const int rs = static_cast<int>(
        ::syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0));
    if (rs < 0) return false;

    auto add_file_rule = [&](int file_fd) -> bool {
        landlock_path_beneath_attr rule{};
        rule.allowed_access = LANDLOCK_ACCESS_FS_EXECUTE |
                              LANDLOCK_ACCESS_FS_READ_FILE;
        rule.parent_fd = file_fd;
        return ::syscall(__NR_landlock_add_rule, rs, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) == 0;
    };

    bool ok = add_file_rule(hi_exec);
    std::set<std::pair<dev_t, ino_t>> seen_libs;
    std::deque<std::string> pending_sonames;

    if (ok && root_elf.is_dynamic) {
        int interp_fd = -1;
        struct stat interp_st {};
        if (!open_trusted_system_lib(root_elf.interpreter, root_mapped, interp_fd, interp_st)) {
            ok = false;
        } else {
            seen_libs.emplace(interp_st.st_dev, interp_st.st_ino);
            if (!add_file_rule(interp_fd)) ok = false;
            ::close(interp_fd);
        }
        for (const std::string& dep : root_elf.needed) {
            pending_sonames.push_back(dep);
        }
    }

    while (ok && !pending_sonames.empty()) {
        if (seen_libs.size() >= MAX_SHELL_ELF_NEEDED) {
            ok = false;
            break;
        }
        const std::string soname = std::move(pending_sonames.front());
        pending_sonames.pop_front();

        int lib_fd = -1;
        struct stat lib_st {};
        bool found = false;
        for (const char* prefix : TRUSTED_LIB_PREFIXES) {
            const std::string candidate = std::string(prefix) + soname;
            if (open_trusted_system_lib(candidate, root_mapped, lib_fd, lib_st)) {
                found = true;
                break;
            }
        }
        if (!found) {
            ok = false;
            break;
        }
        if (!seen_libs.emplace(lib_st.st_dev, lib_st.st_ino).second) {
            ::close(lib_fd);
            continue;
        }
        ShellElfInfo lib_elf;
        if (!add_file_rule(lib_fd) ||
            !parse_shell_elf64(lib_fd, static_cast<std::uint64_t>(lib_st.st_size), lib_elf, elf_err)) {
            ::close(lib_fd);
            ok = false;
            break;
        }
        ::close(lib_fd);
        for (const std::string& dep : lib_elf.needed) {
            pending_sonames.push_back(dep);
        }
    }

    if (ok && ::syscall(__NR_landlock_restrict_self, rs, 0) != 0) {
        ok = false;
    }
    ::close(rs);
    return ok;
}

// Default-deny seccomp profile specifically tuned for direct-exec pinned
// binaries (NO network, NO process creation, NO arbitrary exec, NO writes to
// filesystem, NO mount/ptrace/unshare/ioctl/memfd).
//
// `openat` is allowed read-only (O_ACCMODE == O_RDONLY) strictly for dynamic
// linker loading; per-file Landlock confines it exclusively to the exact
// PT_INTERP and DT_NEEDED library inodes.
// `execveat` is allowed ONLY on `hi_exec` with AT_EMPTY_PATH.
bool install_shell_seccomp(int hi_exec) noexcept {
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ERRNO(EPERM));
    if (!ctx) return false;

    bool ok = true;
    auto allow = [&](int nr) {
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 0) != 0) ok = false;
    };

    // Permit execveat ONLY for the pinned executable descriptor with AT_EMPTY_PATH.
    if (seccomp_rule_add(
            ctx, SCMP_ACT_ALLOW, SCMP_SYS(execveat), 2,
            SCMP_A0(SCMP_CMP_EQ, static_cast<scmp_datum_t>(hi_exec)),
            SCMP_A4(SCMP_CMP_EQ, static_cast<scmp_datum_t>(AT_EMPTY_PATH))) != 0) {
        ok = false;
    }
    // Permit read-only openat (O_WRONLY, O_RDWR, O_CREAT, O_TRUNC all denied).
    if (seccomp_rule_add(
            ctx, SCMP_ACT_ALLOW, SCMP_SYS(openat), 1,
            SCMP_A2(SCMP_CMP_MASKED_EQ, O_ACCMODE | O_CREAT | O_TRUNC, O_RDONLY)) != 0) {
        ok = false;
    }
    // Prevent MAP_SHARED writable mappings.
    if (seccomp_rule_add(
            ctx, SCMP_ACT_ALLOW, SCMP_SYS(mmap), 1,
            SCMP_A3(SCMP_CMP_MASKED_EQ, MAP_SHARED, 0)) != 0) {
        ok = false;
    }

    allow(SCMP_SYS(read));
    allow(SCMP_SYS(write));
    allow(SCMP_SYS(writev));
    allow(SCMP_SYS(pread64));
    allow(SCMP_SYS(close));
    allow(SCMP_SYS(fstat));
    allow(SCMP_SYS(newfstatat));
    allow(SCMP_SYS(lseek));
    allow(SCMP_SYS(mprotect));
    allow(SCMP_SYS(munmap));
    allow(SCMP_SYS(madvise));
    allow(SCMP_SYS(brk));
    allow(SCMP_SYS(access));
    allow(SCMP_SYS(arch_prctl));
    allow(SCMP_SYS(set_tid_address));
    allow(SCMP_SYS(set_robust_list));
    allow(SCMP_SYS(rseq));
    allow(SCMP_SYS(futex));
    allow(SCMP_SYS(getrandom));
    allow(SCMP_SYS(clock_gettime));
    allow(SCMP_SYS(clock_nanosleep));
    allow(SCMP_SYS(rt_sigaction));
    allow(SCMP_SYS(rt_sigprocmask));
    allow(SCMP_SYS(rt_sigreturn));
    allow(SCMP_SYS(exit));
    allow(SCMP_SYS(exit_group));
    allow(SCMP_SYS(fcntl));
    allow(SCMP_SYS(prlimit64));
    allow(SCMP_SYS(statfs));
    allow(SCMP_SYS(getuid));
    allow(SCMP_SYS(geteuid));
    allow(SCMP_SYS(getgid));
    allow(SCMP_SYS(getegid));

    if (ok && seccomp_load(ctx) != 0) ok = false;
    seccomp_release(ctx);
    return ok;
}

int dup_above(int fd, int min_fd) noexcept {
#ifdef F_DUPFD_CLOEXEC
    return ::fcntl(fd, F_DUPFD_CLOEXEC, min_fd);
#else
    (void)fd;
    (void)min_fd;
    errno = ENOSYS;
    return -1;
#endif
}

[[noreturn]] void report_and_exit(int status_fd, std::uint8_t phase, int err) noexcept {
    ExecStatusMessage msg{};
    msg.magic = EXEC_STATUS_MAGIC;
    msg.phase = phase;
    msg.err = err ? err : EIO;
    const auto* raw = reinterpret_cast<const char*>(&msg);
    std::size_t sent = 0;
    while (sent < sizeof(msg)) {
        const ssize_t n = ::write(status_fd, raw + sent, sizeof(msg) - sent);
        if (n > 0) {
            sent += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    ::_exit(127);
}

bool terminate_and_reap(pid_t child, int pidfd, int& out_status) noexcept {
    bool sent = false;
    if (pidfd >= 0 && signal_pidfd(pidfd, SIGKILL)) sent = true;
    if (!sent) (void)::kill(child, SIGKILL);

    const auto reap_deadline = Clock::now() + std::chrono::seconds(1);
    for (;;) {
        pid_t waited = -1;
        do {
            waited = ::waitpid(child, &out_status, WNOHANG);
        } while (waited < 0 && errno == EINTR);
        if (waited == child) return true;
        if (waited < 0) return false;
        if (Clock::now() >= reap_deadline) return false;
        ::poll(nullptr, 0, 10);
    }
}

[[noreturn]] void finish_exec_shell_worker(
    int hi_exec,
    int hi_status,
    int hi_in,
    int hi_out,
    int hi_err,
    std::uint64_t exec_size,
    const std::string& exec_path,
    const std::vector<std::string>& args,
    const Limits& limits,
    bool root_mapped) {
    // Place ONLY stdin(0), stdout(1), stderr(2) with O_CLOEXEC cleared.
    if (::dup3(hi_in, STDIN_FILENO, 0) != STDIN_FILENO ||
        ::dup3(hi_out, STDOUT_FILENO, 0) != STDOUT_FILENO ||
        ::dup3(hi_err, STDERR_FILENO, 0) != STDERR_FILENO) {
        report_and_exit(hi_status, PHASE_DUP_STDIO, errno);
    }

    // Close all unrelated descriptors; keep ONLY hi_exec and hi_status with FD_CLOEXEC set.
#ifdef SYS_close_range
    const int lo_keep = std::min(hi_exec, hi_status);
    const int hi_keep = std::max(hi_exec, hi_status);
    if (::syscall(SYS_close_range, 3U, static_cast<unsigned int>(lo_keep - 1), 0) != 0) {
        report_and_exit(hi_status, PHASE_CLOSE_RANGE, errno);
    }
    if (hi_keep > lo_keep + 1 &&
        ::syscall(SYS_close_range, static_cast<unsigned int>(lo_keep + 1),
                  static_cast<unsigned int>(hi_keep - 1), 0) != 0) {
        report_and_exit(hi_status, PHASE_CLOSE_RANGE, errno);
    }
    if (::syscall(SYS_close_range, static_cast<unsigned int>(hi_keep + 1), ~0U, 0) != 0) {
        report_and_exit(hi_status, PHASE_CLOSE_RANGE, errno);
    }
#else
    report_and_exit(hi_status, PHASE_CLOSE_RANGE, ENOSYS);
#endif
    const int exec_fl = ::fcntl(hi_exec, F_GETFD);
    const int status_fl = ::fcntl(hi_status, F_GETFD);
    if (exec_fl < 0 || (exec_fl & FD_CLOEXEC) == 0 ||
        status_fl < 0 || (status_fl & FD_CLOEXEC) == 0) {
        report_and_exit(hi_status, PHASE_CLOSE_RANGE, EBADF);
    }

    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        report_and_exit(hi_status, PHASE_SANDBOX, errno);
    }
    // Resolve and apply per-file Landlock BEFORE lowering RLIMIT_NOFILE;
    // all opened library fds are closed before apply_shell_limits().
    if (!apply_shell_landlock(hi_exec, exec_size, root_mapped)) {
        report_and_exit(hi_status, PHASE_SANDBOX, errno);
    }
    if (!apply_shell_limits(limits)) {
        report_and_exit(hi_status, PHASE_SANDBOX, errno ? errno : EPERM);
    }
    if (!install_shell_seccomp(hi_exec)) {
        report_and_exit(hi_status, PHASE_SANDBOX, errno);
    }

    // Fixed argv (no /bin/sh -c, no PATH lookup) and empty environment.
    std::vector<char*> argv;
    argv.reserve(args.size() + 2);
    argv.push_back(const_cast<char*>(exec_path.c_str()));
    for (const std::string& a : args) {
        argv.push_back(const_cast<char*>(a.c_str()));
    }
    argv.push_back(nullptr);
    char* const envp[] = {nullptr};

    ::syscall(SYS_execveat, hi_exec, "", argv.data(), envp, AT_EMPTY_PATH);
    report_and_exit(hi_status, PHASE_EXECVEAT, errno);
}

[[noreturn]] void re_raise_unblocked_and_exit(int sig) noexcept {
    ::signal(sig, SIG_DFL);
    sigset_t unblock;
    if (::sigemptyset(&unblock) == 0 && ::sigaddset(&unblock, sig) == 0) {
        (void)::sigprocmask(SIG_UNBLOCK, &unblock, nullptr);
    }
    (void)::kill(::getpid(), sig);
    // Fail closed if signal delivery did not terminate this supervisor process;
    // never fabricate a normal exit code (such as 128 + sig).
    ::_exit(126);
}

[[noreturn]] void exec_shell_child(
    int exec_fd,
    std::uint64_t exec_size,
    int stdin_r,
    int stdout_w,
    int stderr_w,
    int status_w,
    int parent_pidfd,
    const std::string& exec_path,
    const std::vector<std::string>& args,
    const Limits& limits,
    bool require_namespaces,
    bool root_mapped,
    const std::string& host_pid,
    const std::string& host_net) {
    if (!die_with_parent(parent_pidfd)) report_and_exit(status_w, PHASE_PDEATHSIG, errno);

    // Stage descriptors above fd 16 with O_CLOEXEC to prevent aliasing.
    const int hi_exec = dup_above(exec_fd, 16);
    const int hi_status = dup_above(status_w, 16);
    const int hi_in = dup_above(stdin_r, 16);
    const int hi_out = dup_above(stdout_w, 16);
    const int hi_err = dup_above(stderr_w, 16);
    const int hi_parent = dup_above(parent_pidfd, 16);
    if (hi_exec < 16 || hi_status < 16 || hi_in < 16 || hi_out < 16 ||
        hi_err < 16 || hi_parent < 16 || hi_exec == hi_status) {
        report_and_exit(status_w, PHASE_DUP_STDIO, errno);
    }

    // Detach stdio from the gateway's JSONL stdout/stderr before isolate() so
    // namespace diagnostics can never corrupt the gateway protocol stream.
    {
        const int devnull = ::open("/dev/null", O_RDWR | O_CLOEXEC);
        if (devnull < 0) report_and_exit(hi_status, PHASE_DUP_STDIO, errno);
        if (::dup3(devnull, STDIN_FILENO, 0) != STDIN_FILENO ||
            ::dup3(devnull, STDOUT_FILENO, 0) != STDOUT_FILENO ||
            ::dup3(devnull, STDERR_FILENO, 0) != STDERR_FILENO) {
            report_and_exit(hi_status, PHASE_DUP_STDIO, errno);
        }
        if (devnull > STDERR_FILENO) ::close(devnull);
    }

    if (require_namespaces) {
        const Namespaces ns = isolate();
        if (ns.mapping_failed || ns.private_failed || ns.unverified ||
            !ns.user || !ns.mount || !ns.net || !ns.pid) {
            report_and_exit(hi_status, PHASE_NAMESPACES, EPERM);
        }
        if (!die_with_parent(hi_parent)) {
            report_and_exit(hi_status, PHASE_PDEATHSIG, errno);
        }

        // unshare(CLONE_NEWPID) only affects future children. Fork once more so
        // the actual executing worker runs as PID 1 inside the new PID namespace.
        const int supervisor_pidfd = open_pidfd(::getpid());
        if (supervisor_pidfd < 0) {
            report_and_exit(hi_status, PHASE_PDEATHSIG, errno);
        }
        const pid_t inner = ::fork();
        if (inner < 0) {
            report_and_exit(hi_status, PHASE_NAMESPACES, errno);
        }
        if (inner == 0) {
            if (!die_with_parent(supervisor_pidfd)) {
                report_and_exit(hi_status, PHASE_PDEATHSIG, errno);
            }
            if (!pid_isolated(host_pid) || !network_isolated(host_net)) {
                report_and_exit(hi_status, PHASE_NAMESPACES, EPERM);
            }
            finish_exec_shell_worker(
                hi_exec, hi_status, hi_in, hi_out, hi_err,
                exec_size, exec_path, args, limits, root_mapped);
        }

        // Intermediate namespace supervisor: drop all inherited protocol fds
        // immediately so the parent sees EOF as soon as the inner worker exits,
        // then reap the inner worker and propagate its exact termination status.
#ifdef SYS_close_range
        if (::syscall(SYS_close_range, 3U, ~0U, 0) != 0) {
            (void)::kill(inner, SIGKILL);
            int ignored = 0;
            while (::waitpid(inner, &ignored, 0) < 0 && errno == EINTR) {}
            ::_exit(126);
        }
#else
        (void)::kill(inner, SIGKILL);
        int ignored = 0;
        while (::waitpid(inner, &ignored, 0) < 0 && errno == EINTR) {}
        ::_exit(126);
#endif
        int inner_status = 0;
        pid_t waited = -1;
        do {
            waited = ::waitpid(inner, &inner_status, 0);
        } while (waited < 0 && errno == EINTR);
        if (waited != inner) ::_exit(126);
        if (WIFEXITED(inner_status)) ::_exit(WEXITSTATUS(inner_status));
        if (WIFSIGNALED(inner_status)) {
            re_raise_unblocked_and_exit(WTERMSIG(inner_status));
        }
        ::_exit(126);
    }

    finish_exec_shell_worker(
        hi_exec, hi_status, hi_in, hi_out, hi_err,
        exec_size, exec_path, args, limits, root_mapped);
}

}  // namespace

ShellResult ShellGrantAccess::run(
    const ShellGrant& grant,
    const Limits& limits,
    Clock::time_point deadline,
    bool require_namespaces) {
    if (expired(deadline)) {
        return fail(ShellFailureKind::Timeout, ETIMEDOUT, "shell command timed out");
    }
    if (!grant.executable_.valid()) {
        return fail(ShellFailureKind::InvalidGrant, EINVAL, "shell grant is invalid");
    }
    std::string limit_error;
    if (!validate_limits(limits, limit_error)) {
        return fail(ShellFailureKind::SetupFailed, EINVAL,
                    "invalid policy resource limits");
    }
    if (!validate_limits_against_current(limits, limit_error)) {
        return fail(ShellFailureKind::SetupFailed, EPERM,
                    "policy resource limits cannot be enforced");
    }

    struct stat st {};
    if (::fstat(grant.executable_.get(), &st) != 0 ||
        !valid_exec_stat(st) ||
        st.st_dev != grant.dev_ ||
        st.st_ino != grant.ino_ ||
        static_cast<std::uint64_t>(st.st_size) != grant.size_) {
        return fail(ShellFailureKind::InvalidGrant, ESTALE,
                    "pinned shell executable failed verification");
    }

    // Re-validate executable format and interpreter policy immediately before fork.
    ShellElfInfo elf_info;
    std::string elf_err;
    if (is_blocked_shell_interpreter(grant.executable_path_) ||
        !parse_shell_elf64(grant.executable_.get(), grant.size_, elf_info, elf_err)) {
        return fail(ShellFailureKind::InvalidGrant, EPERM,
                    "shell executable failed format or interpreter policy check");
    }

    const bool root_mapped = is_root_mapped_in_userns();
    std::string host_pid;
    std::string host_net;
    if (require_namespaces) {
        host_pid = pid_identity();
        host_net = net_identity();
        if (host_pid.empty() || host_net.empty()) {
            return fail(ShellFailureKind::SetupFailed, EIO,
                        "cannot inspect host namespace identities");
        }
    }

    int in_pipe[2] = {-1, -1}, out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1}, status_pipe[2] = {-1, -1};
    if (::pipe2(in_pipe, O_CLOEXEC) != 0) {
        return fail(ShellFailureKind::SetupFailed, errno, "cannot create stdin pipe");
    }
    if (::pipe2(out_pipe, O_CLOEXEC) != 0) {
        ::close(in_pipe[0]); ::close(in_pipe[1]);
        return fail(ShellFailureKind::SetupFailed, errno, "cannot create stdout pipe");
    }
    if (::pipe2(err_pipe, O_CLOEXEC) != 0) {
        ::close(in_pipe[0]); ::close(in_pipe[1]);
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        return fail(ShellFailureKind::SetupFailed, errno, "cannot create stderr pipe");
    }
    if (::pipe2(status_pipe, O_CLOEXEC) != 0) {
        ::close(in_pipe[0]); ::close(in_pipe[1]);
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        ::close(err_pipe[0]); ::close(err_pipe[1]);
        return fail(ShellFailureKind::SetupFailed, errno, "cannot create status pipe");
    }

    const int parent_pidfd = open_pidfd(::getpid());
    if (parent_pidfd < 0) {
        ::close(in_pipe[0]); ::close(in_pipe[1]);
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        ::close(err_pipe[0]); ::close(err_pipe[1]);
        ::close(status_pipe[0]); ::close(status_pipe[1]);
        return fail(ShellFailureKind::SetupFailed, errno,
                    "pidfd support is required for shell runner");
    }

    const pid_t child = ::fork();
    if (child < 0) {
        const int err = errno ? errno : EAGAIN;
        ::close(parent_pidfd);
        ::close(in_pipe[0]); ::close(in_pipe[1]);
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        ::close(err_pipe[0]); ::close(err_pipe[1]);
        ::close(status_pipe[0]); ::close(status_pipe[1]);
        return fail(ShellFailureKind::SetupFailed, err, "failed to fork shell worker");
    }

    if (child == 0) {
        ::close(in_pipe[1]);
        ::close(out_pipe[0]);
        ::close(err_pipe[0]);
        ::close(status_pipe[0]);
        exec_shell_child(grant.executable_.get(), grant.size_,
                         in_pipe[0], out_pipe[1], err_pipe[1], status_pipe[1],
                         parent_pidfd, grant.executable_path_, grant.args_,
                         limits, require_namespaces, root_mapped, host_pid, host_net);
    }

    ::close(in_pipe[0]);
    ::close(out_pipe[1]);
    ::close(err_pipe[1]);
    ::close(status_pipe[1]);
    ::close(parent_pidfd);

    UniqueFd stdin_w(in_pipe[1]);
    UniqueFd stdout_r(out_pipe[0]);
    UniqueFd stderr_r(err_pipe[0]);
    UniqueFd status_r(status_pipe[0]);
    UniqueFd child_pidfd(open_pidfd(child));
    if (!child_pidfd.valid()) {
        int status = 0;
        (void)terminate_and_reap(child, -1, status);
        return fail(ShellFailureKind::SetupFailed, errno, "cannot monitor shell worker");
    }

    for (int fd : {stdin_w.get(), stdout_r.get(), stderr_r.get(), status_r.get()}) {
        const int fl = ::fcntl(fd, F_GETFL);
        if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
            int status = 0;
            (void)terminate_and_reap(child, child_pidfd.get(), status);
            return fail(ShellFailureKind::SetupFailed, EIO, "cannot configure shell pipes");
        }
    }

    std::size_t in_sent = 0;
    bool in_done = grant.stdin_data_.empty();
    if (in_done) stdin_w.reset();
    bool out_eof = false, err_eof = false, status_eof = false, exited = false;
    bool timed_out = false, overflow = false, io_error = false;
    int status = 0;
    std::string out_buf, err_buf, status_buf;

    auto read_stream = [&](int fd, std::string& dst, std::size_t cap, bool& eof) {
        char buf[4096];
        for (;;) {
            const ssize_t n = ::read(fd, buf, sizeof(buf));
            if (n > 0) {
                const auto count = static_cast<std::size_t>(n);
                if (count > cap - dst.size()) {
                    overflow = true;
                    return;
                }
                dst.append(buf, count);
                continue;
            }
            if (n == 0) { eof = true; return; }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            io_error = true;
            return;
        }
    };

    while (!out_eof || !err_eof || !status_eof || !exited) {
        if (expired(deadline)) { timed_out = true; break; }
        const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - Clock::now()).count();
        const int poll_ms = static_cast<int>(
            std::min<long long>(INT_MAX, std::max<long long>(1, rem + 1)));

        pollfd fds[5] = {
            {in_done ? -1 : stdin_w.get(), POLLOUT, 0},
            {out_eof ? -1 : stdout_r.get(), static_cast<short>(POLLIN | POLLHUP | POLLERR), 0},
            {err_eof ? -1 : stderr_r.get(), static_cast<short>(POLLIN | POLLHUP | POLLERR), 0},
            {status_eof ? -1 : status_r.get(), static_cast<short>(POLLIN | POLLHUP | POLLERR), 0},
            {exited ? -1 : child_pidfd.get(), POLLIN, 0}
        };

        const int rc = ::poll(fds, 5, poll_ms);
        if (rc < 0) {
            if (errno == EINTR) continue;
            io_error = true;
            break;
        }
        if (rc == 0) { timed_out = true; break; }

        if (!in_done && (fds[0].revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL))) {
            while (in_sent < grant.stdin_data_.size()) {
                const ssize_t n = ::write(stdin_w.get(),
                                          grant.stdin_data_.data() + in_sent,
                                          grant.stdin_data_.size() - in_sent);
                if (n > 0) { in_sent += static_cast<std::size_t>(n); continue; }
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                in_done = true;
                stdin_w.reset();
                break;
            }
            if (!in_done && in_sent == grant.stdin_data_.size()) {
                in_done = true;
                stdin_w.reset();
            }
        }
        if (!out_eof && (fds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            if (fds[1].revents & POLLNVAL) { io_error = true; break; }
            read_stream(stdout_r.get(), out_buf, MAX_SHELL_STDOUT_BYTES, out_eof);
            if (overflow || io_error) break;
        }
        if (!err_eof && (fds[2].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            if (fds[2].revents & POLLNVAL) { io_error = true; break; }
            read_stream(stderr_r.get(), err_buf, MAX_SHELL_STDERR_BYTES, err_eof);
            if (overflow || io_error) break;
        }
        if (!status_eof && (fds[3].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            if (fds[3].revents & POLLNVAL) { io_error = true; break; }
            read_stream(status_r.get(), status_buf, sizeof(ExecStatusMessage), status_eof);
            if (overflow || io_error) break;
        }
        if (!exited && (fds[4].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            pid_t waited = -1;
            do {
                waited = ::waitpid(child, &status, WNOHANG);
            } while (waited < 0 && errno == EINTR);
            if (waited == child) exited = true;
            else if (waited < 0) { io_error = true; break; }
        }
    }

    stdin_w.reset();
    if (!exited) (void)terminate_and_reap(child, child_pidfd.get(), status);
    stdout_r.reset();
    stderr_r.reset();
    status_r.reset();
    child_pidfd.reset();

    auto wipe_outputs = [&]() {
        secure_wipe_string(out_buf);
        secure_wipe_string(err_buf);
    };

    if (timed_out) {
        wipe_outputs();
        return fail(ShellFailureKind::Timeout, ETIMEDOUT, "shell command timed out");
    }
    if (overflow) {
        wipe_outputs();
        return fail(ShellFailureKind::OutputOverflow, EFBIG,
                    "shell command output exceeded limit");
    }
    if (io_error || !out_eof || !err_eof || !status_eof) {
        wipe_outputs();
        return fail(ShellFailureKind::IoError, EIO, "shell worker I/O failed");
    }

    // Unambiguous FD_CLOEXEC setup/exec status channel:
    // - non-empty: execveat never succeeded; child reported exact phase + errno.
    // - empty (EOF on execveat): execveat succeeded; all exit codes 0..255 belong
    //   strictly to the executed program.
    if (!status_buf.empty()) {
        wipe_outputs();
        if (status_buf.size() != sizeof(ExecStatusMessage)) {
            return fail(ShellFailureKind::SetupFailed, EIO,
                        "shell worker reported malformed setup status");
        }
        ExecStatusMessage msg{};
        std::memcpy(&msg, status_buf.data(), sizeof(msg));
        if (msg.magic != EXEC_STATUS_MAGIC) {
            return fail(ShellFailureKind::SetupFailed, EIO,
                        "shell worker reported invalid setup status");
        }
        if (msg.phase == PHASE_EXECVEAT) {
            return fail(ShellFailureKind::ExecFailed, msg.err,
                        "shell executable failed to start");
        }
        return fail(ShellFailureKind::SetupFailed, msg.err,
                    "shell worker isolation setup failed");
    }

    if (WIFSIGNALED(status)) {
        wipe_outputs();
        return fail(ShellFailureKind::Signaled, ECHILD,
                    "shell command terminated by signal", WTERMSIG(status));
    }
    if (!WIFEXITED(status)) {
        wipe_outputs();
        return fail(ShellFailureKind::IoError, EIO,
                    "shell worker terminated abnormally");
    }

    ShellResult ok;
    ok.ok = true;
    ok.failure_kind = ShellFailureKind::None;
    ok.exit_code = WEXITSTATUS(status);
    ok.stdout_data = std::move(out_buf);
    ok.stderr_data = std::move(err_buf);
    return ok;
}

ShellResult isolated_shell_run(
    const ShellGrant& grant,
    const Limits& limits,
    const ExecutionTicket& ticket,
    Clock::time_point deadline) {
    if (!ticket.consume("shell.run")) {
        return fail(ShellFailureKind::TicketInvalid, EPERM,
                    "execution ticket is missing, used, or for another tool");
    }
    return ShellGrantAccess::run(grant, limits, deadline, true);
}

#ifdef AEGIS_TESTING
[[noreturn]] void ShellGrantAccess::propagate_signal_for_test(int sig) noexcept {
    re_raise_unblocked_and_exit(sig);
}

ShellResult isolated_shell_run_for_test(
    const ShellGrant& grant,
    const Limits& limits,
    const ExecutionTicket& ticket,
    Clock::time_point deadline,
    bool require_namespaces) {
    if (!ticket.consume("shell.run")) {
        return fail(ShellFailureKind::TicketInvalid, EPERM,
                    "execution ticket is missing, used, or for another tool");
    }
    return ShellGrantAccess::run(grant, limits, deadline, require_namespaces);
}
#endif

}  // namespace aegis
