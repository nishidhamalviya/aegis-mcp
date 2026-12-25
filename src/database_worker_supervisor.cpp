#include "database_worker_supervisor.hpp"

#include "namespaces.hpp"
#include "parent_death.hpp"

#include <fcntl.h>
#include <linux/openat2.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>
#include <string>
#include <vector>

namespace aegis {
namespace {

using Clock = std::chrono::steady_clock;

DatabaseWorkerExecutionResult fail(int err, std::string msg) {
    DatabaseWorkerExecutionResult out;
    out.ok = false;
    out.error = err ? err : EIO;
    out.error_message = std::move(msg);
    return out;
}

bool expired(Clock::time_point deadline) noexcept {
    return Clock::now() >= deadline;
}

std::uint32_t remaining_ms(Clock::time_point deadline) noexcept {
    const auto now = Clock::now();
    if (now >= deadline) return 0;
    const auto ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    if (ms <= 0) return 1;
    return static_cast<std::uint32_t>(
        std::min<long long>(ms, static_cast<long long>(DATABASE_TIMEOUT.count())));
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

bool valid_executable_stat(const struct stat& st) noexcept {
    const uid_t uid = ::getuid();
    return S_ISREG(st.st_mode) &&
           (st.st_uid == uid || st.st_uid == 0) &&
           (st.st_mode & (S_ISUID | S_ISGID)) == 0 &&
           (st.st_mode & (S_IWGRP | S_IWOTH)) == 0 &&
           (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0 &&
           st.st_nlink == 1 &&
           st.st_size > 0;
}

bool terminate_and_reap(pid_t child, int pidfd, int& out_status) noexcept {
    bool sent = false;
    if (pidfd >= 0 && signal_pidfd(pidfd, SIGKILL)) {
        sent = true;
    }
    if (!sent) {
        (void)::kill(child, SIGKILL);
    }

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

void wipe_bytes(std::vector<std::uint8_t>& buf) noexcept {
    const std::size_t cap = buf.capacity();
    if (cap > 0) {
        try { buf.resize(cap, 0); } catch (...) {}
        secure_zero(buf.data(), buf.size());
    }
    buf.clear();
}

// Moves fd into a high slot (>= min_fd) with O_CLOEXEC set so subsequent dup3
// into slots 3, 4, 5 can never alias or clobber a source descriptor.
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

[[noreturn]] void finish_exec_db_worker(
    int hi_exec,
    int hi_snap,
    int hi_req,
    int hi_resp) {
    // Place ONLY the three protocol descriptors at 3, 4, 5 with O_CLOEXEC cleared.
    if (::dup3(hi_snap, DB_WORKER_SNAPSHOT_FD, 0) != DB_WORKER_SNAPSHOT_FD ||
        ::dup3(hi_req, DB_WORKER_REQUEST_FD, 0) != DB_WORKER_REQUEST_FD ||
        ::dup3(hi_resp, DB_WORKER_RESPONSE_FD, 0) != DB_WORKER_RESPONSE_FD) {
        _exit(125);
    }

    // Close EVERY descriptor except {0, 1, 2, 3, 4, 5, hi_exec}.
    // hi_exec retains O_CLOEXEC so the kernel closes it automatically on execveat.
#ifdef SYS_close_range
    if (::syscall(SYS_close_range, 6U, static_cast<unsigned int>(hi_exec - 1), 0) != 0 ||
        ::syscall(SYS_close_range, static_cast<unsigned int>(hi_exec + 1), ~0U, 0) != 0) {
        _exit(126);
    }
#else
    _exit(126);
#endif

    // Verify hi_exec still has O_CLOEXEC set.
    const int exec_fd_flags = ::fcntl(hi_exec, F_GETFD);
    if (exec_fd_flags < 0 || (exec_fd_flags & FD_CLOEXEC) == 0) {
        _exit(126);
    }

    // Ensure no new privileges before execveat so file capabilities cannot
    // trigger a credential transition that clears PR_SET_PDEATHSIG.
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        _exit(126);
    }

    char prog_name[] = "aegis_db_worker";
    char* const argv[] = {prog_name, nullptr};
    char* const envp[] = {nullptr};
    ::syscall(SYS_execveat, hi_exec, "", argv, envp, AT_EMPTY_PATH);
    _exit(127);
}

[[noreturn]] void exec_worker_child(
    int exec_fd,
    int snap_fd,
    int req_read_fd,
    int resp_write_fd,
    int parent_pidfd,
    bool require_namespaces,
    const std::string& host_pid,
    const std::string& host_net) {
    if (!die_with_parent(parent_pidfd)) _exit(120);

    // Redirect stdin/stdout/stderr to /dev/null so nothing leaks to gateway streams.
    const int null_fd = ::open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null_fd < 0 ||
        ::dup2(null_fd, STDIN_FILENO) < 0 ||
        ::dup2(null_fd, STDOUT_FILENO) < 0 ||
        ::dup2(null_fd, STDERR_FILENO) < 0) {
        _exit(121);
    }
    if (null_fd > STDERR_FILENO) ::close(null_fd);

    // Stage source descriptors into high O_CLOEXEC slots BEFORE dup3 into 3, 4, 5
    // and BEFORE close_range, eliminating any aliasing hazard.
    const int hi_exec = dup_above(exec_fd, 16);
    const int hi_snap = dup_above(snap_fd, 16);
    const int hi_req = dup_above(req_read_fd, 16);
    const int hi_resp = dup_above(resp_write_fd, 16);
    const int hi_parent = dup_above(parent_pidfd, 16);
    if (hi_exec < 16 || hi_snap < 16 || hi_req < 16 || hi_resp < 16 || hi_parent < 16) {
        _exit(122);
    }

    if (require_namespaces) {
        const Namespaces ns = isolate();
        if (ns.mapping_failed || ns.private_failed || ns.unverified ||
            !ns.user || !ns.mount || !ns.net || !ns.pid) {
            _exit(123);
        }
        // Namespace transitions can clear PR_SET_PDEATHSIG; re-arm immediately.
        if (!die_with_parent(hi_parent)) _exit(124);

        // unshare(CLONE_NEWPID) only affects future children. Fork once more so
        // aegis_db_worker executes as PID 1 inside the new PID namespace.
        const int supervisor_pidfd = open_pidfd(::getpid());
        if (supervisor_pidfd < 0) _exit(124);

        const pid_t inner = ::fork();
        if (inner < 0) _exit(128);
        if (inner == 0) {
            if (!die_with_parent(supervisor_pidfd)) _exit(124);
            if (!pid_isolated(host_pid) || !network_isolated(host_net)) _exit(129);
            finish_exec_db_worker(hi_exec, hi_snap, hi_req, hi_resp);
        }

        // Intermediate namespace supervisor: close all inherited protocol fds
        // immediately so the parent sees EOF as soon as the worker exits, then
        // reap the worker and propagate its exact termination status.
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
            const int sig = WTERMSIG(inner_status);
            ::signal(sig, SIG_DFL);
            sigset_t unblock;
            if (::sigemptyset(&unblock) == 0 && ::sigaddset(&unblock, sig) == 0) {
                (void)::sigprocmask(SIG_UNBLOCK, &unblock, nullptr);
            }
            (void)::kill(::getpid(), sig);
            // Fail closed rather than fabricating a normal exit code (128 + sig).
            ::_exit(126);
        }
        ::_exit(126);
    }

    finish_exec_db_worker(hi_exec, hi_snap, hi_req, hi_resp);
}

DatabaseWorkerExecutionResult run_snapshot_in_worker(
    const DatabaseSnapshot& snapshot,
    const PinnedWorkerExecutable& worker_exe,
    const DatabaseWorkerExecutionRequest& request,
    Clock::time_point deadline,
    bool require_namespaces) {
    if (expired(deadline)) {
        return fail(ETIMEDOUT, "database operation deadline exceeded");
    }
    if (!snapshot.valid() || !worker_exe.valid()) {
        return fail(EINVAL, "invalid snapshot or worker executable handle");
    }

    std::string limit_error;
    if (!validate_limits(request.limits, limit_error)) {
        return fail(EINVAL, "invalid policy resource limits");
    }
    if (!validate_limits_against_current(request.limits, limit_error)) {
        return fail(EPERM, "policy resource limits cannot be enforced");
    }

    // Re-verify pinned executable identity & permissions before fork/exec.
    struct stat exe_st {};
    if (::fstat(worker_exe.fd(), &exe_st) != 0 ||
        !valid_executable_stat(exe_st) ||
        exe_st.st_dev != worker_exe.dev() ||
        exe_st.st_ino != worker_exe.ino() ||
        static_cast<std::uint64_t>(exe_st.st_size) != worker_exe.size()) {
        return fail(ESTALE, "pinned worker executable failed verification");
    }

    const std::uint32_t rem_ms = remaining_ms(deadline);
    if (rem_ms == 0) {
        return fail(ETIMEDOUT, "database operation deadline exceeded");
    }

    std::string host_pid;
    std::string host_net;
    if (require_namespaces) {
        host_pid = pid_identity();
        host_net = net_identity();
        if (host_pid.empty() || host_net.empty()) {
            return fail(EIO, "cannot inspect host namespace identities");
        }
    }

    DbWorkerRequest wire_req;
    wire_req.remaining_timeout_ms = rem_ms;
    wire_req.vm_instruction_budget = request.vm_instruction_budget;
    wire_req.limits = request.limits;
    wire_req.request_id = request.request_id;
    wire_req.correlation_id = request.correlation_id;
    wire_req.sql = request.sql;
    wire_req.parameters = request.parameters;
    wire_req.allowed_tables = request.allowed_tables;

    std::vector<std::uint8_t> raw_request;
    std::string proto_error;
    if (!encode_db_worker_request(wire_req, raw_request, proto_error)) {
        wire_req.wipe();
        return fail(EINVAL, "database worker request encoding failed");
    }
    wire_req.wipe();

    int req_pipe[2] = {-1, -1};
    int resp_pipe[2] = {-1, -1};
    if (::pipe2(req_pipe, O_CLOEXEC) != 0) {
        wipe_bytes(raw_request);
        return fail(errno ? errno : EIO, "cannot create database worker request pipe");
    }
    if (::pipe2(resp_pipe, O_CLOEXEC) != 0) {
        ::close(req_pipe[0]);
        ::close(req_pipe[1]);
        wipe_bytes(raw_request);
        return fail(errno ? errno : EIO, "cannot create database worker response pipe");
    }

    const int parent_pidfd = open_pidfd(::getpid());
    if (parent_pidfd < 0) {
        ::close(req_pipe[0]);
        ::close(req_pipe[1]);
        ::close(resp_pipe[0]);
        ::close(resp_pipe[1]);
        wipe_bytes(raw_request);
        return fail(errno ? errno : ENOSYS, "pidfd support is required for database worker");
    }

    const pid_t child = ::fork();
    if (child < 0) {
        const int err = errno ? errno : EAGAIN;
        ::close(parent_pidfd);
        ::close(req_pipe[0]);
        ::close(req_pipe[1]);
        ::close(resp_pipe[0]);
        ::close(resp_pipe[1]);
        wipe_bytes(raw_request);
        return fail(err, "failed to fork database worker");
    }

    if (child == 0) {
        ::close(req_pipe[1]);
        ::close(resp_pipe[0]);
        exec_worker_child(worker_exe.fd(), snapshot.fd(), req_pipe[0], resp_pipe[1],
                          parent_pidfd, require_namespaces, host_pid, host_net);
    }

    // Parent closes child ends immediately.
    ::close(req_pipe[0]);
    ::close(resp_pipe[1]);
    ::close(parent_pidfd);

    UniqueFd req_write(req_pipe[1]);
    UniqueFd resp_read(resp_pipe[0]);
    UniqueFd child_pidfd(open_pidfd(child));
    if (!child_pidfd.valid()) {
        int status = 0;
        (void)terminate_and_reap(child, -1, status);
        wipe_bytes(raw_request);
        return fail(errno ? errno : ENOSYS, "failed to monitor database worker process");
    }

    // Make both pipe ends non-blocking for deadline-bounded poll().
    const int rw_fl = ::fcntl(req_write.get(), F_GETFL);
    const int rr_fl = ::fcntl(resp_read.get(), F_GETFL);
    if (rw_fl < 0 || rr_fl < 0 ||
        ::fcntl(req_write.get(), F_SETFL, rw_fl | O_NONBLOCK) < 0 ||
        ::fcntl(resp_read.get(), F_SETFL, rr_fl | O_NONBLOCK) < 0) {
        int status = 0;
        (void)terminate_and_reap(child, child_pidfd.get(), status);
        wipe_bytes(raw_request);
        return fail(EIO, "failed to configure database worker pipes");
    }

    std::size_t req_sent = 0;
    bool req_done = false;
    bool resp_eof = false;
    bool child_exited = false;
    bool timed_out = false;
    bool protocol_error = false;
    int status = 0;

    std::vector<std::uint8_t> raw_response;
    raw_response.reserve(4096);

    while (!resp_eof || !child_exited) {
        if (expired(deadline)) {
            timed_out = true;
            break;
        }
        const auto now = Clock::now();
        const auto rem =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const int poll_ms = static_cast<int>(std::min<long long>(INT_MAX, std::max<long long>(1, rem + 1)));

        pollfd fds[3] = {
            {req_done ? -1 : req_write.get(), POLLOUT, 0},
            {resp_eof ? -1 : resp_read.get(), static_cast<short>(POLLIN | POLLHUP | POLLERR), 0},
            {child_exited ? -1 : child_pidfd.get(), POLLIN, 0}
        };

        const int rc = ::poll(fds, 3, poll_ms);
        if (rc < 0) {
            if (errno == EINTR) continue;
            protocol_error = true;
            break;
        }
        if (rc == 0) {
            timed_out = true;
            break;
        }

        if (!req_done && (fds[0].revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL))) {
            while (req_sent < raw_request.size()) {
                const ssize_t n = ::write(req_write.get(),
                                          raw_request.data() + req_sent,
                                          raw_request.size() - req_sent);
                if (n > 0) {
                    req_sent += static_cast<std::size_t>(n);
                    continue;
                }
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                // EPIPE/ERR: stop writing (worker may have exited early).
                req_done = true;
                req_write.reset();
                break;
            }
            if (!req_done && req_sent == raw_request.size()) {
                req_done = true;
                req_write.reset();
            }
        }

        if (!resp_eof && (fds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            if (fds[1].revents & POLLNVAL) {
                protocol_error = true;
                break;
            }
            std::uint8_t buf[8192];
            for (;;) {
                const ssize_t n = ::read(resp_read.get(), buf, sizeof(buf));
                if (n > 0) {
                    const auto count = static_cast<std::size_t>(n);
                    if (count > MAX_DB_WORKER_RESPONSE_BYTES - raw_response.size()) {
                        protocol_error = true;
                        break;
                    }
                    raw_response.insert(raw_response.end(), buf, buf + count);
                    continue;
                }
                if (n == 0) {
                    resp_eof = true;
                    break;
                }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                protocol_error = true;
                break;
            }
            secure_zero(buf, sizeof(buf));
        }

        if (protocol_error) break;

        if (!child_exited && (fds[2].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            pid_t waited = -1;
            do {
                waited = ::waitpid(child, &status, WNOHANG);
            } while (waited < 0 && errno == EINTR);
            if (waited == child) {
                child_exited = true;
            } else if (waited < 0) {
                protocol_error = true;
                break;
            }
        }
    }

    wipe_bytes(raw_request);
    req_write.reset();

    if (!child_exited) {
        (void)terminate_and_reap(child, child_pidfd.get(), status);
    }
    resp_read.reset();
    child_pidfd.reset();

    if (timed_out) {
        wipe_bytes(raw_response);
        return fail(ETIMEDOUT, "database worker timed out");
    }
    if (protocol_error || !resp_eof || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        wipe_bytes(raw_response);
        if (!protocol_error && WIFEXITED(status) && WEXITSTATUS(status) == 14) {
            return fail(EPERM, "database worker resource limits could not be enforced");
        }
        return fail(EIO, "database worker failed or exited abnormally");
    }

    DbWorkerResponse decoded;
    const bool valid = decode_db_worker_response(
        raw_response.data(), raw_response.size(),
        request.request_id, request.correlation_id,
        decoded, proto_error);
    wipe_bytes(raw_response);

    if (!valid) {
        decoded.wipe();
        return fail(EIO, "database worker returned an invalid response");
    }

    DatabaseWorkerExecutionResult out;
    out.ok = decoded.ok;
    out.error = decoded.error_code;
    out.error_message = std::move(decoded.error_message);
    out.columns = std::move(decoded.columns);
    out.rows = std::move(decoded.rows);
    out.result_bytes = decoded.result_bytes;
    out.vm_instructions_used = decoded.vm_instructions_used;
    decoded.wipe();
    return out;
}

}  // namespace

PinnedWorkerExecutable::PinnedWorkerExecutable(PinnedWorkerExecutable&& other) noexcept
    : fd_(std::move(other.fd_)), dev_(other.dev_), ino_(other.ino_), size_(other.size_) {
    other.dev_ = 0;
    other.ino_ = 0;
    other.size_ = 0;
}

PinnedWorkerExecutable& PinnedWorkerExecutable::operator=(PinnedWorkerExecutable&& other) noexcept {
    if (this != &other) {
        fd_ = std::move(other.fd_);
        dev_ = other.dev_;
        ino_ = other.ino_;
        size_ = other.size_;
        other.dev_ = 0;
        other.ino_ = 0;
        other.size_ = 0;
    }
    return *this;
}

std::optional<PinnedWorkerExecutable> PinnedWorkerExecutable::open(
    const std::string& path, std::string& error) noexcept {
    error.clear();
    if (path.empty() || path.front() != '/' || has_ascii_control(path)) {
        error = "worker executable path must be an absolute path without control characters";
        return std::nullopt;
    }

    open_how how{};
    how.flags = O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;

    int raw_fd = -1;
    for (int attempt = 0; attempt < 8; ++attempt) {
        raw_fd = static_cast<int>(
            ::syscall(SYS_openat2, AT_FDCWD, path.c_str(), &how, sizeof(how)));
        if (raw_fd >= 0 || (errno != EINTR && errno != EAGAIN)) break;
    }
    if (raw_fd < 0) {
        error = "failed to open worker executable safely";
        return std::nullopt;
    }

    UniqueFd fd(raw_fd);
    struct stat st {};
    if (::fstat(fd.get(), &st) != 0 || !valid_executable_stat(st)) {
        error = "worker executable failed ownership, permission, or type checks";
        return std::nullopt;
    }

    return PinnedWorkerExecutable(
        std::move(fd), st.st_dev, st.st_ino, static_cast<std::uint64_t>(st.st_size));
}

DatabaseWorkerExecutionResult DatabaseGrantAccess::execute_in_worker(
    const DatabaseGrant& grant,
    const PinnedWorkerExecutable& worker_exe,
    const DatabaseWorkerExecutionRequest& request,
    Clock::time_point deadline) {
    DatabaseSnapshotResult snap = create_database_snapshot(grant, deadline);
    if (!snap.ok || !snap.snapshot.has_value()) {
        return fail(snap.error ? snap.error : EIO,
                    snap.error_message.empty() ? "database snapshot failed" : snap.error_message);
    }
    return run_snapshot_in_worker(*snap.snapshot, worker_exe, request, deadline, true);
}

DatabaseWorkerExecutionRequest DatabaseGrantAccess::build_request(
    const DatabaseGrant& grant,
    const Limits& limits,
    const std::string& request_id,
    const std::string& correlation_id) {
    DatabaseWorkerExecutionRequest req;
    req.request_id = request_id;
    req.correlation_id = correlation_id;
    req.sql = grant.sql_;
    req.parameters = grant.parameters_;
    req.allowed_tables = grant.allowed_tables_;
    req.limits = limits;
    return req;
}

DatabaseWorkerExecutionResult isolated_database_query(
    const DatabaseGrant& grant,
    const PinnedWorkerExecutable& worker_exe,
    const Limits& limits,
    const ExecutionTicket& ticket,
    const std::string& correlation_id,
    Clock::time_point deadline) {
    if (!ticket.consume("database.query")) {
        return fail(EPERM, "execution ticket is missing, used, or for another tool");
    }
    DatabaseWorkerExecutionRequest req =
        DatabaseGrantAccess::build_request(grant, limits, ticket.request_id(), correlation_id);
    DatabaseWorkerExecutionResult result =
        DatabaseGrantAccess::execute_in_worker(grant, worker_exe, req, deadline);
    secure_wipe_string(req.sql);
    secure_wipe_parameters(req.parameters);
    if (req.allowed_tables.has_value()) {
        for (std::string& t : *req.allowed_tables) secure_wipe_string(t);
        req.allowed_tables->clear();
        req.allowed_tables.reset();
    }
    return result;
}

#ifdef AEGIS_TESTING
DatabaseWorkerExecutionResult execute_database_in_worker(
    const DatabaseGrant& grant,
    const PinnedWorkerExecutable& worker_exe,
    const DatabaseWorkerExecutionRequest& request,
    Clock::time_point deadline) {
    return DatabaseGrantAccess::execute_in_worker(grant, worker_exe, request, deadline);
}

DatabaseWorkerExecutionResult execute_database_in_worker(
    const DatabaseGrant& grant,
    const PinnedWorkerExecutable& worker_exe,
    const DatabaseWorkerExecutionRequest& request) {
    return execute_database_in_worker(
        grant, worker_exe, request, Clock::now() + DATABASE_TIMEOUT);
}
DatabaseWorkerExecutionResult execute_snapshot_in_worker_for_test(
    const DatabaseSnapshot& snapshot,
    const PinnedWorkerExecutable& worker_exe,
    const DatabaseWorkerExecutionRequest& request,
    Clock::time_point deadline,
    bool require_namespaces) {
    return run_snapshot_in_worker(
        snapshot, worker_exe, request, deadline, require_namespaces);
}
#endif

}  // namespace aegis
