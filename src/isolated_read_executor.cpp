#include "isolated_read_executor.hpp"

#include "limits.hpp"
#include "namespaces.hpp"
#include "parent_death.hpp"
#include "filesystem.hpp"

#include <seccomp.h>

#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/poll.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <system_error>
#include <algorithm>
#include <array>
#include <vector>
#include <chrono>
#include <climits>

namespace aegis {
namespace {

constexpr std::uint32_t RESPONSE_MAGIC = 0x41454752;
constexpr int WORKER_TIMEOUT_MS = 10000;

struct ResponseHeader {
    std::uint32_t magic;
    std::uint32_t length;
    std::int32_t error;
    std::uint8_t ok;
    std::uint8_t truncated;
    std::uint8_t reserved[2];
};

bool write_all(int fd, const void* data, std::size_t size) {
    const auto* p = static_cast<const unsigned char*>(data);
    while (size) {
        const ssize_t n = ::write(fd, p, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        size -= static_cast<std::size_t>(n);
    }
    return true;
}

int open_pidfd(pid_t pid) {
#ifdef __NR_pidfd_open
    return static_cast<int>(::syscall(__NR_pidfd_open, pid, 0));
#else
    errno = ENOSYS;
    return -1;
#endif
}

bool signal_pidfd(int pidfd, int signal_number) {
#ifdef __NR_pidfd_send_signal
    return ::syscall(__NR_pidfd_send_signal, pidfd,
                     signal_number, nullptr, 0) == 0;
#else
    (void)pidfd;
    (void)signal_number;
    errno = ENOSYS;
    return false;
#endif
}

struct CleanupResult {
    bool signalled = false;
    bool exited = false;
    bool reaped = false;
    int error = 0;
    int status = 0;
};

// Bounded cleanup. A child stuck in uninterruptible kernel sleep may not
// exit within the deadline; callers must not assume it was reaped.
CleanupResult terminate_and_reap(pid_t child, int pidfd) {
    CleanupResult result;

    if (pidfd >= 0) {
        if (signal_pidfd(pidfd, SIGKILL)) {
            result.signalled = true;
        } else {
            const int signal_error = errno;
            if (signal_error != ESRCH) {
                if (::kill(child, SIGKILL) == 0) {
                    result.signalled = true;
                } else if (errno != ESRCH) {
                    result.error = errno;
                }
            }
        }
    } else {
        if (::kill(child, SIGKILL) == 0) {
            result.signalled = true;
        } else if (errno != ESRCH) {
            result.error = errno;
        }
    }

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(1);

    for (;;) {
        if (pidfd >= 0) {
            pollfd monitor{pidfd, POLLIN, 0};
            const int rc = ::poll(&monitor, 1, 0);

            if (rc > 0 &&
                (monitor.revents & (POLLIN | POLLHUP | POLLERR))) {
                result.exited = true;
            } else if (rc < 0 && errno != EINTR && result.error == 0) {
                result.error = errno;
            }
        }

        pid_t waited;
        do {
            waited = ::waitpid(child, &result.status, WNOHANG);
        } while (waited < 0 && errno == EINTR);

        if (waited == child) {
            result.exited = true;
            result.reaped = true;
            break;
        }
        if (waited < 0) {
            if (result.error == 0) result.error = errno;
            break;
        }

        if (result.exited ||
            std::chrono::steady_clock::now() >= deadline) {
            break;
        }

        ::poll(nullptr, 0, 10);
    }

    return result;
}

bool install_worker_filter(int grant_fd, int response_fd) {
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ERRNO(EPERM));
    if (!ctx) return false;

    bool ok = true;
    auto allow = [&](int syscall_nr) {
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, syscall_nr, 0) != 0)
            ok = false;
    };

    auto allow_fd = [&](int syscall_nr, int fd) {
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, syscall_nr, 1,
                             SCMP_A0(SCMP_CMP_EQ, static_cast<scmp_datum_t>(fd))) != 0)
            ok = false;
    };

    allow_fd(SCMP_SYS(pread64), grant_fd);
    allow_fd(SCMP_SYS(write), response_fd);

    allow(SCMP_SYS(brk));
    allow(SCMP_SYS(mmap));
    allow(SCMP_SYS(munmap));
    allow(SCMP_SYS(mprotect));
    allow(SCMP_SYS(madvise));
    allow(SCMP_SYS(rt_sigreturn));
    allow(SCMP_SYS(exit_group));

    if (ok && seccomp_load(ctx) != 0) ok = false;
    seccomp_release(ctx);
    return ok;
}

bool close_supervisor_unneeded(int grant_fd, int response_fd,
                               int gateway_pidfd) {
#ifdef SYS_close_range
    std::array<unsigned int, 6> keep{
        0U, 1U, 2U,
        static_cast<unsigned int>(grant_fd),
        static_cast<unsigned int>(response_fd),
        static_cast<unsigned int>(gateway_pidfd)
    };
    std::sort(keep.begin(), keep.end());

    for (std::size_t i = 1; i < keep.size(); ++i) {
        if (keep[i] == keep[i - 1]) return false;
    }

    unsigned int first = 0;
    for (unsigned int fd : keep) {
        if (first < fd &&
            ::syscall(SYS_close_range, first, fd - 1, 0) != 0)
            return false;
        first = fd + 1;
    }
    return ::syscall(SYS_close_range, first, ~0U, 0) == 0;
#else
    (void)grant_fd;
    (void)response_fd;
    (void)gateway_pidfd;
    return false;
#endif
}

bool close_unneeded(int keep_a, int keep_b, int keep_c) {
    std::array<int, 3> keep{keep_a, keep_b, keep_c};
    std::sort(keep.begin(), keep.end());

    if (keep.front() < 3 || keep[0] == keep[1] || keep[1] == keep[2])
        return false;

#ifdef SYS_close_range
    unsigned int first = 0;
    for (int fd : keep) {
        if (first < static_cast<unsigned int>(fd) &&
            ::syscall(SYS_close_range, first,
                      static_cast<unsigned int>(fd - 1), 0) != 0)
            return false;
        first = static_cast<unsigned int>(fd + 1);
    }
    return ::syscall(SYS_close_range, first, ~0U, 0) == 0;
#else
    return false;
#endif
}

[[noreturn]] void worker(const ReadGrant& grant, int grant_fd,
                         int response_fd, int supervisor_pidfd, const Limits& limits,
                         const std::string& host_pid,
                         const std::string& host_net) {

    if (!die_with_parent(supervisor_pidfd) ||
        !pid_isolated(host_pid) ||
        !network_isolated(host_net) ||
        !close_unneeded(grant_fd, response_fd, supervisor_pidfd)) {
        _exit(20);
    }

    ::close(STDIN_FILENO);
    ::close(STDOUT_FILENO);
    ::close(STDERR_FILENO);

    std::string detail;
    if (!apply_limits(limits, detail)) _exit(21);

    const FsResult fs = restrict_filesystem_empty();
    if (fs.status != FsStatus::Applied) _exit(22);

    if (!install_worker_filter(grant_fd, response_fd)) _exit(23);

    // The authorized descriptor is the only file descriptor available to read.
    // The worker returns a bounded binary response; it never serializes JSON.
    ReadResult result = read_bounded(grant);

    if (result.content.size() > MAX_READ_BYTES + 1) _exit(24);

    ResponseHeader header{
        RESPONSE_MAGIC,
        static_cast<std::uint32_t>(result.content.size()),
        result.error,
        static_cast<std::uint8_t>(result.ok),
        static_cast<std::uint8_t>(result.truncated),
        {0, 0}
    };

    if (!write_all(response_fd, &header, sizeof(header)) ||
        (!result.content.empty() &&
         !write_all(response_fd, result.content.data(), result.content.size())))
        _exit(25);

    _exit(0);
}

} // namespace

namespace {

[[noreturn]] void supervisor(const ReadGrant& grant, int grant_fd,
                             int response_fd, int gateway_pidfd, const Limits& limits,
                             const std::string& host_pid,
                             const std::string& host_net) {
    if (!die_with_parent(gateway_pidfd)) _exit(30);

    // Namespace setup logs to stdout; never let them enter the gateway protocol.
    const int null_fd = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (null_fd < 0 || ::dup2(null_fd, STDOUT_FILENO) < 0 ||
        ::dup2(null_fd, STDERR_FILENO) < 0)
        _exit(31);
    if (null_fd > STDERR_FILENO) ::close(null_fd);

    if (!close_supervisor_unneeded(grant_fd, response_fd, gateway_pidfd))
        _exit(31);

    const Namespaces ns = isolate();
    if (ns.mapping_failed || ns.private_failed || ns.unverified ||
        !ns.user || !ns.mount || !ns.net || !ns.pid)
        _exit(32);

    // Namespace and credential transitions can clear the parent-death signal.
    if (!die_with_parent(gateway_pidfd)) _exit(33);

    const int supervisor_pidfd = open_pidfd(::getpid());
    if (supervisor_pidfd < 0) _exit(34);

    const pid_t child = ::fork();
    if (child < 0) _exit(35);

    if (child == 0) {
        ::close(gateway_pidfd);
        worker(grant, grant_fd, response_fd, supervisor_pidfd, limits,
               host_pid, host_net);
    }

    ::close(response_fd);
    int status = 0;
    pid_t waited;
    do {
        waited = ::waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);

    ::close(supervisor_pidfd);
    _exit(waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0
              ? 0 : 36);
}

} // namespace

ReadResult isolated_read_bounded(const ReadGrant& grant, const Limits& limits) {
    ReadResult failure;
    failure.error = EPERM;
    failure.error_message = "isolated read failed";

    const int grant_fd = grant.file_.get();
    if (grant_fd < 3) return failure;

    const std::string host_pid = pid_identity();
    const std::string host_net = net_identity();
    if (host_pid.empty() || host_net.empty()) return failure;

    int pipefd[2];
    if (::pipe2(pipefd, O_CLOEXEC) != 0) {
        failure.error = errno;
        failure.error_message = "cannot create worker response pipe";
        return failure;
    }

    const int gateway_pidfd = open_pidfd(::getpid());
    if (gateway_pidfd < 0) {
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        failure.error = errno;
        failure.error_message = "pidfd support is required";
        return failure;
    }

    const pid_t child = ::fork();
    if (child < 0) {
        failure.error = errno;
        ::close(gateway_pidfd);
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        failure.error_message = "cannot start isolation supervisor";
        return failure;
    }

    if (child == 0) {
        ::close(pipefd[0]);
        supervisor(grant, grant_fd, pipefd[1], gateway_pidfd, limits,
                   host_pid, host_net);
    }

    ::close(pipefd[1]);
    ::close(gateway_pidfd);

    const int supervisor_pidfd = open_pidfd(child);
    if (supervisor_pidfd < 0) {
        const int saved_errno = errno;

        const CleanupResult cleanup = terminate_and_reap(child, -1);

        ::close(pipefd[0]);
        failure.error = saved_errno;
        failure.error_message = cleanup.reaped
            ? "cannot monitor isolation supervisor"
            : "cannot monitor isolation supervisor; cleanup incomplete";
        return failure;
    }

    // The response descriptor is nonblocking. One absolute deadline covers
    // receiving the complete frame AND observing supervisor termination.
    const int pipe_flags = ::fcntl(pipefd[0], F_GETFL);
    if (pipe_flags < 0 ||
        ::fcntl(pipefd[0], F_SETFL, pipe_flags | O_NONBLOCK) < 0) {
        const int saved_errno = errno;
        const CleanupResult cleanup =
            terminate_and_reap(child, supervisor_pidfd);

        ::close(pipefd[0]);
        ::close(supervisor_pidfd);
        failure.error = saved_errno;
        failure.error_message = cleanup.reaped
            ? "cannot configure nonblocking response pipe"
            : "cannot configure nonblocking response pipe; supervisor cleanup incomplete";
        return failure;
    }

    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() +
                          std::chrono::milliseconds(WORKER_TIMEOUT_MS);
    constexpr std::size_t MAX_RESPONSE =
        sizeof(ResponseHeader) + MAX_READ_BYTES;

    std::vector<unsigned char> response;
    response.reserve(MAX_RESPONSE);
    bool pipe_eof = false;
    bool supervisor_exited = false;
    bool protocol_error = false;
    bool timed_out = false;
    bool cleanup_incomplete = false;
    int status = 0;

    auto stop_supervisor = [&]() {
        if (supervisor_exited) return;

        const CleanupResult cleanup =
            terminate_and_reap(child, supervisor_pidfd);
        supervisor_exited = cleanup.reaped;
        if (cleanup.reaped) {
            status = cleanup.status;
        } else {
            cleanup_incomplete = true;
            protocol_error = true;
            if (cleanup.error != 0) {
                failure.error = cleanup.error;
            }
        }
    };

    while (!pipe_eof || !supervisor_exited) {
        const auto now = Clock::now();
        if (now >= deadline) {
            timed_out = true;
            break;
        }

        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - now).count();
        const int timeout_ms = static_cast<int>(
            std::min<long long>(INT_MAX, std::max<long long>(1, remaining + 1)));

        pollfd fds[2] = {
            {pipe_eof ? -1 : pipefd[0],
             static_cast<short>(POLLIN | POLLHUP | POLLERR), 0},
            {supervisor_exited ? -1 : supervisor_pidfd, POLLIN, 0}
        };

        const int polled = ::poll(fds, 2, timeout_ms);
        if (polled < 0) {
            if (errno == EINTR) continue;
            protocol_error = true;
            break;
        }
        if (polled == 0) {
            timed_out = true;
            break;
        }

        if (fds[0].revents & POLLNVAL) {
            protocol_error = true;
            break;
        }

        if (!pipe_eof &&
            (fds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            unsigned char buffer[8192];

            for (;;) {
                const ssize_t n = ::read(pipefd[0], buffer, sizeof(buffer));
                if (n > 0) {
                    const auto count = static_cast<std::size_t>(n);
                    if (count > MAX_RESPONSE - response.size()) {
                        protocol_error = true;
                        break;
                    }
                    response.insert(response.end(), buffer, buffer + count);
                    continue;
                }

                if (n == 0) {
                    pipe_eof = true;
                    break;
                }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;

                protocol_error = true;
                break;
            }
        }

        if (protocol_error) break;

        if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            pid_t waited;
            do {
                waited = ::waitpid(child, &status, WNOHANG);
            } while (waited < 0 && errno == EINTR);

            if (waited == child) {
                supervisor_exited = true;
            } else if (waited < 0) {
                protocol_error = true;
                break;
            }
        } else if (fds[1].revents & POLLNVAL) {
            protocol_error = true;
            break;
        }
    }

    if (timed_out || protocol_error) {
        stop_supervisor();
    }

    ::close(pipefd[0]);
    ::close(supervisor_pidfd);

    if (timed_out) {
        failure.error = ETIMEDOUT;
        failure.error_message = cleanup_incomplete
            ? "isolated worker timed out; supervisor cleanup incomplete"
            : "isolated worker timed out";
        return failure;
    }

    if (protocol_error || !pipe_eof || !supervisor_exited ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        response.size() < sizeof(ResponseHeader)) {
        if (failure.error == 0 || failure.error == EPERM) {
            failure.error = EIO;
        }
        failure.error_message = cleanup_incomplete
            ? "isolated worker failed or returned an invalid response; supervisor cleanup incomplete"
            : "isolated worker failed or returned an invalid response";
        return failure;
    }

    ResponseHeader header{};
    std::memcpy(&header, response.data(), sizeof(header));

    const bool flags_valid =
        header.ok <= 1 &&
        header.truncated <= 1 &&
        header.reserved[0] == 0 &&
        header.reserved[1] == 0;

    const bool length_valid =
        header.length <= MAX_READ_BYTES &&
        response.size() == sizeof(ResponseHeader) + header.length;

    const bool result_valid =
        (header.ok == 1 && header.error == 0 &&
         (header.truncated == 0 || header.length == MAX_READ_BYTES)) ||
        (header.ok == 0 && header.error > 0 &&
         header.length == 0 && header.truncated == 0);

    if (header.magic != RESPONSE_MAGIC || !flags_valid ||
        !length_valid || !result_valid) {
        failure.error = EIO;
        failure.error_message = "isolated worker returned a malformed response";
        return failure;
    }

    ReadResult result;
    result.ok = header.ok != 0;
    result.truncated = header.truncated != 0;
    result.error = header.error;

    if (header.length != 0) {
        const auto* content =
            reinterpret_cast<const char*>(response.data() + sizeof(ResponseHeader));
        result.content.assign(content, header.length);
    }

    if (!result.ok) {
        result.error_message = std::error_code(
            result.error, std::system_category()).message();
    }

    return result;
}

} // namespace aegis
