// The real isolated worker: what each tool profile refuses, and its time and CPU bounds.
#include "isolated_read_executor.hpp"
#include "limits.hpp"
#include "test_check.hpp"

#include <dirent.h>
#include <linux/landlock.h>
#include <sched.h>
#include <sys/prctl.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>

using aegis::ReadResult;
using aegis::WorkerProfile;
using namespace std::chrono_literals;

namespace {

char refused(long rc) { return rc == -1 && errno == EPERM ? '1' : '0'; }

int open_descriptors() {
    int count = 0;
    DIR* dir = ::opendir("/proc/self/fd");
    REQUIRE(dir != nullptr);
    while (::readdir(dir)) ++count;
    ::closedir(dir);
    return count;
}

// One character per forbidden operation: '1' means refused with EPERM.
ReadResult probe(WorkerProfile profile, int fd, int response_fd) {
    char byte[512];
    struct stat info {};
    std::string out;
    out += refused(::syscall(SYS_openat, AT_FDCWD, "/etc/passwd", O_RDONLY));
    out += refused(::syscall(SYS_socket, AF_INET, SOCK_STREAM, 0));
    out += refused(::syscall(SYS_execve, "/bin/true", nullptr, nullptr));
    out += refused(::syscall(SYS_clone, SIGCHLD, nullptr, nullptr, nullptr, 0));
    out += refused(::syscall(SYS_fstat, response_fd, &info));
    out += refused(::syscall(SYS_write, fd, byte, 1));
    {
        void* exec_map = ::mmap(nullptr, 4096, PROT_READ | PROT_EXEC,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        out += (exec_map == MAP_FAILED && errno == EPERM) ? '1' : '0';
        if (exec_map != MAP_FAILED) ::munmap(exec_map, 4096);

        void* rw_map = ::mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        const bool rw_ok = (rw_map != MAP_FAILED);
        out += rw_ok ? '1' : '0';
        if (rw_ok) {
            out += (::mprotect(rw_map, 4096, PROT_READ | PROT_EXEC) == -1 && errno == EPERM)
                       ? '1' : '0';
            ::munmap(rw_map, 4096);
        } else {
            out += '0';
        }
    }
    {
        struct rlimit r{};
        out += (::getrlimit(RLIMIT_NPROC, &r) == 0 && r.rlim_cur == 0 && r.rlim_max == 0) ? '1' : '0';
        out += (::getrlimit(RLIMIT_FSIZE, &r) == 0 && r.rlim_cur == 0 && r.rlim_max == 0) ? '1' : '0';
        out += (::getrlimit(RLIMIT_CORE, &r) == 0 && r.rlim_cur == 0 && r.rlim_max == 0) ? '1' : '0';
        out += (::getrlimit(RLIMIT_STACK, &r) == 0 &&
                r.rlim_max <= 8ULL * 1024ULL * 1024ULL) ? '1' : '0';
    }
    if (profile != WorkerProfile::Read) out += refused(::syscall(SYS_pread64, fd, byte, 1, 0));
    if (profile != WorkerProfile::Stat) out += refused(::syscall(SYS_fstat, fd, &info));
    if (profile != WorkerProfile::List) out += refused(::syscall(SYS_getdents64, fd, byte, sizeof(byte)));
    ReadResult result;
    result.ok = true;
    result.content = out;
    return result;
}

ReadResult spin(int) {
    for (;;) asm volatile("");
}

// Exit status of the capability probe child.
constexpr int SUPPORTED = 0, UNSUPPORTED = 3, PROBE_ERROR = 1;

bool denied_or_missing(int error) {
    return error == EPERM || error == EACCES || error == ENOSYS || error == EINVAL ||
           error == ENOSPC || error == EOPNOTSUPP;
}

int unsupported(const char* what) {
    std::fprintf(stderr, "SKIP: unsupported environment: %s: %s\n", what,
                 std::strerror(errno));
    return denied_or_missing(errno) ? UNSUPPORTED : PROBE_ERROR;
}

bool write_file(const char* path, const std::string& text) {
    const int fd = ::open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const bool ok = ::write(fd, text.data(), text.size()) ==
                    static_cast<ssize_t>(text.size());
    const int saved = errno;
    ::close(fd);
    errno = saved;
    return ok;
}

// Asks the kernel directly, without the code under test, for each feature the
// worker needs. Only these outcomes may skip the test.
int probe_environment() {
    const long abi = ::syscall(__NR_landlock_create_ruleset, nullptr, 0,
                               LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) return unsupported("Landlock");
    if (abi < 5) {
        std::fprintf(stderr, "SKIP: unsupported environment: Landlock ABI %ld < 5\n", abi);
        return UNSUPPORTED;
    }
    if (::prctl(PR_GET_SECCOMP, 0, 0, 0, 0) < 0) return unsupported("seccomp");
    const long pidfd = ::syscall(SYS_pidfd_open, ::getpid(), 0);
    if (pidfd < 0) return unsupported("pidfd_open");
    ::close(static_cast<int>(pidfd));

    const std::string uid = std::to_string(::geteuid());
    const std::string gid = std::to_string(::getegid());
    if (::unshare(CLONE_NEWUSER) != 0) return unsupported("user namespace");
    if (!write_file("/proc/self/setgroups", "deny") ||
        !write_file("/proc/self/uid_map", uid + " " + uid + " 1") ||
        !write_file("/proc/self/gid_map", gid + " " + gid + " 1")) {
        return unsupported("user namespace ID mapping");
    }
    if (::unshare(CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID) != 0) {
        return unsupported("mount, network or PID namespace");
    }
    return SUPPORTED;
}

int environment_status() {
    const pid_t child = ::fork();
    REQUIRE(child >= 0);
    if (child == 0) _exit(probe_environment());
    int status = 0;
    REQUIRE(::waitpid(child, &status, 0) == child);
    REQUIRE(WIFEXITED(status));
    return WEXITSTATUS(status);
}

}  // namespace

int main() {
    const aegis::UniqueFd file(::open("/proc/self/exe", O_RDONLY | O_CLOEXEC));
    REQUIRE(file.valid());
    const aegis::Limits limits;

    const int environment = environment_status();
    if (environment == UNSUPPORTED) return 3;
    REQUIRE(environment == SUPPORTED);

    // On a supported host, a worker that cannot run is a failure, never a skip.
    const auto empty = [](int) { ReadResult r; r.ok = true; return r; };
    REQUIRE(aegis::run_isolated(file.get(), limits, WorkerProfile::Read, empty, 5s).ok);

    const int before = open_descriptors();
    for (const WorkerProfile profile :
         {WorkerProfile::Read, WorkerProfile::Stat, WorkerProfile::List}) {
        const auto result = aegis::run_isolated(
            file.get(), limits, profile,
            [&](int response) { return probe(profile, file.get(), response); }, 5s);
        CHECK(result.ok);
        CHECK_MSG(result.content == std::string(15, '1'), "probe: " + result.content);
    }

    // Worker cannot modify resource limits or query other PIDs via prlimit64.
    const auto modify_rlimit = [](int) {
        struct rlimit new_lim { 1024, 1024 };
        struct rlimit old_lim {};
        const bool set_denied =
            (::syscall(SYS_prlimit64, 0, RLIMIT_CORE, &new_lim, nullptr) == -1 && errno == EPERM);
        const bool swap_denied =
            (::syscall(SYS_prlimit64, 0, RLIMIT_CORE, &new_lim, &old_lim) == -1 && errno == EPERM);
        const bool other_pid_denied =
            (::syscall(SYS_prlimit64, 1, RLIMIT_CORE, nullptr, &old_lim) == -1 && errno == EPERM);
        ReadResult r;
        r.ok = true;
        r.content = (set_denied && swap_denied && other_pid_denied) ? "1" : "0";
        return r;
    };
    const auto no_set_rlimit =
        aegis::run_isolated(file.get(), limits, WorkerProfile::Read, modify_rlimit, 5s);
    CHECK(no_set_rlimit.ok && no_set_rlimit.content == "1");

    // Wall-clock timeout fires before the 1 s CPU limit.
    const auto slow =
        aegis::run_isolated(file.get(), limits, WorkerProfile::Read, spin, 200ms);
    CHECK(!slow.ok && slow.error == ETIMEDOUT && slow.content.empty());
    // CPU limit kills the worker long before the wall-clock timeout.
    const auto hot = aegis::run_isolated(file.get(), limits, WorkerProfile::Read, spin, 8s);
    CHECK(!hot.ok && hot.error != ETIMEDOUT && hot.content.empty());

    const auto big = [](int) {
        ReadResult r;
        r.ok = true;
        r.content.assign(64 * 1024 + 1, 'x');
        return r;
    };
    const auto oversized = aegis::run_isolated(file.get(), limits, WorkerProfile::Read, big, 5s);
    CHECK(!oversized.ok && oversized.content.empty());

    CHECK(open_descriptors() == before);
    CHECK(::waitpid(-1, nullptr, WNOHANG) == -1 && errno == ECHILD);
    return aegis_test::finish("tool sandbox tests");
}
