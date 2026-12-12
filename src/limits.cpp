#include "limits.hpp"
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>

namespace aegis {
namespace {
// `unit` converts the policy's unit into the kernel's. `now` receives the result.
bool set(__rlimit_resource_t what, const char* name, Limit limit, rlim_t unit,
         std::string& detail, rlim_t* now_value = nullptr) {
    rlimit now{};
    const auto failed = [&](const std::string& why) {
        detail = std::string(name) + "=" + std::to_string(limit.value) + " " + why;
        return false;
    };
    if (getrlimit(what, &now)) return failed("cannot be read");
    rlim_t want = limit.value * unit;
    if (want > now.rlim_max) {
        if (limit.required) return failed("exceeds the inherited hard limit");
        want = now.rlim_max;
    }
    const rlimit both{want, want};
    if (setrlimit(what, &both) || getrlimit(what, &now)) return failed("cannot be set");
    if (now.rlim_cur != want || now.rlim_max != want) return failed("did not read back");
    detail += std::string(detail.empty() ? "" : " ") + name + "=" + std::to_string(want / unit);
    if (now_value) *now_value = want;
    return true;
}
// The kernel ignores RLIMIT_NPROC for the real root user, whatever UID a user
// namespace shows. So try it: with a soft limit of 1, fork() must be refused.
bool processes_limit_bites() {
    rlimit now{};
    if (getrlimit(RLIMIT_NPROC, &now)) return false;
    const rlimit one{std::min<rlim_t>(1, now.rlim_max), now.rlim_max};
    if (setrlimit(RLIMIT_NPROC, &one)) return false;
    const pid_t child = fork();
    if (child == 0) _exit(0);
    const bool refused = child < 0 && errno == EAGAIN;
    if (child > 0)
        while (waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
    return !setrlimit(RLIMIT_NPROC, &now) && refused;
}
}  // namespace

bool apply_limits(const Limits& limits, std::string& detail) {
    constexpr rlim_t kib = 1024, mib = 1024 * kib;
    detail.clear();
    rlim_t memory = 0;
    if (limits.max_processes.required && !processes_limit_bites()) {
        detail = "max_processes is not enforced for this user";
        return false;
    }
    // CPU: soft == hard, so the kernel sends SIGKILL at the limit. A lower soft limit
    // would send SIGXCPU, which kills a normal process (152) but is ignored by PID 1 of
    // a namespace (killed later, 137). SIGKILL behaves the same in both cases.
    if (!(set(RLIMIT_CPU, "cpu_seconds", limits.cpu_seconds, 1, detail) &&
          set(RLIMIT_AS, "memory_mb", limits.memory_mb, mib, detail, &memory) &&
          set(RLIMIT_NPROC, "max_processes", limits.max_processes, 1, detail) &&
          set(RLIMIT_NOFILE, "max_open_files", limits.max_open_files, 1, detail) &&
          set(RLIMIT_FSIZE, "max_file_size_kb", limits.max_file_size_kb, kib, detail) &&
          set(RLIMIT_CORE, "core", {0}, 1, detail)))
        return false;
    // Prove the memory limit bites: we already use some of it, so this cannot fit.
    void* p = mmap(nullptr, memory, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) munmap(p, memory);
    if (p != MAP_FAILED || errno != ENOMEM) {
        detail = "memory limit is not enforced";
        return false;
    }
    return true;
}
}  // namespace aegis
