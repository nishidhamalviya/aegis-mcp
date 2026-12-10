#include "limits.hpp"
#include <sys/mman.h>
#include <sys/resource.h>
#include <algorithm>
#include <cerrno>

namespace aegis {
namespace {
bool set(__rlimit_resource_t what, rlim_t soft, rlim_t hard) {
    rlimit now{};
    if (getrlimit(what, &now)) return false;
    const rlimit want{std::min(soft, now.rlim_max), std::min(hard, now.rlim_max)};
    if (setrlimit(what, &want) || getrlimit(what, &now)) return false;
    return now.rlim_cur == want.rlim_cur && now.rlim_max == want.rlim_max;
}
}  // namespace

bool apply_limits() {
    constexpr rlim_t mib = 1024 * 1024;
    // CPU: soft == hard, so the kernel sends SIGKILL at 1 s. A lower soft limit would
    // send SIGXCPU, which kills a normal process (152) but is ignored by PID 1 of a
    // namespace (killed later, 137). SIGKILL behaves the same in both cases.
    if (!(set(RLIMIT_CPU, 1, 1) && set(RLIMIT_AS, 256 * mib, 256 * mib) &&
          set(RLIMIT_NPROC, 32, 32) && set(RLIMIT_NOFILE, 16, 16) &&
          set(RLIMIT_FSIZE, mib, mib) && set(RLIMIT_CORE, 0, 0)))
        return false;
    // Prove the memory limit bites.
    void* p = mmap(nullptr, 512 * mib, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) { munmap(p, 512 * mib); return false; }
    return errno == ENOMEM;
}
}  // namespace aegis
