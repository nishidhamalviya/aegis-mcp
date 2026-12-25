#include "limits.hpp"
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <limits>

namespace aegis {
namespace {
constexpr rlim_t KIB = 1024;
constexpr rlim_t MIB = 1024 * KIB;

bool in_range(const char* name, Limit limit, std::uint64_t min, std::uint64_t max,
              std::string& detail) {
    if (limit.value < min || limit.value > max) {
        detail = std::string(name) + "=" + std::to_string(limit.value) +
                 " must be an integer from " + std::to_string(min) + " to " +
                 std::to_string(max);
        return false;
    }
    return true;
}

bool scale_limit(const char* name, Limit limit, rlim_t unit, rlim_t& out,
                 std::string& detail) {
    if (unit == 0 || limit.value > std::numeric_limits<rlim_t>::max() / unit) {
        detail = std::string(name) + "=" + std::to_string(limit.value) + " overflows";
        return false;
    }
    out = static_cast<rlim_t>(limit.value) * unit;
    return true;
}

bool check_hard_limit(__rlimit_resource_t what, const char* name, Limit limit,
                      rlim_t unit, std::string& detail) {
    rlim_t want = 0;
    if (!scale_limit(name, limit, unit, want, detail)) return false;
    rlimit now{};
    if (getrlimit(what, &now)) {
        detail = std::string(name) + "=" + std::to_string(limit.value) + " cannot be read";
        return false;
    }
    if (limit.required && want > now.rlim_max) {
        detail = std::string(name) + "=" + std::to_string(limit.value) +
                 " exceeds the inherited hard limit";
        return false;
    }
    return true;
}

// `unit` converts the policy's unit into the kernel's. `now_value` receives the result.
bool set(__rlimit_resource_t what, const char* name, Limit limit, rlim_t unit,
         std::string& detail, rlim_t* now_value = nullptr) {
    rlimit now{};
    const auto failed = [&](const std::string& why) {
        detail = std::string(name) + "=" + std::to_string(limit.value) + " " + why;
        return false;
    };
    rlim_t want = 0;
    if (!scale_limit(name, limit, unit, want, detail)) return false;
    if (getrlimit(what, &now)) return failed("cannot be read");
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

// Validates the policy limit against the inherited hard limit, then clamps the
// kernel limit strictly to 0 (no forks or no file writes) and verifies read-back.
bool set_clamped_zero(__rlimit_resource_t what, const char* name, Limit limit,
                      rlim_t unit, std::string& detail) {
    if (!check_hard_limit(what, name, limit, unit, detail)) return false;
    const rlimit zero{0, 0};
    rlimit now{};
    if (setrlimit(what, &zero) || getrlimit(what, &now)) {
        detail = std::string(name) + "=" + std::to_string(limit.value) + " cannot be set";
        return false;
    }
    if (now.rlim_cur != 0 || now.rlim_max != 0) {
        detail = std::string(name) + "=" + std::to_string(limit.value) + " did not read back";
        return false;
    }
    detail += std::string(detail.empty() ? "" : " ") + name + "=0";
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

bool validate_limits(const Limits& limits, std::string& detail) {
    detail.clear();
    return in_range("cpu_seconds", limits.cpu_seconds, MIN_CPU_SECONDS, MAX_CPU_SECONDS, detail) &&
           in_range("memory_mb", limits.memory_mb, MIN_MEMORY_MB, MAX_MEMORY_MB, detail) &&
           in_range("max_processes", limits.max_processes, MIN_MAX_PROCESSES, MAX_MAX_PROCESSES, detail) &&
           in_range("max_file_size_kb", limits.max_file_size_kb, MIN_MAX_FILE_SIZE_KB, MAX_MAX_FILE_SIZE_KB, detail) &&
           in_range("max_open_files", limits.max_open_files, MIN_MAX_OPEN_FILES, MAX_MAX_OPEN_FILES, detail);
}

bool validate_limits_against_current(const Limits& limits, std::string& detail) {
    if (!validate_limits(limits, detail)) return false;
    if (limits.max_processes.required && getuid() == 0) {
        detail = "max_processes is not enforced for this user";
        return false;
    }
    return check_hard_limit(RLIMIT_CPU, "cpu_seconds", limits.cpu_seconds, 1, detail) &&
           check_hard_limit(RLIMIT_AS, "memory_mb", limits.memory_mb, MIB, detail) &&
           check_hard_limit(RLIMIT_NPROC, "max_processes", limits.max_processes, 1, detail) &&
           check_hard_limit(RLIMIT_NOFILE, "max_open_files", limits.max_open_files, 1, detail) &&
           check_hard_limit(RLIMIT_FSIZE, "max_file_size_kb", limits.max_file_size_kb, KIB, detail);
}

bool apply_limits(const Limits& limits, std::string& detail) {
    return apply_limits(limits, LimitEnforcementOptions{}, detail);
}

bool apply_limits(const Limits& limits, const LimitEnforcementOptions& options,
                  std::string& detail) {
    if (!validate_limits(limits, detail)) return false;
    detail.clear();
    rlim_t memory = 0;
    if (limits.max_processes.required && !processes_limit_bites()) {
        detail = "max_processes is not enforced for this user";
        return false;
    }
    // CPU: soft == hard, so the kernel sends SIGKILL at the limit. A lower soft limit
    // would send SIGXCPU, which kills a normal process (152) but is ignored by PID 1 of
    // a namespace (killed later, 137). SIGKILL behaves the same in both cases.
    const bool ok =
        set(RLIMIT_CPU, "cpu_seconds", limits.cpu_seconds, 1, detail) &&
        set(RLIMIT_AS, "memory_mb", limits.memory_mb, MIB, detail, &memory) &&
        (options.forbid_processes
             ? set_clamped_zero(RLIMIT_NPROC, "max_processes", limits.max_processes, 1, detail)
             : set(RLIMIT_NPROC, "max_processes", limits.max_processes, 1, detail)) &&
        set(RLIMIT_NOFILE, "max_open_files", limits.max_open_files, 1, detail) &&
        (options.forbid_file_writes
             ? set_clamped_zero(RLIMIT_FSIZE, "max_file_size_kb", limits.max_file_size_kb, KIB, detail)
             : set(RLIMIT_FSIZE, "max_file_size_kb", limits.max_file_size_kb, KIB, detail)) &&
        set(RLIMIT_CORE, "core", {0}, 1, detail) &&
        (options.stack_bytes == 0 ||
         set(RLIMIT_STACK, "stack", {options.stack_bytes, false}, 1, detail));
    if (!ok) return false;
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
