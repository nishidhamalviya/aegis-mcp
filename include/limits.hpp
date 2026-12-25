#pragma once
#include <cstdint>
#include <string>

namespace aegis {
inline constexpr std::uint64_t MIN_CPU_SECONDS = 1;
inline constexpr std::uint64_t MAX_CPU_SECONDS = 60;
inline constexpr std::uint64_t MIN_MEMORY_MB = 64;
inline constexpr std::uint64_t MAX_MEMORY_MB = 2048;
inline constexpr std::uint64_t MIN_MAX_PROCESSES = 1;
inline constexpr std::uint64_t MAX_MAX_PROCESSES = 256;
inline constexpr std::uint64_t MIN_MAX_FILE_SIZE_KB = 1;
inline constexpr std::uint64_t MAX_MAX_FILE_SIZE_KB = 102400;
inline constexpr std::uint64_t MIN_MAX_OPEN_FILES = 4;
inline constexpr std::uint64_t MAX_MAX_OPEN_FILES = 256;

struct Limit {
    std::uint64_t value;
    // Set by a policy file: apply exactly this value or fail. Built-in defaults
    // are instead lowered to the inherited hard limit.
    bool required = false;
};
struct Limits {
    Limit cpu_seconds{1}, memory_mb{256}, max_processes{32}, max_file_size_kb{1024},
        max_open_files{16};
};
struct LimitEnforcementOptions {
    // Optional stricter caps for isolated workers that never fork or write
    // regular files. Policy validation (range, inherited hard limit, and
    // kernel enforcement probe) still runs on the configured limit first.
    bool forbid_processes = false;   // clamp RLIMIT_NPROC to 0 (<= max_processes)
    bool forbid_file_writes = false; // clamp RLIMIT_FSIZE to 0 (<= max_file_size_kb)
    std::uint64_t stack_bytes = 0;   // 0 leaves inherited RLIMIT_STACK unchanged
};

// Validates that every configured limit is within its allowed policy range.
bool validate_limits(const Limits& limits, std::string& detail);

// Validates policy ranges and verifies that required limits do not exceed the
// calling process's inherited hard limits (or root's unenforceable RLIMIT_NPROC).
// Does not modify any resource limit.
bool validate_limits_against_current(const Limits& limits, std::string& detail);

// Sets CPU, memory, process, file and core limits and reads them back. On success
// `detail` lists the values in force; on failure it says what could not be applied.
bool apply_limits(const Limits& limits, std::string& detail);
bool apply_limits(const Limits& limits, const LimitEnforcementOptions& options,
                  std::string& detail);
}
