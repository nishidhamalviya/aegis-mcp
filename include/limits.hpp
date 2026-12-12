#pragma once
#include <cstdint>
#include <string>

namespace aegis {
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
// Sets CPU, memory, process, file and core limits and reads them back. On success
// `detail` lists the values in force; on failure it says what could not be applied.
bool apply_limits(const Limits& limits, std::string& detail);
}
