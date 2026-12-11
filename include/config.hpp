#pragma once
#include "filesystem.hpp"
#include "limits.hpp"
#include <optional>
#include <string>
#include <vector>

namespace aegis {
struct Policy {
    // Unset: the file says nothing about the filesystem. Empty: grant nothing.
    std::optional<std::vector<AllowedDir>> read_only;
    Limits limits;
};
// Reads and validates a JSON policy file. On failure returns false with a reason
// in `error` and leaves `out` untouched.
bool load_policy(const std::string& path, Policy& out, std::string& error);

// Replaces control and non-ASCII bytes, so file content cannot drive a terminal.
std::string printable(const std::string& text);
}
