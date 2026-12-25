#pragma once
#include "filesystem.hpp"
#include "limits.hpp"
#include <optional>
#include <string>
#include <vector>

namespace aegis {
struct AllowedDatabase {
    std::string path;
    dev_t dev;
    ino_t ino;
    // Optional explicit table allowlist:
    // - std::nullopt (omitted): any real non-virtual, non-shadow, non-sqlite_*
    //   table in schema "main".
    // - engaged empty vector ([]): deny access to all tables.
    // - non-empty vector: permit only the listed tables.
    std::optional<std::vector<std::string>> allowed_tables{};
};

struct AllowedShellCommand {
    std::string executable;
    dev_t dev = 0;
    ino_t ino = 0;
    std::size_t max_args = 0;
    // When max_args > 0, allowed_args MUST be non-empty; every argument must
    // exactly match an entry here (no wildcard/unconstrained argument execution).
    std::vector<std::string> allowed_args{};
    bool allow_stdin = false;
};

struct Policy {
    // Unset: the file says nothing about the filesystem. Empty: grant nothing.
    std::optional<std::vector<AllowedDir>> read_only;
    std::optional<std::vector<AllowedDatabase>> database_read_only;
    std::optional<std::vector<AllowedShellCommand>> shell_commands;
    Limits limits;
};
// Reads and validates a JSON policy file. On failure returns false with a reason
// in `error` and leaves `out` untouched.
bool load_policy(const std::string& path, Policy& out, std::string& error);

// Replaces control and non-ASCII bytes, so file content cannot drive a terminal.
std::string printable(const std::string& text);
}
