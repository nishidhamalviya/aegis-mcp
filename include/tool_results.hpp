#pragma once

#include "database_types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace aegis {

// Listing bounds: at most this many entries, and at most 64 KiB of worker payload.
constexpr std::size_t MAX_LIST_ENTRIES = 1000;
// Aggregate bound: each entry costs its name length plus 2 (type and terminator).
constexpr std::size_t MAX_LIST_BYTES = 64 * 1024;
constexpr std::size_t MAX_NAME_BYTES = 255;

struct FileMetadata {
    std::string type;  // "file" or "directory"
    std::uint32_t mode = 0;  // rwx permission bits only (0777)
    std::uint64_t size = 0;
    std::int64_t modified_seconds = 0;
};

struct DirectoryEntry {
    std::string name;  // raw bytes; not necessarily UTF-8
    std::string type;  // "file", "directory", "symlink" or "other"
};

// True for a single well-formed path component with a known type.
inline bool valid_entry(const DirectoryEntry& entry) {
    const std::string& name = entry.name;
    return !name.empty() && name.size() <= MAX_NAME_BYTES && name != "." && name != ".." &&
           name.find('/') == std::string::npos && name.find('\0') == std::string::npos &&
           (entry.type == "file" || entry.type == "directory" ||
            entry.type == "symlink" || entry.type == "other");
}

struct StatResult {
    bool ok = false;
    FileMetadata metadata;
};

struct ListResult {
    bool ok = false;
    bool truncated = false;  // which entries were kept is filesystem-order dependent
    std::vector<DirectoryEntry> entries;
};

struct DatabaseQueryOutput {
    std::vector<std::string> columns;
    std::vector<std::vector<DatabaseParameter>> rows;
    std::size_t result_bytes = 0;
    std::uint64_t vm_instructions_used = 0;
};

enum class ShellFailureKind {
    None,
    InvalidGrant,
    TicketInvalid,
    Timeout,
    SetupFailed,
    ExecFailed,
    Signaled,
    OutputOverflow,
    IoError
};

struct ShellResult {
    bool ok = false;
    int error = 0;
    std::string error_message;
    ShellFailureKind failure_kind = ShellFailureKind::None;
    int exit_code = 0;
    int term_signal = 0;
    std::string stdout_data;
    std::string stderr_data;
};

}  // namespace aegis
