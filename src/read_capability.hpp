#pragma once

#include "filesystem.hpp"
#include "unique_fd.hpp"

#include <string>
#include <utility>

namespace aegis {

class AuthorizationResult;
struct Policy;
struct ReadResult;
struct Limits;
struct ToolRequest;
class ReadGrant;

// Production executor: reads through the authorized descriptor in an isolated worker.
// This function enforces the isolated read path, not Gateway audit ordering. Direct
// callers do not create or verify a durable Pending audit event.
[[nodiscard]] ReadResult isolated_read_bounded(const ReadGrant& grant, const Limits& limits);

// Declared here so that ReadGrant can befriend exactly these two functions.
[[nodiscard]] AuthorizationResult authorize_tool(const ToolRequest& request,
                                                 const Policy& policy);
[[nodiscard]] ReadResult read_bounded(const ReadGrant& grant);

// Permission to read exactly one already-opened regular file. This capability
// enforces descriptor-based filesystem access; it is not proof of audit approval
// and does not itself require a Gateway Pending event.
//
// Only authorize_tool() can create a grant from a descriptor.
// read_bounded() performs file-content reads; isolated_read_bounded() obtains the
// descriptor to pass it into the isolated worker. Move-only: a moved-from grant
// holds no descriptor, so reading through it fails with EBADF. The descriptor
// refers to the file authorized, even if its pathname is subsequently renamed,
// unlinked or replaced.
class ReadGrant {
public:
    ReadGrant() = delete;
    ReadGrant(const ReadGrant&) = delete;
    ReadGrant& operator=(const ReadGrant&) = delete;
    ReadGrant(ReadGrant&&) noexcept = default;
    ReadGrant& operator=(ReadGrant&&) noexcept = default;
    ~ReadGrant() = default;

private:
    ReadGrant(UniqueFd file, std::string directory_path,
              std::string relative_path) noexcept
        : file_(std::move(file)),
          directory_path_(std::move(directory_path)),
          relative_path_(std::move(relative_path)) {}

    friend AuthorizationResult authorize_tool(const ToolRequest& request,
                                              const Policy& policy);
    friend ReadResult read_bounded(const ReadGrant& grant);
    friend ReadResult isolated_read_bounded(const ReadGrant& grant, const Limits& limits);

    UniqueFd file_;                  // verified O_RDONLY | O_CLOEXEC descriptor
    std::string directory_path_;     // labels and logs only
    std::string relative_path_;      // audit information only
};

// Opens dir.path refusing symlinks in every component, then confirms the opened
// directory is the one the policy recorded (device and inode).
bool open_verified_directory(const AllowedDir& dir, UniqueFd& out, int& error);

// True if relative is a clean, non-empty relative path.
bool is_clean_relative_path(const std::string& relative);

// Opens relative beneath directory_fd using openat2 restrictions and requires
// a regular file. The returned descriptor is already open for reading.
UniqueFd open_regular_file(int directory_fd, const std::string& relative,
                           int& error);

}  // namespace aegis
