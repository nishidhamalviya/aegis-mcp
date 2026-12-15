#pragma once

#include "filesystem.hpp"
#include "unique_fd.hpp"

#include <string>

namespace aegis {

// Permission to read exactly one already-opened regular file.
// Move-only. The descriptor refers to the file authorized, even if its
// pathname is subsequently renamed, unlinked or replaced.
struct ReadGrant {
    UniqueFd file;                  // verified O_RDONLY | O_CLOEXEC descriptor
    std::string directory_path;     // labels and logs only
    std::string relative_path;      // audit information only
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

// Returns a duplicate of the retained authorized descriptor. The caller owns
// the returned descriptor. It does not re-resolve the pathname.
UniqueFd open_granted_file(const ReadGrant& grant, int& error);

}  // namespace aegis
