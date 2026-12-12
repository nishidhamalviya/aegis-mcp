#pragma once
#include <sys/types.h>
#include <string>
#include <vector>

namespace aegis {
// A directory a policy allows, with the identity it had when it was validated.
struct AllowedDir {
    std::string path;
    dev_t dev;
    ino_t ino;
};

// Opens a directory, refusing a symlink in any component. -1 and errno on failure.
int open_dir_no_symlinks(const char* path);

// Landlock: read-only access to `dir`, nothing else. Returns 0 only after
// verifying that dir/ok is readable and /etc/passwd is not; else -errno.
int restrict_filesystem(const char* dir);

// Landlock: read-only access to exactly the `allowed` directories. Returns 0 only
// after verifying each is readable and `denied_file` is not; else -errno
// (-ESTALE if a directory is no longer the one that was validated). `applied` gets
// each path whose rule the kernel accepted, so callers report what was done.
int restrict_filesystem(const std::vector<AllowedDir>& allowed, const char* denied_file,
                        std::vector<std::string>* applied = nullptr);
}
