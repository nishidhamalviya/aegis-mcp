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

enum class FsStatus {
    Applied,
    Unavailable,
    Failed
};

struct FsResult {
    FsStatus status = FsStatus::Failed;
    int error = 0;
    std::vector<std::string> applied;
};

// Opens a directory, refusing a symlink in any component. -1 and errno on failure.
int open_dir_no_symlinks(const char* path);

// Applies Landlock read-only access restrictions to the specified directories.
// Landlock does not block all metadata changes (for example, chmod/chown,
// timestamp or extended-attribute changes); seccomp provides the separate
// syscall-denial layer required by the sandbox policy.
// Checks directory identities and verifies denied_file remains inaccessible.
// Unavailable means the required Landlock ABI is unsupported.
// Failed means enforcement or verification failed (including ESTALE).
// On Applied, applied lists the paths whose rules were installed.
FsResult restrict_filesystem(
    const std::vector<AllowedDir>& allowed,
    const char* denied_file
);

// Applies the same restrictions to a temporary directory, denying /etc/passwd.
FsResult restrict_filesystem(const char* dir);

// Applies a Landlock ruleset with no allow rules: every handled filesystem access
// is denied for new operations. Descriptors opened earlier stay usable.
// Restricts only the calling thread and cannot be undone. Status values are as above;
// applied is always empty.
FsResult restrict_filesystem_empty();

}
