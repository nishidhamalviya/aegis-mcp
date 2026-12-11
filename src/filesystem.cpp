#include "filesystem.hpp"
#include <linux/landlock.h>
#include <linux/openat2.h>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <cerrno>

namespace aegis {
namespace {
int new_ruleset() {
    landlock_ruleset_attr attr{};
    // All thirteen ABI 1 rights, so this builds with Ubuntu 22.04 headers.
    attr.handled_access_fs = (1ULL << 13) - 1;
    return static_cast<int>(syscall(__NR_landlock_create_ruleset, &attr, sizeof attr, 0));
}
bool allow_read(int ruleset, int dir_fd) {
    landlock_path_beneath_attr rule{};
    rule.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    rule.parent_fd = dir_fd;
    return !syscall(__NR_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule, 0);
}
bool enforce(int ruleset) {
    return !prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) &&
           !syscall(__NR_landlock_restrict_self, ruleset, 0);
}
// 0 if opening `path` is refused with EACCES.
int must_be_denied(const char* path) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { close(fd); return -EINVAL; }
    return errno == EACCES ? 0 : -errno;
}
}  // namespace

int open_dir_no_symlinks(const char* path) {
    open_how how{};
    how.flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
    how.resolve = RESOLVE_NO_SYMLINKS;
    return static_cast<int>(syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof how));
}

int restrict_filesystem(const char* dir) {
    const int rs = new_ruleset();
    if (rs < 0) return -errno;
    const int parent = open(dir, O_PATH | O_CLOEXEC);
    int rc = 0;
    if (parent < 0 || !allow_read(rs, parent) || !enforce(rs)) rc = -errno;
    if (parent >= 0) close(parent);
    close(rs);
    if (rc) return rc;

    const int inside = open((std::string(dir) + "/ok").c_str(), O_RDONLY | O_CLOEXEC);
    if (inside < 0) return -errno;
    close(inside);
    return must_be_denied("/etc/passwd");
}

int restrict_filesystem(const std::vector<AllowedDir>& allowed, const char* denied_file,
                        std::vector<std::string>* applied) {
    const int rs = new_ruleset();
    if (rs < 0) return -errno;
    int rc = 0;
    for (const AllowedDir& dir : allowed) {
        const int fd = open_dir_no_symlinks(dir.path.c_str());
        struct stat st{};
        if (fd < 0 || fstat(fd, &st)) rc = -errno;
        else if (st.st_dev != dir.dev || st.st_ino != dir.ino) rc = -ESTALE;
        else if (!allow_read(rs, fd)) rc = -errno;
        else if (applied) applied->push_back(dir.path);
        if (fd >= 0) close(fd);
        if (rc) break;
    }
    if (!rc && !enforce(rs)) rc = -errno;
    close(rs);
    if (rc) return rc;

    for (const AllowedDir& dir : allowed) {
        const int fd = open(dir.path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) return -errno;
        close(fd);
    }
    return must_be_denied(denied_file);
}
}  // namespace aegis
