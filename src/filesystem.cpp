#include "filesystem.hpp"
#include <linux/landlock.h>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <cerrno>
#include <string>

namespace aegis {
int restrict_filesystem(const char* dir) {
    landlock_ruleset_attr attr{};
    // All thirteen ABI 1 rights, so this builds with Ubuntu 22.04 headers.
    attr.handled_access_fs = (1ULL << 13) - 1;
    const int rs = static_cast<int>(syscall(__NR_landlock_create_ruleset, &attr, sizeof attr, 0));
    if (rs < 0) return -errno;
    landlock_path_beneath_attr rule{};
    rule.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    rule.parent_fd = open(dir, O_PATH | O_CLOEXEC);
    int rc = 0;
    if (rule.parent_fd < 0 ||
        syscall(__NR_landlock_add_rule, rs, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        syscall(__NR_landlock_restrict_self, rs, 0))
        rc = -errno;
    if (rule.parent_fd >= 0) close(rule.parent_fd);
    close(rs);
    if (rc) return rc;

    const int inside = open((std::string(dir) + "/ok").c_str(), O_RDONLY | O_CLOEXEC);
    if (inside < 0) return -errno;
    close(inside);
    const int outside = open("/etc/passwd", O_RDONLY | O_CLOEXEC);
    if (outside >= 0) { close(outside); return -EINVAL; }
    return errno == EACCES ? 0 : -errno;
}
}  // namespace aegis
