#include "filesystem.hpp"

#include <linux/landlock.h>
#include <linux/openat2.h>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <utility>

namespace aegis {
namespace {

// Landlock ABI 2, 3 and 5 rights missing from older Linux headers.
constexpr std::uint64_t FS_REFER = 1ULL << 13;
constexpr std::uint64_t FS_TRUNCATE = 1ULL << 14;
constexpr std::uint64_t FS_IOCTL_DEV = 1ULL << 15;

constexpr int REQUIRED_ABI = 5;

constexpr std::uint64_t FS_RESOLVE_UNIX = 1ULL << 16;

constexpr std::uint64_t ABI5_FS_RIGHTS =
    LANDLOCK_ACCESS_FS_EXECUTE |
    LANDLOCK_ACCESS_FS_WRITE_FILE |
    LANDLOCK_ACCESS_FS_READ_FILE |
    LANDLOCK_ACCESS_FS_READ_DIR |
    LANDLOCK_ACCESS_FS_REMOVE_DIR |
    LANDLOCK_ACCESS_FS_REMOVE_FILE |
    LANDLOCK_ACCESS_FS_MAKE_CHAR |
    LANDLOCK_ACCESS_FS_MAKE_DIR |
    LANDLOCK_ACCESS_FS_MAKE_REG |
    LANDLOCK_ACCESS_FS_MAKE_SOCK |
    LANDLOCK_ACCESS_FS_MAKE_FIFO |
    LANDLOCK_ACCESS_FS_MAKE_BLOCK |
    LANDLOCK_ACCESS_FS_MAKE_SYM |
    FS_REFER |
    FS_TRUNCATE |
    FS_IOCTL_DEV;

constexpr std::uint64_t READ_ONLY_RIGHTS =
    LANDLOCK_ACCESS_FS_READ_FILE |
    LANDLOCK_ACCESS_FS_READ_DIR;

FsResult failed(int error) {
    return {FsStatus::Failed, error, {}};
}

FsResult unavailable(int error) {
    return {FsStatus::Unavailable, error, {}};
}

int query_abi() {
    return static_cast<int>(
        syscall(__NR_landlock_create_ruleset,
                nullptr, 0,
                LANDLOCK_CREATE_RULESET_VERSION)
    );
}

bool allow_read(int ruleset, int dir_fd) {
    landlock_path_beneath_attr rule{};
    rule.allowed_access = READ_ONLY_RIGHTS;
    rule.parent_fd = dir_fd;

    return syscall(
        __NR_landlock_add_rule,
        ruleset,
        LANDLOCK_RULE_PATH_BENEATH,
        &rule,
        0
    ) == 0;
}

// The worker is intentionally single-threaded. With flags=0, Landlock
// restricts only the calling thread; use ABI 8+ TSYNC if worker threads are added.
bool enforce(int ruleset) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
        return false;

    return syscall(
        __NR_landlock_restrict_self,
        ruleset,
        0
    ) == 0;
}

// Returns 0 if opening path is refused with EACCES; otherwise returns -errno.
int must_be_denied(const char* path) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC);

    if (fd >= 0) {
        close(fd);
        return -EINVAL;
    }

    return errno == EACCES ? 0 : -errno;
}

} // namespace

int open_dir_no_symlinks(const char* path) {
    open_how how{};
    how.flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
    how.resolve = RESOLVE_NO_SYMLINKS;

    return static_cast<int>(
        syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how))
    );
}

FsResult restrict_filesystem(
    const std::vector<AllowedDir>& allowed,
    const char* denied_file
) {
    if (!denied_file || !*denied_file)
        return failed(EINVAL);

    // Check kernel support before creating a ruleset.
    const int abi = query_abi();

    if (abi < 0) {
        const int error = errno;

        if (error == ENOSYS || error == EOPNOTSUPP)
            return unavailable(error);

        return failed(error);
    }

    if (abi < REQUIRED_ABI)
        return unavailable(EOPNOTSUPP);

    // All ABI 1-5 filesystem rights are handled.
    landlock_ruleset_attr attr{};
    attr.handled_access_fs = ABI5_FS_RIGHTS;
    if (abi >= 9)
        attr.handled_access_fs |= FS_RESOLVE_UNIX;

    const int ruleset = static_cast<int>(
        syscall(
            __NR_landlock_create_ruleset,
            &attr,
            sizeof(attr),
            0
        )
    );

    if (ruleset < 0)
        return failed(errno);

    int error = 0;

    for (const AllowedDir& dir : allowed) {
        const int fd = open_dir_no_symlinks(dir.path.c_str());

        if (fd < 0) {
            error = errno;
            break;
        }

        struct stat st{};

        if (fstat(fd, &st) < 0) {
            error = errno;
        } else if (st.st_dev != dir.dev || st.st_ino != dir.ino) {
            error = ESTALE;
        } else if (!allow_read(ruleset, fd)) {
            error = errno;
        }

        close(fd);

        if (error)
            break;
    }

    // Any failure here is fatal. Never continue with partial rules.
    if (!error && !enforce(ruleset))
        error = errno;

    close(ruleset);

    if (error)
        return failed(error);

    // Verify each original directory is still reachable under the ruleset.
    for (const AllowedDir& dir : allowed) {
        open_how how{};
        how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
        how.resolve = RESOLVE_NO_SYMLINKS;

        const int fd = static_cast<int>(
            syscall(SYS_openat2, AT_FDCWD, dir.path.c_str(),
                    &how, sizeof(how))
        );

        if (fd < 0)
            return failed(errno);

        struct stat st{};
        if (fstat(fd, &st) < 0) {
            const int error = errno;
            close(fd);
            return failed(error);
        }

        close(fd);

        if (st.st_dev != dir.dev || st.st_ino != dir.ino)
            return failed(ESTALE);
    }

    const int denied = must_be_denied(denied_file);

    if (denied)
        return failed(-denied);

    FsResult result;
    result.status = FsStatus::Applied;

    for (const AllowedDir& dir : allowed)
        result.applied.push_back(dir.path);

    return result;
}

FsResult restrict_filesystem(const char* dir) {
    if (!dir || !*dir)
        return failed(EINVAL);

    const int fd = open_dir_no_symlinks(dir);

    if (fd < 0)
        return failed(errno);

    struct stat st{};

    if (fstat(fd, &st) < 0) {
        const int error = errno;
        close(fd);
        return failed(error);
    }

    AllowedDir allowed{
        dir,
        st.st_dev,
        st.st_ino
    };

    close(fd);

    const std::vector<AllowedDir> directories{allowed};
    const std::string denied = "/etc/passwd";

    FsResult result = restrict_filesystem(directories, denied.c_str());
    if (result.status != FsStatus::Applied)
        return result;

    // Preserve the legacy positive check: dir/ok must remain readable.
    const std::string readable = std::string(dir) + "/ok";
    const int inside = open(readable.c_str(), O_RDONLY | O_CLOEXEC);
    if (inside < 0)
        return failed(errno);

    close(inside);
    return result;
}

FsResult restrict_filesystem_empty() {
    const int abi = query_abi();

    if (abi < 0) {
        const int error = errno;

        if (error == ENOSYS || error == EOPNOTSUPP)
            return unavailable(error);

        return failed(error);
    }

    if (abi < REQUIRED_ABI)
        return unavailable(EOPNOTSUPP);

    landlock_ruleset_attr attr{};
    attr.handled_access_fs = ABI5_FS_RIGHTS;
    if (abi >= 9)
        attr.handled_access_fs |= FS_RESOLVE_UNIX;

    const int ruleset = static_cast<int>(
        syscall(
            __NR_landlock_create_ruleset,
            &attr,
            sizeof(attr),
            0
        )
    );

    if (ruleset < 0)
        return failed(errno);

    // No path-beneath rules are added. enforce() sets no_new_privs first.
    // Read errno before close() can overwrite it.
    const int error = enforce(ruleset) ? 0 : errno;

    close(ruleset);

    if (error)
        return failed(error);

    return {FsStatus::Applied, 0, {}};
}

} // namespace aegis
