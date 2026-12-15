#include "read_capability.hpp"

#include <linux/openat2.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstdint>

namespace aegis {
namespace {

constexpr std::size_t MAX_COMPONENT = 255;

int openat2_beneath(int directory_fd, const std::string& relative,
                    std::uint64_t flags) {
    open_how how{};
    how.flags = flags | O_CLOEXEC;
    how.mode = 0;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
                  RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;

    for (int attempt = 0; attempt < 8; ++attempt) {
        const long fd = ::syscall(SYS_openat2, directory_fd, relative.c_str(),
                                  &how, sizeof(how));
        if (fd >= 0) return static_cast<int>(fd);
        if (errno != EINTR && errno != EAGAIN) return -1;
    }

    errno = EAGAIN;
    return -1;
}

}  // namespace

bool is_clean_relative_path(const std::string& relative) {
    if (relative.empty() || relative.size() >= PATH_MAX ||
        relative.front() == '/' || relative.back() == '/' ||
        relative.find('\0') != std::string::npos) {
        return false;
    }

    std::size_t start = 0;
    while (start <= relative.size()) {
        const std::size_t end = relative.find('/', start);
        const std::size_t stop =
            end == std::string::npos ? relative.size() : end;
        const std::size_t length = stop - start;

        if (length == 0 || length > MAX_COMPONENT) return false;

        const std::string component = relative.substr(start, length);
        if (component == "." || component == "..") return false;

        if (end == std::string::npos) break;
        start = end + 1;
    }

    return true;
}

bool open_verified_directory(const AllowedDir& dir, UniqueFd& out,
                             int& error) {
    if (dir.path.empty() || dir.path.find('\0') != std::string::npos) {
        error = EINVAL;
        return false;
    }

    UniqueFd fd(open_dir_no_symlinks(dir.path.c_str()));
    if (!fd.valid()) {
        error = errno;
        return false;
    }

    struct stat info {};
    if (::fstat(fd.get(), &info) != 0) {
        error = errno;
        return false;
    }

    if (!S_ISDIR(info.st_mode)) {
        error = ENOTDIR;
        return false;
    }

    if (info.st_dev != dir.dev || info.st_ino != dir.ino) {
        error = ESTALE;
        return false;
    }

    out = std::move(fd);
    error = 0;
    return true;
}

UniqueFd open_regular_file(int directory_fd, const std::string& relative,
                           int& error) {
    if (directory_fd < 0 || !is_clean_relative_path(relative)) {
        error = EINVAL;
        return UniqueFd();
    }

    // O_NONBLOCK prevents a FIFO replacement from blocking the authorizer.
    // O_NOCTTY prevents a terminal from becoming the controlling terminal.
    UniqueFd file(openat2_beneath(
        directory_fd, relative,
        O_RDONLY | O_NONBLOCK | O_NOCTTY));

    if (!file.valid()) {
        error = errno;
        return UniqueFd();
    }

    struct stat info {};
    if (::fstat(file.get(), &info) != 0) {
        error = errno;
        return UniqueFd();
    }

    if (!S_ISREG(info.st_mode)) {
        error = EINVAL;
        return UniqueFd();
    }

    // A verified regular file cannot block on read. Clear O_NONBLOCK before
    // retaining the descriptor.
    const int flags = ::fcntl(file.get(), F_GETFL);
    if (flags < 0 ||
        ::fcntl(file.get(), F_SETFL, flags & ~O_NONBLOCK) < 0) {
        error = errno;
        return UniqueFd();
    }

    error = 0;
    return file;
}

UniqueFd open_granted_file(const ReadGrant& grant, int& error) {
    if (!grant.file.valid()) {
        error = EBADF;
        return UniqueFd();
    }

    const int duplicate =
        ::fcntl(grant.file.get(), F_DUPFD_CLOEXEC, 0);
    if (duplicate < 0) {
        error = errno;
        return UniqueFd();
    }

    error = 0;
    return UniqueFd(duplicate);
}

}  // namespace aegis
