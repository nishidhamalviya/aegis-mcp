#include "request_registry.hpp"

#include "filesystem.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace aegis {
namespace {

constexpr std::size_t MAX_ID_BYTES = 128;
constexpr int MAX_OPENAT_EINTR_RETRIES = 8;

int openat_retry_eintr(int dirfd, const char* path, int flags, mode_t mode = 0) noexcept {
    for (int attempt = 0; attempt < MAX_OPENAT_EINTR_RETRIES; ++attempt) {
        const int fd = ::openat(dirfd, path, flags, mode);
        if (fd >= 0 || errno != EINTR) return fd;
    }
    errno = EINTR;
    return -1;
}

bool is_alphanumeric(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

// The parser already enforces this; repeated because the id becomes a file name.
bool safe_name(const std::string& id) {
    if (id.empty() || id.size() > MAX_ID_BYTES || !is_alphanumeric(id.front())) {
        return false;
    }
    for (const char c : id) {
        if (!is_alphanumeric(c) && c != '-' && c != '_' && c != '.') return false;
    }
    return true;
}

bool canonical_absolute(const std::string& path) {
    if (path.size() < 2 || path.front() != '/' || path.find('\0') != std::string::npos) {
        return false;
    }
    std::size_t start = 1;
    while (start <= path.size()) {
        std::size_t end = path.find('/', start);
        if (end == std::string::npos) end = path.size();
        const std::string part = path.substr(start, end - start);
        if (part.empty() || part == "." || part == "..") return false;
        start = end + 1;
    }
    return true;
}

bool private_directory(int fd) {
    struct stat info {};
    return ::fstat(fd, &info) == 0 && S_ISDIR(info.st_mode) &&
           info.st_uid == ::geteuid() && (info.st_mode & 07777) == 0700;
}

bool synchronize(int fd) {
    while (::fsync(fd) < 0) {
        if (errno != EINTR) return false;
    }
    return true;
}

}  // namespace

RequestRegistry::RequestRegistry(const std::string& directory) {
    if (!canonical_absolute(directory)) {
        throw std::invalid_argument("Request state directory must be an absolute, canonical path");
    }

    UniqueFd pinned(open_dir_no_symlinks(directory.c_str()));
    if (!pinned.valid()) {
        throw std::runtime_error(
            "Cannot open request state directory (it must exist; symlinks are not allowed)");
    }

    // open_dir_no_symlinks() returns an O_PATH descriptor, which cannot be fsync()ed.
    UniqueFd readable(openat_retry_eintr(pinned.get(), ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (!readable.valid()) {
        throw std::system_error(
            errno, std::generic_category(),
            "Cannot open request state directory for synchronization");
    }
    if (!private_directory(readable.get())) {
        throw std::runtime_error(
            "Request state directory must be owned by the current user with mode 0700");
    }

    directory_ = std::move(readable);
}

RequestRegistry::Claim RequestRegistry::claim(const std::string& request_id) noexcept {
    // safe_name() and the calls below do not allocate beyond the caller's string.
    if (broken_ || !safe_name(request_id) || !private_directory(directory_.get())) {
        return Claim::Error;
    }

    UniqueFd marker(openat_retry_eintr(directory_.get(), request_id.c_str(),
                                       O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                                       0600));
    if (!marker.valid()) {
        // Anything already at this name, whatever its type, means "used".
        return errno == EEXIST ? Claim::Duplicate : Claim::Error;
    }

    if (!synchronize(marker.get()) || !synchronize(directory_.get())) {
        broken_ = true;
        return Claim::Error;
    }

    return Claim::Claimed;
}

}  // namespace aegis
