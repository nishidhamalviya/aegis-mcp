#include "event_recorder.hpp"

#include "filesystem.hpp"
#include "unique_fd.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace aegis {
namespace {

constexpr std::size_t MAX_RECORD_BYTES = 1024 * 1024;
constexpr std::size_t MAX_NAME_BYTES = 255;
constexpr int MAX_OPENAT_EINTR_RETRIES = 8;

int openat_retry_eintr(int dirfd, const char* path, int flags, mode_t mode = 0) noexcept {
    for (int attempt = 0; attempt < MAX_OPENAT_EINTR_RETRIES; ++attempt) {
        const int fd = ::openat(dirfd, path, flags, mode);
        if (fd >= 0 || errno != EINTR) return fd;
    }
    errno = EINTR;
    return -1;
}

[[noreturn]] void throw_errno(int error, const char* what) {
    throw std::system_error(error, std::generic_category(), what);
}

// Splits an absolute, canonical path into parent directory and file name.
void split_log_path(const std::string& path, std::string& parent, std::string& name) {
    if (path.empty()) {
        throw std::invalid_argument("Event log path cannot be empty");
    }
    if (path.find('\0') != std::string::npos) {
        throw std::invalid_argument("Event log path contains a NUL byte");
    }
    if (path.front() != '/' || path.size() >= PATH_MAX) {
        throw std::invalid_argument("Event log path must be absolute and shorter than PATH_MAX");
    }

    std::size_t start = 1;
    while (start <= path.size()) {
        const std::size_t end = path.find('/', start);
        const std::size_t stop = end == std::string::npos ? path.size() : end;
        const std::string component = path.substr(start, stop - start);

        if (component.empty() || component == "." || component == ".." ||
            component.size() > MAX_NAME_BYTES) {
            throw std::invalid_argument(
                "Event log path must be canonical: no empty, dot, or parent components");
        }
        if (end == std::string::npos) break;
        start = end + 1;
    }

    const std::size_t slash = path.rfind('/');
    name = path.substr(slash + 1);
    parent = slash == 0 ? "/" : path.substr(0, slash);
}

// The invariants that must hold for the lifetime of the log file.
bool file_is_acceptable(const struct stat& info) {
    return S_ISREG(info.st_mode) &&
           info.st_uid == ::geteuid() &&
           info.st_nlink == 1 &&
           (info.st_mode & 07777) == 0600;
}

bool truncate_to(int fd, off_t size) {
    while (::ftruncate(fd, size) < 0) {
        if (errno != EINTR) return false;
    }
    return true;
}

bool sync_data(int fd) {
    while (::fdatasync(fd) < 0) {
        if (errno != EINTR) return false;
    }
    return true;
}

bool sync_file(int fd) {
    while (::fsync(fd) < 0) {
        if (errno != EINTR) return false;
    }
    return true;
}

bool sync_directory(int fd) {
    while (::fsync(fd) < 0) {
        if (errno != EINTR) return false;
    }
    return true;
}

}  // namespace

EventRecorder::EventRecorder(const std::string& path)
    : mutex_(std::make_unique<std::mutex>()) {
    std::string parent_path;
    std::string name;
    split_log_path(path, parent_path, name);

    // Resolve the parent with no symlink in any component, then work relative to that
    // descriptor so the directory cannot be swapped underneath the following steps.
    UniqueFd parent(open_dir_no_symlinks(parent_path.c_str()));
    if (!parent.valid()) {
        throw_errno(errno, "Cannot open event log directory (symlinks are not allowed)");
    }

    struct stat parent_info {};
    if (::fstat(parent.get(), &parent_info) < 0) {
        throw_errno(errno, "Cannot inspect event log directory");
    }
    if (!S_ISDIR(parent_info.st_mode) || parent_info.st_uid != ::geteuid() ||
        (parent_info.st_mode & 0022) != 0) {
        throw std::runtime_error(
            "Event log directory must be owned by the current user and not writable by "
            "group or others");
    }

    // O_PATH descriptors cannot be fsync()ed. Obtain a readable descriptor
    // for synchronizing the directory entry after opening or creating the log.
    UniqueFd sync_parent(openat_retry_eintr(
        parent.get(), ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (!sync_parent.valid()) {
        throw_errno(errno, "Cannot open event log directory for synchronization");
    }

    // O_NONBLOCK: never wait for a FIFO peer. O_NOCTTY: a terminal must not become ours.
    // O_NOFOLLOW: the last component is not a symlink. O_RDWR is needed only to check
    // the final byte of an existing log; all writes are appends.
    const int flags = O_RDWR | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY;

    // O_EXCL first: when the file does not exist we create it ourselves (mode 0600),
    // so nobody else can have prepared it. When it exists, look at its type *before*
    // opening it, so a device node is never opened. The checks after the open are the
    // authority; this one only avoids needless side effects.
    int fd = openat_retry_eintr(parent.get(), name.c_str(), flags | O_CREAT | O_EXCL, 0600);
    const bool created = fd >= 0;
    if (fd < 0 && errno == EEXIST) {
        struct stat existing {};
        if (::fstatat(parent.get(), name.c_str(), &existing, AT_SYMLINK_NOFOLLOW) < 0) {
            throw_errno(errno, "Cannot inspect event log");
        }
        if (!S_ISREG(existing.st_mode)) {
            throw std::runtime_error("Event log must be a regular file");
        }
        fd = openat_retry_eintr(parent.get(), name.c_str(), flags);
    }
    if (fd < 0) {
        throw_errno(errno, "Cannot open event log");
    }
    UniqueFd file(fd);

    // One recorder owns this log for its entire lifetime. A competing gateway
    // must fail startup immediately rather than wait for the current owner.
    while (::flock(file.get(), LOCK_EX | LOCK_NB) < 0) {
        if (errno == EINTR) continue;
        throw_errno(errno, "Event log is already locked or cannot be locked");
    }

    struct stat info {};
    if (::fstat(file.get(), &info) < 0) {
        throw_errno(errno, "Cannot inspect event log");
    }
    if (!S_ISREG(info.st_mode) || info.st_uid != ::geteuid()) {
        throw std::runtime_error("Event log must be a regular file owned by the current user");
    }
    if (info.st_nlink != 1) {
        throw std::runtime_error("Event log must have exactly one hard link");
    }
    if (created && ::fchmod(file.get(), 0600) < 0) {
        throw_errno(errno, "Cannot set event log permissions to 0600");
    }

    if (::fstat(file.get(), &info) < 0) {
        throw_errno(errno, "Cannot inspect event log permissions");
    }
    if (!file_is_acceptable(info)) {
        throw std::runtime_error(
            "Event log must be a regular file owned by the current user, "
            "with exactly mode 0600 and one hard link");
    }

    // The lifetime lock prevents another cooperating recorder from writing
    // while startup checks the existing log tail.
    if (::fstat(file.get(), &info) < 0) {
        throw_errno(errno, "Cannot inspect event log");
    }
    if (info.st_size > 0) {
        char last = '\0';
        ssize_t got;
        do {
            got = ::pread(file.get(), &last, 1, info.st_size - 1);
        } while (got < 0 && errno == EINTR);
        if (got != 1) {
            throw_errno(got < 0 ? errno : EIO, "Cannot read the end of the event log");
        }
        if (last != '\n') {
            throw std::runtime_error(
                "Event log does not end with a newline (incomplete record); "
                "refusing to append until it is inspected");
        }
    }

    // Persist file metadata (including mode) before persisting its directory entry.
    if (!sync_file(file.get())) {
        throw_errno(errno, "Cannot synchronize event log file");
    }
    // Do this on every startup so a previous failed directory sync can be retried.
    if (!sync_directory(sync_parent.get())) {
        throw_errno(errno, "Cannot synchronize event log directory");
    }

    const int status = ::fcntl(file.get(), F_GETFL);
    if (status < 0 || ::fcntl(file.get(), F_SETFL, status & ~O_NONBLOCK) < 0) {
        throw_errno(errno, "Cannot configure event log");
    }

    fd_ = file.release();
    parent_fd_ = parent.release();
    name_ = std::move(name);
}

EventRecorder::~EventRecorder() {
    if (fd_ >= 0) ::close(fd_);
    if (parent_fd_ >= 0) ::close(parent_fd_);
}

EventRecorder::EventRecorder(EventRecorder&& other) noexcept
    : fd_(std::exchange(other.fd_, -1)),
      parent_fd_(std::exchange(other.parent_fd_, -1)),
      name_(std::move(other.name_)),
      broken_(other.broken_.exchange(false, std::memory_order_acq_rel)),
      mutex_(std::move(other.mutex_)) {}

EventRecorder& EventRecorder::operator=(EventRecorder&& other) noexcept {
    if (this != &other) {
        if (fd_ >= 0) ::close(fd_);
        if (parent_fd_ >= 0) ::close(parent_fd_);
        fd_ = std::exchange(other.fd_, -1);
        parent_fd_ = std::exchange(other.parent_fd_, -1);
        name_ = std::move(other.name_);
        broken_.store(
            other.broken_.exchange(false, std::memory_order_acq_rel),
            std::memory_order_release);
        mutex_ = std::move(other.mutex_);
    }
    return *this;
}

void EventRecorder::record(const SecurityEvent& event) {
    if (fd_ < 0 || !mutex_) {
        throw std::runtime_error("Event recorder is not open");
    }

    std::string line = nlohmann::json(event).dump();
    line.push_back('\n');
    if (line.size() > MAX_RECORD_BYTES) {
        throw std::length_error("Event record is too large");
    }

    std::lock_guard<std::mutex> guard(*mutex_);

    if (broken_.load(std::memory_order_acquire)) {
        throw std::runtime_error(
            "Event recorder is disabled after an earlier write failure");
    }

    // The lifetime flock is held on fd_; mutex_ serializes this recorder's threads.
    struct stat before {};
    if (::fstat(fd_, &before) < 0) {
        const int error = errno;
        broken_.store(true, std::memory_order_release);
        throw_errno(error, "Cannot inspect event log");
    }
    if (!file_is_acceptable(before)) {
        broken_.store(true, std::memory_order_release);
        throw std::runtime_error(
            "Event log no longer satisfies its ownership, permission or link-count requirements");
    }

    // Ensure the configured directory entry still names the opened log inode.
    struct stat named {};
    if (parent_fd_ < 0 ||
        ::fstatat(parent_fd_, name_.c_str(), &named, AT_SYMLINK_NOFOLLOW) < 0) {
        const int error = parent_fd_ < 0 ? EBADF : errno;
        broken_.store(true, std::memory_order_release);
        throw_errno(error, "Cannot verify event log path");
    }
    if (!S_ISREG(named.st_mode) || named.st_dev != before.st_dev ||
        named.st_ino != before.st_ino) {
        broken_.store(true, std::memory_order_release);
        throw std::runtime_error(
            "Event log path no longer refers to the opened log file; recorder disabled");
    }

    // Another recorder may have left a partial record after an unrecoverable
    // write failure. Check the tail under the inter-process file lock.
    if (before.st_size > 0) {
        char last_byte = '\0';
        ssize_t result;
        do {
            result = ::pread(fd_, &last_byte, 1, before.st_size - 1);
        } while (result < 0 && errno == EINTR);

        if (result < 0) {
            const int error = errno;
            broken_.store(true, std::memory_order_release);
            throw_errno(error, "Cannot inspect event log tail");
        }
        if (result != 1 || last_byte != '\n') {
            broken_.store(true, std::memory_order_release);
            throw std::runtime_error(
                "Event log ends with an incomplete record; recorder disabled");
        }
    }

    std::size_t written = 0;
    int failure = 0;

    while (written < line.size()) {
        const ssize_t result =
            ::write(fd_, line.data() + written, line.size() - written);

        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            failure = errno;
            break;
        }

        if (result == 0) {
            failure = EIO;
            break;
        }

        written += static_cast<std::size_t>(result);
    }

    if (failure != 0) {
        if (written > 0) {
            if (!truncate_to(fd_, before.st_size)) {
                broken_.store(true, std::memory_order_release);
                throw std::runtime_error(
                    "Event log write failed and the partial record could not be removed; "
                    "recorder disabled");
            }

            if (!sync_data(fd_)) {
                broken_.store(true, std::memory_order_release);
                throw std::runtime_error(
                    "Partial record was truncated but rollback synchronization failed; "
                    "recorder disabled");
            }
        }
        throw_errno(failure, "Cannot write event log");
    }

    if (!sync_data(fd_)) {
        const int error = errno;
        // The complete line may already be visible or durable. Its outcome is
        // indeterminate; never append another record after this failure.
        broken_.store(true, std::memory_order_release);
        throw_errno(error, "Cannot flush event log; record outcome is indeterminate");
    }
}

}  // namespace aegis
