#include "database_snapshot.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>

#ifndef F_OFD_SETLK
#error "F_OFD_SETLK is required for SQLite OFD snapshot locking"
#endif
#ifndef MFD_CLOEXEC
#error "MFD_CLOEXEC is required for SQLite snapshot memfd creation"
#endif
#ifndef MFD_ALLOW_SEALING
#error "MFD_ALLOW_SEALING is required for SQLite snapshot sealing"
#endif

namespace aegis {
namespace {

using Clock = std::chrono::steady_clock;

constexpr std::size_t COPY_CHUNK_BYTES = 64 * 1024;
constexpr int LOCK_RETRY_MS = 2;
constexpr int REQUIRED_SEALS =
    F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
constexpr const char SQLITE_MAGIC[16] = {
    'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f',
    'o', 'r', 'm', 'a', 't', ' ', '3', '\0'
};

DatabaseSnapshotResult fail(int err, std::string msg) {
    DatabaseSnapshotResult out;
    out.ok = false;
    out.error = err ? err : EIO;
    out.error_message = std::move(msg);
    return out;
}

bool expired(Clock::time_point deadline) noexcept {
    return Clock::now() >= deadline;
}

void sleep_briefly(Clock::time_point deadline) noexcept {
    const auto now = Clock::now();
    if (now >= deadline) return;
    const auto remaining_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    const int ms = static_cast<int>(
        std::min<long long>(LOCK_RETRY_MS, std::max<long long>(1, remaining_ms)));
    ::poll(nullptr, 0, ms);
}

std::uint16_t read_be16(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}

std::uint32_t read_be32(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) |
           static_cast<std::uint32_t>(p[3]);
}

int ofd_lock_cmd(int fd, short type, off_t start, off_t len) noexcept {
    struct flock fl {};
    fl.l_type = type;
    fl.l_whence = SEEK_SET;
    fl.l_start = start;
    fl.l_len = len;
    fl.l_pid = 0;  // required to be 0 for F_OFD_SETLK

    for (;;) {
        if (::fcntl(fd, F_OFD_SETLK, &fl) == 0) return 0;
        if (errno == EINTR) continue;
        return errno ? errno : EIO;
    }
}

bool acquire_ofd_read_lock(
    int fd, off_t start, off_t len, Clock::time_point deadline, int& out_error) noexcept {
    for (;;) {
        if (expired(deadline)) {
            out_error = ETIMEDOUT;
            return false;
        }
        const int err = ofd_lock_cmd(fd, F_RDLCK, start, len);
        if (err == 0) {
            out_error = 0;
            return true;
        }
        if (err == EAGAIN || err == EACCES) {
            if (expired(deadline)) {
                out_error = ETIMEDOUT;
                return false;
            }
            sleep_briefly(deadline);
            continue;
        }
        out_error = err;
        return false;
    }
}

// Tracks held OFD locks on a single descriptor and releases them in reverse
// order on every exit path (normal, error, timeout).
class OfdLockGuard {
public:
    explicit OfdLockGuard(int fd) noexcept : fd_(fd) {}
    OfdLockGuard(const OfdLockGuard&) = delete;
    OfdLockGuard& operator=(const OfdLockGuard&) = delete;

    ~OfdLockGuard() { release_all(); }

    bool acquire_pending(Clock::time_point deadline, int& err) noexcept {
        if (!acquire_ofd_read_lock(fd_, SQLITE_PENDING_BYTE, 1, deadline, err)) {
            return false;
        }
        pending_ = true;
        return true;
    }

    bool acquire_shared(Clock::time_point deadline, int& err) noexcept {
        if (!acquire_ofd_read_lock(
                fd_, SQLITE_SHARED_FIRST, SQLITE_SHARED_SIZE, deadline, err)) {
            return false;
        }
        shared_ = true;
        return true;
    }

    bool release_pending(int& err) noexcept {
        if (!pending_) return true;
        err = ofd_lock_cmd(fd_, F_UNLCK, SQLITE_PENDING_BYTE, 1);
        pending_ = false;
        return err == 0;
    }

    bool acquire_reserved(Clock::time_point deadline, int& err) noexcept {
        if (!acquire_ofd_read_lock(fd_, SQLITE_RESERVED_BYTE, 1, deadline, err)) {
            return false;
        }
        reserved_ = true;
        return true;
    }

    void release_all() noexcept {
        if (reserved_) {
            (void)ofd_lock_cmd(fd_, F_UNLCK, SQLITE_RESERVED_BYTE, 1);
            reserved_ = false;
        }
        if (shared_) {
            (void)ofd_lock_cmd(fd_, F_UNLCK, SQLITE_SHARED_FIRST, SQLITE_SHARED_SIZE);
            shared_ = false;
        }
        if (pending_) {
            (void)ofd_lock_cmd(fd_, F_UNLCK, SQLITE_PENDING_BYTE, 1);
            pending_ = false;
        }
    }

private:
    int fd_;
    bool pending_ = false;
    bool shared_ = false;
    bool reserved_ = false;
};

struct StatIdentity {
    dev_t dev = 0;
    ino_t ino = 0;
    nlink_t nlink = 0;
    uid_t uid = 0;
    mode_t mode = 0;
    std::uint64_t size = 0;
    std::int64_t mtime_sec = 0;
    std::int64_t mtime_nsec = 0;
    std::int64_t ctime_sec = 0;
    std::int64_t ctime_nsec = 0;
};

StatIdentity capture(const struct stat& st) noexcept {
    return StatIdentity{
        st.st_dev,
        st.st_ino,
        st.st_nlink,
        st.st_uid,
        st.st_mode,
        static_cast<std::uint64_t>(st.st_size),
        static_cast<std::int64_t>(st.st_mtim.tv_sec),
        static_cast<std::int64_t>(st.st_mtim.tv_nsec),
        static_cast<std::int64_t>(st.st_ctim.tv_sec),
        static_cast<std::int64_t>(st.st_ctim.tv_nsec)
    };
}

bool valid_stat_common(const struct stat& st, dev_t expected_dev, ino_t expected_ino) noexcept {
    return S_ISREG(st.st_mode) &&
           st.st_uid == ::getuid() &&
           (st.st_mode & (S_IWGRP | S_IWOTH)) == 0 &&
           st.st_nlink == 1 &&
           st.st_size >= static_cast<off_t>(SQLITE_HEADER_BYTES) &&
           static_cast<std::uint64_t>(st.st_size) <= MAX_DATABASE_BYTES &&
           st.st_dev == expected_dev &&
           st.st_ino == expected_ino;
}

bool same_identity_and_timestamps(const StatIdentity& a, const StatIdentity& b) noexcept {
    return a.dev == b.dev &&
           a.ino == b.ino &&
           a.nlink == b.nlink &&
           a.uid == b.uid &&
           a.mode == b.mode &&
           a.size == b.size &&
           a.mtime_sec == b.mtime_sec &&
           a.mtime_nsec == b.mtime_nsec &&
           a.ctime_sec == b.ctime_sec &&
           a.ctime_nsec == b.ctime_nsec;
}

bool check_parent_entry(
    int parent_fd,
    const std::string& basename,
    dev_t expected_dev,
    ino_t expected_ino,
    std::string& error,
    int& out_err) noexcept {
    struct stat entry_st {};
    if (::fstatat(parent_fd, basename.c_str(), &entry_st, AT_SYMLINK_NOFOLLOW) != 0) {
        out_err = errno ? errno : EIO;
        error = "database directory entry could not be verified";
        return false;
    }
    if (!valid_stat_common(entry_st, expected_dev, expected_ino)) {
        out_err = ESTALE;
        error = "database directory entry identity changed";
        return false;
    }
    return true;
}

bool check_no_sidecars(
    int parent_fd,
    const std::string& basename,
    Clock::time_point deadline,
    std::string& error,
    int& out_err) noexcept {
    for (const char* suffix : {"-wal", "-shm", "-journal"}) {
        if (expired(deadline)) {
            out_err = ETIMEDOUT;
            error = "database snapshot deadline exceeded during sidecar check";
            return false;
        }
        const std::string sidecar = basename + suffix;
        struct stat st {};
        if (::fstatat(parent_fd, sidecar.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
            out_err = EEXIST;
            error = "adjacent SQLite sidecar entry is not allowed";
            return false;
        }
        if (errno != ENOENT) {
            out_err = errno ? errno : EIO;
            error = "failed to inspect SQLite sidecar entry";
            return false;
        }

        // Second check via openat(O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK) to catch
        // races, symlinks, unreadable entries, or unexpected object types.
        const int fd = ::openat(parent_fd, sidecar.c_str(),
                                O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd >= 0) {
            ::close(fd);
            out_err = EEXIST;
            error = "adjacent SQLite sidecar entry is not allowed";
            return false;
        }
        if (errno != ENOENT) {
            out_err = errno ? errno : EIO;
            error = "failed to verify absence of SQLite sidecar entry";
            return false;
        }
    }
    return true;
}

bool pread_exact(
    int fd, std::uint8_t* dst, std::size_t count, off_t offset,
    Clock::time_point deadline, int& out_err) noexcept {
    std::size_t done = 0;
    while (done < count) {
        if (expired(deadline)) {
            out_err = ETIMEDOUT;
            return false;
        }
        const ssize_t n = ::pread(fd, dst + done, count - done,
                                  offset + static_cast<off_t>(done));
        if (n < 0) {
            if (errno == EINTR) continue;
            out_err = errno ? errno : EIO;
            return false;
        }
        if (n == 0) {
            out_err = ESTALE;
            return false;
        }
        done += static_cast<std::size_t>(n);
    }
    return true;
}

bool write_exact(
    int fd, const std::uint8_t* src, std::size_t count,
    Clock::time_point deadline, int& out_err) noexcept {
    std::size_t done = 0;
    while (done < count) {
        if (expired(deadline)) {
            out_err = ETIMEDOUT;
            return false;
        }
        const ssize_t n = ::write(fd, src + done, count - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            out_err = errno ? errno : EIO;
            return false;
        }
        if (n == 0) {
            out_err = EIO;
            return false;
        }
        done += static_cast<std::size_t>(n);
    }
    return true;
}

}  // namespace

bool validate_sqlite_header(
    const std::uint8_t* header,
    std::size_t header_size,
    std::uint64_t file_size,
    std::uint32_t& out_page_size,
    std::string& error) {
    out_page_size = 0;
    if (header == nullptr || header_size < SQLITE_HEADER_BYTES) {
        error = "SQLite header is missing or truncated";
        return false;
    }
    if (file_size < SQLITE_HEADER_BYTES || file_size > MAX_DATABASE_BYTES) {
        error = "database file size is outside allowed SQLite bounds";
        return false;
    }
    if (std::memcmp(header, SQLITE_MAGIC, sizeof(SQLITE_MAGIC)) != 0) {
        error = "database file does not have a valid SQLite format 3 header";
        return false;
    }

    const std::uint16_t raw_page_size = read_be16(header + 16);
    std::uint32_t page_size = 0;
    if (raw_page_size == 1) {
        page_size = 65536u;
    } else if (raw_page_size >= 512u && raw_page_size <= 32768u &&
               (raw_page_size & (raw_page_size - 1u)) == 0u) {
        page_size = raw_page_size;
    } else {
        error = "SQLite header contains an invalid page size";
        return false;
    }

    const std::uint8_t write_version = header[18];
    const std::uint8_t read_version = header[19];
    if (write_version == 2 || read_version == 2) {
        error = "SQLite WAL mode databases are not permitted";
        return false;
    }
    if (write_version != 1 || read_version != 1) {
        error = "SQLite header specifies unsupported format version bytes";
        return false;
    }

    const std::uint8_t reserved_bytes = header[20];
    if (page_size <= reserved_bytes || page_size - reserved_bytes < 480u) {
        error = "SQLite header contains an invalid reserved space value";
        return false;
    }

    // SQLite mandates fixed embedded payload fractions: 64, 32, 32.
    if (header[21] != 64 || header[22] != 32 || header[23] != 32) {
        error = "SQLite header contains invalid payload fraction values";
        return false;
    }

    if (file_size % page_size != 0) {
        error = "database file size is not a multiple of the SQLite page size";
        return false;
    }

    const std::uint32_t header_pages = read_be32(header + 28);
    if (header_pages != 0 &&
        static_cast<std::uint64_t>(header_pages) * page_size != file_size) {
        error = "SQLite header page count does not match database file size";
        return false;
    }

    out_page_size = page_size;
    return true;
}

DatabaseSnapshotResult DatabaseSnapshotAccess::run(
    const DatabaseGrant& grant,
    Clock::time_point deadline) {
    if (expired(deadline)) {
        return fail(ETIMEDOUT, "database snapshot deadline exceeded");
    }

    const int db_fd = grant.file_.get();
    const int parent_fd = grant.parent_dir_.get();
    if (db_fd < 0 || parent_fd < 0 || grant.basename_.empty() ||
        grant.basename_ == "." || grant.basename_ == ".." ||
        grant.basename_.find('/') != std::string::npos ||
        has_ascii_control(grant.basename_)) {
        return fail(EINVAL, "database grant is missing valid pinned descriptors");
    }

    struct stat before_st {};
    if (::fstat(db_fd, &before_st) != 0) {
        return fail(errno, "failed to inspect pinned database descriptor");
    }
    if (!valid_stat_common(before_st, grant.dev_, grant.ino_) ||
        static_cast<std::uint64_t>(before_st.st_size) != grant.size_) {
        return fail(ESTALE, "database file failed descriptor identity or limit checks");
    }
    const StatIdentity before = capture(before_st);

    std::string err_msg;
    int err = 0;
    if (!check_parent_entry(parent_fd, grant.basename_, before.dev, before.ino, err_msg, err)) {
        return fail(err, std::move(err_msg));
    }

    // Exact OFD locking protocol:
    //   PENDING -> SHARED -> release PENDING -> sidecar check ->
    //   RESERVED -> second sidecar check -> copy & verify -> seal
    OfdLockGuard locks(db_fd);
    if (!locks.acquire_pending(deadline, err)) {
        return fail(err, "failed to acquire SQLite PENDING lock");
    }
    if (!locks.acquire_shared(deadline, err)) {
        return fail(err, "failed to acquire SQLite SHARED lock");
    }
    if (!locks.release_pending(err)) {
        return fail(err, "failed to release SQLite PENDING lock");
    }

    // First journal/sidecar check: if any entry exists, release SHARED
    // immediately (via OfdLockGuard) WITHOUT acquiring RESERVED.
    if (!check_parent_entry(parent_fd, grant.basename_, before.dev, before.ino, err_msg, err)) {
        return fail(err, std::move(err_msg));
    }
    if (!check_no_sidecars(parent_fd, grant.basename_, deadline, err_msg, err)) {
        return fail(err, std::move(err_msg));
    }

    if (!locks.acquire_reserved(deadline, err)) {
        return fail(err, "failed to acquire SQLite RESERVED lock");
    }

    // Second journal/sidecar check while holding both SHARED and RESERVED.
    if (!check_parent_entry(parent_fd, grant.basename_, before.dev, before.ino, err_msg, err)) {
        return fail(err, std::move(err_msg));
    }
    if (!check_no_sidecars(parent_fd, grant.basename_, deadline, err_msg, err)) {
        return fail(err, std::move(err_msg));
    }

    // Re-read metadata immediately under both locks before copying.
    struct stat locked_st {};
    if (::fstat(db_fd, &locked_st) != 0) {
        return fail(errno, "failed to inspect locked database descriptor");
    }
    if (!valid_stat_common(locked_st, before.dev, before.ino)) {
        return fail(ESTALE, "database file changed before snapshot copy");
    }
    const StatIdentity locked_id = capture(locked_st);
    if (!same_identity_and_timestamps(before, locked_id)) {
        return fail(ESTALE, "database file changed before snapshot copy");
    }

    // Read and validate the 100-byte SQLite header before allocating memfd.
    std::uint8_t header[SQLITE_HEADER_BYTES]{};
    if (!pread_exact(db_fd, header, sizeof(header), 0, deadline, err)) {
        return fail(err, "failed to read SQLite header");
    }
    std::uint32_t page_size = 0;
    if (!validate_sqlite_header(header, sizeof(header), locked_id.size, page_size, err_msg)) {
        return fail(EINVAL, std::move(err_msg));
    }

    // Create sealed-capable memfd for the immutable snapshot.
    const int raw_memfd = ::memfd_create(
        "aegis-sqlite-snapshot", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (raw_memfd < 0) {
        return fail(errno, "failed to create snapshot memfd");
    }
    UniqueFd memfd(raw_memfd);

    if (!write_exact(memfd.get(), header, sizeof(header), deadline, err)) {
        return fail(err, "failed to write SQLite header to snapshot");
    }

    // Copy remaining bytes strictly bounded to locked_id.size.
    std::vector<std::uint8_t> chunk(COPY_CHUNK_BYTES);
    std::uint64_t offset = sizeof(header);
    while (offset < locked_id.size) {
        if (expired(deadline)) {
            return fail(ETIMEDOUT, "database snapshot deadline exceeded during copy");
        }
        const std::size_t to_copy = static_cast<std::size_t>(
            std::min<std::uint64_t>(chunk.size(), locked_id.size - offset));
        if (!pread_exact(db_fd, chunk.data(), to_copy,
                         static_cast<off_t>(offset), deadline, err)) {
            return fail(err, "failed to read database content during snapshot copy");
        }
        if (!write_exact(memfd.get(), chunk.data(), to_copy, deadline, err)) {
            return fail(err, "failed to write database content to snapshot");
        }
        offset += to_copy;
    }

    // Ensure the file did not grow past locked_id.size.
    std::uint8_t trailing = 0;
    for (;;) {
        if (expired(deadline)) {
            return fail(ETIMEDOUT, "database snapshot deadline exceeded during copy check");
        }
        const ssize_t extra = ::pread(db_fd, &trailing, 1,
                                      static_cast<off_t>(locked_id.size));
        if (extra < 0 && errno == EINTR) continue;
        if (extra != 0) {
            return fail(ESTALE, "database file grew during snapshot copy");
        }
        break;
    }

    // Post-copy verification while holding both SHARED and RESERVED locks.
    struct stat after_st {};
    if (::fstat(db_fd, &after_st) != 0) {
        return fail(errno, "failed to re-inspect database descriptor after copy");
    }
    if (!valid_stat_common(after_st, locked_id.dev, locked_id.ino) ||
        !same_identity_and_timestamps(locked_id, capture(after_st))) {
        return fail(ESTALE, "database file changed during snapshot copy");
    }
    if (!check_parent_entry(parent_fd, grant.basename_, locked_id.dev, locked_id.ino, err_msg, err)) {
        return fail(err, std::move(err_msg));
    }
    if (!check_no_sidecars(parent_fd, grant.basename_, deadline, err_msg, err)) {
        return fail(err, std::move(err_msg));
    }

    struct stat memfd_st {};
    if (::fstat(memfd.get(), &memfd_st) != 0 ||
        static_cast<std::uint64_t>(memfd_st.st_size) != locked_id.size) {
        return fail(EIO, "snapshot memfd size does not match verified database size");
    }

    if (expired(deadline)) {
        return fail(ETIMEDOUT, "database snapshot deadline exceeded before sealing");
    }

    // Apply and verify all mandatory seals.
    if (::fcntl(memfd.get(), F_ADD_SEALS, REQUIRED_SEALS) != 0) {
        return fail(errno, "failed to seal snapshot memfd");
    }
    const int applied_seals = ::fcntl(memfd.get(), F_GET_SEALS);
    if (applied_seals < 0 || (applied_seals & REQUIRED_SEALS) != REQUIRED_SEALS) {
        return fail(EIO, "snapshot memfd seal verification failed");
    }

    // Re-open the sealed memfd strictly read-only so neither the supervisor nor
    // any worker retains an O_RDWR descriptor to the snapshot.
    const std::string proc_fd = "/proc/self/fd/" + std::to_string(memfd.get());
    const int raw_ro_memfd = ::open(proc_fd.c_str(), O_RDONLY | O_CLOEXEC);
    if (raw_ro_memfd < 0) {
        return fail(errno ? errno : EIO, "failed to reopen sealed snapshot read-only");
    }
    UniqueFd ro_memfd(raw_ro_memfd);
    struct stat ro_st {};
    const int ro_seals = ::fcntl(ro_memfd.get(), F_GET_SEALS);
    if (::fstat(ro_memfd.get(), &ro_st) != 0 ||
        ro_st.st_dev != memfd_st.st_dev ||
        ro_st.st_ino != memfd_st.st_ino ||
        static_cast<std::uint64_t>(ro_st.st_size) != locked_id.size ||
        ro_seals < 0 || (ro_seals & REQUIRED_SEALS) != REQUIRED_SEALS) {
        return fail(EIO, "read-only snapshot verification failed");
    }
    memfd = std::move(ro_memfd);

    if (expired(deadline)) {
        return fail(ETIMEDOUT, "database snapshot deadline exceeded after sealing");
    }

    DatabaseSnapshotMetadata metadata;
    metadata.dev = locked_id.dev;
    metadata.ino = locked_id.ino;
    metadata.size = locked_id.size;
    metadata.page_size = page_size;
    metadata.mtime_sec = locked_id.mtime_sec;
    metadata.mtime_nsec = locked_id.mtime_nsec;
    metadata.ctime_sec = locked_id.ctime_sec;
    metadata.ctime_nsec = locked_id.ctime_nsec;
    metadata.seals = applied_seals;

    DatabaseSnapshotResult ok;
    ok.ok = true;
    ok.snapshot.emplace(make_snapshot(std::move(memfd), metadata));
    return ok;
}

DatabaseSnapshotResult create_database_snapshot(
    const DatabaseGrant& grant,
    Clock::time_point deadline) {
    return DatabaseSnapshotAccess::run(grant, deadline);
}

DatabaseSnapshotResult create_database_snapshot(const DatabaseGrant& grant) {
    return DatabaseSnapshotAccess::run(grant, Clock::now() + DATABASE_TIMEOUT);
}

}  // namespace aegis
