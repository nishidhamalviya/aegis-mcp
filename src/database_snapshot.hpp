#pragma once

#include "database_types.hpp"
#include "read_capability.hpp"
#include "unique_fd.hpp"

#include <sys/types.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace aegis {

// Standard SQLite 3 header size and OFD locking byte ranges.
inline constexpr std::size_t SQLITE_HEADER_BYTES = 100;
inline constexpr off_t SQLITE_PENDING_BYTE = 0x40000000LL;
inline constexpr off_t SQLITE_RESERVED_BYTE = 0x40000001LL;
inline constexpr off_t SQLITE_SHARED_FIRST = 0x40000002LL;
inline constexpr off_t SQLITE_SHARED_SIZE = 510;  // 0x40000002..0x400001ff

struct DatabaseSnapshotMetadata {
    dev_t dev = 0;
    ino_t ino = 0;
    std::uint64_t size = 0;
    std::uint32_t page_size = 0;
    std::int64_t mtime_sec = 0;
    std::int64_t mtime_nsec = 0;
    std::int64_t ctime_sec = 0;
    std::int64_t ctime_nsec = 0;
    int seals = 0;
};

// Move-only sealed, immutable SQLite snapshot backed by a memfd.
// Required seals (all verified via F_GET_SEALS):
//   F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL
class DatabaseSnapshot {
public:
    DatabaseSnapshot() = delete;
    DatabaseSnapshot(const DatabaseSnapshot&) = delete;
    DatabaseSnapshot& operator=(const DatabaseSnapshot&) = delete;

    DatabaseSnapshot(DatabaseSnapshot&& other) noexcept
        : memfd_(std::move(other.memfd_)), metadata_(other.metadata_) {
        other.metadata_ = DatabaseSnapshotMetadata{};
    }

    DatabaseSnapshot& operator=(DatabaseSnapshot&& other) noexcept {
        if (this != &other) {
            memfd_ = std::move(other.memfd_);
            metadata_ = other.metadata_;
            other.metadata_ = DatabaseSnapshotMetadata{};
        }
        return *this;
    }

    ~DatabaseSnapshot() = default;

    [[nodiscard]] bool valid() const noexcept { return memfd_.valid(); }
    [[nodiscard]] int fd() const noexcept { return memfd_.get(); }
    [[nodiscard]] const DatabaseSnapshotMetadata& metadata() const noexcept {
        return metadata_;
    }

private:
    DatabaseSnapshot(UniqueFd memfd, DatabaseSnapshotMetadata metadata) noexcept
        : memfd_(std::move(memfd)), metadata_(metadata) {}

    friend class DatabaseSnapshotAccess;

    UniqueFd memfd_;
    DatabaseSnapshotMetadata metadata_{};
};

struct DatabaseSnapshotResult {
    bool ok = false;
    int error = 0;
    std::string error_message;
    std::optional<DatabaseSnapshot> snapshot;
};

// Validates a SQLite 3 database header (minimum 100 bytes):
// - exact "SQLite format 3\0" signature
// - valid page size (power of two in [512, 32768], or 1 meaning 65536)
// - write/read version bytes (18 and 19) both equal to 1 (rejects WAL mode == 2)
// - reserved space, payload fractions (64/32/32), and file-size/page consistency
[[nodiscard]] bool validate_sqlite_header(
    const std::uint8_t* header,
    std::size_t header_size,
    std::uint64_t file_size,
    std::uint32_t& out_page_size,
    std::string& error);

// Creates a sealed, immutable memfd snapshot from a descriptor-backed DatabaseGrant
// under a single shared monotonic deadline (default: now + DATABASE_TIMEOUT).
//
// Locking sequence (Linux F_OFD_SETLK):
//   1. Acquire PENDING (F_RDLCK on 0x40000000)
//   2. Acquire SHARED  (F_RDLCK on 0x40000002..0x400001ff)
//   3. Release PENDING (F_UNLCK on 0x40000000)
//   4. First sidecar check (-wal, -shm, -journal). If any entry exists or check
//      fails, release SHARED immediately WITHOUT acquiring RESERVED.
//   5. Acquire RESERVED (F_RDLCK on 0x40000001; db_fd is strictly O_RDONLY, so
//      Linux forbids F_WRLCK with EBADF; F_RDLCK conflicts with cooperating
//      writers requesting F_WRLCK on RESERVED).
//   6. Second sidecar check (-wal, -shm, -journal).
//   7. Keep SHARED and RESERVED held throughout header validation, copy, and
//      post-copy identity/timestamp/size/link-count/sidecar verification.
//   8. Seal memfd with F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL and
//      verify all four seals via F_GET_SEALS.
//
// Advisory locking caveat: Linux OFD locks cannot protect against malicious or
// buggy writers that ignore the SQLite locking protocol. Post-copy identity,
// link-count, size, and nanosecond mtime/ctime checks narrow that window but
// do not replace OS-level write isolation.
[[nodiscard]] DatabaseSnapshotResult create_database_snapshot(
    const DatabaseGrant& grant,
    std::chrono::steady_clock::time_point deadline);

[[nodiscard]] DatabaseSnapshotResult create_database_snapshot(
    const DatabaseGrant& grant);

// Friend-access helper kept internal to the snapshot implementation.
class DatabaseSnapshotAccess {
public:
    static DatabaseSnapshotResult run(
        const DatabaseGrant& grant,
        std::chrono::steady_clock::time_point deadline);

private:
    static DatabaseSnapshot make_snapshot(
        UniqueFd memfd,
        DatabaseSnapshotMetadata metadata) noexcept {
        return DatabaseSnapshot(std::move(memfd), metadata);
    }
    friend DatabaseSnapshot wrap_verified_snapshot_fd(
        UniqueFd memfd, DatabaseSnapshotMetadata metadata) noexcept;
};

// Wraps an already-verified, sealed snapshot descriptor (used only inside the
// dedicated aegis_db_worker executable for its inherited snapshot fd 3).
[[nodiscard]] inline DatabaseSnapshot wrap_verified_snapshot_fd(
    UniqueFd memfd, DatabaseSnapshotMetadata metadata) noexcept {
    return DatabaseSnapshotAccess::make_snapshot(std::move(memfd), metadata);
}

}  // namespace aegis
