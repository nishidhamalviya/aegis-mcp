#include "database_snapshot.hpp"
#include "database_types.hpp"
#include "test_access.hpp"
#include "test_check.hpp"
#include "tool_authorizer.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace std::chrono_literals;

namespace {

struct LockEvent {
    short type;
    off_t start;
    off_t len;
};

struct LockTrace {
    bool active = false;
    std::vector<LockEvent> events;
};
LockTrace lock_trace;

struct LockTraceScope {
    LockTraceScope() { lock_trace = LockTrace{}; lock_trace.active = true; }
    ~LockTraceScope() { lock_trace = LockTrace{}; }
};

}  // namespace

extern "C" int fcntl(int fd, int cmd, ...) {
    va_list ap;
    va_start(ap, cmd);
    unsigned long arg = va_arg(ap, unsigned long);
    va_end(ap);

    if (lock_trace.active && cmd == F_OFD_SETLK) {
        const auto* fl = reinterpret_cast<const struct flock*>(arg);
        if (fl != nullptr) {
            lock_trace.events.push_back({fl->l_type, fl->l_start, fl->l_len});
        }
    }
    return static_cast<int>(::syscall(SYS_fcntl, fd, cmd, arg));
}

namespace {

std::string base;

std::size_t open_descriptors() {
    std::size_t count = 0;
    DIR* dir = ::opendir("/proc/self/fd");
    REQUIRE(dir != nullptr);
    while (::readdir(dir)) ++count;
    ::closedir(dir);
    return count;
}

void write_bytes(const std::string& path, const std::string& bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    REQUIRE(out.good());
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    out.flush();
    REQUIRE(out.good());
    REQUIRE(::chmod(path.c_str(), 0600) == 0);
}

std::string read_all_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    REQUIRE(in.good());
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

std::string read_all_fd(int fd) {
    std::string out;
    char buf[8192];
    off_t off = 0;
    for (;;) {
        const ssize_t n = ::pread(fd, buf, sizeof(buf), off);
        REQUIRE(n >= 0);
        if (n == 0) break;
        out.append(buf, static_cast<std::size_t>(n));
        off += n;
    }
    return out;
}

void create_sqlite_db(const std::string& path, bool wal_mode) {
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open_v2(path.c_str(), &db,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK);
    char* err = nullptr;
    if (wal_mode) {
        REQUIRE(sqlite3_exec(db, "PRAGMA journal_mode=WAL;", nullptr, nullptr, &err) == SQLITE_OK);
    }
    REQUIRE(sqlite3_exec(
                db,
                "CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT);"
                "INSERT INTO items(name) VALUES ('alpha'), ('beta'), ('gamma');",
                nullptr, nullptr, &err) == SQLITE_OK);
    REQUIRE(sqlite3_close(db) == SQLITE_OK);
    REQUIRE(::chmod(path.c_str(), 0600) == 0);
}

aegis::Policy policy_for_db(const std::string& path) {
    struct stat st {};
    REQUIRE(::stat(path.c_str(), &st) == 0);
    aegis::Policy policy;
    policy.database_read_only = std::vector<aegis::AllowedDatabase>{{path, st.st_dev, st.st_ino}};
    return policy;
}

aegis::AuthorizationResult authorize_db(
    const std::string& path,
    const aegis::Policy& policy,
    const aegis::DatabaseAuditContext& ctx) {
    aegis::ToolRequest req;
    req.tool = "database.query";
    req.arguments = {{"path", path}, {"sql", "SELECT name FROM items"}};
    return aegis::authorize_tool(req, policy, aegis::TestAccess::key(ctx));
}

std::vector<std::uint8_t> make_valid_header(std::uint32_t page_size, std::uint32_t page_count) {
    std::vector<std::uint8_t> h(aegis::SQLITE_HEADER_BYTES, 0);
    std::memcpy(h.data(), "SQLite format 3\0", 16);
    const std::uint16_t encoded_page =
        page_size == 65536u ? static_cast<std::uint16_t>(1u)
                            : static_cast<std::uint16_t>(page_size);
    h[16] = static_cast<std::uint8_t>((encoded_page >> 8) & 0xffu);
    h[17] = static_cast<std::uint8_t>(encoded_page & 0xffu);
    h[18] = 1;  // write version
    h[19] = 1;  // read version
    h[20] = 0;  // reserved space
    h[21] = 64;
    h[22] = 32;
    h[23] = 32;
    h[28] = static_cast<std::uint8_t>((page_count >> 24) & 0xffu);
    h[29] = static_cast<std::uint8_t>((page_count >> 16) & 0xffu);
    h[30] = static_cast<std::uint8_t>((page_count >> 8) & 0xffu);
    h[31] = static_cast<std::uint8_t>(page_count & 0xffu);
    return h;
}

void test_header_validation() {
    std::uint32_t page_size = 0;
    std::string error;

    for (const std::uint32_t ps : {512u, 1024u, 4096u, 32768u, 65536u}) {
        const auto h = make_valid_header(ps, 2);
        CHECK(aegis::validate_sqlite_header(h.data(), h.size(), ps * 2ULL, page_size, error));
        CHECK(page_size == ps);
    }

    // Bad magic, null/short header, bad file sizes.
    {
        auto h = make_valid_header(4096, 1);
        CHECK(!aegis::validate_sqlite_header(nullptr, 100, 4096, page_size, error));
        CHECK(!aegis::validate_sqlite_header(h.data(), 99, 4096, page_size, error));
        CHECK(!aegis::validate_sqlite_header(h.data(), h.size(), 99, page_size, error));
        CHECK(!aegis::validate_sqlite_header(
            h.data(), h.size(), aegis::MAX_DATABASE_BYTES + 4096, page_size, error));
        h[0] = 'X';
        CHECK(!aegis::validate_sqlite_header(h.data(), h.size(), 4096, page_size, error));
    }

    // Invalid page sizes.
    for (const std::uint16_t bad_ps : {0u, 256u, 300u, 1000u, 3000u, 65535u}) {
        auto h = make_valid_header(4096, 1);
        h[16] = static_cast<std::uint8_t>((bad_ps >> 8) & 0xffu);
        h[17] = static_cast<std::uint8_t>(bad_ps & 0xffu);
        CHECK(!aegis::validate_sqlite_header(h.data(), h.size(), 4096, page_size, error));
    }

    // WAL mode (byte 18 or 19 == 2) and unsupported versions (!= 1).
    for (const auto& [wv, rv] : std::vector<std::pair<uint8_t, uint8_t>>{
             {2, 1}, {1, 2}, {2, 2}, {0, 1}, {1, 0}, {3, 1}}) {
        auto h = make_valid_header(4096, 1);
        h[18] = wv;
        h[19] = rv;
        CHECK(!aegis::validate_sqlite_header(h.data(), h.size(), 4096, page_size, error));
    }

    // Bad reserved space, payload fractions, page-size alignment, and page count mismatch.
    {
        auto h = make_valid_header(512, 1);
        h[20] = 40;  // 512 - 40 = 472 < 480
        CHECK(!aegis::validate_sqlite_header(h.data(), h.size(), 512, page_size, error));
    }
    {
        auto h = make_valid_header(4096, 1);
        h[21] = 63;
        CHECK(!aegis::validate_sqlite_header(h.data(), h.size(), 4096, page_size, error));
    }
    {
        auto h = make_valid_header(4096, 1);
        CHECK(!aegis::validate_sqlite_header(h.data(), h.size(), 4097, page_size, error));
        CHECK(!aegis::validate_sqlite_header(h.data(), h.size(), 8192, page_size, error));
    }
}

void test_valid_snapshot_seals_and_lock_sequence(const aegis::DatabaseAuditContext& ctx) {
    const std::string db_path = base + "/valid.db";
    create_sqlite_db(db_path, false);
    const std::string expected_bytes = read_all_file(db_path);

    const aegis::Policy policy = policy_for_db(db_path);
    const auto auth = authorize_db(db_path, policy, ctx);
    REQUIRE(auth.decision() == aegis::Decision::Allow && auth.database_grant() != nullptr);

    const std::size_t fd_before = open_descriptors();
    LockTrace trace;
    aegis::DatabaseSnapshotResult res;
    {
        LockTraceScope scope;
        res = aegis::create_database_snapshot(*auth.database_grant());
        trace.events = lock_trace.events;
    }

    CHECK_MSG(res.ok && res.snapshot.has_value(), res.error_message);
    REQUIRE(res.ok && res.snapshot.has_value());
    const auto& snap = *res.snapshot;
    CHECK(snap.valid());
    CHECK(snap.metadata().size == expected_bytes.size());
    CHECK(snap.metadata().page_size == 4096u);
    CHECK(read_all_fd(snap.fd()) == expected_bytes);

    constexpr int EXPECTED_SEALS =
        F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    CHECK((snap.metadata().seals & EXPECTED_SEALS) == EXPECTED_SEALS);
    CHECK((::fcntl(snap.fd(), F_GET_SEALS) & EXPECTED_SEALS) == EXPECTED_SEALS);

    // Snapshot fd is strictly O_RDONLY and inode-sealed: every mutation fails.
    const char x = 'X';
    const int snap_fl = ::fcntl(snap.fd(), F_GETFL);
    CHECK(snap_fl >= 0 && (snap_fl & O_ACCMODE) == O_RDONLY);
    CHECK(::write(snap.fd(), &x, 1) == -1 && (errno == EBADF || errno == EPERM));
    CHECK(::ftruncate(snap.fd(), 0) == -1 &&
          (errno == EINVAL || errno == EBADF || errno == EPERM));
    CHECK(::ftruncate(snap.fd(), static_cast<off_t>(expected_bytes.size() + 4096)) == -1 &&
          (errno == EINVAL || errno == EBADF || errno == EPERM));
    CHECK(::fcntl(snap.fd(), F_ADD_SEALS, F_SEAL_WRITE) == -1 && errno == EPERM);
    {
        const std::string reopen = "/proc/self/fd/" + std::to_string(snap.fd());
        const aegis::UniqueFd rw_reopen(::open(reopen.c_str(), O_RDWR | O_CLOEXEC));
        if (rw_reopen.valid()) {
            // Even through a freshly reopened O_RDWR fd, inode seals block mutation.
            CHECK(::write(rw_reopen.get(), &x, 1) == -1 && errno == EPERM);
            CHECK(::ftruncate(rw_reopen.get(), 0) == -1 && errno == EPERM);
            CHECK(::ftruncate(rw_reopen.get(),
                              static_cast<off_t>(expected_bytes.size() + 4096)) == -1 &&
                  errno == EPERM);
            CHECK(::fcntl(rw_reopen.get(), F_ADD_SEALS, F_SEAL_WRITE) == -1 && errno == EPERM);
        }
    }

    // Exact OFD locking sequence:
    // PENDING(R) -> SHARED(R) -> PENDING(U) -> RESERVED(R) -> RESERVED(U) -> SHARED(U)
    REQUIRE(trace.events.size() == 6);
    CHECK(trace.events[0].type == F_RDLCK &&
          trace.events[0].start == aegis::SQLITE_PENDING_BYTE &&
          trace.events[0].len == 1);
    CHECK(trace.events[1].type == F_RDLCK &&
          trace.events[1].start == aegis::SQLITE_SHARED_FIRST &&
          trace.events[1].len == aegis::SQLITE_SHARED_SIZE);
    CHECK(trace.events[2].type == F_UNLCK &&
          trace.events[2].start == aegis::SQLITE_PENDING_BYTE &&
          trace.events[2].len == 1);
    CHECK(trace.events[3].type == F_RDLCK &&
          trace.events[3].start == aegis::SQLITE_RESERVED_BYTE &&
          trace.events[3].len == 1);
    CHECK(trace.events[4].type == F_UNLCK &&
          trace.events[4].start == aegis::SQLITE_RESERVED_BYTE &&
          trace.events[4].len == 1);
    CHECK(trace.events[5].type == F_UNLCK &&
          trace.events[5].start == aegis::SQLITE_SHARED_FIRST &&
          trace.events[5].len == aegis::SQLITE_SHARED_SIZE);

    // Move semantics and fd cleanup.
    res.snapshot.reset();
    CHECK(open_descriptors() == fd_before);
}

void test_sidecars_and_wal_rejected(const aegis::DatabaseAuditContext& ctx) {
    const std::string db_path = base + "/sidecar.db";
    create_sqlite_db(db_path, false);
    const aegis::Policy policy = policy_for_db(db_path);
    const auto auth = authorize_db(db_path, policy, ctx);
    REQUIRE(auth.decision() == aegis::Decision::Allow && auth.database_grant() != nullptr);

    for (const char* suffix : {"-wal", "-shm", "-journal"}) {
        const std::string sidecar = db_path + suffix;
        // Empty 0-byte file, non-empty file, symlink, directory, and FIFO must all fail
        // WITHOUT acquiring RESERVED lock.
        write_bytes(sidecar, "");
        {
            LockTraceScope scope;
            const auto res = aegis::create_database_snapshot(*auth.database_grant());
            CHECK(!res.ok && !res.snapshot.has_value());
            for (const auto& ev : lock_trace.events) {
                CHECK_MSG(ev.start != aegis::SQLITE_RESERVED_BYTE,
                          std::string("RESERVED must not be acquired when ") + suffix + " exists");
            }
        }
        fs::remove(sidecar);

        write_bytes(sidecar, "artifact");
        CHECK(!aegis::create_database_snapshot(*auth.database_grant()).ok);
        fs::remove(sidecar);

        REQUIRE(::symlink("/nonexistent-target", sidecar.c_str()) == 0);
        CHECK(!aegis::create_database_snapshot(*auth.database_grant()).ok);
        fs::remove(sidecar);

        fs::create_directory(sidecar);
        CHECK(!aegis::create_database_snapshot(*auth.database_grant()).ok);
        fs::remove(sidecar);

        REQUIRE(::mkfifo(sidecar.c_str(), 0600) == 0);
        CHECK(!aegis::create_database_snapshot(*auth.database_grant()).ok);
        fs::remove(sidecar);
    }

    // Real WAL-mode SQLite database (even after sidecars removed) must be rejected by header.
    const std::string wal_db = base + "/wal_mode.db";
    create_sqlite_db(wal_db, true);
    fs::remove(wal_db + "-wal");
    fs::remove(wal_db + "-shm");
    const aegis::Policy wal_policy = policy_for_db(wal_db);
    const auto wal_auth = authorize_db(wal_db, wal_policy, ctx);
    REQUIRE(wal_auth.decision() == aegis::Decision::Allow && wal_auth.database_grant() != nullptr);
    const auto wal_res = aegis::create_database_snapshot(*wal_auth.database_grant());
    CHECK(!wal_res.ok && !wal_res.snapshot.has_value());
}

void test_lock_conflict_deadline_and_tampering(const aegis::DatabaseAuditContext& ctx) {
    const std::string db_path = base + "/conflict.db";
    create_sqlite_db(db_path, false);
    const aegis::Policy policy = policy_for_db(db_path);
    const auto auth = authorize_db(db_path, policy, ctx);
    REQUIRE(auth.decision() == aegis::Decision::Allow && auth.database_grant() != nullptr);

    // Already-expired deadline fails closed immediately.
    {
        const auto past = std::chrono::steady_clock::now() - 10ms;
        const auto res = aegis::create_database_snapshot(*auth.database_grant(), past);
        CHECK(!res.ok && res.error == ETIMEDOUT && !res.snapshot.has_value());
    }

    // Conflicting writer holding F_WRLCK on RESERVED causes timeout (no snapshot).
    {
        const aegis::UniqueFd writer(::open(db_path.c_str(), O_RDWR | O_CLOEXEC));
        REQUIRE(writer.valid());
        struct flock wr {};
        wr.l_type = F_WRLCK;
        wr.l_whence = SEEK_SET;
        wr.l_start = aegis::SQLITE_RESERVED_BYTE;
        wr.l_len = 1;
        wr.l_pid = 0;
        REQUIRE(::fcntl(writer.get(), F_OFD_SETLK, &wr) == 0);

        const auto short_deadline = std::chrono::steady_clock::now() + 50ms;
        const auto res = aegis::create_database_snapshot(*auth.database_grant(), short_deadline);
        CHECK(!res.ok && res.error == ETIMEDOUT && !res.snapshot.has_value());
    }

    // Conflicting writer holding F_WRLCK on PENDING causes timeout.
    {
        const aegis::UniqueFd writer(::open(db_path.c_str(), O_RDWR | O_CLOEXEC));
        REQUIRE(writer.valid());
        struct flock wr {};
        wr.l_type = F_WRLCK;
        wr.l_whence = SEEK_SET;
        wr.l_start = aegis::SQLITE_PENDING_BYTE;
        wr.l_len = 1;
        wr.l_pid = 0;
        REQUIRE(::fcntl(writer.get(), F_OFD_SETLK, &wr) == 0);

        const auto short_deadline = std::chrono::steady_clock::now() + 50ms;
        const auto res = aegis::create_database_snapshot(*auth.database_grant(), short_deadline);
        CHECK(!res.ok && res.error == ETIMEDOUT && !res.snapshot.has_value());
    }

    // Post-auth hard-link creation must fail closed.
    const std::string hard_link = base + "/conflict-link.db";
    fs::create_hard_link(db_path, hard_link);
    CHECK(!aegis::create_database_snapshot(*auth.database_grant()).ok);
    fs::remove(hard_link);

    // Post-auth permission widening must fail closed.
    REQUIRE(::chmod(db_path.c_str(), 0620) == 0);
    CHECK(!aegis::create_database_snapshot(*auth.database_grant()).ok);
    REQUIRE(::chmod(db_path.c_str(), 0600) == 0);

    // Post-auth rename/replacement of directory entry must fail closed.
    const std::string moved = base + "/moved.db";
    fs::rename(db_path, moved);
    write_bytes(db_path, read_all_file(moved));
    CHECK(!aegis::create_database_snapshot(*auth.database_grant()).ok);
}

void test_exact_max_database_size(const aegis::DatabaseAuditContext& ctx) {
    const std::string max_db = base + "/max16m.db";
    constexpr std::uint32_t page_size = 4096u;
    constexpr std::uint32_t page_count =
        static_cast<std::uint32_t>(aegis::MAX_DATABASE_BYTES / page_size);
    const auto header = make_valid_header(page_size, page_count);
    {
        std::ofstream out(max_db, std::ios::binary | std::ios::trunc);
        REQUIRE(out.good());
        out.write(reinterpret_cast<const char*>(header.data()),
                  static_cast<std::streamsize>(header.size()));
        out.flush();
        REQUIRE(out.good());
    }
    REQUIRE(::chmod(max_db.c_str(), 0600) == 0);
    fs::resize_file(max_db, aegis::MAX_DATABASE_BYTES);

    const aegis::Policy policy = policy_for_db(max_db);
    const auto auth = authorize_db(max_db, policy, ctx);
    REQUIRE(auth.decision() == aegis::Decision::Allow && auth.database_grant() != nullptr);
    const auto res = aegis::create_database_snapshot(*auth.database_grant());
    CHECK_MSG(res.ok && res.snapshot.has_value(), res.error_message);
    REQUIRE(res.ok && res.snapshot.has_value());
    CHECK(res.snapshot->metadata().size == aegis::MAX_DATABASE_BYTES);
    CHECK((::fcntl(res.snapshot->fd(), F_GET_SEALS) &
           (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)) ==
          (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL));
}

}  // namespace

int main() {
    ::alarm(60);
    char pattern[] = "/tmp/aegis-db-snap-XXXXXX";
    REQUIRE(::mkdtemp(pattern) != nullptr);
    base = pattern;

    std::string key_error;
    const auto ctx = aegis::DatabaseAuditContext::create(key_error);
    REQUIRE(ctx.has_value());

    test_header_validation();
    test_valid_snapshot_seals_and_lock_sequence(*ctx);
    test_sidecars_and_wal_rejected(*ctx);
    test_lock_conflict_deadline_and_tampering(*ctx);
    test_exact_max_database_size(*ctx);

    std::error_code ignored;
    fs::remove_all(base, ignored);
    return aegis_test::finish("database_snapshot tests");
}
