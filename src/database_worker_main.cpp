// aegis_db_worker: dedicated, single-query, isolated SQLite worker executable.
//
// Launched strictly via fork() + execveat(exec_fd, "", {"aegis_db_worker", nullptr},
// {nullptr}, AT_EMPTY_PATH). Inherits ONLY:
//   fd 0, 1, 2 : /dev/null
//   fd 3       : sealed, immutable read-only SQLite snapshot memfd
//   fd 4       : bounded binary request pipe (read end)
//   fd 5       : bounded binary response pipe (write end)
//
// Writes NOTHING to stdout, stderr, or any log file.
#include "database_engine.hpp"
#include "database_protocol.hpp"
#include "database_snapshot.hpp"
#include "database_types.hpp"
#include "filesystem.hpp"
#include "limits.hpp"
#include "unique_fd.hpp"

#include <seccomp.h>

#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

constexpr int REQUIRED_SEALS =
    F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;

constexpr std::uint64_t DB_WORKER_STACK_BYTES = 8ULL * 1024ULL * 1024ULL;

bool close_above_response_fd() noexcept {
#ifdef SYS_close_range
    return ::syscall(SYS_close_range,
                     static_cast<unsigned int>(aegis::DB_WORKER_RESPONSE_FD + 1),
                     ~0U, 0) == 0;
#else
    return false;
#endif
}

bool set_core_zero() noexcept {
    const struct rlimit zero {0, 0};
    return ::setrlimit(RLIMIT_CORE, &zero) == 0;
}

bool verify_inherited_descriptors(aegis::DatabaseSnapshotMetadata& out_meta) noexcept {
    const int snap_fl = ::fcntl(aegis::DB_WORKER_SNAPSHOT_FD, F_GETFL);
    const int req_fl = ::fcntl(aegis::DB_WORKER_REQUEST_FD, F_GETFL);
    const int resp_fl = ::fcntl(aegis::DB_WORKER_RESPONSE_FD, F_GETFL);
    if (snap_fl < 0 || (snap_fl & O_ACCMODE) != O_RDONLY) return false;
    if (req_fl < 0 || (req_fl & O_ACCMODE) != O_RDONLY) return false;
    if (resp_fl < 0 || (resp_fl & O_ACCMODE) != O_WRONLY) return false;

    struct stat req_st {};
    struct stat resp_st {};
    struct stat snap_st {};
    if (::fstat(aegis::DB_WORKER_REQUEST_FD, &req_st) != 0 || !S_ISFIFO(req_st.st_mode)) {
        return false;
    }
    if (::fstat(aegis::DB_WORKER_RESPONSE_FD, &resp_st) != 0 || !S_ISFIFO(resp_st.st_mode)) {
        return false;
    }
    if (::fstat(aegis::DB_WORKER_SNAPSHOT_FD, &snap_st) != 0 || !S_ISREG(snap_st.st_mode)) {
        return false;
    }
    if (snap_st.st_size < static_cast<off_t>(aegis::SQLITE_HEADER_BYTES) ||
        static_cast<std::uint64_t>(snap_st.st_size) > aegis::MAX_DATABASE_BYTES) {
        return false;
    }

    const int seals = ::fcntl(aegis::DB_WORKER_SNAPSHOT_FD, F_GET_SEALS);
    if (seals < 0 || (seals & REQUIRED_SEALS) != REQUIRED_SEALS) return false;

    out_meta.dev = snap_st.st_dev;
    out_meta.ino = snap_st.st_ino;
    out_meta.size = static_cast<std::uint64_t>(snap_st.st_size);
    out_meta.seals = seals;
    return true;
}

bool install_db_worker_seccomp() noexcept {
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ERRNO(EPERM));
    if (!ctx) return false;

    bool ok = true;
    auto allow = [&](int nr) {
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 0) != 0) ok = false;
    };
    auto allow_fd = [&](int nr, int fd) {
        if (seccomp_rule_add(
                ctx, SCMP_ACT_ALLOW, nr, 1,
                SCMP_A0(SCMP_CMP_EQ, static_cast<scmp_datum_t>(fd))) != 0) {
            ok = false;
        }
    };

    // Strict per-descriptor I/O permissions.
    allow_fd(SCMP_SYS(read), aegis::DB_WORKER_REQUEST_FD);
    allow_fd(SCMP_SYS(write), aegis::DB_WORKER_RESPONSE_FD);
    allow_fd(SCMP_SYS(fstat), aegis::DB_WORKER_SNAPSHOT_FD);

    // Only F_GET_SEALS on the snapshot fd.
    if (seccomp_rule_add(
            ctx, SCMP_ACT_ALLOW, SCMP_SYS(fcntl), 2,
            SCMP_A0(SCMP_CMP_EQ, static_cast<scmp_datum_t>(aegis::DB_WORKER_SNAPSHOT_FD)),
            SCMP_A1(SCMP_CMP_EQ, static_cast<scmp_datum_t>(F_GET_SEALS))) != 0) {
        ok = false;
    }

    // Read-only private mapping of snapshot fd (no PROT_WRITE, no PROT_EXEC, no MAP_SHARED).
    if (seccomp_rule_add(
            ctx, SCMP_ACT_ALLOW, SCMP_SYS(mmap), 3,
            SCMP_A2(SCMP_CMP_MASKED_EQ, PROT_WRITE | PROT_EXEC, 0),
            SCMP_A3(SCMP_CMP_MASKED_EQ, MAP_SHARED, 0),
            SCMP_A4(SCMP_CMP_EQ, static_cast<scmp_datum_t>(aegis::DB_WORKER_SNAPSHOT_FD))) != 0) {
        ok = false;
    }
    // Anonymous private heap mappings (no PROT_EXEC, no MAP_SHARED).
    if (seccomp_rule_add(
            ctx, SCMP_ACT_ALLOW, SCMP_SYS(mmap), 3,
            SCMP_A2(SCMP_CMP_MASKED_EQ, PROT_EXEC, 0),
            SCMP_A3(SCMP_CMP_MASKED_EQ, MAP_SHARED | MAP_ANONYMOUS, MAP_ANONYMOUS),
            SCMP_A4(SCMP_CMP_EQ, static_cast<scmp_datum_t>(static_cast<unsigned int>(-1)))) != 0) {
        ok = false;
    }
    // mprotect without PROT_EXEC.
    if (seccomp_rule_add(
            ctx, SCMP_ACT_ALLOW, SCMP_SYS(mprotect), 1,
            SCMP_A2(SCMP_CMP_MASKED_EQ, PROT_EXEC, 0)) != 0) {
        ok = false;
    }

    allow(SCMP_SYS(munmap));
    allow(SCMP_SYS(madvise));
    allow(SCMP_SYS(brk));
    allow(SCMP_SYS(clock_gettime));
    allow(SCMP_SYS(futex));
    allow(SCMP_SYS(rt_sigreturn));
    allow(SCMP_SYS(exit_group));
    allow(SCMP_SYS(exit));
#ifdef SYS_close
    allow_fd(SCMP_SYS(close), aegis::DB_WORKER_SNAPSHOT_FD);
    allow_fd(SCMP_SYS(close), aegis::DB_WORKER_REQUEST_FD);
    allow_fd(SCMP_SYS(close), aegis::DB_WORKER_RESPONSE_FD);
#endif

    if (ok && seccomp_load(ctx) != 0) ok = false;
    seccomp_release(ctx);
    if (!ok) return false;

    // Self-verify default-deny enforcement on forbidden syscalls.
    const bool ppid_denied = (::syscall(SYS_getppid) == -1 && errno == EPERM);
    const bool socket_denied = (::syscall(SYS_socket, AF_INET, SOCK_STREAM, 0) == -1 && errno == EPERM);
    const bool open_denied = (::syscall(SYS_openat, AT_FDCWD, "/etc/passwd", O_RDONLY) == -1 && errno == EPERM);
    return ppid_denied && socket_denied && open_denied;
}

bool read_all_request(std::vector<std::uint8_t>& out) {
    out.clear();
    out.reserve(4096);
    std::uint8_t buf[8192];
    for (;;) {
        const ssize_t n = ::read(aegis::DB_WORKER_REQUEST_FD, buf, sizeof(buf));
        if (n > 0) {
            const auto count = static_cast<std::size_t>(n);
            if (count > aegis::MAX_DB_WORKER_REQUEST_BYTES - out.size()) {
                return false;
            }
            out.insert(out.end(), buf, buf + count);
            continue;
        }
        if (n == 0) {
            aegis::secure_zero(buf, sizeof(buf));
            return !out.empty();
        }
        if (errno == EINTR) continue;
        aegis::secure_zero(buf, sizeof(buf));
        return false;
    }
}

bool write_all_response(const std::vector<std::uint8_t>& data) noexcept {
    std::size_t sent = 0;
    while (sent < data.size()) {
        const ssize_t n = ::write(aegis::DB_WORKER_RESPONSE_FD,
                                  data.data() + sent, data.size() - sent);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

void wipe_bytes(std::vector<std::uint8_t>& buf) noexcept {
    const std::size_t cap = buf.capacity();
    if (cap > 0) {
        try { buf.resize(cap, 0); } catch (...) {}
        aegis::secure_zero(buf.data(), buf.size());
    }
    buf.clear();
}

}  // namespace

int main(int argc, char** /*argv*/) {
    // Expect fixed argv = {"aegis_db_worker", nullptr}.
    if (argc != 1) _exit(10);
    if (!close_above_response_fd()) _exit(11);

    aegis::DatabaseSnapshotMetadata snap_meta{};
    if (!verify_inherited_descriptors(snap_meta)) _exit(12);

    // Drop privileges are enforced by PR_SET_NO_NEW_PRIVS + empty Landlock + seccomp.
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(13);
    if (!set_core_zero()) _exit(14);

    // Mandatory empty Landlock ruleset: no filesystem path opens allowed.
    // Applied before lowering RLIMIT_NOFILE because fds 0..5 are already open
    // and landlock_create_ruleset() temporarily requires fd 6.
    const aegis::FsResult fs = aegis::restrict_filesystem_empty();
    if (fs.status != aegis::FsStatus::Applied) _exit(15);

    // Read exactly one bounded binary request frame (capped at 512 KiB).
    std::vector<std::uint8_t> raw_request;
    if (!read_all_request(raw_request)) {
        wipe_bytes(raw_request);
        _exit(17);
    }

    aegis::DbWorkerRequest req;
    std::string proto_error;
    if (!aegis::decode_db_worker_request(
            raw_request.data(), raw_request.size(), req, proto_error)) {
        wipe_bytes(raw_request);
        req.wipe();
        _exit(18);
    }
    wipe_bytes(raw_request);

    // Enforce configured policy.limits (with RLIMIT_NPROC and RLIMIT_FSIZE
    // clamped strictly to 0 after validating ranges, hard limits, and kernel
    // enforcement) BEFORE installing seccomp or touching SQLite/snapshot data.
    aegis::LimitEnforcementOptions limit_opts;
    limit_opts.forbid_processes = true;
    limit_opts.forbid_file_writes = true;
    limit_opts.stack_bytes = DB_WORKER_STACK_BYTES;
    std::string limit_detail;
    if (!aegis::apply_limits(req.limits, limit_opts, limit_detail)) {
        req.wipe();
        _exit(14);
    }

    if (!install_db_worker_seccomp()) {
        req.wipe();
        _exit(16);
    }

    // Use the REMAINING deadline sent by the supervisor — never reset to 500 ms.
    const auto deadline =
        Clock::now() + std::chrono::milliseconds(req.remaining_timeout_ms);

    const aegis::DatabaseSnapshot snapshot = aegis::wrap_verified_snapshot_fd(
        aegis::UniqueFd(aegis::DB_WORKER_SNAPSHOT_FD), snap_meta);

    aegis::DatabaseQueryInput query;
    query.sql = std::move(req.sql);
    query.parameters = std::move(req.parameters);
    query.allowed_tables = std::move(req.allowed_tables);
    query.vm_instruction_budget = static_cast<std::int64_t>(req.vm_instruction_budget);

    const aegis::DatabaseQueryResult qres =
        aegis::execute_database_query(snapshot, query, deadline);

    aegis::secure_wipe_string(query.sql);
    aegis::secure_wipe_parameters(query.parameters);

    aegis::DbWorkerResponse resp;
    resp.ok = qres.ok;
    resp.request_id = std::move(req.request_id);
    resp.correlation_id = std::move(req.correlation_id);
    resp.vm_instructions_used = static_cast<std::uint64_t>(
        std::max<std::int64_t>(0, qres.vm_instructions_used));
    if (qres.ok) {
        resp.error_code = 0;
        resp.columns = std::move(qres.columns);
        resp.rows = std::move(qres.rows);
    } else {
        resp.error_code = qres.error > 0 ? qres.error : EIO;
        resp.error_message = qres.error_message.substr(0, aegis::MAX_DB_ERROR_BYTES);
    }
    req.wipe();

    std::vector<std::uint8_t> raw_response;
    const bool encoded = aegis::encode_db_worker_response(resp, raw_response, proto_error);
    resp.wipe();
    if (!encoded) {
        wipe_bytes(raw_response);
        _exit(19);
    }

    const bool wrote = write_all_response(raw_response);
    wipe_bytes(raw_response);
    _exit(wrote ? 0 : 20);
}
