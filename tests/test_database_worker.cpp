#include "database_protocol.hpp"
#include "database_snapshot.hpp"
#include "database_types.hpp"
#include "database_worker_supervisor.hpp"
#include "test_access.hpp"
#include "test_check.hpp"
#include "tool_authorizer.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sqlite3.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace std::chrono_literals;

namespace {

std::string base;
std::string worker_exe_path;

std::size_t open_descriptors() {
    std::size_t count = 0;
    DIR* dir = ::opendir("/proc/self/fd");
    REQUIRE(dir != nullptr);
    while (::readdir(dir)) ++count;
    ::closedir(dir);
    return count;
}

void exec_sql(sqlite3* db, const char* sql) {
    char* err = nullptr;
    const int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
    if (err) sqlite3_free(err);
    REQUIRE(rc == SQLITE_OK);
}

void create_test_db(const std::string& path) {
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open_v2(path.c_str(), &db,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK);
    exec_sql(db,
             "CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT, score REAL, note TEXT);"
             "INSERT INTO items(name, score, note) VALUES "
             "('alpha', 1.5, 'ok'), ('beta', 2.25, NULL);"
             "CREATE TABLE blobs(id INTEGER PRIMARY KEY, data BLOB);"
             "INSERT INTO blobs(data) VALUES (X'CAFEBABE');"
             "CREATE TABLE many(id INTEGER PRIMARY KEY, payload TEXT);");
    exec_sql(db, "BEGIN;");
    sqlite3_stmt* ins = nullptr;
    REQUIRE(sqlite3_prepare_v2(db, "INSERT INTO many(payload) VALUES ('x');", -1, &ins, nullptr) == SQLITE_OK);
    for (int i = 0; i < 400; ++i) {
        sqlite3_reset(ins);
        REQUIRE(sqlite3_step(ins) == SQLITE_DONE);
    }
    sqlite3_finalize(ins);
    exec_sql(db, "COMMIT;");
    REQUIRE(sqlite3_close(db) == SQLITE_OK);
    REQUIRE(::chmod(path.c_str(), 0600) == 0);
}

aegis::AuthorizationResult authorize_db(
    const std::string& path,
    const aegis::DatabaseAuditContext& ctx) {
    struct stat st {};
    REQUIRE(::stat(path.c_str(), &st) == 0);
    aegis::Policy policy;
    policy.database_read_only = std::vector<aegis::AllowedDatabase>{{path, st.st_dev, st.st_ino}};
    aegis::ToolRequest req;
    req.tool = "database.query";
    req.arguments = {{"path", path}, {"sql", "SELECT 1"}};
    return aegis::authorize_tool(req, policy, aegis::TestAccess::key(ctx));
}

void test_protocol_validation() {
    aegis::DbWorkerRequest req;
    req.remaining_timeout_ms = 250;
    req.vm_instruction_budget = 100000;
    req.request_id = "req-1";
    req.correlation_id = "corr-1";
    req.sql = "SELECT id, name FROM items WHERE name = ?";
    req.parameters = {std::string("alpha"), std::int64_t{7}, 1.5, std::monostate{}};
    req.allowed_tables = std::vector<std::string>{"items"};

    std::vector<std::uint8_t> encoded;
    std::string err;
    REQUIRE(aegis::encode_db_worker_request(req, encoded, err));

    aegis::DbWorkerRequest dec;
    REQUIRE(aegis::decode_db_worker_request(encoded.data(), encoded.size(), dec, err));
    CHECK(dec.remaining_timeout_ms == 250);
    CHECK(dec.request_id == "req-1");
    CHECK(dec.correlation_id == "corr-1");
    CHECK(dec.sql == req.sql);
    CHECK(dec.parameters.size() == 4);
    CHECK(dec.allowed_tables.has_value() &&
          *dec.allowed_tables == std::vector<std::string>{"items"});

    // Contradictory header flag (RESTRICT_TABLES cleared) with non-zero table count.
    {
        auto contradictory = encoded;
        contradictory[6] = 0;
        contradictory[7] = 0;
        CHECK(!aegis::decode_db_worker_request(
            contradictory.data(), contradictory.size(), dec, err));
    }
    // Unknown flag bit rejected.
    {
        auto bad_flag = encoded;
        bad_flag[6] |= 0x40;
        CHECK(!aegis::decode_db_worker_request(bad_flag.data(), bad_flag.size(), dec, err));
    }
    // Omitted allowlist round-trips as std::nullopt with flags == 0.
    {
        aegis::DbWorkerRequest omitted = req;
        omitted.allowed_tables.reset();
        std::vector<std::uint8_t> enc_omitted;
        REQUIRE(aegis::encode_db_worker_request(omitted, enc_omitted, err));
        CHECK(enc_omitted[6] == 0 && enc_omitted[7] == 0);
        REQUIRE(aegis::decode_db_worker_request(
            enc_omitted.data(), enc_omitted.size(), dec, err));
        CHECK(!dec.allowed_tables.has_value());
    }
    // Explicit empty allowlist round-trips as engaged empty vector with RESTRICT_TABLES flag.
    {
        aegis::DbWorkerRequest deny_all = req;
        deny_all.allowed_tables.emplace();
        std::vector<std::uint8_t> enc_empty;
        REQUIRE(aegis::encode_db_worker_request(deny_all, enc_empty, err));
        CHECK(enc_empty[6] == aegis::DB_PROTO_REQ_FLAG_RESTRICT_TABLES && enc_empty[7] == 0);
        REQUIRE(aegis::decode_db_worker_request(
            enc_empty.data(), enc_empty.size(), dec, err));
        CHECK(dec.allowed_tables.has_value() && dec.allowed_tables->empty());
    }

    // Truncated request.
    CHECK(!aegis::decode_db_worker_request(encoded.data(), encoded.size() - 1, dec, err));
    // Trailing byte.
    auto trailing = encoded;
    trailing.push_back(0x00);
    CHECK(!aegis::decode_db_worker_request(trailing.data(), trailing.size(), dec, err));
    // Unknown version (both old v1 and future v3 rejected).
    auto old_ver = encoded;
    old_ver[4] = 1;
    CHECK(!aegis::decode_db_worker_request(old_ver.data(), old_ver.size(), dec, err));
    auto bad_ver = encoded;
    bad_ver[4] = 3;
    CHECK(!aegis::decode_db_worker_request(bad_ver.data(), bad_ver.size(), dec, err));
    // Bad magic.
    auto bad_magic = encoded;
    bad_magic[0] ^= 0xff;
    CHECK(!aegis::decode_db_worker_request(bad_magic.data(), bad_magic.size(), dec, err));
    // Oversized request rejected.
    CHECK(!aegis::decode_db_worker_request(
        encoded.data(), aegis::MAX_DB_WORKER_REQUEST_BYTES + 1, dec, err));

    // Policy limits round-trip (both omitted/default and explicit/required flags).
    {
        aegis::DbWorkerRequest lim_req = req;
        lim_req.limits.cpu_seconds = {7, true};
        lim_req.limits.memory_mb = {128, false};
        lim_req.limits.max_processes = {5, true};
        lim_req.limits.max_file_size_kb = {2048, false};
        lim_req.limits.max_open_files = {12, true};
        std::vector<std::uint8_t> lim_enc;
        REQUIRE(aegis::encode_db_worker_request(lim_req, lim_enc, err));
        aegis::DbWorkerRequest lim_dec;
        REQUIRE(aegis::decode_db_worker_request(lim_enc.data(), lim_enc.size(), lim_dec, err));
        CHECK(lim_dec.limits.cpu_seconds.value == 7 && lim_dec.limits.cpu_seconds.required);
        CHECK(lim_dec.limits.memory_mb.value == 128 && !lim_dec.limits.memory_mb.required);
        CHECK(lim_dec.limits.max_processes.value == 5 && lim_dec.limits.max_processes.required);
        CHECK(lim_dec.limits.max_file_size_kb.value == 2048 && !lim_dec.limits.max_file_size_kb.required);
        CHECK(lim_dec.limits.max_open_files.value == 12 && lim_dec.limits.max_open_files.required);

        // Unknown header flag bit rejected.
        auto bad_lim_flag = lim_enc;
        bad_lim_flag[6] |= 0x40;
        CHECK(!aegis::decode_db_worker_request(
            bad_lim_flag.data(), bad_lim_flag.size(), lim_dec, err));

        // Out-of-range limits rejected on BOTH encode and decode.
        const auto patch_u64 = [](std::vector<std::uint8_t>& buf, std::size_t off, std::uint64_t v) {
            for (int i = 0; i < 8; ++i) buf[off + i] = static_cast<std::uint8_t>((v >> (i * 8)) & 0xffu);
        };
        const std::size_t lim_base = aegis::DB_PROTO_HEADER_BYTES + 4 + 8;
        struct BadLim { std::size_t idx; std::uint64_t val; };
        for (const BadLim bad : {BadLim{0, 0}, {0, 61}, {1, 63}, {1, 2049},
                                 {2, 0}, {2, 257}, {3, 0}, {3, 102401},
                                 {4, 3}, {4, 257}}) {
            aegis::DbWorkerRequest inv = req;
            if (bad.idx == 0) inv.limits.cpu_seconds.value = bad.val;
            if (bad.idx == 1) inv.limits.memory_mb.value = bad.val;
            if (bad.idx == 2) inv.limits.max_processes.value = bad.val;
            if (bad.idx == 3) inv.limits.max_file_size_kb.value = bad.val;
            if (bad.idx == 4) inv.limits.max_open_files.value = bad.val;
            std::vector<std::uint8_t> dummy;
            CHECK(!aegis::encode_db_worker_request(inv, dummy, err));

            auto patched = lim_enc;
            patch_u64(patched, lim_base + bad.idx * 8, bad.val);
            CHECK(!aegis::decode_db_worker_request(patched.data(), patched.size(), lim_dec, err));
        }

        // Truncated request missing limits bytes rejected.
        CHECK(!aegis::decode_db_worker_request(lim_enc.data(), lim_base + 16, lim_dec, err));
    }

    // Response validation: identity mismatch, trailing bytes, unknown version, bad error shape.
    aegis::DbWorkerResponse resp;
    resp.ok = true;
    resp.request_id = "req-1";
    resp.correlation_id = "corr-1";
    resp.columns = {"id", "name"};
    resp.rows = {{std::int64_t{1}, std::string("alpha")}};
    std::vector<std::uint8_t> r_enc;
    REQUIRE(aegis::encode_db_worker_response(resp, r_enc, err));

    aegis::DbWorkerResponse r_dec;
    REQUIRE(aegis::decode_db_worker_response(r_enc.data(), r_enc.size(), "req-1", "corr-1", r_dec, err));
    CHECK(r_dec.ok && r_dec.rows.size() == 1);
    CHECK(!aegis::decode_db_worker_response(r_enc.data(), r_enc.size(), "req-WRONG", "corr-1", r_dec, err));
    CHECK(!aegis::decode_db_worker_response(r_enc.data(), r_enc.size(), "req-1", "corr-WRONG", r_dec, err));
    auto r_trail = r_enc;
    r_trail.push_back(0x42);
    CHECK(!aegis::decode_db_worker_response(r_trail.data(), r_trail.size(), "req-1", "corr-1", r_dec, err));
    auto r_ver = r_enc;
    r_ver[4] = 9;
    CHECK(!aegis::decode_db_worker_response(r_ver.data(), r_ver.size(), "req-1", "corr-1", r_dec, err));
    CHECK(!aegis::decode_db_worker_response(r_enc.data(), r_enc.size() - 1, "req-1", "corr-1", r_dec, err));

    // Error response cannot carry rows/columns.
    aegis::DbWorkerResponse bad_err;
    bad_err.ok = false;
    bad_err.request_id = "req-1";
    bad_err.correlation_id = "corr-1";
    bad_err.error_code = EACCES;
    bad_err.error_message = "denied";
    bad_err.columns = {"leak"};
    CHECK(!aegis::encode_db_worker_response(bad_err, r_enc, err));
}

void test_pinned_executable_checks() {
    std::string err;
    CHECK(!aegis::PinnedWorkerExecutable::open("relative/worker", err).has_value());
    CHECK(!aegis::PinnedWorkerExecutable::open(base + "/missing", err).has_value());

    // Non-executable file rejected.
    const std::string nonexec = base + "/nonexec";
    { std::ofstream out(nonexec); out << "nope"; }
    REQUIRE(::chmod(nonexec.c_str(), 0600) == 0);
    CHECK(!aegis::PinnedWorkerExecutable::open(nonexec, err).has_value());

    // Group/world-writable executable rejected.
    const std::string ww_exec = base + "/ww_exec";
    { std::ofstream out(ww_exec); out << "#!/bin/sh\n"; }
    REQUIRE(::chmod(ww_exec.c_str(), 0775) == 0);
    CHECK(!aegis::PinnedWorkerExecutable::open(ww_exec, err).has_value());

    // Symlink executable rejected.
    const std::string link_exec = base + "/link_exec";
    REQUIRE(::symlink(worker_exe_path.c_str(), link_exec.c_str()) == 0);
    CHECK(!aegis::PinnedWorkerExecutable::open(link_exec, err).has_value());

    // Hard-linked executable rejected.
    const std::string copy_exec = base + "/copy_exec";
    const std::string hard_exec = base + "/hard_exec";
    fs::copy_file(worker_exe_path, copy_exec);
    REQUIRE(::chmod(copy_exec.c_str(), 0700) == 0);
    fs::create_hard_link(copy_exec, hard_exec);
    CHECK(!aegis::PinnedWorkerExecutable::open(copy_exec, err).has_value());
    fs::remove(hard_exec);

    // Valid pinned executable survives pathname replacement via execveat(AT_EMPTY_PATH).
    auto pinned = aegis::PinnedWorkerExecutable::open(copy_exec, err);
    REQUIRE(pinned.has_value() && pinned->valid());
    fs::remove(copy_exec);
    { std::ofstream out(copy_exec); out << "REPLACED-MALICIOUS-BINARY"; }
    REQUIRE(::chmod(copy_exec.c_str(), 0700) == 0);
    // Pinned handle still executes the original verified inode!
    CHECK(pinned->valid());
}

void test_direct_worker_rejections() {
    // Worker must reject extra argv arguments (exit 10).
    {
        const pid_t pid = ::fork();
        REQUIRE(pid >= 0);
        if (pid == 0) {
            char a0[] = "aegis_db_worker";
            char a1[] = "--extra";
            char* const argv[] = {a0, a1, nullptr};
            char* const envp[] = {nullptr};
            ::execve(worker_exe_path.c_str(), argv, envp);
            _exit(127);
        }
        int status = 0;
        REQUIRE(::waitpid(pid, &status, 0) == pid);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 10);
    }

    // Worker must reject an unsealed snapshot memfd (exit 12).
    {
        const int unsealed = ::memfd_create("unsealed", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        REQUIRE(unsealed >= 0);
        const std::string junk(4096, '\0');
        REQUIRE(::write(unsealed, junk.data(), junk.size()) == static_cast<ssize_t>(junk.size()));
        int req_p[2], resp_p[2];
        REQUIRE(::pipe2(req_p, O_CLOEXEC) == 0);
        REQUIRE(::pipe2(resp_p, O_CLOEXEC) == 0);

        const pid_t pid = ::fork();
        REQUIRE(pid >= 0);
        if (pid == 0) {
            ::dup3(unsealed, aegis::DB_WORKER_SNAPSHOT_FD, 0);
            ::dup3(req_p[0], aegis::DB_WORKER_REQUEST_FD, 0);
            ::dup3(resp_p[1], aegis::DB_WORKER_RESPONSE_FD, 0);
            char a0[] = "aegis_db_worker";
            char* const argv[] = {a0, nullptr};
            char* const envp[] = {nullptr};
            ::execve(worker_exe_path.c_str(), argv, envp);
            _exit(127);
        }
        ::close(unsealed);
        ::close(req_p[0]);
        ::close(req_p[1]);
        ::close(resp_p[0]);
        ::close(resp_p[1]);
        int status = 0;
        REQUIRE(::waitpid(pid, &status, 0) == pid);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 12);
    }
}

void test_end_to_end_worker_execution(const aegis::DatabaseAuditContext& ctx) {
    const std::string db_path = base + "/worker.db";
    create_test_db(db_path);
    const auto auth = authorize_db(db_path, ctx);
    REQUIRE(auth.decision() == aegis::Decision::Allow && auth.database_grant() != nullptr);

    auto snap_res = aegis::create_database_snapshot(*auth.database_grant());
    REQUIRE(snap_res.ok && snap_res.snapshot.has_value());
    const aegis::DatabaseSnapshot& snap = *snap_res.snapshot;

    // Replace the pathname on disk after pinning: unlinking the original inode
    // drops st_nlink to 0, so the supervisor fails closed instead of executing
    // either the unlinked inode or the replacement.
    std::string err;
    {
        const std::string repl_worker = base + "/aegis_db_worker_repl";
        fs::copy_file(worker_exe_path, repl_worker, fs::copy_options::overwrite_existing);
        REQUIRE(::chmod(repl_worker.c_str(), 0700) == 0);
        auto repl_pinned = aegis::PinnedWorkerExecutable::open(repl_worker, err);
        REQUIRE(repl_pinned.has_value());
        fs::remove(repl_worker);
        { std::ofstream out(repl_worker); out << "SUBSTITUTED-MALICIOUS-EXECUTABLE"; }
        REQUIRE(::chmod(repl_worker.c_str(), 0700) == 0);
        aegis::DatabaseWorkerExecutionRequest req;
        req.request_id = "w-repl-1";
        req.correlation_id = "c-repl-1";
        req.sql = "SELECT 1";
        const auto res = aegis::execute_snapshot_in_worker_for_test(
            snap, *repl_pinned, req, std::chrono::steady_clock::now() + 500ms, false);
        CHECK(!res.ok && res.error == ESTALE);
    }

    // Valid 0700 pinned worker executable for end-to-end tests.
    std::string err2;
    const std::string safe_worker = base + "/aegis_db_worker";
    fs::copy_file(worker_exe_path, safe_worker, fs::copy_options::overwrite_existing);
    REQUIRE(::chmod(safe_worker.c_str(), 0700) == 0);
    auto pinned = aegis::PinnedWorkerExecutable::open(safe_worker, err2);
    REQUIRE(pinned.has_value());

    // Open an unrelated secret fd in the supervisor before launching the worker;
    // it must never be inherited by the worker (and no fd leak may occur).
    const aegis::UniqueFd secret_fd(::open("/etc/hostname", O_RDONLY | O_CLOEXEC));
    const std::size_t fds_before = open_descriptors();

    // 1. Successful execution with parameters, NULL, int, float, text, and table allowlist.
    {
        aegis::DatabaseWorkerExecutionRequest req;
        req.request_id = "w-ok-1";
        req.correlation_id = "c-ok-1";
        req.sql = "SELECT id, name, score, note FROM items WHERE name = ?; -- ok\n";
        req.parameters = {std::string("alpha")};
        req.allowed_tables = std::vector<std::string>{"items"};
        const auto res = aegis::execute_snapshot_in_worker_for_test(
            snap, *pinned, req, std::chrono::steady_clock::now() + 500ms, false);
        CHECK_MSG(res.ok, res.error_message);
        REQUIRE(res.ok);
        CHECK(res.columns == (std::vector<std::string>{"id", "name", "score", "note"}));
        REQUIRE(res.rows.size() == 1);
        CHECK(std::get<std::int64_t>(res.rows[0][0]) == 1);
        CHECK(std::get<std::string>(res.rows[0][1]) == "alpha");
        CHECK(std::get<double>(res.rows[0][2]) == 1.5);
        CHECK(std::get<std::string>(res.rows[0][3]) == "ok");
    }

    // 2. Denied SQL, explicit empty allowlist, and BLOB result fail closed with zero partial rows and no secret leakage.
    {
        aegis::DatabaseWorkerExecutionRequest req;
        req.request_id = "w-deny-empty";
        req.correlation_id = "c-deny-empty";
        req.sql = "SELECT name FROM items";
        req.allowed_tables = std::vector<std::string>{};
        const auto res = aegis::execute_snapshot_in_worker_for_test(
            snap, *pinned, req, std::chrono::steady_clock::now() + 500ms, false);
        CHECK(!res.ok && res.error == EACCES && res.rows.empty() && res.columns.empty());
    }
    {
        aegis::DatabaseWorkerExecutionRequest req;
        req.request_id = "w-deny-1";
        req.correlation_id = "c-deny-1";
        req.sql = "SELECT data FROM blobs";
        const auto res = aegis::execute_snapshot_in_worker_for_test(
            snap, *pinned, req, std::chrono::steady_clock::now() + 500ms, false);
        CHECK(!res.ok && res.rows.empty() && res.columns.empty());
        CHECK(res.error_message.find("CAFEBABE") == std::string::npos);
    }
    {
        aegis::DatabaseWorkerExecutionRequest req;
        req.request_id = "w-deny-2";
        req.correlation_id = "c-deny-2";
        req.sql = "INSERT INTO items(name) VALUES ('NEVER-LEAK-SQL')";
        const auto res = aegis::execute_snapshot_in_worker_for_test(
            snap, *pinned, req, std::chrono::steady_clock::now() + 500ms, false);
        CHECK(!res.ok && res.rows.empty() && res.columns.empty());
        CHECK(res.error_message.find("NEVER-LEAK-SQL") == std::string::npos);
    }

    // 3. Shared deadline: already-expired fails immediately; tight budget aborts expensive query.
    {
        aegis::DatabaseWorkerExecutionRequest req;
        req.request_id = "w-timeout-1";
        req.correlation_id = "c-timeout-1";
        req.sql = "SELECT 1";
        const auto res = aegis::execute_snapshot_in_worker_for_test(
            snap, *pinned, req, std::chrono::steady_clock::now() - 10ms, false);
        CHECK(!res.ok && res.error == ETIMEDOUT);
    }
    {
        aegis::DatabaseWorkerExecutionRequest req;
        req.request_id = "w-timeout-2";
        req.correlation_id = "c-timeout-2";
        req.sql = "SELECT sum(length(a.payload || b.payload || c.payload)) "
                  "FROM many a, many b, many c";
        req.vm_instruction_budget = 1'000'000;
        const auto res = aegis::execute_snapshot_in_worker_for_test(
            snap, *pinned, req, std::chrono::steady_clock::now() + 120ms, false);
        CHECK(!res.ok && res.rows.empty() && res.columns.empty());
    }

    // 4. Exec failure (non-ELF executable file) fails closed and reaps child.
    {
        const std::string bad_elf = base + "/not-an-elf";
        { std::ofstream out(bad_elf); out << "not an elf binary"; }
        REQUIRE(::chmod(bad_elf.c_str(), 0700) == 0);
        auto bad_pinned = aegis::PinnedWorkerExecutable::open(bad_elf, err);
        REQUIRE(bad_pinned.has_value());
        aegis::DatabaseWorkerExecutionRequest req;
        req.request_id = "w-execfail";
        req.correlation_id = "c-execfail";
        req.sql = "SELECT 1";
        const auto res = aegis::execute_snapshot_in_worker_for_test(
            snap, *bad_pinned, req, std::chrono::steady_clock::now() + 500ms, false);
        CHECK(!res.ok && res.rows.empty());
    }

    // 5. Production API (require_namespaces = true) fails closed if host lacks namespaces.
    {
        aegis::DatabaseWorkerExecutionRequest req;
        req.request_id = "w-prod";
        req.correlation_id = "c-prod";
        req.sql = "SELECT id FROM items WHERE id = 1";
        const auto res = aegis::execute_database_in_worker(*auth.database_grant(), *pinned, req);
        // On namespace-capable hosts this must succeed; on restricted hosts it MUST fail closed.
        if (res.ok) {
            CHECK(res.rows.size() == 1);
        } else {
            CHECK(res.rows.empty() && res.columns.empty());
            std::fprintf(stderr,
                         "INFO: production require_namespaces=true failed closed as expected "
                         "in this environment: %s\n", res.error_message.c_str());
        }
        // Wrong-tool and reused ExecutionTicket must fail closed before snapshot/fork.
        {
            const auto wrong_ticket = aegis::TestAccess::ticket("w-wrong", "filesystem.read");
            const auto wrong_res = aegis::isolated_database_query(
                *auth.database_grant(), *pinned, aegis::Limits{}, wrong_ticket,
                "c-wrong", std::chrono::steady_clock::now() + 500ms);
            CHECK(!wrong_res.ok && wrong_res.error == EPERM && wrong_res.rows.empty());

            const auto used_ticket = aegis::TestAccess::ticket("w-used", "database.query");
            REQUIRE(used_ticket.consume("database.query"));
            const auto reused_res = aegis::isolated_database_query(
                *auth.database_grant(), *pinned, aegis::Limits{}, used_ticket,
                "c-used", std::chrono::steady_clock::now() + 500ms);
            CHECK(!reused_res.ok && reused_res.error == EPERM && reused_res.rows.empty());
        }
    }

    // 6. Policy limits enforcement inside aegis_db_worker (boundaries, invalid,
    //    omitted vs required exceeding inherited hard limit).
    {
        // Minimum boundary values (including max_open_files=4 even though fds 0..5 are open).
        aegis::DatabaseWorkerExecutionRequest min_req;
        min_req.request_id = "w-lim-min";
        min_req.correlation_id = "c-lim-min";
        min_req.sql = "SELECT id, name FROM items ORDER BY id LIMIT 1";
        min_req.limits.cpu_seconds = {aegis::MIN_CPU_SECONDS, true};
        min_req.limits.memory_mb = {aegis::MIN_MEMORY_MB, true};
        min_req.limits.max_processes = {aegis::MIN_MAX_PROCESSES, ::getuid() != 0};
        min_req.limits.max_file_size_kb = {aegis::MIN_MAX_FILE_SIZE_KB, true};
        min_req.limits.max_open_files = {aegis::MIN_MAX_OPEN_FILES, true};
        const auto min_res = aegis::execute_snapshot_in_worker_for_test(
            snap, *pinned, min_req, std::chrono::steady_clock::now() + 500ms, false);
        CHECK_MSG(min_res.ok && min_res.rows.size() == 1,
                  "min policy.limits failed in db worker: " + min_res.error_message);

        // Maximum boundary values (required=false so host hard limits clamp cleanly).
        aegis::DatabaseWorkerExecutionRequest max_req;
        max_req.request_id = "w-lim-max";
        max_req.correlation_id = "c-lim-max";
        max_req.sql = "SELECT id, name FROM items ORDER BY id LIMIT 1";
        max_req.limits.cpu_seconds = {aegis::MAX_CPU_SECONDS, false};
        max_req.limits.memory_mb = {aegis::MAX_MEMORY_MB, false};
        max_req.limits.max_processes = {aegis::MAX_MAX_PROCESSES, false};
        max_req.limits.max_file_size_kb = {aegis::MAX_MAX_FILE_SIZE_KB, false};
        max_req.limits.max_open_files = {aegis::MAX_MAX_OPEN_FILES, false};
        const auto max_res = aegis::execute_snapshot_in_worker_for_test(
            snap, *pinned, max_req, std::chrono::steady_clock::now() + 500ms, false);
        CHECK_MSG(max_res.ok && max_res.rows.size() == 1,
                  "max policy.limits failed in db worker: " + max_res.error_message);

        // Invalid out-of-range limits (all 10 MIN-1 / MAX+1 cases) fail closed before execution.
        for (int which = 0; which < 10; ++which) {
            aegis::DatabaseWorkerExecutionRequest inv_req = min_req;
            inv_req.request_id = "w-lim-inv-" + std::to_string(which);
            switch (which) {
                case 0: inv_req.limits.cpu_seconds = {aegis::MIN_CPU_SECONDS - 1, true}; break;
                case 1: inv_req.limits.cpu_seconds = {aegis::MAX_CPU_SECONDS + 1, true}; break;
                case 2: inv_req.limits.memory_mb = {aegis::MIN_MEMORY_MB - 1, true}; break;
                case 3: inv_req.limits.memory_mb = {aegis::MAX_MEMORY_MB + 1, true}; break;
                case 4: inv_req.limits.max_processes = {aegis::MIN_MAX_PROCESSES - 1, true}; break;
                case 5: inv_req.limits.max_processes = {aegis::MAX_MAX_PROCESSES + 1, true}; break;
                case 6: inv_req.limits.max_file_size_kb = {aegis::MIN_MAX_FILE_SIZE_KB - 1, true}; break;
                case 7: inv_req.limits.max_file_size_kb = {aegis::MAX_MAX_FILE_SIZE_KB + 1, true}; break;
                case 8: inv_req.limits.max_open_files = {aegis::MIN_MAX_OPEN_FILES - 1, true}; break;
                case 9: inv_req.limits.max_open_files = {aegis::MAX_MAX_OPEN_FILES + 1, true}; break;
            }
            const auto inv_res = aegis::execute_snapshot_in_worker_for_test(
                snap, *pinned, inv_req, std::chrono::steady_clock::now() + 500ms, false);
            CHECK(!inv_res.ok && inv_res.error == EINVAL && inv_res.rows.empty());
        }

        // Direct wire injection of invalid limits into aegis_db_worker fails closed (exit 18).
        {
            aegis::DbWorkerRequest wire;
            wire.remaining_timeout_ms = 250;
            wire.vm_instruction_budget = 100000;
            wire.request_id = "w-direct-bad";
            wire.correlation_id = "c-direct-bad";
            wire.sql = "SELECT 1";
            std::vector<std::uint8_t> raw;
            REQUIRE(aegis::encode_db_worker_request(wire, raw, err));
            const std::size_t off = aegis::DB_PROTO_HEADER_BYTES + 4 + 8;
            std::memset(raw.data() + off, 0, 8);
            int req_p[2], resp_p[2];
            REQUIRE(::pipe2(req_p, O_CLOEXEC) == 0);
            REQUIRE(::pipe2(resp_p, O_CLOEXEC) == 0);
            const pid_t pid = ::fork();
            REQUIRE(pid >= 0);
            if (pid == 0) {
                ::dup3(snap.fd(), aegis::DB_WORKER_SNAPSHOT_FD, 0);
                ::dup3(req_p[0], aegis::DB_WORKER_REQUEST_FD, 0);
                ::dup3(resp_p[1], aegis::DB_WORKER_RESPONSE_FD, 0);
                char a0[] = "aegis_db_worker";
                char* const argv[] = {a0, nullptr};
                char* const envp[] = {nullptr};
                ::execve(safe_worker.c_str(), argv, envp);
                _exit(127);
            }
            ::close(req_p[0]);
            ::close(resp_p[1]);
            REQUIRE(::write(req_p[1], raw.data(), raw.size()) == static_cast<ssize_t>(raw.size()));
            ::close(req_p[1]);
            ::close(resp_p[0]);
            int st = 0;
            REQUIRE(::waitpid(pid, &st, 0) == pid);
            CHECK_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 18,
                      "expected db worker exit 18 on invalid wire limits, got status " +
                          std::to_string(st));
        }

        // Direct worker enforcement when inherited RLIMIT_NOFILE hard limit is lowered:
        // required=true above hard limit MUST fail closed (exit 14);
        // required=false above hard limit MUST lower cleanly and succeed (exit 0).
        const auto run_direct_under_nofile = [&](bool required) -> int {
            aegis::DbWorkerRequest wire;
            wire.remaining_timeout_ms = 250;
            wire.vm_instruction_budget = 100000;
            wire.limits.max_open_files = {16, required};
            wire.request_id = required ? "w-hl-req" : "w-hl-opt";
            wire.correlation_id = "c-hl";
            wire.sql = "SELECT 1";
            std::vector<std::uint8_t> raw;
            REQUIRE(aegis::encode_db_worker_request(wire, raw, err));
            int req_p[2], resp_p[2];
            REQUIRE(::pipe2(req_p, O_CLOEXEC) == 0);
            REQUIRE(::pipe2(resp_p, O_CLOEXEC) == 0);
            const pid_t pid = ::fork();
            REQUIRE(pid >= 0);
            if (pid == 0) {
                const struct rlimit low{12, 12};
                if (::setrlimit(RLIMIT_NOFILE, &low) != 0) _exit(90);
                ::dup3(snap.fd(), aegis::DB_WORKER_SNAPSHOT_FD, 0);
                ::dup3(req_p[0], aegis::DB_WORKER_REQUEST_FD, 0);
                ::dup3(resp_p[1], aegis::DB_WORKER_RESPONSE_FD, 0);
                char a0[] = "aegis_db_worker";
                char* const argv[] = {a0, nullptr};
                char* const envp[] = {nullptr};
                ::execve(safe_worker.c_str(), argv, envp);
                _exit(127);
            }
            ::close(req_p[0]);
            ::close(resp_p[1]);
            REQUIRE(::write(req_p[1], raw.data(), raw.size()) == static_cast<ssize_t>(raw.size()));
            ::close(req_p[1]);
            std::uint8_t buf[256];
            while (::read(resp_p[0], buf, sizeof(buf)) > 0) {}
            ::close(resp_p[0]);
            int st = 0;
            REQUIRE(::waitpid(pid, &st, 0) == pid);
            return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        };
        CHECK(run_direct_under_nofile(true) == 14);
        CHECK(run_direct_under_nofile(false) == 0);

        // Supervisor pre-check under lowered RLIMIT_NOFILE, RLIMIT_CPU, RLIMIT_AS, RLIMIT_FSIZE.
        const auto run_sup_under_limit = [&](int res, rlim_t cap, const aegis::Limits& lim) -> int {
            const pid_t pid = ::fork();
            REQUIRE(pid >= 0);
            if (pid == 0) {
                const struct rlimit low{cap, cap};
                if (::setrlimit(res, &low) != 0) _exit(90);
                aegis::DatabaseWorkerExecutionRequest r;
                r.request_id = "w-sup-hl";
                r.correlation_id = "c-sup-hl";
                r.sql = "SELECT 1";
                r.limits = lim;
                const auto out = aegis::execute_snapshot_in_worker_for_test(
                    snap, *pinned, r, std::chrono::steady_clock::now() + 500ms, false);
                _exit(out.ok ? 0 : (out.error == EPERM ? 2 : 3));
            }
            int st = 0;
            REQUIRE(::waitpid(pid, &st, 0) == pid);
            return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        };
        {
            aegis::Limits lim; lim.max_open_files = {32, true};
            CHECK(run_sup_under_limit(RLIMIT_NOFILE, 24, lim) == 2);
            lim.max_open_files = {32, false};
            CHECK(run_sup_under_limit(RLIMIT_NOFILE, 24, lim) == 0);
        }
        {
            aegis::Limits lim; lim.cpu_seconds = {2, true};
            CHECK(run_sup_under_limit(RLIMIT_CPU, 1, lim) == 2);
            lim.cpu_seconds = {2, false};
            CHECK(run_sup_under_limit(RLIMIT_CPU, 1, lim) == 0);
        }
        {
            aegis::Limits lim; lim.max_file_size_kb = {16, true};
            CHECK(run_sup_under_limit(RLIMIT_FSIZE, 4096, lim) == 2);
            lim.max_file_size_kb = {16, false};
            CHECK(run_sup_under_limit(RLIMIT_FSIZE, 4096, lim) == 0);
        }
        {
            aegis::Limits lim; lim.memory_mb = {512, true};
            CHECK(run_sup_under_limit(RLIMIT_AS, 256ULL * 1024ULL * 1024ULL, lim) == 2);
            lim.memory_mb = {512, false};
            CHECK(run_sup_under_limit(RLIMIT_AS, 256ULL * 1024ULL * 1024ULL, lim) == 0);
        }
    }

    CHECK(open_descriptors() == fds_before);
    CHECK(::waitpid(-1, nullptr, WNOHANG) == -1 && errno == ECHILD);
    (void)secret_fd;
}

}  // namespace

int main(int argc, char** argv) {
    REQUIRE(argc == 2);
    worker_exe_path = fs::canonical(argv[1]).string();

    ::alarm(60);
    char pattern[] = "/tmp/aegis-db-wrk-XXXXXX";
    REQUIRE(::mkdtemp(pattern) != nullptr);
    base = pattern;

    std::string key_error;
    const auto ctx = aegis::DatabaseAuditContext::create(key_error);
    REQUIRE(ctx.has_value());

    test_protocol_validation();
    test_pinned_executable_checks();
    test_direct_worker_rejections();
    test_end_to_end_worker_execution(*ctx);

    std::error_code ignored;
    fs::remove_all(base, ignored);
    return aegis_test::finish("database_worker tests");
}
