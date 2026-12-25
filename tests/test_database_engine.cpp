#include "database_engine.hpp"
#include "database_snapshot.hpp"
#include "database_types.hpp"
#include "test_access.hpp"
#include "test_check.hpp"
#include "tool_authorizer.hpp"

#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace std::chrono_literals;

namespace {

std::string base;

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
             "CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, score REAL, note TEXT);"
             "INSERT INTO users(name, score, note) VALUES "
             "('alice', 9.5, 'ok'), ('bob', 8.25, NULL);"
             "CREATE TABLE secrets(id INTEGER PRIMARY KEY, token TEXT);"
             "INSERT INTO secrets(token) VALUES ('TOP-SECRET-VALUE');"
             "CREATE TABLE blobs(id INTEGER PRIMARY KEY, data BLOB);"
             "INSERT INTO blobs(data) VALUES (X'DEADBEEF');"
             "CREATE VIEW user_view AS SELECT id, name FROM users;"
             "CREATE TABLE many_rows(id INTEGER PRIMARY KEY, payload TEXT);"
             "CREATE TABLE wide(c1 INT,c2 INT,c3 INT,c4 INT,c5 INT,c6 INT,c7 INT,c8 INT,"
             "c9 INT,c10 INT,c11 INT,c12 INT,c13 INT,c14 INT,c15 INT,c16 INT,"
             "c17 INT,c18 INT,c19 INT,c20 INT,c21 INT,c22 INT,c23 INT,c24 INT,"
             "c25 INT,c26 INT,c27 INT,c28 INT,c29 INT,c30 INT,c31 INT,c32 INT,c33 INT);"
             "CREATE TABLE big_text(id INTEGER PRIMARY KEY, s TEXT);");

    exec_sql(db, "BEGIN;");
    sqlite3_stmt* ins = nullptr;
    REQUIRE(sqlite3_prepare_v2(db, "INSERT INTO many_rows(payload) VALUES (?);", -1, &ins, nullptr) == SQLITE_OK);
    const std::string short_val = "r";
    for (int i = 0; i < 1001; ++i) {
        sqlite3_reset(ins);
        REQUIRE(sqlite3_bind_text(ins, 1, short_val.data(), 1, SQLITE_STATIC) == SQLITE_OK);
        REQUIRE(sqlite3_step(ins) == SQLITE_DONE);
    }
    sqlite3_finalize(ins);

    // 20 rows x 60 KiB = 1.2 MiB (> MAX_RESULT_BYTES = 1 MiB, each cell < 64 KiB).
    REQUIRE(sqlite3_prepare_v2(db, "INSERT INTO big_text(s) VALUES (?);", -1, &ins, nullptr) == SQLITE_OK);
    const std::string sixty_k(60 * 1024, 'A');
    for (int i = 0; i < 20; ++i) {
        sqlite3_reset(ins);
        REQUIRE(sqlite3_bind_text(ins, 1, sixty_k.data(), static_cast<int>(sixty_k.size()), SQLITE_STATIC) == SQLITE_OK);
        REQUIRE(sqlite3_step(ins) == SQLITE_DONE);
    }
    sqlite3_finalize(ins);
    // One cell > 64 KiB.
    const std::string over_cell(aegis::MAX_CELL_BYTES + 1, 'B');
    REQUIRE(sqlite3_prepare_v2(db, "INSERT INTO big_text(s) VALUES (?);", -1, &ins, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_bind_text(ins, 1, over_cell.data(), static_cast<int>(over_cell.size()), SQLITE_STATIC) == SQLITE_OK);
    REQUIRE(sqlite3_step(ins) == SQLITE_DONE);
    sqlite3_finalize(ins);
    exec_sql(db, "COMMIT;");
    REQUIRE(sqlite3_close(db) == SQLITE_OK);
    REQUIRE(::chmod(path.c_str(), 0600) == 0);
}

aegis::DatabaseSnapshot make_snapshot(const std::string& path, const aegis::DatabaseAuditContext& ctx) {
    struct stat st {};
    REQUIRE(::stat(path.c_str(), &st) == 0);
    aegis::Policy policy;
    policy.database_read_only = std::vector<aegis::AllowedDatabase>{{path, st.st_dev, st.st_ino}};
    aegis::ToolRequest req;
    req.tool = "database.query";
    req.arguments = {{"path", path}, {"sql", "SELECT 1"}};
    const auto auth = aegis::authorize_tool(req, policy, aegis::TestAccess::key(ctx));
    REQUIRE(auth.decision() == aegis::Decision::Allow && auth.database_grant() != nullptr);
    auto snap_res = aegis::create_database_snapshot(*auth.database_grant());
    REQUIRE(snap_res.ok && snap_res.snapshot.has_value());
    return std::move(*snap_res.snapshot);
}

void test_valid_queries_and_trailing_comments(const aegis::DatabaseSnapshot& snap) {
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT id, name, score, note FROM users WHERE name = ?; -- trailing\n /* ok */ ";
        in.parameters = {std::string("alice")};
        const auto res = aegis::execute_database_query(snap, in);
        CHECK_MSG(res.ok, res.error_message);
        REQUIRE(res.ok);
        CHECK(res.columns == (std::vector<std::string>{"id", "name", "score", "note"}));
        REQUIRE(res.rows.size() == 1);
        CHECK(std::get<std::int64_t>(res.rows[0][0]) == 1);
        CHECK(std::get<std::string>(res.rows[0][1]) == "alice");
        CHECK(std::get<double>(res.rows[0][2]) == 9.5);
        CHECK(std::get<std::string>(res.rows[0][3]) == "ok");
    }
    // NULL result value preserved.
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT note FROM users WHERE id = 2";
        const auto res = aegis::execute_database_query(snap, in);
        REQUIRE(res.ok && res.rows.size() == 1);
        CHECK(std::holds_alternative<std::monostate>(res.rows[0][0]));
    }
}

void test_policy_denials_and_single_statement(const aegis::DatabaseSnapshot& snap) {
    const std::vector<std::string> denied_sql = {
        "INSERT INTO users(name) VALUES ('evil')",
        "UPDATE users SET name = 'evil'",
        "DELETE FROM users",
        "REPLACE INTO users(id, name) VALUES (1, 'evil')",
        "CREATE TABLE evil(x INT)",
        "ALTER TABLE users ADD COLUMN evil INT",
        "DROP TABLE users",
        "PRAGMA table_info(users)",
        "PRAGMA journal_mode = WAL",
        "ATTACH DATABASE ':memory:' AS extra",
        "DETACH DATABASE main",
        "BEGIN",
        "COMMIT",
        "ROLLBACK",
        "SAVEPOINT s1",
        "EXPLAIN SELECT 1",
        "EXPLAIN QUERY PLAN SELECT * FROM users",
        "WITH RECURSIVE cnt(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM cnt WHERE x<10) SELECT x FROM cnt",
        "SELECT 1; SELECT 2",
        "SELECT 1;;",
        "SELECT 1; /* unterminated",
        "SELECT * FROM sqlite_master",
        "SELECT * FROM sqlite_schema",
        "SELECT * FROM user_view",
        "SELECT * FROM dbstat",
        "SELECT load_extension('foo')",
        "SELECT randomblob(10)",
        "SELECT zeroblob(10)",
        "SELECT sqlite_version()",
        "SELECT sqlite_source_id()",
        "   \t\n   ",
        ""
    };
    for (const std::string& sql : denied_sql) {
        aegis::DatabaseQueryInput in;
        in.sql = sql;
        const auto res = aegis::execute_database_query(snap, in);
        CHECK_MSG(!res.ok, "must deny SQL: " + sql);
        CHECK(res.rows.empty() && res.columns.empty());
        // Error messages must not echo raw SQL fragments.
        CHECK(res.error_message.find("evil") == std::string::npos);
        CHECK(res.error_message.find("TOP-SECRET") == std::string::npos);
    }

    // Omitted allowlist permits eligible real tables; explicit empty denies all.
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT name FROM users";
        // allowed_tables omitted (std::nullopt)
        const auto res = aegis::execute_database_query(snap, in);
        CHECK(res.ok && res.rows.size() == 2);
    }
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT name FROM users";
        in.allowed_tables = std::vector<std::string>{};
        const auto res = aegis::execute_database_query(snap, in);
        CHECK(!res.ok && res.rows.empty() && res.columns.empty());
        CHECK(res.error == EACCES);
    }
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT token FROM secrets";
        in.allowed_tables = std::vector<std::string>{};
        const auto res = aegis::execute_database_query(snap, in);
        CHECK(!res.ok && res.rows.empty() && res.columns.empty());
        CHECK(res.error_message.find("TOP-SECRET") == std::string::npos);
    }

    // Explicit table allowlist blocks non-listed tables.
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT token FROM secrets";
        in.allowed_tables = std::vector<std::string>{"users"};
        const auto res = aegis::execute_database_query(snap, in);
        CHECK(!res.ok && res.rows.empty());
        CHECK(res.error_message.find("TOP-SECRET") == std::string::npos);
    }
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT name FROM users";
        in.allowed_tables = std::vector<std::string>{"users"};
        const auto res = aegis::execute_database_query(snap, in);
        CHECK(res.ok && res.rows.size() == 2);
    }
}

void test_limits_blobs_and_vm_budget(const aegis::DatabaseSnapshot& snap) {
    // BLOB result must fail complete query (no truncation/coercion).
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT data FROM blobs";
        const auto res = aegis::execute_database_query(snap, in);
        CHECK(!res.ok && res.rows.empty() && res.error_message.find("BLOB") != std::string::npos);
    }
    // Parameter count mismatch.
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT name FROM users WHERE id = ?";
        CHECK(!aegis::execute_database_query(snap, in).ok);
        in.parameters = {std::int64_t{1}, std::int64_t{2}};
        CHECK(!aegis::execute_database_query(snap, in).ok);
    }
    // Exact 1000 rows allowed; 1001 rows fails complete query (no truncation).
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT id, payload FROM many_rows LIMIT 1000";
        const auto ok_res = aegis::execute_database_query(snap, in);
        CHECK(ok_res.ok && ok_res.rows.size() == aegis::MAX_RESULT_ROWS);

        in.sql = "SELECT id, payload FROM many_rows";
        const auto fail_res = aegis::execute_database_query(snap, in);
        CHECK(!fail_res.ok && fail_res.rows.empty() && fail_res.columns.empty());
    }
    // > 32 columns fails complete query.
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT * FROM wide";
        const auto res = aegis::execute_database_query(snap, in);
        CHECK(!res.ok && res.rows.empty() && res.columns.empty());
    }
    // Single cell > 64 KiB fails complete query.
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT s FROM big_text WHERE id = 21";
        const auto res = aegis::execute_database_query(snap, in);
        CHECK(!res.ok && res.rows.empty() && res.columns.empty());
    }
    // Aggregate result > 1 MiB fails complete query.
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT s FROM big_text WHERE id <= 20";
        const auto res = aegis::execute_database_query(snap, in);
        CHECK(!res.ok && res.rows.empty() && res.columns.empty());
    }
    // VM instruction budget enforced on expensive cross-join.
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT sum(length(a.payload || b.payload || c.payload)) "
                 "FROM many_rows a, many_rows b, many_rows c";
        in.vm_instruction_budget = 10000;
        const auto res = aegis::execute_database_query(snap, in);
        CHECK(!res.ok && res.rows.empty() && res.vm_instructions_used >= 10000);
    }
    // Already-expired deadline fails immediately.
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT 1";
        const auto past = std::chrono::steady_clock::now() - 10ms;
        const auto res = aegis::execute_database_query(snap, in, past);
        CHECK(!res.ok && res.error == ETIMEDOUT);
    }
    // Parameter values must not appear in error messages.
    {
        const std::string secret_param = "NEVER-LEAK-PARAM-XYZ";
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT invalid_col FROM users WHERE name = ?";
        in.parameters = {secret_param};
        const auto res = aegis::execute_database_query(snap, in);
        CHECK(!res.ok && res.error_message.find(secret_param) == std::string::npos);
        CHECK(res.error_message.find("invalid_col") == std::string::npos);
    }
}

void test_virtual_and_shadow_tables_with_comments(const aegis::DatabaseAuditContext& ctx) {
    const std::string vdb_path = base + "/virtual_comments.db";
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open_v2(vdb_path.c_str(), &db,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK);
    exec_sql(db,
             "CREATE TABLE ordinary(id INTEGER PRIMARY KEY, val TEXT);"
             "INSERT INTO ordinary(val) VALUES ('safe');"
             "CREATE TABLE virtual_named(id INTEGER PRIMARY KEY, note TEXT);"
             "INSERT INTO virtual_named(note) VALUES ('ok');"
             "CREATE VIEW ord_view AS SELECT id, val FROM ordinary;");

    // Probe FTS5 support in the linked SQLite library.
    char* fts_err = nullptr;
    const bool has_fts5 =
        sqlite3_exec(db, "CREATE/**/VIRTUAL/**/TABLE vt_block USING fts5(body);",
                     nullptr, nullptr, &fts_err) == SQLITE_OK;
    if (fts_err) sqlite3_free(fts_err);

    if (has_fts5) {
        exec_sql(db, "INSERT INTO vt_block(body) VALUES ('VT-SECRET-BLOCK');");
        exec_sql(db, "CREATE -- comment\n VIRTUAL TABLE vt_line USING fts5(body);");
        exec_sql(db, "INSERT INTO vt_line(body) VALUES ('VT-SECRET-LINE');");
        exec_sql(db, "CREATE\t\nVIRTUAL\r\n/* mid */ TABLE vt_ws USING fts5(body);");
        exec_sql(db, "INSERT INTO vt_ws(body) VALUES ('VT-SECRET-WS');");
        // SQLite normalizes DDL when creating virtual tables; overwrite
        // sqlite_master.sql directly (simulating a crafted database file) so
        // the comment-aware DDL detector is exercised on literal commented DDL.
        exec_sql(db,
                 "PRAGMA writable_schema = ON;"
                 "UPDATE sqlite_master SET sql = 'CREATE/**/VIRTUAL/**/TABLE vt_block USING fts5(body)' "
                 "WHERE name = 'vt_block';"
                 "UPDATE sqlite_master SET sql = 'CREATE -- comment\n VIRTUAL TABLE vt_line USING fts5(body)' "
                 "WHERE name = 'vt_line';"
                 "UPDATE sqlite_master SET sql = 'CREATE\t\nVIRTUAL\r\n/* mid */ TABLE vt_ws USING fts5(body)' "
                 "WHERE name = 'vt_ws';"
                 "PRAGMA writable_schema = OFF;");
        sqlite3_stmt* chk = nullptr;
        REQUIRE(sqlite3_prepare_v2(
                    db, "SELECT sql FROM sqlite_master WHERE name = 'vt_block';",
                    -1, &chk, nullptr) == SQLITE_OK);
        REQUIRE(sqlite3_step(chk) == SQLITE_ROW);
        const auto* raw_sql = sqlite3_column_text(chk, 0);
        REQUIRE(raw_sql != nullptr);
        const std::string stored_ddl(reinterpret_cast<const char*>(raw_sql));
        sqlite3_finalize(chk);
        CHECK(stored_ddl.find("CREATE/**/VIRTUAL/**/TABLE") != std::string::npos);
    }

    REQUIRE(sqlite3_close(db) == SQLITE_OK);
    REQUIRE(::chmod(vdb_path.c_str(), 0600) == 0);

    const aegis::DatabaseSnapshot snap = make_snapshot(vdb_path, ctx);

    // Ordinary tables (including one whose name starts with "virtual_") stay queryable.
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT val FROM ordinary";
        const auto res = aegis::execute_database_query(snap, in);
        CHECK_MSG(res.ok && res.rows.size() == 1, res.error_message);
    }
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT note FROM virtual_named";
        const auto res = aegis::execute_database_query(snap, in);
        CHECK_MSG(res.ok && res.rows.size() == 1, res.error_message);
    }
    // Views remain denied even if explicitly requested (blocked by ENABLE_VIEW=0 and/or authorizer).
    {
        aegis::DatabaseQueryInput in;
        in.sql = "SELECT val FROM ord_view";
        in.allowed_tables = std::vector<std::string>{"ord_view"};
        const auto res = aegis::execute_database_query(snap, in);
        CHECK_MSG(!res.ok && (res.error == EACCES || res.error == EINVAL) && res.rows.empty(),
                  "view must be denied, err=" + std::to_string(res.error));
    }

    if (!has_fts5) {
        std::fprintf(stderr, "INFO: host SQLite lacks FTS5; skipping virtual/shadow table runtime checks\n");
        return;
    }
    const std::vector<std::string> forbidden_tables = {
        "vt_block", "vt_line", "vt_ws",
        "vt_block_data", "vt_block_idx", "vt_block_content",
        "vt_block_docsize", "vt_block_config",
        "vt_line_data", "vt_ws_data"
    };
    for (const std::string& tbl : forbidden_tables) {
        // Denied when allowed_tables is omitted.
        {
            aegis::DatabaseQueryInput in;
            in.sql = "SELECT * FROM " + tbl;
            const auto res = aegis::execute_database_query(snap, in);
            CHECK_MSG(!res.ok && res.error == EACCES && res.rows.empty(),
                      "omitted allowlist must deny virtual/shadow table: " + tbl);
        }
        // Denied even when explicitly listed in allowed_tables.
        {
            aegis::DatabaseQueryInput in;
            in.sql = "SELECT * FROM " + tbl;
            in.allowed_tables = std::vector<std::string>{tbl};
            const auto res = aegis::execute_database_query(snap, in);
            CHECK_MSG(!res.ok && res.error == EACCES && res.rows.empty(),
                      "explicit allowlist must still deny virtual/shadow table: " + tbl);
        }
    }
}

}  // namespace

int main() {
    ::alarm(60);
    char pattern[] = "/tmp/aegis-db-eng-XXXXXX";
    REQUIRE(::mkdtemp(pattern) != nullptr);
    base = pattern;

    std::string key_error;
    const auto ctx = aegis::DatabaseAuditContext::create(key_error);
    REQUIRE(ctx.has_value());

    const std::string db_path = base + "/engine.db";
    create_test_db(db_path);
    const aegis::DatabaseSnapshot snap = make_snapshot(db_path, *ctx);

    test_valid_queries_and_trailing_comments(snap);
    test_policy_denials_and_single_statement(snap);
    test_limits_blobs_and_vm_budget(snap);
    test_virtual_and_shadow_tables_with_comments(*ctx);

    std::error_code ignored;
    fs::remove_all(base, ignored);
    return aegis_test::finish("database_engine tests");
}
