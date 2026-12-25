#include "database_engine.hpp"

#include <fcntl.h>
#include <sqlite3.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#if SQLITE_VERSION_NUMBER < 3036000
#error "SQLite >= 3.36.0 is required for sqlite3_deserialize and defensive controls"
#endif
#ifndef SQLITE_DESERIALIZE_READONLY
#error "SQLITE_DESERIALIZE_READONLY is required"
#endif
#ifndef SQLITE_DBCONFIG_DEFENSIVE
#error "SQLITE_DBCONFIG_DEFENSIVE is required"
#endif
#ifndef SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION
#error "SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION is required"
#endif
#ifndef SQLITE_DBCONFIG_TRUSTED_SCHEMA
#error "SQLITE_DBCONFIG_TRUSTED_SCHEMA is required"
#endif
#ifndef SQLITE_DBCONFIG_ENABLE_TRIGGER
#error "SQLITE_DBCONFIG_ENABLE_TRIGGER is required"
#endif
#ifndef SQLITE_DBCONFIG_ENABLE_VIEW
#error "SQLITE_DBCONFIG_ENABLE_VIEW is required"
#endif

namespace aegis {
namespace {

using Clock = std::chrono::steady_clock;

constexpr int REQUIRED_SEALS =
    F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
constexpr int MAX_EXPR_DEPTH = 64;
constexpr int MAX_COMPOUND_SELECT = 16;
constexpr int MAX_PREPARE_VDBE_OPS = 100000;

DatabaseQueryResult fail(int err, std::string msg, std::int64_t vm_ops = 0) {
    DatabaseQueryResult out;
    out.ok = false;
    out.error = err ? err : EIO;
    out.error_message = std::move(msg);
    out.vm_instructions_used = vm_ops;
    return out;
}

bool expired(Clock::time_point deadline) noexcept {
    return Clock::now() >= deadline;
}

std::string ascii_lower(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        out.push_back(static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c));
    }
    return out;
}

bool starts_with_ci(std::string_view text, std::string_view prefix) {
    if (text.size() < prefix.size()) return false;
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        const auto a = static_cast<unsigned char>(text[i]);
        const auto b = static_cast<unsigned char>(prefix[i]);
        const auto la = (a >= 'A' && a <= 'Z') ? (a - 'A' + 'a') : a;
        const auto lb = (b >= 'A' && b <= 'Z') ? (b - 'A' + 'a') : b;
        if (la != lb) return false;
    }
    return true;
}

bool is_whitespace_only(std::string_view text) noexcept {
    return std::all_of(text.begin(), text.end(), [](unsigned char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
               c == '\v' || c == '\f';
    });
}

// Permits only whitespace and SQL comments (--...\n, /*...*/) after the single
// prepared statement. Rejects any trailing token, extra semicolon, or
// unterminated block comment.
bool only_trailing_whitespace_or_comments(std::string_view tail) noexcept {
    std::size_t i = 0;
    const std::size_t n = tail.size();
    while (i < n) {
        const auto c = static_cast<unsigned char>(tail[i]);
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
            c == '\v' || c == '\f') {
            ++i;
            continue;
        }
        if (c == '-' && i + 1 < n && tail[i + 1] == '-') {
            i += 2;
            while (i < n && tail[i] != '\n') ++i;
            continue;
        }
        if (c == '/' && i + 1 < n && tail[i + 1] == '*') {
            i += 2;
            bool closed = false;
            while (i + 1 < n) {
                if (tail[i] == '*' && tail[i + 1] == '/') {
                    i += 2;
                    closed = true;
                    break;
                }
                ++i;
            }
            if (!closed) return false;
            continue;
        }
        return false;
    }
    return true;
}

// Advances past ASCII whitespace and SQL comments (--...\n, /*...*/).
// Returns false if an unterminated block comment is encountered.
bool skip_sql_ws_and_comments(std::string_view sql, std::size_t& pos) noexcept {
    while (pos < sql.size()) {
        const auto c = static_cast<unsigned char>(sql[pos]);
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
            c == '\v' || c == '\f') {
            ++pos;
            continue;
        }
        if (c == '-' && pos + 1 < sql.size() && sql[pos + 1] == '-') {
            pos += 2;
            while (pos < sql.size() && sql[pos] != '\n') ++pos;
            continue;
        }
        if (c == '/' && pos + 1 < sql.size() && sql[pos + 1] == '*') {
            pos += 2;
            bool closed = false;
            while (pos + 1 < sql.size()) {
                if (sql[pos] == '*' && sql[pos + 1] == '/') {
                    pos += 2;
                    closed = true;
                    break;
                }
                ++pos;
            }
            if (!closed) return false;
            continue;
        }
        break;
    }
    return true;
}

std::string_view read_sql_word(std::string_view sql, std::size_t& pos) noexcept {
    const std::size_t start = pos;
    while (pos < sql.size()) {
        const auto c = static_cast<unsigned char>(sql[pos]);
        const bool word = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') || c == '_';
        if (!word) break;
        ++pos;
    }
    return sql.substr(start, pos - start);
}

bool equals_ci(std::string_view a, std::string_view b) noexcept {
    return a.size() == b.size() && starts_with_ci(a, b);
}

// Token-based check that handles arbitrary SQL whitespace and comments
// (--...\n, /*...*/) between CREATE, VIRTUAL, and TABLE. Fails closed on
// unterminated block comments.
bool is_virtual_table_ddl(std::string_view sql) noexcept {
    std::size_t pos = 0;
    if (!skip_sql_ws_and_comments(sql, pos)) return true;
    const std::string_view kw1 = read_sql_word(sql, pos);
    if (!equals_ci(kw1, "create")) return false;

    if (!skip_sql_ws_and_comments(sql, pos)) return true;
    const std::string_view kw2 = read_sql_word(sql, pos);
    if (!equals_ci(kw2, "virtual")) return false;

    if (!skip_sql_ws_and_comments(sql, pos)) return true;
    const std::string_view kw3 = read_sql_word(sql, pos);
    return equals_ci(kw3, "table");
}

bool checked_add(std::size_t a, std::size_t b, std::size_t& out) noexcept {
    if (b > std::numeric_limits<std::size_t>::max() - a) return false;
    out = a + b;
    return true;
}

void wipe_result_contents(DatabaseQueryResult& result) noexcept {
    for (std::string& col : result.columns) {
        secure_wipe_string(col);
    }
    result.columns.clear();
    for (auto& row : result.rows) {
        secure_wipe_parameters(row);
    }
    result.rows.clear();
    result.result_bytes = 0;
}

struct MappedSnapshot {
    void* addr = nullptr;
    std::size_t size = 0;
    ~MappedSnapshot() {
        if (addr != nullptr && size > 0) {
            ::munmap(addr, size);
        }
    }
};

struct SqliteHandle {
    sqlite3* db = nullptr;
    ~SqliteHandle() {
        if (db != nullptr) {
            sqlite3_close_v2(db);
        }
    }
};

struct StmtHandle {
    sqlite3_stmt* stmt = nullptr;
    ~StmtHandle() {
        if (stmt != nullptr) {
            sqlite3_finalize(stmt);
        }
    }
};

struct ProgressContext {
    Clock::time_point deadline;
    std::int64_t budget = DATABASE_VM_INSTRUCTION_BUDGET;
    std::int64_t used = 0;
    bool timed_out = false;
    bool budget_exceeded = false;
};

int progress_callback(void* user_data) noexcept {
    auto* ctx = static_cast<ProgressContext*>(user_data);
    ctx->used += DATABASE_VM_PROGRESS_INTERVAL;
    if (ctx->used >= ctx->budget) {
        ctx->budget_exceeded = true;
        return 1;
    }
    if (expired(ctx->deadline)) {
        ctx->timed_out = true;
        return 1;
    }
    return 0;
}

struct AuthorizerContext {
    // Lowercase names of real, non-virtual, non-sqlite_* tables in schema "main".
    std::set<std::string> allowed_tables;
    bool denied = false;
};

bool is_denied_function(std::string_view name) noexcept {
    const std::string lower = ascii_lower(name);
    static constexpr const char* DENIED[] = {
        "load_extension",
        "fts3_tokenizer",
        "randomblob",
        "zeroblob",
        "sqlite_compileoption_get",
        "sqlite_compileoption_used",
        "sqlite_version",
        "sqlite_source_id",
        "sqlite_offset",
        "edit",
        "fts5_source_id",
        "bm25",
        "highlight",
        "snippet"
    };
    for (const char* entry : DENIED) {
        if (lower == entry) return true;
    }
    return false;
}

int strict_authorizer(
    void* user_data,
    int action,
    const char* arg1,
    const char* arg2,
    const char* db_name,
    const char* /*trigger_or_view*/) noexcept {
    auto* ctx = static_cast<AuthorizerContext*>(user_data);
    switch (action) {
        case SQLITE_SELECT:
            return SQLITE_OK;
        case SQLITE_READ: {
            if (db_name == nullptr || arg1 == nullptr) {
                ctx->denied = true;
                return SQLITE_DENY;
            }
            if (ascii_lower(db_name) != "main") {
                ctx->denied = true;
                return SQLITE_DENY;
            }
            const std::string table = ascii_lower(arg1);
            if (table.empty() || table.rfind("sqlite_", 0) == 0) {
                ctx->denied = true;
                return SQLITE_DENY;
            }
            if (ctx->allowed_tables.find(table) == ctx->allowed_tables.end()) {
                ctx->denied = true;
                return SQLITE_DENY;
            }
            return SQLITE_OK;
        }
        case SQLITE_FUNCTION: {
            if (arg2 == nullptr || is_denied_function(arg2)) {
                ctx->denied = true;
                return SQLITE_DENY;
            }
            return SQLITE_OK;
        }
        default:
            // Default-deny: INSERT, UPDATE, DELETE, CREATE/DROP/ALTER, PRAGMA,
            // ATTACH, DETACH, TRANSACTION, SAVEPOINT, REINDEX, ANALYZE,
            // RECURSIVE, COPY, VTABLE, and any unknown action.
            ctx->denied = true;
            return SQLITE_DENY;
    }
}

bool set_db_config(sqlite3* db, int op, int desired) noexcept {
    int actual = -1;
    if (sqlite3_db_config(db, op, desired, &actual) != SQLITE_OK) return false;
    return actual == desired;
}

// Collects real (non-virtual, non-shadow, non-view, non-sqlite_*) table names
// from schema "main" before the strict authorizer is installed.
// Must run with sqlite3_progress_handler already active so schema inspection
// obeys the same deadline and VM instruction budget as query execution.
bool collect_main_tables(
    sqlite3* db,
    const std::optional<std::vector<std::string>>& caller_allowlist,
    std::set<std::string>& out_allowed,
    std::string& error) {
    out_allowed.clear();

    const bool use_table_list = sqlite3_libversion_number() >= 3037000;
    std::set<std::string> pragma_real_tables;
    std::set<std::string> pragma_excluded_tables;
    if (use_table_list) {
        static constexpr char TABLE_LIST_SQL[] = "PRAGMA main.table_list;";
        StmtHandle list_stmt;
        const int lprc = sqlite3_prepare_v2(
            db, TABLE_LIST_SQL, -1, &list_stmt.stmt, nullptr);
        if (lprc != SQLITE_OK || list_stmt.stmt == nullptr) {
            error = "failed to inspect database table list";
            return false;
        }
        for (;;) {
            const int rc = sqlite3_step(list_stmt.stmt);
            if (rc == SQLITE_DONE) break;
            if (rc != SQLITE_ROW) {
                error = "failed to enumerate database table list";
                return false;
            }
            const unsigned char* raw_schema = sqlite3_column_text(list_stmt.stmt, 0);
            const int schema_len = sqlite3_column_bytes(list_stmt.stmt, 0);
            const unsigned char* raw_name = sqlite3_column_text(list_stmt.stmt, 1);
            const int name_len = sqlite3_column_bytes(list_stmt.stmt, 1);
            const unsigned char* raw_type = sqlite3_column_text(list_stmt.stmt, 2);
            const int type_len = sqlite3_column_bytes(list_stmt.stmt, 2);
            if (raw_schema == nullptr || schema_len <= 0 ||
                raw_name == nullptr || name_len <= 0 ||
                raw_type == nullptr || type_len <= 0) {
                error = "database table list returned malformed metadata";
                return false;
            }
            const std::string lower_schema = ascii_lower(std::string_view(
                reinterpret_cast<const char*>(raw_schema),
                static_cast<std::size_t>(schema_len)));
            if (lower_schema != "main") continue;

            const std::string lower_name = ascii_lower(std::string_view(
                reinterpret_cast<const char*>(raw_name),
                static_cast<std::size_t>(name_len)));
            if (lower_name.rfind("sqlite_", 0) == 0) continue;

            const std::string lower_type = ascii_lower(std::string_view(
                reinterpret_cast<const char*>(raw_type),
                static_cast<std::size_t>(type_len)));
            // Allow only ordinary base tables; exclude virtual, shadow, view,
            // and any future/unknown table type reported by SQLite's parser.
            if (lower_type == "table") {
                pragma_real_tables.insert(lower_name);
            } else {
                pragma_excluded_tables.insert(lower_name);
            }
        }
    }

    static constexpr char SCHEMA_SQL[] =
        "SELECT name, sql FROM main.sqlite_master WHERE type = 'table';";
    StmtHandle schema_stmt;
    if (sqlite3_prepare_v2(db, SCHEMA_SQL, -1, &schema_stmt.stmt, nullptr) != SQLITE_OK ||
        schema_stmt.stmt == nullptr) {
        error = "failed to inspect database schema";
        return false;
    }

    std::set<std::string> real_tables;
    for (;;) {
        const int rc = sqlite3_step(schema_stmt.stmt);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            error = "failed to enumerate database tables";
            return false;
        }
        const unsigned char* raw_name = sqlite3_column_text(schema_stmt.stmt, 0);
        const int name_len = sqlite3_column_bytes(schema_stmt.stmt, 0);
        if (raw_name == nullptr || name_len <= 0) continue;
        const std::string lower_name =
            ascii_lower(std::string_view(reinterpret_cast<const char*>(raw_name),
                                         static_cast<std::size_t>(name_len)));
        if (lower_name.rfind("sqlite_", 0) == 0) continue;
        if (pragma_excluded_tables.find(lower_name) != pragma_excluded_tables.end()) {
            continue;
        }
        if (use_table_list &&
            pragma_real_tables.find(lower_name) == pragma_real_tables.end()) {
            continue;
        }

        const unsigned char* raw_sql = sqlite3_column_text(schema_stmt.stmt, 1);
        const int sql_len = sqlite3_column_bytes(schema_stmt.stmt, 1);
        if (raw_sql == nullptr || sql_len <= 0) continue;
        const std::string_view ddl(reinterpret_cast<const char*>(raw_sql),
                                   static_cast<std::size_t>(sql_len));
        if (is_virtual_table_ddl(ddl)) continue;
        real_tables.insert(lower_name);
    }

    if (!caller_allowlist.has_value()) {
        out_allowed = std::move(real_tables);
    } else {
        for (const std::string& entry : *caller_allowlist) {
            const std::string lower = ascii_lower(entry);
            if (real_tables.find(lower) != real_tables.end()) {
                out_allowed.insert(lower);
            }
        }
    }
    return true;
}

bool validate_input(const DatabaseQueryInput& input, std::string& error) {
    if (input.sql.empty() || input.sql.size() > MAX_SQL_BYTES ||
        input.sql.find('\0') != std::string::npos ||
        !is_valid_utf8(input.sql) ||
        is_whitespace_only(input.sql)) {
        error = "database query is empty, malformed, or exceeds the allowed size";
        return false;
    }
    if (input.parameters.size() > MAX_SQL_PARAMETERS) {
        error = "database query exceeds the maximum parameter count";
        return false;
    }
    if (input.vm_instruction_budget <= 0 ||
        input.vm_instruction_budget > DATABASE_VM_INSTRUCTION_BUDGET) {
        error = "database VM instruction budget is invalid";
        return false;
    }

    std::size_t total_param_bytes = 0;
    for (const DatabaseParameter& param : input.parameters) {
        std::size_t bytes = 0;
        if (std::holds_alternative<std::monostate>(param)) {
            bytes = 0;
        } else if (std::holds_alternative<std::int64_t>(param)) {
            bytes = sizeof(std::int64_t);
        } else if (const auto* d = std::get_if<double>(&param)) {
            if (!std::isfinite(*d)) {
                error = "database floating-point parameter must be finite";
                return false;
            }
            bytes = sizeof(double);
        } else if (const auto* s = std::get_if<std::string>(&param)) {
            if (s->find('\0') != std::string::npos) {
                error = "database text parameter must not contain NUL bytes";
                return false;
            }
            if (s->size() > MAX_PARAMETER_BYTES) {
                error = "database parameter exceeds the maximum parameter size";
                return false;
            }
            if (!is_valid_utf8(*s)) {
                error = "database text parameter must be valid UTF-8";
                return false;
            }
            bytes = s->size();
        }
        if (bytes > MAX_TOTAL_PARAMETER_BYTES - total_param_bytes) {
            error = "database parameters exceed the total parameter size limit";
            return false;
        }
        total_param_bytes += bytes;
    }
    return true;
}

}  // namespace

DatabaseQueryResult execute_database_query(
    const DatabaseSnapshot& snapshot,
    const DatabaseQueryInput& input,
    Clock::time_point deadline) {
    if (expired(deadline)) {
        return fail(ETIMEDOUT, "database query deadline exceeded");
    }

    std::string error;
    if (!validate_input(input, error)) {
        return fail(EINVAL, std::move(error));
    }

    // Verify snapshot capability, exact size, and all mandatory memfd seals.
    if (!snapshot.valid()) {
        return fail(EINVAL, "database snapshot is invalid");
    }
    const int snap_fd = snapshot.fd();
    struct stat snap_st {};
    if (::syscall(SYS_fstat, snap_fd, &snap_st) != 0) {
        return fail(errno ? errno : EIO, "failed to inspect snapshot descriptor");
    }
    if (!S_ISREG(snap_st.st_mode) ||
        snap_st.st_size < static_cast<off_t>(SQLITE_HEADER_BYTES) ||
        static_cast<std::uint64_t>(snap_st.st_size) > MAX_DATABASE_BYTES ||
        static_cast<std::uint64_t>(snap_st.st_size) != snapshot.metadata().size) {
        return fail(EINVAL, "database snapshot size verification failed");
    }
    const int seals = ::fcntl(snap_fd, F_GET_SEALS);
    if (seals < 0 || (seals & REQUIRED_SEALS) != REQUIRED_SEALS) {
        return fail(EPERM, "database snapshot is missing required immutability seals");
    }

    const auto snap_size = static_cast<std::size_t>(snap_st.st_size);
    void* raw_map = ::mmap(nullptr, snap_size, PROT_READ, MAP_PRIVATE, snap_fd, 0);
    if (raw_map == MAP_FAILED) {
        return fail(errno ? errno : EIO, "failed to map database snapshot read-only");
    }
    MappedSnapshot mapped{raw_map, snap_size};

    std::uint32_t page_size = 0;
    if (!validate_sqlite_header(
            static_cast<const std::uint8_t*>(mapped.addr),
            mapped.size,
            static_cast<std::uint64_t>(mapped.size),
            page_size,
            error)) {
        return fail(EINVAL, std::move(error));
    }

    if (expired(deadline)) {
        return fail(ETIMEDOUT, "database query deadline exceeded");
    }

    // Open an isolated in-memory SQLite handle and deserialize the sealed
    // read-only mapping without FREEONCLOSE or RESIZEABLE.
    SqliteHandle handle;
    if (sqlite3_open_v2(
            ":memory:", &handle.db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_MEMORY, nullptr) != SQLITE_OK ||
        handle.db == nullptr) {
        return fail(EIO, "failed to initialize SQLite engine");
    }

    // Enforce defensive controls before deserializing untrusted database bytes.
    if (!set_db_config(handle.db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0) ||
        !set_db_config(handle.db, SQLITE_DBCONFIG_DEFENSIVE, 1) ||
        !set_db_config(handle.db, SQLITE_DBCONFIG_ENABLE_TRIGGER, 0) ||
        !set_db_config(handle.db, SQLITE_DBCONFIG_ENABLE_VIEW, 0) ||
        !set_db_config(handle.db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0)) {
        return fail(EIO, "failed to apply SQLite defensive configuration");
    }
#ifdef SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER
    if (!set_db_config(handle.db, SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, 0)) {
        return fail(EIO, "failed to disable SQLite fts3_tokenizer");
    }
#endif
#ifdef SQLITE_DBCONFIG_WRITABLE_SCHEMA
    if (!set_db_config(handle.db, SQLITE_DBCONFIG_WRITABLE_SCHEMA, 0)) {
        return fail(EIO, "failed to disable SQLite writable_schema");
    }
#endif

    // Apply SQLite engine resource limits (no truncation).
    // SQLITE_LIMIT_COLUMN is applied after schema loading so a table with >32
    // columns elsewhere in the DB does not block reading narrower tables; user
    // queries returning >32 columns are still rejected at both prepare and extract.
    sqlite3_limit(handle.db, SQLITE_LIMIT_LENGTH, static_cast<int>(MAX_CELL_BYTES));
    sqlite3_limit(handle.db, SQLITE_LIMIT_SQL_LENGTH, static_cast<int>(MAX_SQL_BYTES));
    sqlite3_limit(handle.db, SQLITE_LIMIT_VARIABLE_NUMBER, static_cast<int>(MAX_SQL_PARAMETERS));
    sqlite3_limit(handle.db, SQLITE_LIMIT_ATTACHED, 0);
    sqlite3_limit(handle.db, SQLITE_LIMIT_EXPR_DEPTH, MAX_EXPR_DEPTH);
    sqlite3_limit(handle.db, SQLITE_LIMIT_COMPOUND_SELECT, MAX_COMPOUND_SELECT);
    sqlite3_limit(handle.db, SQLITE_LIMIT_VDBE_OP, MAX_PREPARE_VDBE_OPS);

    const int drc = sqlite3_deserialize(
        handle.db,
        "main",
        static_cast<unsigned char*>(mapped.addr),
        static_cast<sqlite3_int64>(mapped.size),
        static_cast<sqlite3_int64>(mapped.size),
        SQLITE_DESERIALIZE_READONLY);
    if (drc != SQLITE_OK) {
        return fail(EIO, "failed to deserialize read-only SQLite snapshot");
    }

    // Defense in depth: PRAGMA query_only before installing the strict authorizer.
    if (sqlite3_exec(handle.db, "PRAGMA query_only = ON;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        return fail(EIO, "failed to enable SQLite query_only mode");
    }

    ProgressContext progress_ctx{deadline, input.vm_instruction_budget};
    sqlite3_progress_handler(
        handle.db,
        static_cast<int>(DATABASE_VM_PROGRESS_INTERVAL),
        progress_callback,
        &progress_ctx);

    AuthorizerContext auth_ctx;
    if (!collect_main_tables(handle.db, input.allowed_tables, auth_ctx.allowed_tables, error)) {
        if (progress_ctx.timed_out) {
            return fail(ETIMEDOUT, "database query deadline exceeded", progress_ctx.used);
        }
        if (progress_ctx.budget_exceeded) {
            return fail(EFBIG, "database query exceeded VM instruction budget", progress_ctx.used);
        }
        return fail(EIO, std::move(error), progress_ctx.used);
    }

    sqlite3_limit(handle.db, SQLITE_LIMIT_COLUMN, static_cast<int>(MAX_RESULT_COLUMNS));

    if (sqlite3_set_authorizer(handle.db, strict_authorizer, &auth_ctx) != SQLITE_OK) {
        return fail(EIO, "failed to install SQLite authorizer");
    }

    if (expired(deadline)) {
        return fail(ETIMEDOUT, "database query deadline exceeded", progress_ctx.used);
    }

    // Prepare strictly one statement.
    StmtHandle stmt;
    const char* tail = nullptr;
    const int prc = sqlite3_prepare_v2(
        handle.db,
        input.sql.c_str(),
        static_cast<int>(input.sql.size()),
        &stmt.stmt,
        &tail);
    if (prc != SQLITE_OK || stmt.stmt == nullptr) {
        if (progress_ctx.timed_out) {
            return fail(ETIMEDOUT, "database query deadline exceeded", progress_ctx.used);
        }
        if (progress_ctx.budget_exceeded) {
            return fail(EFBIG, "database query exceeded VM instruction budget", progress_ctx.used);
        }
        if (auth_ctx.denied || prc == SQLITE_AUTH) {
            return fail(EACCES, "database query denied by read-only SQL policy", progress_ctx.used);
        }
        return fail(EINVAL, "database query could not be prepared", progress_ctx.used);
    }

    // Reject multiple statements or trailing non-whitespace/non-comment content.
    const std::size_t consumed =
        tail != nullptr ? static_cast<std::size_t>(tail - input.sql.c_str()) : input.sql.size();
    const std::string_view remaining(
        input.sql.data() + std::min(consumed, input.sql.size()),
        input.sql.size() - std::min(consumed, input.sql.size()));
    if (!only_trailing_whitespace_or_comments(remaining)) {
        return fail(EINVAL, "only a single SQL statement is permitted", progress_ctx.used);
    }

    // Reject non-readonly statements and EXPLAIN forms.
    if (sqlite3_stmt_readonly(stmt.stmt) == 0) {
        return fail(EACCES, "database statement is not read-only", progress_ctx.used);
    }
    if (sqlite3_stmt_isexplain(stmt.stmt) != 0) {
        return fail(EACCES, "EXPLAIN statements are not permitted", progress_ctx.used);
    }

    // Validate column count and parameter count.
    const int col_count = sqlite3_column_count(stmt.stmt);
    if (col_count <= 0) {
        return fail(EINVAL, "database query must return result columns", progress_ctx.used);
    }
    if (static_cast<std::size_t>(col_count) > MAX_RESULT_COLUMNS) {
        return fail(EFBIG, "database query exceeds the maximum result column count", progress_ctx.used);
    }

    const int expected_params = sqlite3_bind_parameter_count(stmt.stmt);
    if (expected_params != static_cast<int>(input.parameters.size())) {
        return fail(EINVAL, "database parameter count does not match SQL statement", progress_ctx.used);
    }

    // Bind validated parameters (BLOB parameters are impossible by type).
    for (std::size_t i = 0; i < input.parameters.size(); ++i) {
        const int idx = static_cast<int>(i + 1);
        const DatabaseParameter& param = input.parameters[i];
        int brc = SQLITE_OK;
        if (std::holds_alternative<std::monostate>(param)) {
            brc = sqlite3_bind_null(stmt.stmt, idx);
        } else if (const auto* iv = std::get_if<std::int64_t>(&param)) {
            brc = sqlite3_bind_int64(stmt.stmt, idx, *iv);
        } else if (const auto* dv = std::get_if<double>(&param)) {
            brc = sqlite3_bind_double(stmt.stmt, idx, *dv);
        } else if (const auto* sv = std::get_if<std::string>(&param)) {
            brc = sqlite3_bind_text(
                stmt.stmt, idx, sv->data(), static_cast<int>(sv->size()), SQLITE_TRANSIENT);
        }
        if (brc != SQLITE_OK) {
            return fail(EINVAL, "failed to bind database query parameter", progress_ctx.used);
        }
    }

    DatabaseQueryResult result;
    result.columns.reserve(static_cast<std::size_t>(col_count));
    for (int c = 0; c < col_count; ++c) {
        const char* name = sqlite3_column_name(stmt.stmt, c);
        if (name == nullptr) {
            wipe_result_contents(result);
            return fail(EIO, "database query returned an invalid column name", progress_ctx.used);
        }
        const std::size_t name_len = std::strlen(name);
        if (name_len > MAX_CELL_BYTES || !is_valid_utf8(std::string_view(name, name_len))) {
            wipe_result_contents(result);
            return fail(EFBIG, "database result column name exceeds limits or is invalid UTF-8",
                        progress_ctx.used);
        }
        std::size_t next_total = 0;
        if (!checked_add(result.result_bytes, name_len, next_total) ||
            next_total > MAX_RESULT_BYTES) {
            wipe_result_contents(result);
            return fail(EFBIG, "database result exceeds the maximum result byte limit",
                        progress_ctx.used);
        }
        result.result_bytes = next_total;
        result.columns.emplace_back(name, name_len);
    }

    // Execute query with strict limits and zero truncation.
    for (;;) {
        if (expired(deadline)) {
            wipe_result_contents(result);
            return fail(ETIMEDOUT, "database query deadline exceeded", progress_ctx.used);
        }
        const int src = sqlite3_step(stmt.stmt);
        if (src == SQLITE_DONE) break;
        if (src == SQLITE_INTERRUPT) {
            wipe_result_contents(result);
            if (progress_ctx.timed_out) {
                return fail(ETIMEDOUT, "database query deadline exceeded", progress_ctx.used);
            }
            if (progress_ctx.budget_exceeded) {
                return fail(EFBIG, "database query exceeded VM instruction budget",
                            progress_ctx.used);
            }
            return fail(ECANCELED, "database query was interrupted", progress_ctx.used);
        }
        if (src != SQLITE_ROW) {
            wipe_result_contents(result);
            if (src == SQLITE_TOOBIG) {
                return fail(EFBIG, "database result cell exceeds the maximum cell size",
                            progress_ctx.used);
            }
            if (src == SQLITE_AUTH || auth_ctx.denied) {
                return fail(EACCES, "database query denied by read-only SQL policy",
                            progress_ctx.used);
            }
            if (src == SQLITE_READONLY) {
                return fail(EACCES, "database snapshot is read-only", progress_ctx.used);
            }
            return fail(EIO, "database query execution failed", progress_ctx.used);
        }

        if (result.rows.size() >= MAX_RESULT_ROWS) {
            wipe_result_contents(result);
            return fail(EFBIG, "database query exceeds the maximum result row count",
                        progress_ctx.used);
        }

        std::vector<DatabaseCell> row;
        row.reserve(static_cast<std::size_t>(col_count));
        for (int c = 0; c < col_count; ++c) {
            const int type = sqlite3_column_type(stmt.stmt, c);
            std::size_t cell_bytes = 0;
            if (type == SQLITE_NULL) {
                row.emplace_back(std::monostate{});
                cell_bytes = 0;
            } else if (type == SQLITE_INTEGER) {
                row.emplace_back(static_cast<std::int64_t>(sqlite3_column_int64(stmt.stmt, c)));
                cell_bytes = sizeof(std::int64_t);
            } else if (type == SQLITE_FLOAT) {
                const double val = sqlite3_column_double(stmt.stmt, c);
                if (!std::isfinite(val)) {
                    secure_wipe_parameters(row);
                    wipe_result_contents(result);
                    return fail(EINVAL, "database query returned a non-finite float value",
                                progress_ctx.used);
                }
                row.emplace_back(val);
                cell_bytes = sizeof(double);
            } else if (type == SQLITE_TEXT) {
                const int len = sqlite3_column_bytes(stmt.stmt, c);
                const unsigned char* text = sqlite3_column_text(stmt.stmt, c);
                if (len < 0 || static_cast<std::size_t>(len) > MAX_CELL_BYTES) {
                    secure_wipe_parameters(row);
                    wipe_result_contents(result);
                    return fail(EFBIG, "database result cell exceeds the maximum cell size",
                                progress_ctx.used);
                }
                if (len > 0 && text == nullptr) {
                    secure_wipe_parameters(row);
                    wipe_result_contents(result);
                    return fail(EIO, "database query returned invalid text data",
                                progress_ctx.used);
                }
                const auto ulen = static_cast<std::size_t>(len);
                const std::string_view sv(
                    ulen > 0 ? reinterpret_cast<const char*>(text) : "", ulen);
                if (sv.find('\0') != std::string_view::npos || !is_valid_utf8(sv)) {
                    secure_wipe_parameters(row);
                    wipe_result_contents(result);
                    return fail(EINVAL, "database query returned invalid text encoding",
                                progress_ctx.used);
                }
                cell_bytes = ulen;
                row.emplace_back(std::string(sv));
            } else {
                // SQLITE_BLOB (and any unknown type) is strictly forbidden.
                secure_wipe_parameters(row);
                wipe_result_contents(result);
                return fail(EINVAL, "BLOB results are not permitted", progress_ctx.used);
            }

            std::size_t next_total = 0;
            if (!checked_add(result.result_bytes, cell_bytes, next_total) ||
                next_total > MAX_RESULT_BYTES) {
                secure_wipe_parameters(row);
                wipe_result_contents(result);
                return fail(EFBIG, "database result exceeds the maximum result byte limit",
                            progress_ctx.used);
            }
            result.result_bytes = next_total;
        }
        result.rows.push_back(std::move(row));
    }

    result.ok = true;
    result.error = 0;
    result.vm_instructions_used = progress_ctx.used;
    return result;
}

DatabaseQueryResult execute_database_query(
    const DatabaseSnapshot& snapshot,
    const DatabaseQueryInput& input) {
    return execute_database_query(snapshot, input, Clock::now() + DATABASE_TIMEOUT);
}

}  // namespace aegis
