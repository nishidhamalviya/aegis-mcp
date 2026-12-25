#pragma once

#include "database_snapshot.hpp"
#include "database_types.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace aegis {

// Fixed VM instruction budget enforced via sqlite3_progress_handler.
inline constexpr std::int64_t DATABASE_VM_PROGRESS_INTERVAL = 1000;
inline constexpr std::int64_t DATABASE_VM_INSTRUCTION_BUDGET = 1'000'000;

using DatabaseCell = DatabaseParameter;

struct DatabaseQueryInput {
    std::string sql;
    std::vector<DatabaseParameter> parameters;
    // Optional explicit table allowlist (ASCII case-insensitive match within
    // schema "main"). std::nullopt means any real non-virtual, non-shadow,
    // non-sqlite_* table in "main". An engaged empty vector denies all tables.
    std::optional<std::vector<std::string>> allowed_tables;
    // Fixed VM instruction budget ceiling (clamped/rejected if <= 0 or above
    // DATABASE_VM_INSTRUCTION_BUDGET).
    std::int64_t vm_instruction_budget = DATABASE_VM_INSTRUCTION_BUDGET;
};

struct DatabaseQueryResult {
    bool ok = false;
    int error = 0;
    // Generic error description only: never contains raw SQL, parameter values,
    // or database contents.
    std::string error_message;
    std::vector<std::string> columns;
    std::vector<std::vector<DatabaseCell>> rows;
    std::size_t result_bytes = 0;
    std::int64_t vm_instructions_used = 0;
};

// Executes a single validated read-only SQL query against a sealed, immutable
// DatabaseSnapshot using sqlite3_deserialize(..., SQLITE_DESERIALIZE_READONLY)
// over a PROT_READ private mapping of the snapshot memfd.
//
// Security properties:
// - Never accepts a pathname or reopens the original database.
// - Verifies memfd size and all required seals (F_SEAL_WRITE|F_SEAL_GROW|
//   F_SEAL_SHRINK|F_SEAL_SEAL) plus the SQLite header before deserialization.
// - Enables SQLITE_DBCONFIG_DEFENSIVE; disables load_extension, triggers,
//   views, trusted_schema, fts3_tokenizer, and writable_schema.
// - Sets sqlite3_limit bounds for SQL length, cell/value length, columns,
//   bind variables, attached DBs (0), expression depth, and compound selects.
// - Enforces a default-deny SQLite authorizer allowing only SELECT and reads
//   of verified non-virtual, non-shadow, non-sqlite_* tables in schema "main"
//   (further restricted when allowed_tables is present; empty denies all); rejects recursive CTEs,
//   PRAGMAs, ATTACH/DETACH, DDL/DML, transactions, savepoints, virtual tables,
//   and dangerous built-in functions.
// - Requires sqlite3_stmt_readonly(), non-EXPLAIN, and exactly one statement
//   (only trailing whitespace and comments permitted).
// - Disables BLOB parameters and BLOB results.
// - Fails the complete query on any limit violation, timeout, or VM budget
//   exceeded (no truncation).
[[nodiscard]] DatabaseQueryResult execute_database_query(
    const DatabaseSnapshot& snapshot,
    const DatabaseQueryInput& input,
    std::chrono::steady_clock::time_point deadline);

[[nodiscard]] DatabaseQueryResult execute_database_query(
    const DatabaseSnapshot& snapshot,
    const DatabaseQueryInput& input);

}  // namespace aegis
