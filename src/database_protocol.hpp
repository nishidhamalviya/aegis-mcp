#pragma once

#include "database_types.hpp"
#include "limits.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace aegis {

// Dedicated descriptor numbers inherited by aegis_db_worker across execveat.
// All other descriptors are closed (or O_CLOEXEC, including the exec fd).
inline constexpr int DB_WORKER_SNAPSHOT_FD = 3;
inline constexpr int DB_WORKER_REQUEST_FD = 4;
inline constexpr int DB_WORKER_RESPONSE_FD = 5;

inline constexpr std::uint32_t DB_PROTO_REQUEST_MAGIC = 0x41454451u;   // "AEDQ"
inline constexpr std::uint32_t DB_PROTO_RESPONSE_MAGIC = 0x41454452u;  // "AEDR"
inline constexpr std::uint16_t DB_PROTO_VERSION = 2u;
// Request header flags distinguishing an explicitly supplied allowed_tables list
// (including an empty deny-all list) and policy-required resource limits from
// omitted defaults.
inline constexpr std::uint16_t DB_PROTO_REQ_FLAG_RESTRICT_TABLES = 1u << 0;
inline constexpr std::uint16_t DB_PROTO_REQ_FLAG_LIMIT_CPU_REQ = 1u << 1;
inline constexpr std::uint16_t DB_PROTO_REQ_FLAG_LIMIT_MEM_REQ = 1u << 2;
inline constexpr std::uint16_t DB_PROTO_REQ_FLAG_LIMIT_PROC_REQ = 1u << 3;
inline constexpr std::uint16_t DB_PROTO_REQ_FLAG_LIMIT_FSIZE_REQ = 1u << 4;
inline constexpr std::uint16_t DB_PROTO_REQ_FLAG_LIMIT_NOFILE_REQ = 1u << 5;
inline constexpr std::uint16_t DB_PROTO_REQ_ALL_FLAGS =
    DB_PROTO_REQ_FLAG_RESTRICT_TABLES |
    DB_PROTO_REQ_FLAG_LIMIT_CPU_REQ |
    DB_PROTO_REQ_FLAG_LIMIT_MEM_REQ |
    DB_PROTO_REQ_FLAG_LIMIT_PROC_REQ |
    DB_PROTO_REQ_FLAG_LIMIT_FSIZE_REQ |
    DB_PROTO_REQ_FLAG_LIMIT_NOFILE_REQ;

inline constexpr std::size_t DB_PROTO_HEADER_BYTES = 12;
inline constexpr std::size_t MAX_DB_WORKER_REQUEST_BYTES = 512ULL * 1024ULL;
inline constexpr std::size_t MAX_DB_WORKER_RESPONSE_BYTES = 1280ULL * 1024ULL;
inline constexpr std::size_t MAX_DB_ALLOWED_TABLES = 64;
inline constexpr std::size_t MAX_DB_IDENTIFIER_BYTES = 128;
inline constexpr std::size_t MAX_DB_ERROR_BYTES = 200;

struct DbWorkerRequest {
    std::uint32_t remaining_timeout_ms = 0;
    std::uint64_t vm_instruction_budget = 0;
    Limits limits;
    std::string request_id;
    std::string correlation_id;
    std::string sql;
    std::vector<DatabaseParameter> parameters;
    // std::nullopt = omitted (allow eligible real tables in "main");
    // engaged empty vector = deny all tables; non-empty = allow only listed.
    std::optional<std::vector<std::string>> allowed_tables;

    void wipe() noexcept;
};

struct DbWorkerResponse {
    bool ok = false;
    std::string request_id;
    std::string correlation_id;
    std::int32_t error_code = 0;
    std::uint64_t vm_instructions_used = 0;
    std::string error_message;
    std::vector<std::string> columns;
    std::vector<std::vector<DatabaseParameter>> rows;
    std::size_t result_bytes = 0;

    void wipe() noexcept;
};

// Strict little-endian binary encoding/decoding (no raw struct serialization).
// All lengths, limits, UTF-8, finite floats, identifier rules, absence of BLOBs,
// and exact framing (no trailing bytes) are enforced.
[[nodiscard]] bool encode_db_worker_request(
    const DbWorkerRequest& req,
    std::vector<std::uint8_t>& out,
    std::string& error);

[[nodiscard]] bool decode_db_worker_request(
    const std::uint8_t* data,
    std::size_t size,
    DbWorkerRequest& out,
    std::string& error);

[[nodiscard]] bool encode_db_worker_response(
    const DbWorkerResponse& resp,
    std::vector<std::uint8_t>& out,
    std::string& error);

[[nodiscard]] bool decode_db_worker_response(
    const std::uint8_t* data,
    std::size_t size,
    const std::string& expected_request_id,
    const std::string& expected_correlation_id,
    DbWorkerResponse& out,
    std::string& error);

}  // namespace aegis
