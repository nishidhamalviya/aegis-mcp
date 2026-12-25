#pragma once

#include "config.hpp"
#include "event_recorder.hpp"
#include "request_registry.hpp"
#include "tool_results.hpp"

#include <optional>

#include <string>

namespace aegis {

enum class GatewayStatus {
    Success,
    ExecutionFailed,   // authorized and attempted, but the tool failed
    Denied,            // tool not enabled, or the policy refused
    InvalidRequest,    // malformed envelope or tool arguments
    DuplicateRequest,  // request_id already used
    RegistryFailure,   // duplicate protection unavailable
    AuditFailure       // an audit record could not be made durable
};

const char* to_string(GatewayStatus status);

struct GatewayResponse {
    GatewayStatus status = GatewayStatus::InvalidRequest;
    std::string request_id;      // empty if the envelope did not parse
    std::string correlation_id;  // likewise
    std::string reason;
    bool executed = false;       // an executor was invoked
    std::string content;         // raw bytes; non-empty only on Success
    bool truncated = false;      // read content or listing hit a bound
    std::optional<FileMetadata> metadata;                // filesystem.stat success
    std::optional<std::vector<DirectoryEntry>> entries;  // filesystem.list success
    std::optional<DatabaseQueryOutput> database_result;  // database.query success
    std::optional<ShellResult> shell_result;             // shell.run success
};

// True if path is, or lies beneath, one of the policy's read-only directories.
// Both are compared as canonical path strings. Used to keep the gateway's own
// state out of reach of the tools it serves.
[[nodiscard]] bool inside_read_scope(const Policy& policy, const std::string& path);

}  // namespace aegis
