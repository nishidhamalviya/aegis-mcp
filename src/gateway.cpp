#include "gateway_internal.hpp"

#include "tool_authorizer.hpp"
#include "limits.hpp"
#include "tool_request.hpp"

#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <utility>

namespace aegis {
namespace {

constexpr std::size_t MAX_PATH_ARGUMENT_BYTES = 4096;
constexpr std::size_t MAX_REASON_BYTES = 200;
constexpr const char* AUDIT_FAILED = "audit record could not be written";

// Strict schema for filesystem tools: exactly {"path": <absolute path string>}.
// This is shape validation only; authorize_tool() alone grants access.
bool valid_filesystem_path_arguments(
    const nlohmann::json& arguments, std::string& path) {
    if (!arguments.is_object() || arguments.size() != 1 || !arguments.contains("path") ||
        !arguments.at("path").is_string()) {
        return false;
    }
    path = arguments.at("path").get<std::string>();
    if (path.empty() || path.size() >= MAX_PATH_ARGUMENT_BYTES || path.front() != '/') {
        return false;
    }
    for (const unsigned char c : path) {
        if (c < 0x20 || c == 0x7f) return false;
    }
    return true;
}

// Gateway-boundary contract for any listing executor: every entry well formed,
// and both the entry count and the aggregate size bounded.
bool valid_listing(const ListResult& listing) {
    if (!listing.ok || listing.entries.size() > MAX_LIST_ENTRIES) return false;
    // With MAX_NAME_BYTES (255) < MAX_LIST_BYTES (64 KiB), an empty listing can
    // never legitimately hit the entry or byte bound.
    if (listing.truncated && listing.entries.empty()) return false;
    std::size_t bytes = 0;
    for (const DirectoryEntry& entry : listing.entries) {
        if (!valid_entry(entry)) return false;
        bytes += entry.name.size() + 2;
        if (bytes > MAX_LIST_BYTES) return false;
    }
    return true;
}

// Strict shape check for database.query: {"path": <abs>, "sql": <str>[, "parameters": <array>]}.
// Rejects unknown keys (including any caller-supplied allowed_tables).
bool valid_database_arguments(const nlohmann::json& arguments, std::string& path) {
    if (!arguments.is_object() ||
        (arguments.size() != 2 && arguments.size() != 3) ||
        !arguments.contains("path") || !arguments.at("path").is_string() ||
        !arguments.contains("sql") || !arguments.at("sql").is_string() ||
        (arguments.size() == 3 &&
         (!arguments.contains("parameters") || !arguments.at("parameters").is_array()))) {
        return false;
    }
    const std::string& path_ref = arguments.at("path").get_ref<const std::string&>();
    if (path_ref.empty() || path_ref.size() >= MAX_PATH_ARGUMENT_BYTES ||
        path_ref.front() != '/' || has_ascii_control(path_ref)) {
        return false;
    }
    const std::string& sql_ref = arguments.at("sql").get_ref<const std::string&>();
    if (sql_ref.empty() || sql_ref.size() > MAX_SQL_BYTES ||
        sql_ref.find('\0') != std::string::npos || !is_valid_utf8(sql_ref)) {
        return false;
    }
    path = path_ref;
    return true;
}

// Independent Gateway-boundary contract for database.query executor responses.
bool valid_database_result(const DatabaseWorkerExecutionResult& result) {
    if (!result.ok) {
        return false;
    }
    if (result.error != 0 ||
        result.columns.empty() || result.columns.size() > MAX_RESULT_COLUMNS ||
        result.rows.size() > MAX_RESULT_ROWS) {
        return false;
    }
    std::size_t total = 0;
    for (const std::string& col : result.columns) {
        if (col.size() > MAX_CELL_BYTES || col.find('\0') != std::string::npos ||
            !is_valid_utf8(col) || col.size() > MAX_RESULT_BYTES - total) {
            return false;
        }
        total += col.size();
    }
    for (const auto& row : result.rows) {
        if (row.size() != result.columns.size()) return false;
        for (const DatabaseParameter& cell : row) {
            std::size_t bytes = 0;
            if (std::holds_alternative<std::monostate>(cell)) {
                bytes = 0;
            } else if (std::holds_alternative<std::int64_t>(cell)) {
                bytes = sizeof(std::int64_t);
            } else if (const auto* d = std::get_if<double>(&cell)) {
                if (!std::isfinite(*d)) return false;
                bytes = sizeof(double);
            } else if (const auto* s = std::get_if<std::string>(&cell)) {
                if (s->size() > MAX_CELL_BYTES || s->find('\0') != std::string::npos ||
                    !is_valid_utf8(*s)) {
                    return false;
                }
                bytes = s->size();
            } else {
                return false;
            }
            if (bytes > MAX_RESULT_BYTES - total) return false;
            total += bytes;
        }
    }
    return total == result.result_bytes || result.result_bytes == 0;
}

// Strict shape check for shell.run: {"command": <abs>[, "args": <array>][, "stdin": <str>]}.
// Rejects unknown keys (including env, cwd, timeout, shell) before authorization.
bool valid_shell_arguments(const nlohmann::json& arguments, std::string& command_out) {
    if (!arguments.is_object() || arguments.empty() || arguments.size() > 3 ||
        !arguments.contains("command") || !arguments.at("command").is_string()) {
        return false;
    }
    for (const auto& item : arguments.items()) {
        if (item.key() != "command" && item.key() != "args" && item.key() != "stdin") {
            return false;
        }
    }
    const std::string& cmd = arguments.at("command").get_ref<const std::string&>();
    if (cmd.empty() || cmd.size() >= MAX_PATH_ARGUMENT_BYTES ||
        cmd.front() != '/' || has_ascii_control(cmd) || !is_valid_utf8(cmd)) {
        return false;
    }
    if (arguments.contains("args")) {
        const auto& arr = arguments.at("args");
        if (!arr.is_array() || arr.size() > MAX_SHELL_ARGS) return false;
        std::size_t total = 0;
        for (const auto& entry : arr) {
            if (!entry.is_string()) return false;
            const std::string& s = entry.get_ref<const std::string&>();
            if (s.size() > MAX_SHELL_ARG_BYTES ||
                s.find('\0') != std::string::npos ||
                !is_valid_utf8(s) ||
                s.size() > MAX_SHELL_TOTAL_ARG_BYTES - total) {
                return false;
            }
            total += s.size();
        }
    }
    if (arguments.contains("stdin")) {
        if (!arguments.at("stdin").is_string()) return false;
        const std::string& s = arguments.at("stdin").get_ref<const std::string&>();
        if (s.size() > MAX_SHELL_STDIN_BYTES ||
            s.find('\0') != std::string::npos ||
            !is_valid_utf8(s)) {
            return false;
        }
    }
    command_out = cmd;
    return true;
}

// Independent Gateway-boundary contract for shell.run executor responses.
bool valid_shell_result(const ShellResult& result) {
    return result.ok &&
           result.error == 0 &&
           result.failure_kind == ShellFailureKind::None &&
           result.term_signal == 0 &&
           result.error_message.empty() &&
           result.exit_code >= 0 &&
           result.exit_code <= 255 &&
           result.stdout_data.size() <= MAX_SHELL_STDOUT_BYTES &&
           result.stderr_data.size() <= MAX_SHELL_STDERR_BYTES;
}

// Gateway-boundary contract for any stat executor.
bool valid_metadata(const StatResult& result) {
    const FileMetadata& metadata = result.metadata;
    return result.ok && (metadata.type == "file" || metadata.type == "directory") &&
           (metadata.mode & ~std::uint32_t{0777}) == 0 &&
           // Sizes are a nonnegative off_t; a negative one would wrap above this.
           metadata.size <= static_cast<std::uint64_t>(INT64_MAX);
}

}  // namespace

const char* to_string(GatewayStatus status) {
    switch (status) {
        case GatewayStatus::Success: return "success";
        case GatewayStatus::ExecutionFailed: return "execution_failed";
        case GatewayStatus::Denied: return "denied";
        case GatewayStatus::InvalidRequest: return "invalid_request";
        case GatewayStatus::DuplicateRequest: return "duplicate_request";
        case GatewayStatus::RegistryFailure: return "registry_failure";
        case GatewayStatus::AuditFailure: return "audit_failure";
    }
    return "invalid_request";
}

bool inside_read_scope(const Policy& policy, const std::string& path) {
    if (!policy.read_only.has_value()) return false;
    for (const AllowedDir& directory : *policy.read_only) {
        const std::string& scope = directory.path;
        if (!scope.empty() && path.compare(0, scope.size(), scope) == 0 &&
            (path.size() == scope.size() || path[scope.size()] == '/')) {
            return true;
        }
    }
    return false;
}

DatabaseAuditContext init_audit_context() {
    std::string error;
    std::optional<DatabaseAuditContext> ctx = DatabaseAuditContext::create(error);
    if (!ctx.has_value()) {
        throw std::runtime_error(
            error.empty() ? "database audit key initialization failed" : error);
    }
    return std::move(*ctx);
}

Gateway::Gateway(Policy policy, EventRecorder& recorder, RequestRegistry& registry,
                 ToolExecutors executors)
    : policy_(std::move(policy)),
      recorder_(recorder),
      registry_(registry),
      executors_(std::move(executors)),
      audit_context_(init_audit_context()) {
    if (!executors_.filesystem_read) {
        throw std::invalid_argument("filesystem.read executor is missing");
    }
    std::string limit_error;
    if (!validate_limits(policy_.limits, limit_error)) {
        throw std::invalid_argument("policy resource limits are invalid: " + limit_error);
    }
}

bool Gateway::disabled() const {
    const std::lock_guard<std::mutex> guard(mutex_);
    return disabled_;
}

// Called with mutex_ held.
bool Gateway::audit(SecurityEvent& event) noexcept {
    try {
        event.timestamp = utc_timestamp();
        recorder_.record(event);
        return true;
    } catch (...) {
        disabled_ = true;
        return false;
    }
}

GatewayResponse Gateway::reject(SecurityEvent& event, GatewayResponse response,
                                GatewayStatus status, RejectionCode code,
                                const std::string& reason) {
    event.decision = Decision::Deny;
    event.outcome = Outcome::Rejected;
    event.rejection_code = code;
    const bool recorded = audit(event);
    response.status = recorded ? status : GatewayStatus::AuditFailure;
    response.reason = recorded ? reason : AUDIT_FAILED;
    return response;
}

GatewayResponse Gateway::handle(const std::string& input) {
    const std::lock_guard<std::mutex> guard(mutex_);

    GatewayResponse response;
    if (disabled_) {
        response.status = GatewayStatus::AuditFailure;
        response.reason = "gateway is disabled after an audit failure";
        return response;
    }

    SecurityEvent event;
    ToolRequest request;
    std::string error;
    if (!parse_tool_request(input, request, error)) {
        // Nothing from an unparsed request is trusted enough to log.
        return reject(event, std::move(response), GatewayStatus::InvalidRequest,
                      RejectionCode::InvalidEnvelope,
                      printable(error.substr(0, MAX_REASON_BYTES)));
    }

    response.request_id = request.request_id;
    response.correlation_id = request.correlation_id;
    event.request_id = request.request_id;
    event.agent_id = request.agent_id;
    event.tool = request.tool;
    event.parent_context = {request.parent_type, request.parent_id};
    event.correlation_id = request.correlation_id;

    const bool read = request.tool == "filesystem.read";
    const bool stat_tool = request.tool == "filesystem.stat" && executors_.filesystem_stat;
    const bool list = request.tool == "filesystem.list" && executors_.filesystem_list;
    const bool db_query = request.tool == "database.query" && executors_.database_query;
    const bool shell_run = request.tool == "shell.run" && executors_.shell_run;
    if (!read && !stat_tool && !list && !db_query && !shell_run) {
        return reject(event, std::move(response), GatewayStatus::Denied,
                      RejectionCode::ToolNotEnabled, "tool is not enabled");
    }

    std::string path;
    if (db_query) {
        if (!valid_database_arguments(request.arguments, path)) {
            return reject(event, std::move(response), GatewayStatus::InvalidRequest,
                          RejectionCode::InvalidArguments,
                          "database.query requires valid path and sql, with optional array parameters");
        }
    } else if (shell_run) {
        if (!valid_shell_arguments(request.arguments, path)) {
            return reject(event, std::move(response), GatewayStatus::InvalidRequest,
                          RejectionCode::InvalidArguments,
                          "shell.run requires valid command, with optional bounded args and stdin");
        }
    } else if (!valid_filesystem_path_arguments(request.arguments, path)) {
        return reject(event, std::move(response), GatewayStatus::InvalidRequest,
                      RejectionCode::InvalidArguments,
                      request.tool + " requires exactly one absolute path string: path");
    }

    const AuthorizationResult authorization =
        ToolAuthorizerAccess::authorize(request, policy_, AuthorizationKey(&audit_context_));
    const ReadGrant* grant = authorization.grant();
    const StatGrant* stat_grant = authorization.stat_grant();
    const ListGrant* list_grant = authorization.list_grant();
    const DatabaseGrant* db_grant = authorization.database_grant();
    const ShellGrant* shell_grant = authorization.shell_grant();
    // The capability must be the one for the requested tool.
    if ((read && !grant) || (stat_tool && !stat_grant) ||
        (list && !list_grant) || (db_query && !db_grant) ||
        (shell_run && !shell_grant)) {
        event.normalized_arguments = shell_run
            ? nlohmann::json{{"command", path}}
            : nlohmann::json{{"path", path}};
        return reject(event, std::move(response), GatewayStatus::Denied,
                      RejectionCode::AuthorizationDenied, authorization.reason());
    }

    // Reserve IDs only after the request is structurally valid and authorized.
    // agent_id is still unauthenticated and cannot be used as an identity boundary.
    switch (registry_.claim(request.request_id)) {
        case RequestRegistry::Claim::Claimed:
            break;
        case RequestRegistry::Claim::Duplicate:
            return reject(event, std::move(response), GatewayStatus::DuplicateRequest,
                          RejectionCode::DuplicateRequest,
                          "request_id has already been used");
        case RequestRegistry::Claim::Error:
            return reject(event, std::move(response), GatewayStatus::RegistryFailure,
                          RejectionCode::RegistryFailure,
                          "request_id could not be recorded");
    }

    event.normalized_arguments = authorization.normalized_arguments();
    event.resource_labels = authorization.resource_labels();
    event.decision = Decision::Allow;
    event.outcome = Outcome::Pending;
    if (!audit(event)) {
        response.status = GatewayStatus::AuditFailure;
        response.reason = AUDIT_FAILED;
        return response;
    }

    const ExecutionTicket ticket(
        event.request_id,
        read ? "filesystem.read" :
        stat_tool ? "filesystem.stat" :
        list ? "filesystem.list" :
        db_query ? "database.query" : "shell.run");

    // Single shared monotonic deadline covering the complete tool execution.
    const auto db_deadline = std::chrono::steady_clock::now() + DATABASE_TIMEOUT;
    const auto shell_deadline = std::chrono::steady_clock::now() + SHELL_TIMEOUT;

    ReadResult result;
    StatResult metadata;
    ListResult listing;
    DatabaseWorkerExecutionResult db_result;
    ShellResult shell_result;
    bool succeeded = false;
    response.executed = true;
    try {
        if (read) {
            result = executors_.filesystem_read(*grant, policy_.limits, ticket);
            // Enforce the ReadResult contract at the Gateway boundary, regardless
            // of which executor implementation is injected.
            succeeded = result.ok && result.error == 0 && result.error_message.empty() &&
                        result.content.size() <= MAX_READ_BYTES &&
                        (!result.truncated || result.content.size() == MAX_READ_BYTES);
        } else if (stat_tool) {
            metadata = executors_.filesystem_stat(*stat_grant, policy_.limits, ticket);
            succeeded = valid_metadata(metadata);
        } else if (list) {
            listing = executors_.filesystem_list(*list_grant, policy_.limits, ticket);
            succeeded = valid_listing(listing);
        } else if (db_query) {
            db_result = executors_.database_query(
                *db_grant, policy_.limits, ticket, event.correlation_id, db_deadline);
            succeeded = valid_database_result(db_result);
        } else {
            shell_result = executors_.shell_run(
                *shell_grant, policy_.limits, ticket, shell_deadline);
            succeeded = valid_shell_result(shell_result);
        }
    } catch (...) {
        succeeded = false;
    }

    event.outcome = succeeded ? Outcome::Success : Outcome::Failure;
    if (!audit(event)) {
        response.status = GatewayStatus::AuditFailure;
        response.reason = AUDIT_FAILED;
        return response;
    }

    if (succeeded) {
        response.status = GatewayStatus::Success;
        if (read) {
            response.content = std::move(result.content);
            response.truncated = result.truncated;
        } else if (stat_tool) {
            response.metadata = std::move(metadata.metadata);
        } else if (list) {
            response.entries = std::move(listing.entries);
            response.truncated = listing.truncated;
        } else if (db_query) {
            response.database_result.emplace(DatabaseQueryOutput{
                std::move(db_result.columns),
                std::move(db_result.rows),
                db_result.result_bytes,
                db_result.vm_instructions_used
            });
        } else {
            response.shell_result = std::move(shell_result);
        }
    } else {
        response.status = GatewayStatus::ExecutionFailed;
        if (db_query && db_result.error == ETIMEDOUT) {
            response.reason = "database query timed out";
        } else if (shell_run) {
            switch (shell_result.failure_kind) {
                case ShellFailureKind::Timeout:
                    response.reason = "shell command timed out";
                    break;
                case ShellFailureKind::SetupFailed:
                    response.reason = "shell worker setup failed";
                    break;
                case ShellFailureKind::ExecFailed:
                    response.reason = "shell executable failed to start";
                    break;
                case ShellFailureKind::Signaled:
                    response.reason = "shell command terminated by signal";
                    break;
                case ShellFailureKind::OutputOverflow:
                    response.reason = "shell command output exceeded limit";
                    break;
                default:
                    response.reason = (shell_result.error == ETIMEDOUT)
                                          ? "shell command timed out"
                                          : "tool execution failed";
                    break;
            }
        } else {
            response.reason = "tool execution failed";
        }
    }
    return response;
}

}  // namespace aegis
