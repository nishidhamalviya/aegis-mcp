#include "gateway_internal.hpp"

#include "tool_authorizer.hpp"
#include "tool_request.hpp"

#include <stdexcept>
#include <utility>

namespace aegis {
namespace {

constexpr std::size_t MAX_PATH_ARGUMENT_BYTES = 4096;
constexpr std::size_t MAX_REASON_BYTES = 200;
constexpr const char* AUDIT_FAILED = "audit record could not be written";

// Strict schema for filesystem.read: exactly {"path": <absolute path string>}.
// This is shape validation only; authorize_tool() alone grants access.
bool valid_read_arguments(const nlohmann::json& arguments, std::string& path) {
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

Gateway::Gateway(Policy policy, EventRecorder& recorder, RequestRegistry& registry,
                 ToolExecutors executors)
    : policy_(std::move(policy)),
      recorder_(recorder),
      registry_(registry),
      executors_(std::move(executors)) {
    if (!executors_.filesystem_read) {
        throw std::invalid_argument("filesystem.read executor is missing");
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

    if (request.tool != "filesystem.read") {
        return reject(event, std::move(response), GatewayStatus::Denied,
                      RejectionCode::ToolNotEnabled, "tool is not enabled");
    }

    std::string path;
    if (!valid_read_arguments(request.arguments, path)) {
        return reject(event, std::move(response), GatewayStatus::InvalidRequest,
                      RejectionCode::InvalidArguments,
                      "filesystem.read requires exactly one absolute path string: path");
    }

    const AuthorizationResult authorization = authorize_tool(request, policy_);
    const ReadGrant* grant = authorization.grant();
    if (grant == nullptr) {
        event.normalized_arguments = {{"path", path}};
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

    ReadResult result;
    response.executed = true;
    try {
        result = executors_.filesystem_read(*grant, policy_.limits);
    } catch (...) {
        result = ReadResult{};
    }
    // Enforce the ReadResult contract at the Gateway boundary, regardless
    // of which executor implementation is injected.
    const bool succeeded =
        result.ok &&
        result.error == 0 &&
        result.error_message.empty() &&
        result.content.size() <= MAX_READ_BYTES &&
        (!result.truncated || result.content.size() == MAX_READ_BYTES);


    event.outcome = succeeded ? Outcome::Success : Outcome::Failure;
    if (!audit(event)) {
        response.status = GatewayStatus::AuditFailure;
        response.reason = AUDIT_FAILED;
        return response;
    }

    if (succeeded) {
        response.status = GatewayStatus::Success;
        response.content = std::move(result.content);
        response.truncated = result.truncated;
    } else {
        response.status = GatewayStatus::ExecutionFailed;
        response.reason = "tool execution failed";
    }
    return response;
}

}  // namespace aegis
