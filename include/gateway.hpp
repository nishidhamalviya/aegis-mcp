#pragma once

#include "config.hpp"
#include "event_recorder.hpp"
#include "read_executor.hpp"
#include "request_registry.hpp"

#include <functional>
#include <mutex>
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
    bool truncated = false;
};

// One executor per enabled tool. Tests inject their own.
//
// An executor receives the grant, never a path. The production filesystem
// executor uses isolated_read_bounded(); its worker reads the descriptor through
// read_bounded(). An executor must not call back into the Gateway.
struct ToolExecutors {
    std::function<ReadResult(const ReadGrant&)> filesystem_read;
};

// The single dispatch point. For every request, in order:
//   1. parse the envelope
//   2. claim the request_id durably
//   3. validate the tool and its arguments
//   4. authorize
//   5. record a durable "pending" event; if that fails, do not execute
//   6. execute
//   7. record the outcome; if that fails, withhold the result
// Rejections at steps 1-4 are recorded too.
//
// After any audit failure the Gateway refuses all further requests.
// handle() is serialized. It may throw (for example std::bad_alloc); a caller
// must treat an exception as a failure and must not retry the same request_id.
class Gateway {
public:
    // recorder and registry must outlive the Gateway. Throws if an executor is empty.
    Gateway(Policy policy, EventRecorder& recorder, RequestRegistry& registry,
            ToolExecutors executors);

    Gateway(const Gateway&) = delete;
    Gateway& operator=(const Gateway&) = delete;

    [[nodiscard]] GatewayResponse handle(const std::string& input);

    [[nodiscard]] bool disabled() const;

private:
    bool audit(SecurityEvent& event) noexcept;
    GatewayResponse reject(SecurityEvent& event, GatewayResponse response,
                           GatewayStatus status, RejectionCode code, const std::string& reason);

    const Policy policy_;
    EventRecorder& recorder_;
    RequestRegistry& registry_;
    const ToolExecutors executors_;
    mutable std::mutex mutex_;
    bool disabled_ = false;
};

// True if path is, or lies beneath, one of the policy's read-only directories.
// Both are compared as canonical path strings. Used to keep the gateway's own
// state out of reach of the tools it serves.
[[nodiscard]] bool inside_read_scope(const Policy& policy, const std::string& path);

}  // namespace aegis
