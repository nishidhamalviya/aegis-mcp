#pragma once

#include "config.hpp"
#include "read_capability.hpp"
#include "security_event.hpp"
#include "tool_request.hpp"

#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace aegis {

// The outcome of authorize_tool(), which is the only function that can create one.
//
// Invariant: decision() is Allow exactly when grant() is non-null. The decision is
// not stored separately; it is derived from the presence of the grant.
//
// Move-only. A moved-from result is a Deny with no grant, an empty reason, no
// labels and null normalized arguments.
//
// Accessors return views into the result and cannot be called on a temporary.
class AuthorizationResult {
public:
    AuthorizationResult() = delete;
    AuthorizationResult(const AuthorizationResult&) = delete;
    AuthorizationResult& operator=(const AuthorizationResult&) = delete;

    AuthorizationResult(AuthorizationResult&& other) noexcept
        : grant_(std::move(other.grant_)),
          normalized_arguments_(std::move(other.normalized_arguments_)),
          resource_labels_(std::move(other.resource_labels_)),
          reason_(std::move(other.reason_)) {
        other.clear();
    }

    AuthorizationResult& operator=(AuthorizationResult&& other) noexcept {
        if (this != &other) {
            grant_ = std::move(other.grant_);  // closes any descriptor held before
            normalized_arguments_ = std::move(other.normalized_arguments_);
            resource_labels_ = std::move(other.resource_labels_);
            reason_ = std::move(other.reason_);
            other.clear();
        }
        return *this;
    }

    ~AuthorizationResult() = default;

    [[nodiscard]] Decision decision() const noexcept {
        return grant_.has_value() ? Decision::Allow : Decision::Deny;
    }

    // Null exactly when the decision is Deny. Owned by this result: the pointer is
    // invalid once the result is destroyed, moved from or assigned to.
    [[nodiscard]] const ReadGrant* grant() const& noexcept {
        return grant_.has_value() ? &*grant_ : nullptr;
    }
    const ReadGrant* grant() const&& = delete;

    [[nodiscard]] const std::string& reason() const& noexcept { return reason_; }
    const std::string& reason() const&& = delete;

    [[nodiscard]] const nlohmann::json& normalized_arguments() const& noexcept {
        return normalized_arguments_;
    }
    const nlohmann::json& normalized_arguments() const&& = delete;

    [[nodiscard]] const std::vector<std::string>& resource_labels() const& noexcept {
        return resource_labels_;
    }
    const std::vector<std::string>& resource_labels() const&& = delete;

private:
    // Deny.
    explicit AuthorizationResult(std::string reason) noexcept
        : reason_(std::move(reason)) {}

    // Allow. authorize_tool() passes a grant over a verified descriptor.
    AuthorizationResult(ReadGrant grant, nlohmann::json normalized_arguments,
                        std::vector<std::string> resource_labels,
                        std::string reason) noexcept
        : grant_(std::move(grant)),
          normalized_arguments_(std::move(normalized_arguments)),
          resource_labels_(std::move(resource_labels)),
          reason_(std::move(reason)) {}

    void clear() noexcept {
        grant_.reset();  // a moved-from optional would otherwise stay engaged
        normalized_arguments_ = nullptr;
        resource_labels_.clear();
        reason_.clear();
    }

    friend AuthorizationResult authorize_tool(const ToolRequest& request,
                                              const Policy& policy);

    std::optional<ReadGrant> grant_;
    nlohmann::json normalized_arguments_ = nlohmann::json::object();
    std::vector<std::string> resource_labels_;
    std::string reason_;
};

// Authorizes a request against the loaded security policy. Default-deny: only
// "filesystem.read" is recognized, and any error or exception yields Deny.
//
// This function never reads file contents and never executes a tool. It does touch
// the filesystem read-only: it opens each matching policy directory (refusing
// symlinks and checking its device/inode against the policy) and resolves the target
// beneath that directory with openat2 and O_RDONLY, requiring an existing regular file.
//
// Allow means: at this moment the target was a regular file reachable from a verified
// policy directory without symlinks, ".." or mount crossings. The grant retains the
// already-opened file descriptor. The executor reads directly from this descriptor
// using pread(), without reopening the path or changing its shared file offset.
// Renaming, unlinking or replacing the pathname cannot redirect an existing grant.
// All failures to resolve return one uniform reason, so a denial does not reveal
// whether a name exists.
//
// Security boundary: this standalone function performs authorization only. It does
// not record an audit event or enforce audit-before-execution. Applications that
// require the Gateway's durable audit guarantee must not use this function as a
// substitute for Gateway::handle().
[[nodiscard]] AuthorizationResult authorize_tool(
    const ToolRequest& request,
    const Policy& policy
);

}  // namespace aegis
