#pragma once

#include "config.hpp"
#include "read_capability.hpp"
#include "security_event.hpp"
#include "tool_request.hpp"
#include "tool_access.hpp"

#include <string>
#include <utility>
#include <variant>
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
        : capability_(std::move(other.capability_)),
          normalized_arguments_(std::move(other.normalized_arguments_)),
          resource_labels_(std::move(other.resource_labels_)),
          reason_(std::move(other.reason_)) {
        other.clear();
    }

    AuthorizationResult& operator=(AuthorizationResult&& other) noexcept {
        if (this != &other) {
            capability_ = std::move(other.capability_);  // closes any descriptor held before
            normalized_arguments_ = std::move(other.normalized_arguments_);
            resource_labels_ = std::move(other.resource_labels_);
            reason_ = std::move(other.reason_);
            other.clear();
        }
        return *this;
    }

    ~AuthorizationResult() = default;

    [[nodiscard]] Decision decision() const noexcept {
        return capability_.index() != 0 ? Decision::Allow : Decision::Deny;
    }

    // Exactly one capability accessor is non-null when the decision is Allow.
    // The returned pointer is owned by this result.
    [[nodiscard]] const ReadGrant* grant() const& noexcept {
        return std::get_if<ReadGrant>(&capability_);
    }
    const ReadGrant* grant() const&& = delete;

    [[nodiscard]] const StatGrant* stat_grant() const& noexcept {
        return std::get_if<StatGrant>(&capability_);
    }
    const StatGrant* stat_grant() const&& = delete;

    [[nodiscard]] const ListGrant* list_grant() const& noexcept {
        return std::get_if<ListGrant>(&capability_);
    }
    const ListGrant* list_grant() const&& = delete;

    [[nodiscard]] const DatabaseGrant* database_grant() const& noexcept {
        return std::get_if<DatabaseGrant>(&capability_);
    }
    const DatabaseGrant* database_grant() const&& = delete;

    [[nodiscard]] const ShellGrant* shell_grant() const& noexcept {
        return std::get_if<ShellGrant>(&capability_);
    }
    const ShellGrant* shell_grant() const&& = delete;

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

    using Capability = std::variant<
        std::monostate, ReadGrant, StatGrant, ListGrant, DatabaseGrant, ShellGrant>;

    // Allow. authorize_tool() passes a grant over a verified descriptor.
    AuthorizationResult(Capability capability, nlohmann::json normalized_arguments,
                        std::vector<std::string> resource_labels,
                        std::string reason) noexcept
        : capability_(std::move(capability)),
          normalized_arguments_(std::move(normalized_arguments)),
          resource_labels_(std::move(resource_labels)),
          reason_(std::move(reason)) {}

    void clear() noexcept {
        capability_.emplace<std::monostate>();  // moved-from alternatives stay engaged
        normalized_arguments_ = nullptr;
        resource_labels_.clear();
        reason_.clear();
    }

    friend class ToolAuthorizerAccess;
#ifdef AEGIS_TEST_GRANT_INTERNALS
    friend struct TestAccess;
#endif

    Capability capability_;
    nlohmann::json normalized_arguments_ = nlohmann::json::object();
    std::vector<std::string> resource_labels_;
    std::string reason_;
};

// Authorizes a request against the loaded security policy. Default-deny: only
// "filesystem.read", "filesystem.stat", "filesystem.list", "database.query"
// and "shell.run" are recognized, and any error or exception yields Deny.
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
// Internal authorization entry point; production callers must route through
// Gateway::handle().
class ToolAuthorizerAccess {
private:
    [[nodiscard]] static AuthorizationResult authorize(
        const ToolRequest& request,
        const Policy& policy,
        AuthorizationKey key);

    friend class Gateway;
#ifdef AEGIS_TESTING
    friend AuthorizationResult authorize_tool(
        const ToolRequest& request,
        const Policy& policy,
        AuthorizationKey key);
#endif
};

#ifdef AEGIS_TESTING
[[nodiscard]] AuthorizationResult authorize_tool(
    const ToolRequest& request,
    const Policy& policy,
    AuthorizationKey key
);
#endif

}  // namespace aegis
