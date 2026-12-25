#pragma once

#include "database_types.hpp"

#include <atomic>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aegis {

class Gateway;
class ToolAuthorizerAccess;
#ifdef AEGIS_TESTING
struct TestAccess;
#endif

class AuthorizationKey {
public:
    [[nodiscard]] bool has_database_audit_context() const noexcept {
        return audit_context_ != nullptr && audit_context_->valid();
    }

private:
    explicit AuthorizationKey(const DatabaseAuditContext* audit_context = nullptr) noexcept
        : audit_context_(audit_context) {}

    [[nodiscard]] std::string digest_database_query(
        const std::string& sql,
        const std::vector<DatabaseParameter>& parameters) const {
        if (audit_context_ == nullptr || !audit_context_->valid()) {
            return {};
        }
        return audit_context_->digest(sql, parameters);
    }

    [[nodiscard]] std::string digest_audit_message(std::string_view message) const {
        if (audit_context_ == nullptr || !audit_context_->valid()) {
            return {};
        }
        return audit_context_->digest_message(message);
    }

    const DatabaseAuditContext* audit_context_ = nullptr;

    friend class Gateway;
    friend class ToolAuthorizerAccess;
#ifdef AEGIS_TESTING
    friend struct TestAccess;
#endif
};

class ExecutionTicket {
public:
    ExecutionTicket(const ExecutionTicket&) = delete;
    ExecutionTicket& operator=(const ExecutionTicket&) = delete;
    ExecutionTicket(ExecutionTicket&&) = delete;
    ExecutionTicket& operator=(ExecutionTicket&&) = delete;

    [[nodiscard]] const std::string& request_id() const noexcept {
        return request_id_;
    }

    [[nodiscard]] const std::string& tool() const noexcept {
        return tool_;
    }

    [[nodiscard]] bool consume(std::string_view expected_tool) const noexcept {
        if (std::string_view(tool_) != expected_tool) return false;
        bool expected = false;
        return consumed_.compare_exchange_strong(
            expected, true, std::memory_order_acq_rel, std::memory_order_relaxed);
    }

private:
    ExecutionTicket(std::string request_id, std::string tool)
        : request_id_(std::move(request_id)), tool_(std::move(tool)) {}

    const std::string request_id_;
    const std::string tool_;
    mutable std::atomic<bool> consumed_{false};

    friend class Gateway;
#ifdef AEGIS_TESTING
    friend struct TestAccess;
#endif
};

}  // namespace aegis
