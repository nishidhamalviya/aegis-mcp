#pragma once

#include "database_types.hpp"
#include "database_worker_supervisor.hpp"
#include "gateway.hpp"
#include "read_executor.hpp"
#include "shell_types.hpp"
#include "limits.hpp"
#include "tool_access.hpp"

#include <chrono>
#include <functional>
#include <mutex>

namespace aegis {

// Internal executor injection interface. Production uses the isolated worker;
// unit tests may inject controlled executors.
struct ToolExecutors {
    std::function<ReadResult(const ReadGrant&, const Limits&, const ExecutionTicket&)> filesystem_read;
    // Optional: a tool without an executor is not enabled.
    std::function<StatResult(const StatGrant&, const Limits&, const ExecutionTicket&)> filesystem_stat{};
    std::function<ListResult(const ListGrant&, const Limits&, const ExecutionTicket&)> filesystem_list{};
    std::function<DatabaseWorkerExecutionResult(
        const DatabaseGrant&, const Limits&, const ExecutionTicket&,
        const std::string& correlation_id,
        std::chrono::steady_clock::time_point deadline)> database_query{};
    std::function<ShellResult(
        const ShellGrant&, const Limits&, const ExecutionTicket&,
        std::chrono::steady_clock::time_point deadline)> shell_run{};
};

// Internal dispatch implementation. External agents must communicate through
// the Gateway request protocol, not instantiate this class or receive grants.
class Gateway {
public:
    Gateway(Policy policy, EventRecorder& recorder, RequestRegistry& registry,
            ToolExecutors executors);

    Gateway(const Gateway&) = delete;
    Gateway& operator=(const Gateway&) = delete;

    [[nodiscard]] GatewayResponse handle(const std::string& input);
    [[nodiscard]] bool disabled() const;

private:
    bool audit(SecurityEvent& event) noexcept;
    GatewayResponse reject(SecurityEvent& event, GatewayResponse response,
                           GatewayStatus status, RejectionCode code,
                           const std::string& reason);

    const Policy policy_;
    EventRecorder& recorder_;
    RequestRegistry& registry_;
    const ToolExecutors executors_;
    DatabaseAuditContext audit_context_;
    mutable std::mutex mutex_;
    bool disabled_ = false;
};

}  // namespace aegis
