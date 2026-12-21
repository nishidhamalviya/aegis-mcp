#pragma once

#include "gateway.hpp"
#include "read_executor.hpp"
#include "limits.hpp"

#include <functional>
#include <mutex>

namespace aegis {

// Internal executor injection interface. Production uses the isolated worker;
// unit tests may inject controlled executors.
struct ToolExecutors {
    std::function<ReadResult(const ReadGrant&, const Limits&)> filesystem_read;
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
    mutable std::mutex mutex_;
    bool disabled_ = false;
};

}  // namespace aegis
