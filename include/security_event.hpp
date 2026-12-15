#pragma once

#include "event_time.hpp"

#include <nlohmann/json.hpp>

#include <string>
#include <vector>

namespace aegis {

enum class Decision {
    Allow,
    Deny
};

enum class Outcome {
    Pending,
    Success,
    Failure,
    Rejected
};

struct ParentContext {
    std::string type;  // "task" or "session"
    std::string id;
};

struct SecurityEvent {
    SecurityEvent() : timestamp(utc_timestamp()) {}

    std::string request_id;
    std::string agent_id;
    std::string tool;

    nlohmann::json normalized_arguments =
        nlohmann::json::object();

    std::vector<std::string> resource_labels;

    std::string timestamp;
    ParentContext parent_context;

    Decision decision = Decision::Deny;
    Outcome outcome = Outcome::Rejected;

    std::string correlation_id;
};

inline const char* to_string(Decision value) {
    switch (value) {
        case Decision::Allow: return "allow";
        case Decision::Deny: return "deny";
    }
    return "deny";
}

inline const char* to_string(Outcome value) {
    switch (value) {
        case Outcome::Pending: return "pending";
        case Outcome::Success: return "success";
        case Outcome::Failure: return "failure";
        case Outcome::Rejected: return "rejected";
    }
    return "rejected";
}

inline void to_json(nlohmann::json& j, const SecurityEvent& event) {
    j = {
        {"request_id", event.request_id},
        {"agent_id", event.agent_id},
        {"tool", event.tool},
        {"normalized_arguments", event.normalized_arguments},
        {"resource_labels", event.resource_labels},
        {"timestamp", event.timestamp},
        {"parent_context", {
            {"type", event.parent_context.type},
            {"id", event.parent_context.id}
        }},
        {"decision", to_string(event.decision)},
        {"outcome", to_string(event.outcome)},
        {"correlation_id", event.correlation_id}
    };
}

}  // namespace aegis
