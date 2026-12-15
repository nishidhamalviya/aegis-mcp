#pragma once

#include <nlohmann/json.hpp>

#include <string>

namespace aegis {

struct ToolRequest {
    std::string request_id;
    std::string agent_id;
    std::string tool;

    nlohmann::json arguments = nlohmann::json::object();

    std::string parent_type;
    std::string parent_id;

    std::string correlation_id;
};

// Parses and validates an untrusted JSON tool request.
// On failure, returns false and provides a printable error.
bool parse_tool_request(
    const std::string& input,
    ToolRequest& output,
    std::string& error
);

}  // namespace aegis
