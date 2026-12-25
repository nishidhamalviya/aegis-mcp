#pragma once

#include <nlohmann/json.hpp>

#include <cstddef>
#include <string>

namespace aegis {

// Upper bound for a serialized tool request envelope.
// Sized to accommodate database.query limits (16 KiB SQL + 256 KiB parameters)
// under worst-case 6x JSON \u00xx escaping (~1.6 MiB) plus path and framing
// overhead, while still rejecting oversized inputs before JSON parsing.
inline constexpr std::size_t MAX_REQUEST_BYTES = 2ULL * 1024ULL * 1024ULL;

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
