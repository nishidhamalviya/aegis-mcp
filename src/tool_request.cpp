#include "tool_request.hpp"
#include "database_types.hpp"

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace aegis {
namespace {

using json = nlohmann::json;

[[noreturn]] void reject(const std::string& message) {
    throw std::runtime_error(message);
}

void only_keys(
    const json& object,
    std::initializer_list<const char*> allowed
) {
    if (!object.is_object()) {
        reject("request field must be an object");
    }

    for (const auto& item : object.items()) {
        bool found = false;

        for (const char* key : allowed) {
            if (item.key() == key) {
                found = true;
                break;
            }
        }

        if (!found) {
            reject("unsupported field: " + item.key());
        }
    }
}

std::string required_string(const json& object, const char* key) {
    if (!object.contains(key) || !object.at(key).is_string()) {
        reject(std::string(key) + " must be a string");
    }

    const std::string value = object.at(key).get<std::string>();

    if (value.empty() || value.size() > 128) {
        reject(std::string(key) + " has an invalid length");
    }

    for (unsigned char c : value) {
        const bool valid =
            (c >= 'a' && c <= 'z') ||
            (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.';

        if (!valid) {
            reject(std::string(key) + " contains invalid characters");
        }
    }

    // Identifiers may later become log keys or file names. Requiring a letter or digit
    // first rules out ".", "..", hidden names and a leading "-" that could be read as
    // a command-line option.
    const unsigned char first = static_cast<unsigned char>(value.front());
    const bool starts_alphanumeric =
        (first >= 'a' && first <= 'z') ||
        (first >= 'A' && first <= 'Z') ||
        (first >= '0' && first <= '9');

    if (!starts_alphanumeric) {
        reject(std::string(key) + " must start with a letter or digit");
    }

    return value;
}

json parse_json(const std::string& input) {
    if (input.empty() || input.size() > MAX_REQUEST_BYTES) {
        reject("request size is invalid");
    }

    if (input.find('\0') != std::string::npos) {
        reject("request contains a NUL byte");
    }

    // nlohmann::json silently skips a UTF-8 byte order mark. Requests are plain
    // ASCII-framed JSON, so a BOM is never legitimate: refuse it rather than accept
    // bytes that other components might frame differently.
    if (input.size() >= 3 &&
        static_cast<unsigned char>(input[0]) == 0xEF &&
        static_cast<unsigned char>(input[1]) == 0xBB &&
        static_cast<unsigned char>(input[2]) == 0xBF) {
        reject("request starts with a byte order mark");
    }

    std::vector<std::set<std::string>> keys;

    const auto callback = [&](
        int depth,
        json::parse_event_t event,
        json& parsed
    ) {
        if (depth > 8) {
            reject("request is nested too deeply");
        }

        if (event == json::parse_event_t::object_start) {
            keys.emplace_back();
        } else if (event == json::parse_event_t::object_end) {
            keys.pop_back();
        } else if (event == json::parse_event_t::key) {
            const auto key = parsed.get<std::string>();

            if (!keys.back().insert(key).second) {
                reject("duplicate JSON key: " + key);
            }
        }

        return true;
    };

    try {
        return json::parse(input, callback);
    } catch (const json::exception&) {
        reject("malformed JSON request");
    }
}

ToolRequest build_request(const json& root) {
    only_keys(root, {
        "version",
        "request_id",
        "agent_id",
        "tool",
        "arguments",
        "parent_context",
        "correlation_id"
    });

    if (!root.contains("version") ||
        !root.at("version").is_number_integer() ||
        root.at("version").get<std::int64_t>() != 1) {
        reject("request version must be 1");
    }

    ToolRequest request;

    request.request_id = required_string(root, "request_id");
    request.agent_id = required_string(root, "agent_id");
    request.tool = required_string(root, "tool");
    request.correlation_id = required_string(root, "correlation_id");

    if (!root.contains("arguments") ||
        !root.at("arguments").is_object()) {
        reject("arguments must be an object");
    }

    request.arguments = root.at("arguments");

    // Reject ASCII control characters (including DEL) in database/shell paths at
    // the request boundary, before dispatch or authorization.
    if (request.tool == "database.query" &&
        request.arguments.contains("path") &&
        request.arguments.at("path").is_string() &&
        has_ascii_control(request.arguments.at("path").get_ref<const std::string&>())) {
        reject("database path contains control characters");
    }
    if (request.tool == "shell.run" &&
        request.arguments.contains("command") &&
        request.arguments.at("command").is_string() &&
        has_ascii_control(request.arguments.at("command").get_ref<const std::string&>())) {
        reject("shell command path contains control characters");
    }

    if (!root.contains("parent_context")) {
        reject("parent_context is required");
    }

    const json& parent = root.at("parent_context");

    only_keys(parent, {"type", "id"});

    request.parent_type = required_string(parent, "type");
    request.parent_id = required_string(parent, "id");

    if (request.parent_type != "task" &&
        request.parent_type != "session") {
        reject("parent_context.type must be task or session");
    }

    return request;
}

}  // namespace

bool parse_tool_request(
    const std::string& input,
    ToolRequest& output,
    std::string& error
) {
    try {
        ToolRequest parsed = build_request(parse_json(input));
        output = std::move(parsed);
        error.clear();
        return true;
    } catch (const std::exception& exception) {
        error = exception.what();
        return false;
    }
}

}  // namespace aegis
