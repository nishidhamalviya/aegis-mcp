#include "tool_authorizer.hpp"

#include <string>
#include <utility>

namespace aegis {
namespace {

constexpr std::size_t MAX_PATH_BYTES = 4096;
constexpr std::size_t MAX_COMPONENT_BYTES = 255;

// What authorize_impl() decided. It deliberately cannot hold a ReadGrant: only
// authorize_tool() may create one.
struct InternalResult {
    Decision decision = Decision::Deny;
    nlohmann::json normalized_arguments = nlohmann::json::object();
    std::vector<std::string> resource_labels;
    std::string reason;

    // Set only on Allow.
    UniqueFd file;
    std::string directory_path;
    std::string relative_path;
};

InternalResult deny(const std::string& reason) {
    InternalResult result;
    result.decision = Decision::Deny;
    result.reason = reason;
    return result;
}

// Lexical shape check. This only rejects requests that are malformed on their face;
// it never grants anything. The grant comes from resolving the target beneath a
// verified directory descriptor.
bool valid_absolute_path(const std::string& path) {
    if (path.empty() || path.size() >= MAX_PATH_BYTES ||
        path.front() != '/' || path.back() == '/' ||
        path.find('\0') != std::string::npos) {
        return false;
    }

    std::size_t start = 1;

    while (start < path.size()) {
        const std::size_t end = path.find('/', start);
        const std::size_t length =
            (end == std::string::npos ? path.size() : end) - start;

        if (length == 0 || length > MAX_COMPONENT_BYTES) {
            return false;
        }

        const std::string component = path.substr(start, length);

        if (component == "." || component == "..") {
            return false;
        }

        if (end == std::string::npos) {
            break;
        }

        start = end + 1;
    }

    return true;
}

// Candidate selection only: "is this path spelled as being below that directory".
// A match here never authorizes anything by itself.
bool lexically_below(
    const std::string& path,
    const std::string& directory
) {
    return !directory.empty() &&
           path.size() > directory.size() &&
           path.compare(0, directory.size(), directory) == 0 &&
           path[directory.size()] == '/';
}

InternalResult authorize_impl(
    const ToolRequest& request,
    const Policy& policy
) {
    if (request.tool != "filesystem.read") {
        return deny("tool is not enabled");
    }

    if (!request.arguments.is_object() ||
        request.arguments.size() != 1 ||
        !request.arguments.contains("path") ||
        !request.arguments.at("path").is_string()) {
        return deny("filesystem.read requires exactly one string argument: path");
    }

    const std::string path =
        request.arguments.at("path").get<std::string>();

    if (!valid_absolute_path(path)) {
        return deny("path must be absolute and contain no empty, dot, or parent components");
    }

    if (!policy.read_only.has_value()) {
        return deny("filesystem read-only scope is not configured");
    }

    for (const AllowedDir& directory : *policy.read_only) {
        if (!lexically_below(path, directory.path)) {
            continue;
        }

        // Pin the directory the policy approved. If the path now names anything else
        // (replaced, renamed, symlinked), fail closed without trying other scopes.
        UniqueFd directory_fd;
        int error = 0;
        if (!open_verified_directory(directory, directory_fd, error)) {
            return deny("configured directory identity could not be verified");
        }

        const std::string relative = path.substr(directory.path.size() + 1);

        UniqueFd file = open_regular_file(directory_fd.get(), relative, error);
        if (!file.valid()) {
            // One reason for every cause (missing, symlink, directory, FIFO, escape),
            // so the answer is not an oracle for what exists on disk.
            return deny("target is not a regular file reachable inside a verified read-only scope");
        }

        InternalResult result;
        result.decision = Decision::Allow;
        result.normalized_arguments = {{"path", path}};
        result.resource_labels = {
            "filesystem.read:" + directory.path
        };
        result.reason = "target is a regular file inside a verified read-only scope";

        result.file = std::move(file);
        result.directory_path = directory.path;
        result.relative_path = relative;
        return result;
    }

    return deny("path is outside all configured read-only scopes");
}

}  // namespace

AuthorizationResult authorize_tool(
    const ToolRequest& request,
    const Policy& policy
) {
    // Any failure is a denial. If even building the denial fails (out of memory),
    // the exception propagates to the caller: an exception is never an Allow, and
    // callers must treat it as a denial.
    try {
        InternalResult internal = authorize_impl(request, policy);

        if (internal.decision != Decision::Allow) {
            return AuthorizationResult(std::move(internal.reason));
        }

        // An Allow without a descriptor would be a bug. Fail closed.
        if (!internal.file.valid()) {
            return AuthorizationResult(std::string("internal error"));
        }

        return AuthorizationResult(
            ReadGrant(std::move(internal.file),
                      std::move(internal.directory_path),
                      std::move(internal.relative_path)),
            std::move(internal.normalized_arguments),
            std::move(internal.resource_labels),
            std::move(internal.reason));
    } catch (...) {
        return AuthorizationResult(std::string("internal error"));
    }
}

}  // namespace aegis
