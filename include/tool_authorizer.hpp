#pragma once

#include "config.hpp"
#include "read_capability.hpp"
#include "security_event.hpp"
#include "tool_request.hpp"

#include <optional>
#include <string>
#include <vector>

namespace aegis {

struct AuthorizationResult {
    Decision decision = Decision::Deny;

    nlohmann::json normalized_arguments =
        nlohmann::json::object();

    std::vector<std::string> resource_labels;
    std::string reason;

    // Present only for an Allow of filesystem.read. It retains a verified,
    // read-only descriptor for the exact authorized file; see ReadGrant.
    // Move-only, and never present on a Deny.
    std::optional<ReadGrant> grant;
};

// Authorizes a request against the loaded security policy. Default-deny: only
// "filesystem.read" is recognized, and any error or exception yields Deny.
//
// This function never reads file contents and never executes a tool. It does touch
// the filesystem read-only: it opens each matching policy directory (refusing
// symlinks and checking its device/inode against the policy) and resolves the target
// beneath that directory with openat2 and O_PATH, requiring an existing regular file.
//
// Allow means: at this moment the target was a regular file reachable from a verified
// policy directory without symlinks, ".." or mount crossings. The grant retains the
// already-opened file descriptor. The executor must use `result.grant` with
// open_granted_file(), which duplicates that descriptor; it does not reopen the path.
// Renaming, unlinking or replacing the pathname cannot redirect an existing grant.
// All failures to resolve return one uniform reason, so a denial does not reveal
// whether a name exists.
[[nodiscard]] AuthorizationResult authorize_tool(
    const ToolRequest& request,
    const Policy& policy
);

}  // namespace aegis
