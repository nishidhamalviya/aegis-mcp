#pragma once

#ifndef AEGIS_TESTING
#error "test_access.hpp is for test builds only"
#endif

#include "tool_access.hpp"

#ifdef AEGIS_TEST_GRANT_INTERNALS
#include "read_capability.hpp"
#include "tool_authorizer.hpp"
#include <fcntl.h>
#include <cerrno>
#include <cstring>
#include <utility>
#endif

namespace aegis {

struct TestAccess {
    static AuthorizationKey key() { return AuthorizationKey{}; }
    static AuthorizationKey key(const DatabaseAuditContext& ctx) {
        return AuthorizationKey{&ctx};
    }
    static ExecutionTicket ticket(std::string request_id, std::string tool) {
        return ExecutionTicket(std::move(request_id), std::move(tool));
    }

    static bool execution_ticket_checks() {
        ExecutionTicket ticket("test-request", "filesystem.read");
        return ticket.request_id() == "test-request" &&
               ticket.tool() == "filesystem.read" &&
               !ticket.consume("filesystem.stat") &&
               ticket.consume("filesystem.read") &&
               !ticket.consume("filesystem.read");
    }

#ifdef AEGIS_TEST_GRANT_INTERNALS
    static bool database_grant_fd_nonblocking(const DatabaseGrant& grant) {
        const int flags = ::fcntl(grant.file_.get(), F_GETFL);
        return flags >= 0 && (flags & O_NONBLOCK) != 0;
    }

    static bool database_grant_lifecycle_checks(
        const Policy& policy,
        const std::string& path,
        const DatabaseAuditContext& ctx) {
        auto make_grant = [&]() -> std::optional<DatabaseGrant> {
            ToolRequest req;
            req.tool = "database.query";
            req.arguments = {
                {"path", path},
                {"sql", "SELECT 1"},
                {"parameters", nlohmann::json::array({"s3cr3t"})}
            };
            AuthorizationResult res = authorize_tool(req, policy, key(ctx));
            if (res.decision() != Decision::Allow) return std::nullopt;
            if (auto* g = std::get_if<DatabaseGrant>(&res.capability_)) {
                return std::move(*g);
            }
            return std::nullopt;
        };

        auto g1 = make_grant();
        auto g2 = make_grant();
        if (!g1 || !g2) return false;

        const int fd1 = g1->file_.get();
        const int fd2 = g2->file_.get();
        const int pfd1 = g1->parent_dir_.get();
        const int pfd2 = g2->parent_dir_.get();
        if (fd1 < 0 || fd2 < 0 || fd1 == fd2 || pfd1 < 0 || pfd2 < 0) return false;
        if (database_grant_fd_nonblocking(*g1)) return false;

        // Move construction transfers descriptors and clears moved-from state.
        DatabaseGrant g3(std::move(*g1));
        if (g3.file_.get() != fd1 || g3.parent_dir_.get() != pfd1) return false;
        if (g1->file_.valid() || g1->parent_dir_.valid() ||
            g1->dev_ != 0 || g1->ino_ != 0 || g1->size_ != 0) {
            return false;
        }
        if (!g1->basename_.empty() || !g1->path_.empty() || !g1->sql_.empty() ||
            !g1->parameters_.empty() || !g1->query_digest_.empty()) {
            return false;
        }
        // Check SSO inline buffer of moved-from sql_ does not retain "SELECT 1".
        const auto* sql_bytes = reinterpret_cast<const unsigned char*>(&g1->sql_);
        if (::memmem(sql_bytes, sizeof(g1->sql_), "SELECT", 6) != nullptr) {
            return false;
        }

        // Self-move assignment preserves descriptor and fields.
        DatabaseGrant* self_ptr = &g3;
        g3 = std::move(*self_ptr);
        if (g3.file_.get() != fd1 || g3.sql_ != "SELECT 1" || g3.size_ == 0) {
            return false;
        }

        // Move assignment closes overwritten descriptors (fd2, pfd2) and clears source.
        g2->operator=(std::move(g3));
        if (g2->file_.get() != fd1 || g2->parent_dir_.get() != pfd1) return false;
        if (::fcntl(fd2, F_GETFD) != -1 || errno != EBADF) return false;
        if (::fcntl(pfd2, F_GETFD) != -1 || errno != EBADF) return false;
        if (g3.file_.valid() || g3.parent_dir_.valid() ||
            g3.dev_ != 0 || g3.ino_ != 0 || g3.size_ != 0 ||
            !g3.basename_.empty() || !g3.path_.empty() || !g3.sql_.empty() ||
            !g3.parameters_.empty() || !g3.query_digest_.empty()) {
            return false;
        }

        // Destruction closes fd1 and pfd1.
        g2.reset();
        if (::fcntl(fd1, F_GETFD) != -1 || errno != EBADF) return false;
        if (::fcntl(pfd1, F_GETFD) != -1 || errno != EBADF) return false;
        return true;
    }
#endif
};

}  // namespace aegis
