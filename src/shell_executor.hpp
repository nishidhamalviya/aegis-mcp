#pragma once

#include "limits.hpp"
#include "read_capability.hpp"
#include "shell_types.hpp"
#include "tool_access.hpp"
#include "tool_results.hpp"

#include <chrono>
#include <string>

namespace aegis {

// Production shell.run executor: consumes the single-use ExecutionTicket,
// re-verifies the pinned executable descriptor, forks into mandatory isolated
// namespaces (user/mount/net/pid), drops all unrelated descriptors, applies
// PR_SET_NO_NEW_PRIVS + rlimits + read-only library-only Landlock + default-deny
// seccomp profile allowing execveat(AT_EMPTY_PATH) on the pinned executable fd
// only, launches with empty environment (NO /bin/sh -c, NO PATH lookup), and
// enforces the shared monotonic deadline and strict stdout/stderr bounds.
[[nodiscard]] ShellResult isolated_shell_run(
    const ShellGrant& grant,
    const Limits& limits,
    const ExecutionTicket& ticket,
    std::chrono::steady_clock::time_point deadline);

class ShellGrantAccess {
private:
    static ShellResult run(
        const ShellGrant& grant,
        const Limits& limits,
        std::chrono::steady_clock::time_point deadline,
        bool require_namespaces);

    friend ShellResult isolated_shell_run(
        const ShellGrant& grant,
        const Limits& limits,
        const ExecutionTicket& ticket,
        std::chrono::steady_clock::time_point deadline);
#ifdef AEGIS_TESTING
    friend ShellResult isolated_shell_run_for_test(
        const ShellGrant& grant,
        const Limits& limits,
        const ExecutionTicket& ticket,
        std::chrono::steady_clock::time_point deadline,
        bool require_namespaces);
public:
    [[noreturn]] static void propagate_signal_for_test(int sig) noexcept;
#endif
};

#ifdef AEGIS_TESTING
// Test-only entry point allowing execution on hosts that block unprivileged
// user namespaces while preserving ALL other restrictions (pinned execveat,
// dup3/close_range, empty envp, PR_SET_NO_NEW_PRIVS, rlimits, Landlock,
// seccomp, output caps, and shared deadline). Not compiled into production.
[[nodiscard]] ShellResult isolated_shell_run_for_test(
    const ShellGrant& grant,
    const Limits& limits,
    const ExecutionTicket& ticket,
    std::chrono::steady_clock::time_point deadline,
    bool require_namespaces);
#endif

}  // namespace aegis
