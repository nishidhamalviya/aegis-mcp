#pragma once

#include "database_protocol.hpp"
#include "database_snapshot.hpp"
#include "database_types.hpp"
#include "limits.hpp"
#include "read_capability.hpp"
#include "tool_access.hpp"
#include "unique_fd.hpp"

#include <sys/types.h>

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace aegis {

// Move-only handle to a pinned, verified worker executable descriptor.
// Launched strictly via execveat(exec_fd, "", ..., AT_EMPTY_PATH) so pathname
// substitution after validation cannot redirect execution.
class PinnedWorkerExecutable {
public:
    PinnedWorkerExecutable() = delete;
    PinnedWorkerExecutable(const PinnedWorkerExecutable&) = delete;
    PinnedWorkerExecutable& operator=(const PinnedWorkerExecutable&) = delete;
    PinnedWorkerExecutable(PinnedWorkerExecutable&& other) noexcept;
    PinnedWorkerExecutable& operator=(PinnedWorkerExecutable&& other) noexcept;
    ~PinnedWorkerExecutable() = default;

    // Opens path with O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK and openat2
    // RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS. Requires a regular, executable,
    // non-setuid/setgid, non-group/world-writable, single-hardlink file owned
    // by the current user or root.
    [[nodiscard]] static std::optional<PinnedWorkerExecutable> open(
        const std::string& path, std::string& error) noexcept;

    [[nodiscard]] bool valid() const noexcept { return fd_.valid(); }
    [[nodiscard]] int fd() const noexcept { return fd_.get(); }
    [[nodiscard]] dev_t dev() const noexcept { return dev_; }
    [[nodiscard]] ino_t ino() const noexcept { return ino_; }
    [[nodiscard]] std::uint64_t size() const noexcept { return size_; }

private:
    PinnedWorkerExecutable(UniqueFd fd, dev_t dev, ino_t ino, std::uint64_t size) noexcept
        : fd_(std::move(fd)), dev_(dev), ino_(ino), size_(size) {}

    UniqueFd fd_;
    dev_t dev_ = 0;
    ino_t ino_ = 0;
    std::uint64_t size_ = 0;
};

struct DatabaseWorkerExecutionRequest {
    std::string request_id;
    std::string correlation_id;
    std::string sql;
    std::vector<DatabaseParameter> parameters;
    std::optional<std::vector<std::string>> allowed_tables;
    std::uint64_t vm_instruction_budget = 1'000'000ULL;
    Limits limits;
};

struct DatabaseWorkerExecutionResult {
    bool ok = false;
    int error = 0;
    std::string error_message;
    std::vector<std::string> columns;
    std::vector<std::vector<DatabaseParameter>> rows;
    std::size_t result_bytes = 0;
    std::uint64_t vm_instructions_used = 0;
};

// Production Gateway entry point: consumes the single-use ExecutionTicket,
// extracts validated SQL/parameters/policy table allowlist from DatabaseGrant,
// and executes snapshot + fork+execveat worker under the caller's deadline.
[[nodiscard]] DatabaseWorkerExecutionResult isolated_database_query(
    const DatabaseGrant& grant,
    const PinnedWorkerExecutable& worker_exe,
    const Limits& limits,
    const ExecutionTicket& ticket,
    const std::string& correlation_id,
    std::chrono::steady_clock::time_point deadline);

class DatabaseGrantAccess {
private:
    static DatabaseWorkerExecutionRequest build_request(
        const DatabaseGrant& grant,
        const Limits& limits,
        const std::string& request_id,
        const std::string& correlation_id);

    static DatabaseWorkerExecutionResult execute_in_worker(
        const DatabaseGrant& grant,
        const PinnedWorkerExecutable& worker_exe,
        const DatabaseWorkerExecutionRequest& request,
        std::chrono::steady_clock::time_point deadline);

    friend DatabaseWorkerExecutionResult isolated_database_query(
        const DatabaseGrant& grant,
        const PinnedWorkerExecutable& worker_exe,
        const Limits& limits,
        const ExecutionTicket& ticket,
        const std::string& correlation_id,
        std::chrono::steady_clock::time_point deadline);
#ifdef AEGIS_TESTING
    friend DatabaseWorkerExecutionResult execute_database_in_worker(
        const DatabaseGrant& grant,
        const PinnedWorkerExecutable& worker_exe,
        const DatabaseWorkerExecutionRequest& request,
        std::chrono::steady_clock::time_point deadline);
#endif
};

#ifdef AEGIS_TESTING
// Test-only entry points (not compiled into production builds).
[[nodiscard]] DatabaseWorkerExecutionResult execute_database_in_worker(
    const DatabaseGrant& grant,
    const PinnedWorkerExecutable& worker_exe,
    const DatabaseWorkerExecutionRequest& request,
    std::chrono::steady_clock::time_point deadline);

[[nodiscard]] DatabaseWorkerExecutionResult execute_database_in_worker(
    const DatabaseGrant& grant,
    const PinnedWorkerExecutable& worker_exe,
    const DatabaseWorkerExecutionRequest& request);

// Test-only hook: runs the exact fork+execveat+dup3+close_range+Landlock+seccomp
// +rlimits+protocol pipeline against an already-sealed snapshot, optionally
// skipping unprivileged user/mount/net/pid namespaces on hosts that block them.
// Not compiled into production builds.
[[nodiscard]] DatabaseWorkerExecutionResult execute_snapshot_in_worker_for_test(
    const DatabaseSnapshot& snapshot,
    const PinnedWorkerExecutable& worker_exe,
    const DatabaseWorkerExecutionRequest& request,
    std::chrono::steady_clock::time_point deadline,
    bool require_namespaces);
#endif

}  // namespace aegis
