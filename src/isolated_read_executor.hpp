#pragma once

#include "read_executor.hpp"
#include "limits.hpp"
#include "tool_access.hpp"

namespace aegis {

// Executes a bounded read in a fail-closed, isolated worker.
// No unsandboxed fallback is permitted.
[[nodiscard]] ReadResult isolated_read_bounded(const ReadGrant& grant, const Limits& limits, const ExecutionTicket& ticket);

}  // namespace aegis

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>

namespace aegis {

// Seccomp profile of one tool's worker: a small common set plus exactly one data
// syscall, restricted to the granted descriptor.
enum class WorkerProfile { Read, Stat, List };

// Internal isolated worker entry point; production callers must route through
// isolated_read_bounded(), isolated_stat(), or isolated_list() with a valid
// Grant and single-use ExecutionTicket from Gateway::handle().
class IsolatedWorkerAccess {
private:
    [[nodiscard]] static ReadResult run_isolated(
        int grant_fd, const Limits& limits, WorkerProfile profile,
        const std::function<ReadResult(int response_fd)>& body,
        std::chrono::milliseconds timeout);

    friend ReadResult isolated_read_bounded(
        const ReadGrant& grant, const Limits& limits, const ExecutionTicket& ticket);
    friend StatResult isolated_stat(
        const StatGrant& grant, const Limits& limits, const ExecutionTicket& ticket);
    friend ListResult isolated_list(
        const ListGrant& grant, const Limits& limits, const ExecutionTicket& ticket);
#ifdef AEGIS_TESTING
    friend ReadResult run_isolated(
        int grant_fd, const Limits& limits, WorkerProfile profile,
        const std::function<ReadResult(int response_fd)>& body,
        std::chrono::milliseconds timeout);
#endif
};

#ifdef AEGIS_TESTING
// Runs body in the isolated worker (namespaces, rlimits, empty Landlock, seccomp)
// and returns its bounded result. Test-only entry point.
[[nodiscard]] ReadResult run_isolated(int grant_fd, const Limits& limits,
                                      WorkerProfile profile,
                                      const std::function<ReadResult(int response_fd)>& body,
                                      std::chrono::milliseconds timeout);
#endif

// Worker payload encoding and decoding, exposed for tests with malformed input.
struct StatWire {
    std::uint32_t mode;
    std::uint32_t reserved;  // must be zero
    std::uint64_t size;
    std::int64_t modified_seconds;
};

// Appends one getdents64() buffer to a listing payload. Returns false on any
// malformed record; the payload must then be discarded.
[[nodiscard]] bool append_directory_records(const char* buffer, std::size_t size,
                                            ReadResult& payload, std::size_t& count);

// Both return ok == false, with no data, unless the whole payload is well formed.
[[nodiscard]] StatResult parse_stat_payload(const ReadResult& payload);
[[nodiscard]] ListResult parse_list_payload(const ReadResult& payload);

}  // namespace aegis
