#pragma once

#include "read_executor.hpp"
#include "limits.hpp"

namespace aegis {

// Executes a bounded read in a fail-closed, isolated worker.
// No unsandboxed fallback is permitted.
[[nodiscard]] ReadResult isolated_read_bounded(const ReadGrant& grant, const Limits& limits);

}  // namespace aegis
