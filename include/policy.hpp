#pragma once

namespace aegis {

// Installs the seccomp filter on the calling process. It cannot be removed.
// Returns 0 on success or a negative errno value on failure.
int apply_policy();

}  // namespace aegis
