#pragma once
namespace aegis {
// Default-deny seccomp filter. Irreversible. Returns 0 or a negative errno.
int apply_policy();
}
