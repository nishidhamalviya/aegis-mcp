#pragma once
namespace aegis {
// Landlock: read-only access to `dir`, nothing else. Returns 0 only after
// verifying that dir/ok is readable and /etc/passwd is not; else -errno.
int restrict_filesystem(const char* dir);
}
