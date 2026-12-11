#pragma once
#include <sys/types.h>
#include <string>
namespace aegis {
struct Namespaces {
    bool user = false, mount = false, net = false, pid = false;
    // Hard failures: reject in every mode.
    bool mapping_failed = false;  // user namespace created, UID/GID mapping incomplete
    bool private_failed = false;  // mount namespace created, mounts not made private
    // unshare() succeeded for user or mount, but the new identity was not confirmed.
    // (Net is mandatory anyway; PID can only be verified by the worker.)
    bool unverified = false;
};
// Moves the caller into new user, mount and network namespaces, and arranges for
// its next child to start a new PID namespace. True means verified, except
// pid, which only that child can verify (getpid() == 1).
Namespaces isolate();

// Writes setgroups, uid_map and gid_map under `proc_dir`. False if any step fails.
bool write_id_maps(const std::string& proc_dir, uid_t uid, gid_t gid);

// Identity of the caller's PID namespace, or empty if it cannot be read.
std::string pid_identity();

// True only if the caller is PID 1 of a namespace that differs from `original`.
bool pid_isolated(const std::string& original);

// Target of a symlink, or empty on error or if it may have been truncated (64+).
std::string read_link(const std::string& path);

// Opens an existing file and writes `text` with one write() call, as the proc ID
// map files require. Retries EINTR; a short write fails with EIO. Sets errno.
bool put(const std::string& path, const std::string& text);

// Identity of the caller's network namespace, or empty if it cannot be read.
std::string net_identity();

// True only if the caller's network namespace differs from `original` and no
// interface in it is up. Any error returns false.
bool network_isolated(const std::string& original);
}
