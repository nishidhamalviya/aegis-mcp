#pragma once
#include <string>
namespace aegis {
struct Namespaces { bool user = false, mount = false, net = false, pid = false; };
// Moves the caller into new user, mount and network namespaces, and arranges for
// its next child to start a new PID namespace. True means verified, except
// pid, which only that child can verify (getpid() == 1).
Namespaces isolate();

// Identity of the caller's network namespace, or empty if it cannot be read.
std::string net_identity();

// True only if the caller's network namespace differs from `original` and no
// interface in it is up. Any error returns false.
bool network_isolated(const std::string& original);
}
