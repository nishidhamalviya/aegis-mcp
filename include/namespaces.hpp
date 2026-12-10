#pragma once
namespace aegis {
struct Namespaces { bool user = false, mount = false, net = false, pid = false; };
// Moves the caller into new user, mount and network namespaces, and arranges for
// its next child to start a new PID namespace. True means verified, except
// pid, which only that child can verify (getpid() == 1).
Namespaces isolate();
}
