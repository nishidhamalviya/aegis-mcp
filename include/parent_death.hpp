#pragma once
#include <poll.h>
#include <sys/prctl.h>
#include <unistd.h>
#include <csignal>

namespace aegis {
// Asks the kernel to SIGKILL the caller when its parent dies, then confirms the
// parent had not already died. `parent_pidfd` must be opened by the parent on
// itself before fork(). Returns false if the caller should exit.
inline bool die_with_parent(int parent_pidfd) {
    if (parent_pidfd < 0) return false;  // poll() would ignore it and report "alive"
    const pid_t parent = getppid();
    if (prctl(PR_SET_PDEATHSIG, SIGKILL)) return false;
    if (getppid() != parent) return false;
    // getppid() is always 0 for PID 1 of a new namespace, and it cannot show a
    // death that happened before the first call. The pidfd covers both: it
    // becomes readable once the parent has exited.
    pollfd p{parent_pidfd, POLLIN, 0};
    return poll(&p, 1, 0) == 0;
}
}  // namespace aegis
