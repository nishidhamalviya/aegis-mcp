#include "policy.hpp"
#include <seccomp.h>
#include <unistd.h>
#include <cerrno>
#include <memory>

namespace aegis {
int apply_policy() {
    const std::unique_ptr<void, decltype(&seccomp_release)> ctx(
        seccomp_init(SCMP_ACT_ERRNO(EPERM)), &seccomp_release);
    if (!ctx) return -ENOMEM;
    // The whole allowlist: print to stdout/stderr, ask our PID, exit.
    for (int fd : {STDOUT_FILENO, STDERR_FILENO}) {
        const int rc = seccomp_rule_add(ctx.get(), SCMP_ACT_ALLOW, SCMP_SYS(write), 1,
                                        SCMP_A0(SCMP_CMP_EQ, static_cast<scmp_datum_t>(fd)));
        if (rc < 0) return rc;
    }
    for (int nr : {SCMP_SYS(getpid), SCMP_SYS(exit_group)}) {
        const int rc = seccomp_rule_add(ctx.get(), SCMP_ACT_ALLOW, nr, 0);
        if (rc < 0) return rc;
    }
    return seccomp_load(ctx.get());
}
}  // namespace aegis
