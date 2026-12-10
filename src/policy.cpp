#include "policy.hpp"

#include <seccomp.h>

#include <cerrno>
#include <memory>

namespace aegis {

int apply_policy() {
    // Default ALLOW keeps this demo readable. A real sandbox should default to deny.
    const std::unique_ptr<void, decltype(&seccomp_release)> ctx(
        seccomp_init(SCMP_ACT_ALLOW), &seccomp_release);
    if (!ctx) return -ENOMEM;

    // getppid() is a harmless stand-in for a dangerous syscall.
    const int rc = seccomp_rule_add(ctx.get(), SCMP_ACT_ERRNO(EPERM), SCMP_SYS(getppid), 0);
    if (rc < 0) return rc;

    // Also sets no_new_privs, so no root access is needed.
    return seccomp_load(ctx.get());
}

}  // namespace aegis
