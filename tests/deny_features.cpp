// Test helper: simulates a kernel without namespaces or Landlock.
#include <seccomp.h>
#include <unistd.h>
#include <cerrno>

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
    if (!ctx || seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(unshare), 0) ||
        seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOSYS), SCMP_SYS(landlock_create_ruleset), 0) ||
        seccomp_load(ctx)) return 2;
    execv(argv[1], argv + 1);
    return 2;
}
