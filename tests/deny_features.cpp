// Test helper: runs a program with selected kernel features made unavailable.
// Usage: deny_features <mode> <program> [args...]
#include <seccomp.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <string_view>

int main(int argc, char** argv) {
    if (argc < 3) return 2;
    const std::string_view mode = argv[1];
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
    if (!ctx) return 2;
    auto landlock = [&](int error) {
        return seccomp_rule_add(ctx, SCMP_ACT_ERRNO(error),
                                SCMP_SYS(landlock_create_ruleset), 0);
    };
    auto unshare_of = [&](int flag, int error) {  // error 0 = fake success
        return seccomp_rule_add(ctx, SCMP_ACT_ERRNO(error), SCMP_SYS(unshare), 1,
                                SCMP_A0(SCMP_CMP_MASKED_EQ, static_cast<scmp_datum_t>(flag),
                                        static_cast<scmp_datum_t>(flag)));
    };
    int rc = -1;
    if (mode == "all")
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(unshare), 0) | landlock(ENOSYS);
    else if (mode == "landlock") rc = landlock(ENOSYS);
    else if (mode == "landlock-eperm") rc = landlock(EPERM);
    else if (mode == "pidns") rc = unshare_of(CLONE_NEWPID, EPERM);
    else if (mode == "netns") rc = unshare_of(CLONE_NEWNET, EPERM);
    else if (mode == "netns-fake") rc = unshare_of(CLONE_NEWNET, 0);
    else if (mode == "userns") {
        if (getuid() == 0) return 3;  // root needs no user namespace: skip
        rc = unshare_of(CLONE_NEWUSER, EPERM);
    } else if (mode == "userns-fake") {
        rc = unshare_of(CLONE_NEWUSER, 0);
    } else if (mode == "mntns") {
        rc = unshare_of(CLONE_NEWNS, EPERM);
    } else if (mode == "mntns-fake") {
        rc = unshare_of(CLONE_NEWNS, 0);
    } else if (mode == "pidns-fake") {
        rc = unshare_of(CLONE_NEWPID, 0);
    } else if (mode == "mount-private") {  // matches only the exact required flags
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(mount), 1,
                              SCMP_A3(SCMP_CMP_EQ, MS_REC | MS_PRIVATE));
    } else if (mode == "idmap") {  // the ID map files are the only plain write-only opens
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES), SCMP_SYS(openat), 1,
                              SCMP_A2(SCMP_CMP_EQ, O_WRONLY | O_CLOEXEC));
    } else if (mode == "pidfd") {
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOSYS), SCMP_SYS(pidfd_open), 0);
    } else if (mode == "pdeathsig") {
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(prctl), 1,
                              SCMP_A0(SCMP_CMP_EQ, PR_SET_PDEATHSIG));
    } else if (mode == "netns-id") {  // namespace identities cannot be read
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES), SCMP_SYS(readlink), 0);
    } else if (mode == "netns-inspect") {  // the worker cannot list interfaces
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(socket), 1,
                              SCMP_A0(SCMP_CMP_EQ, AF_NETLINK));
    } else if (mode == "stdin-fake") {  // redirecting stdin "succeeds" but does nothing
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(0), SCMP_SYS(dup2), 1,
                              SCMP_A1(SCMP_CMP_EQ, STDIN_FILENO));
    } else if (mode == "openat2") {  // symlink-free directory opening unavailable
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOSYS), SCMP_SYS(openat2), 0);
    } else if (mode == "seccomp-fake") {  // filter loading "succeeds" but does nothing
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(0), SCMP_SYS(seccomp), 0) |
             seccomp_rule_add(ctx, SCMP_ACT_ERRNO(0), SCMP_SYS(prctl), 1,
                              SCMP_A0(SCMP_CMP_EQ, PR_SET_SECCOMP));
    }
    if (rc || seccomp_load(ctx)) return 2;
    execv(argv[2], argv + 2);
    return 2;
}
