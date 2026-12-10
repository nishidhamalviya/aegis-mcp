// Tests the worker's network check inside namespaces this test controls, so the
// host's interfaces do not matter. Exit 3 = cannot create namespaces (skip).
#include "namespaces.hpp"
#include <net/if.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>

static bool bring_loopback_up() {
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    ifreq req{};
    std::strcpy(req.ifr_name, "lo");
    bool ok = ioctl(fd, SIOCGIFFLAGS, &req) == 0;
    req.ifr_flags |= IFF_UP;
    ok = ok && ioctl(fd, SIOCSIFFLAGS, &req) == 0;
    close(fd);
    return ok;
}

static int fail(const char* why) {
    std::printf("FAIL: %s\\n", why);
    return 1;
}

int main() {
    const std::string original = aegis::net_identity();
    if (original.empty()) return fail("cannot read identity");
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET)) return 3;
    if (!aegis::network_isolated(original)) return fail("new namespace rejected");
    // Same identity, nothing up: only the identity comparison can reject this.
    if (aegis::network_isolated(aegis::net_identity())) return fail("same namespace accepted");
    if (aegis::network_isolated("")) return fail("unknown original accepted");
    // Different identity, one interface up: only the interface check can reject this.
    if (!bring_loopback_up()) return fail("cannot bring up loopback");
    if (aegis::network_isolated(original)) return fail("interface up accepted");
    std::puts("PASS");
    return 0;
}
