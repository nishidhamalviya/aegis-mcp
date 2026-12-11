#include "namespaces.hpp"
#include "report.hpp"
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sched.h>
#include <sys/mount.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <string>

namespace aegis {
namespace {
std::string ns_id(const char* name) {
    return read_link(std::string("/proc/self/ns/") + name);
}
void failed(const char* name) {
    say(std::string("[ns] ") + name + " UNAVAILABLE: " + std::strerror(errno) + "\n");
}
// True only if created AND verified. `unverified` is set if unshare() succeeded
// but the new identity could not be confirmed.
bool enter(int flag, const char* name, bool* unverified = nullptr) {
    const std::string before = ns_id(name);
    if (unshare(flag)) { failed(name); return false; }
    const std::string after = ns_id(name);
    const bool ok = !before.empty() && !after.empty() && before != after;
    say(std::string("[ns] ") + name + (ok ? " ACTIVE (verified)\n" : " UNVERIFIED\n"));
    if (!ok && unverified) *unverified = true;
    return ok;
}
}  // namespace

std::string read_link(const std::string& path) {
    char buf[64];
    const ssize_t n = readlink(path.c_str(), buf, sizeof buf);
    // readlink() truncates silently, so a full buffer cannot be trusted.
    if (n <= 0 || static_cast<size_t>(n) >= sizeof buf) return {};
    return std::string(buf, static_cast<size_t>(n));
}

bool put(const std::string& path, const std::string& text) {
    int fd;
    do fd = open(path.c_str(), O_WRONLY | O_CLOEXEC);
    while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    // EINTR means nothing was written, so retrying is safe. A short write is not
    // continued: the kernel accepts only one write to a proc ID map.
    ssize_t n;
    do n = write(fd, text.data(), text.size());
    while (n < 0 && errno == EINTR);
    int error = n < 0 ? errno : (static_cast<size_t>(n) == text.size() ? 0 : EIO);
    // Never retry close() on Linux. Keep the first error.
    if (close(fd) && errno != EINTR && !error) error = errno;
    if (error) errno = error;
    return !error;
}

std::string net_identity() { return ns_id("net"); }
std::string pid_identity() { return ns_id("pid"); }

bool pid_isolated(const std::string& original) {
    const std::string now = pid_identity();
    return getpid() == 1 && !original.empty() && !now.empty() && now != original;
}

bool write_id_maps(const std::string& proc_dir, uid_t uid, gid_t gid) {
    const auto map = [](unsigned id) { return std::to_string(id) + " " + std::to_string(id) + " 1"; };
    return put(proc_dir + "/setgroups", "deny") && put(proc_dir + "/uid_map", map(uid)) &&
           put(proc_dir + "/gid_map", map(gid));
}

bool network_isolated(const std::string& original) {
    const std::string now = net_identity();
    if (original.empty() || now.empty() || now == original) return false;
    // Not "only lo": some kernels create idle tunnel devices in new namespaces.
    ifaddrs* list = nullptr;
    if (getifaddrs(&list)) return false;
    bool up = false;
    for (const ifaddrs* i = list; i; i = i->ifa_next) up |= (i->ifa_flags & IFF_UP) != 0;
    freeifaddrs(list);
    return !up;
}

Namespaces isolate() {
    Namespaces ns;
    const uid_t uid = getuid();
    const gid_t gid = getgid();
    ns.user = enter(CLONE_NEWUSER, "user", &ns.unverified);
    if (ns.user && !write_id_maps("/proc/self", uid, gid)) {
        say(std::string("[ns] user ID mapping FAILED: ") + std::strerror(errno) + "\n");
        ns.user = false;
        ns.mapping_failed = true;
        return ns;
    }
    ns.mount = enter(CLONE_NEWNS, "mnt", &ns.unverified);
    // Only inside a verified new namespace, so the host's mounts are never touched.
    if (ns.mount && mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) {
        say(std::string("[ns] mnt private propagation FAILED: ") + std::strerror(errno) + "\n");
        ns.mount = false;
        ns.private_failed = true;
        return ns;
    }
    ns.net = enter(CLONE_NEWNET, "net");
    if (unshare(CLONE_NEWPID)) failed("pid");
    else ns.pid = true;
    return ns;
}
}  // namespace aegis
