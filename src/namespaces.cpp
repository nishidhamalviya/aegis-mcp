#include "namespaces.hpp"
#include "report.hpp"
#include <fcntl.h>
#include <sched.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <string>

namespace aegis {
namespace {
std::string ns_id(const char* name) {
    char buf[64];
    const ssize_t n = readlink((std::string("/proc/self/ns/") + name).c_str(), buf, sizeof buf);
    return n > 0 ? std::string(buf, static_cast<size_t>(n)) : std::string();
}
bool put(const char* path, const std::string& text) {
    const int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const bool ok = write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size());
    close(fd);
    return ok;
}
void failed(const char* name) {
    say(std::string("[ns] ") + name + " UNAVAILABLE: " + std::strerror(errno) + "\n");
}
bool enter(int flag, const char* name) {
    const std::string before = ns_id(name);
    if (unshare(flag)) { failed(name); return false; }
    const std::string after = ns_id(name);
    const bool ok = !before.empty() && !after.empty() && before != after;
    say(std::string("[ns] ") + name + (ok ? " ACTIVE (verified)\n" : " UNVERIFIED\n"));
    return ok;
}
}  // namespace

Namespaces isolate() {
    Namespaces ns;
    const uid_t uid = getuid();
    const gid_t gid = getgid();
    ns.user = enter(CLONE_NEWUSER, "user");
    if (ns.user && !(put("/proc/self/setgroups", "deny") &&
                     put("/proc/self/uid_map", std::to_string(uid) + " " + std::to_string(uid) + " 1") &&
                     put("/proc/self/gid_map", std::to_string(gid) + " " + std::to_string(gid) + " 1"))) {
        failed("user (id mapping)");
        ns.user = false;
    }
    ns.mount = enter(CLONE_NEWNS, "mnt");
    ns.net = enter(CLONE_NEWNET, "net");
    if (unshare(CLONE_NEWPID)) failed("pid");
    else ns.pid = true;
    return ns;
}
}  // namespace aegis
