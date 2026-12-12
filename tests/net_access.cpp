// Network access through each layer on its own. usage: net_access namespace|seccomp
// Exit 3 = cannot create namespaces here (skip).
#include "namespaces.hpp"
#include "policy.hpp"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <string_view>

static int fail(const char* why) {
    std::printf("FAIL: %s\n", why);
    return 1;
}

// Returns 0 on success, otherwise errno.
static int try_connect(int family, const sockaddr* addr, socklen_t size) {
    const int fd = socket(family, SOCK_STREAM, 0);
    if (fd < 0) return errno;
    const int error = connect(fd, addr, size) ? errno : 0;
    close(fd);
    return error;
}

// A new network namespace must cut off listeners the host can reach.
static int namespace_layer() {
    sockaddr_in tcp{};
    tcp.sin_family = AF_INET;
    tcp.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t tcp_size = sizeof tcp;
    const int tcp_server = socket(AF_INET, SOCK_STREAM, 0);
    auto* tcp_addr = reinterpret_cast<sockaddr*>(&tcp);
    if (tcp_server < 0 || bind(tcp_server, tcp_addr, tcp_size) || listen(tcp_server, 4) ||
        getsockname(tcp_server, tcp_addr, &tcp_size)) return fail("tcp listener");

    // Abstract Unix sockets belong to a network namespace too.
    sockaddr_un un{};
    un.sun_family = AF_UNIX;
    const int length = std::snprintf(un.sun_path + 1, sizeof un.sun_path - 1, "aegis-%d", getpid());
    const socklen_t un_size = offsetof(sockaddr_un, sun_path) + 1 + length;
    auto* un_addr = reinterpret_cast<sockaddr*>(&un);
    const int un_server = socket(AF_UNIX, SOCK_STREAM, 0);
    if (un_server < 0 || bind(un_server, un_addr, un_size) || listen(un_server, 4))
        return fail("unix listener");

    // Control: both are reachable before isolation.
    if (try_connect(AF_INET, tcp_addr, tcp_size) || try_connect(AF_UNIX, un_addr, un_size))
        return fail("listener unreachable before isolation");

    const std::string original = aegis::net_identity();
    std::fflush(stdout);
    const pid_t pid = fork();
    if (pid == 0) {
        if (!aegis::isolate().net) _exit(3);
        if (!aegis::network_isolated(original)) _exit(1);
        if (try_connect(AF_INET, tcp_addr, tcp_size) != ENETUNREACH) _exit(1);
        if (try_connect(AF_UNIX, un_addr, un_size) != ECONNREFUSED) _exit(1);
        _exit(0);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return fail("child");
    if (WEXITSTATUS(status) == 3) return 3;
    return WEXITSTATUS(status) ? fail("host network reachable after isolation") : 0;
}

static bool refused(long result) { return result == -1 && errno == EPERM; }

// The seccomp policy must refuse socket and namespace syscalls without any namespace.
static int seccomp_layer() {
    std::fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        if (aegis::apply_policy() < 0) _exit(2);
        for (int family : {AF_INET, AF_INET6, AF_UNIX, AF_NETLINK, AF_PACKET})
            if (!refused(syscall(SYS_socket, family, SOCK_STREAM, 0))) _exit(1);
        int pair[2];
        if (!refused(syscall(SYS_socketpair, AF_UNIX, SOCK_STREAM, 0, pair))) _exit(1);
        for (long nr : {SYS_connect, SYS_bind, SYS_listen, SYS_accept, SYS_accept4, SYS_sendto,
                        SYS_sendmsg, SYS_sendmmsg, SYS_recvfrom, SYS_recvmsg, SYS_setns,
                        SYS_unshare, SYS_io_uring_setup, SYS_ptrace})
            if (!refused(syscall(nr, -1, 0, 0, 0, 0, 0))) _exit(1);
        _exit(0);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status))
        return fail("syscall not refused");
#ifdef __x86_64__
    // The x32 ABI must not be a way around the filter.
    pid = fork();
    if (pid == 0) {
        if (aegis::apply_policy() < 0) _exit(2);
        _exit(syscall(0x40000000 | SYS_socket, AF_INET, SOCK_STREAM, 0) >= 0 ? 1 : 0);
    }
    if (pid < 0 || waitpid(pid, &status, 0) != pid) return fail("x32 child");
    const bool killed = WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS;
    if (!killed && !(WIFEXITED(status) && !WEXITSTATUS(status))) return fail("x32 socket allowed");
#endif
    return 0;
}

int main(int argc, char** argv) {
    const std::string_view which = argc == 2 ? argv[1] : "";
    if (which == "namespace") return namespace_layer();
    if (which == "seccomp") return seccomp_layer();
    return 2;
}
