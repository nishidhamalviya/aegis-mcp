#include "filesystem.hpp"
#include "limits.hpp"
#include "namespaces.hpp"
#include "policy.hpp"
#include "report.hpp"

#include <fcntl.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// Exit codes: 0 ok, 1 check failed, 2 setup error, 3 isolation unavailable, 128+N signal.
namespace {
using aegis::say;

bool blocked(const char* name, long result) {
    const bool ok = result == -1 && errno == EPERM;
    char line[80];
    const int n = std::snprintf(line, sizeof line, "[seccomp] %s %s\n", ok ? "BLOCKED" : "FAIL: allowed", name);
    say({line, static_cast<size_t>(n)});
    return ok;
}

int worker(const char* dir, bool pid_ns, bool best_effort, bool burn) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL)) return 2;
    if (pid_ns) {
        if (getpid() != 1) return 2;
        say("[ns] pid ACTIVE (verified)\n");
    }
    // Drop inherited descriptors, then keep a valid fd 3 for the write test.
    if (syscall(__NR_close_range, 3U, ~0U, 0)) return 2;  // all of them, even above 1023

    if (const int rc = aegis::restrict_filesystem(dir); rc == 0) {
        say("[fs] landlock ACTIVE (verified)\n");
    } else {
        say(std::string("[fs] landlock UNAVAILABLE: ") + std::strerror(-rc) + "\n");
        if (!best_effort) return 3;
    }
    if (dup2(STDOUT_FILENO, 3) != 3) return 2;
    if (!aegis::apply_limits()) { say("[limits] FAILED\n"); return 2; }
    say("[limits] ACTIVE (verified)\n");
    if (const int rc = aegis::apply_policy(); rc < 0) {
        say("[seccomp] FAILED to load\n");
        return 2;
    }

    bool ok = true;
    ok &= blocked("getppid", syscall(SYS_getppid));
    ok &= blocked("openat", syscall(SYS_openat, AT_FDCWD, "/", O_RDONLY));
    ok &= blocked("socket", syscall(SYS_socket, AF_UNIX, SOCK_STREAM, 0));
    ok &= blocked("dup", syscall(SYS_dup, 1));
    ok &= blocked("write to fd 3", syscall(SYS_write, 3, "x", 1));
    const long forked = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
    if (forked == 0) _exit(1);
    ok &= blocked("clone (fork)", forked);
    if (getpid() <= 0) return 1;
    say("[seccomp] ALLOWED getpid and write\n");
    if (burn) for (volatile bool spin = true; spin;) {}
    return ok ? 0 : 1;
}

int wait_for(pid_t pid) {
    int status = 0;
    rusage use{};
    while (wait4(pid, &status, 0, &use) < 0)
        if (errno != EINTR) return 2;
    if (WIFSIGNALED(status)) {
        const long ms = (use.ru_utime.tv_sec + use.ru_stime.tv_sec) * 1000 +
                        (use.ru_utime.tv_usec + use.ru_stime.tv_usec) / 1000;
        say("[exit] killed by signal " + std::to_string(WTERMSIG(status)) +
            ", cpu_ms=" + std::to_string(ms) + "\n");
        return 128 + WTERMSIG(status);
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 2;
}

int supervisor(const char* dir, bool best_effort, bool burn) {
    const aegis::Namespaces ns = aegis::isolate();
    if (!(ns.user && ns.mount && ns.net && ns.pid) && !best_effort) return 3;
    const pid_t pid = fork();
    if (pid < 0) return 2;
    if (pid == 0) _exit(worker(dir, ns.pid, best_effort, burn));
    return wait_for(pid);
}
}  // namespace

int main(int argc, char** argv) {
    bool best_effort = false, burn = false;
    for (int i = 1; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--best-effort")) best_effort = true;
        else if (!std::strcmp(argv[i], "--cpu-burn")) burn = true;
        else { say("usage: sandbox [--best-effort] [--cpu-burn]\n"); return 2; }
    }
    char dir[] = "/tmp/aegis-XXXXXX";
    if (!mkdtemp(dir)) return 2;
    const std::string file = std::string(dir) + "/ok";
    const int fd = open(file.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    int code = 2;
    if (fd >= 0) {
        close(fd);
        const pid_t pid = fork();
        if (pid == 0) _exit(supervisor(dir, best_effort, burn));
        if (pid > 0) code = wait_for(pid);
    }
    unlink(file.c_str());
    rmdir(dir);
    say("[parent] sandbox exit status " + std::to_string(code) + "\n");
    return code;
}
