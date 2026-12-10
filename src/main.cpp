#include "policy.hpp"

#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <iostream>

namespace {

// Exit codes: 0 = all checks passed, 1 = a check failed, 2 = setup error.
int run_child() {
    if (const int rc = aegis::apply_policy(); rc < 0) {
        std::cerr << "[child] ERROR: cannot apply policy: " << std::strerror(-rc) << '\n';
        return 2;  // fail closed: run nothing without the filter
    }
    std::cout << "[child] seccomp policy applied" << std::endl;

    // Call the kernel directly: glibc's getppid() does not report errors.
    errno = 0;
    const long result = syscall(SYS_getppid);
    const int error = errno;
    if (result != -1 || error != EPERM) {
        std::cerr << "[child] FAIL: getppid was not blocked\n";
        return 1;
    }
    std::cout << "[child] BLOCKED: getppid -> " << std::strerror(error) << " (EPERM)\n";
    std::cout << "[child] ALLOWED: getpid -> " << getpid() << std::endl;

    constexpr char msg[] = "[child] ALLOWED: write -> stdout works\n";
    if (write(STDOUT_FILENO, msg, sizeof(msg) - 1) < 0) return 1;
    return 0;
}

}  // namespace

int main() {
    std::cout.flush();  // avoid duplicating buffered output in the child
    const pid_t child = fork();
    if (child < 0) {
        std::cerr << "[parent] ERROR: fork: " << std::strerror(errno) << '\n';
        return 2;
    }
    if (child == 0) {
        const int code = run_child();
        std::cout.flush();
        _exit(code);  // skip the parent's exit handlers
    }

    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) {
            std::cerr << "[parent] ERROR: waitpid: " << std::strerror(errno) << '\n';
            return 2;
        }
    }
    if (WIFSIGNALED(status)) {
        std::cerr << "[parent] child killed by signal " << WTERMSIG(status) << '\n';
        return 128 + WTERMSIG(status);
    }
    if (!WIFEXITED(status)) return 2;

    const int code = WEXITSTATUS(status);
    std::cout << "[parent] child exited with status " << code << '\n';

    // The filter was installed in the child only.
    if (syscall(SYS_getppid) <= 0) {
        std::cerr << "[parent] FAIL: parent is restricted\n";
        return 1;
    }
    std::cout << "[parent] unrestricted: getppid still works\n";
    return code;
}
