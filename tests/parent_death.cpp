// Regression test for the parent-death race. Exit 3 = no PID namespaces (skip).
#include "parent_death.hpp"
#include <sched.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <cstdio>
#include <initializer_list>

// Runs parent -> worker. Returns 'A' (worker continues), 'R' (worker refuses),
// 'S' (cannot create the namespace) or 0 on error.
static char run(bool pid_ns, bool parent_dies) {
    int out[2];
    if (pipe(out)) return 0;
    const pid_t parent = fork();
    if (parent == 0) {
        char result = 'S';
        if (pid_ns && unshare(CLONE_NEWUSER | CLONE_NEWPID))
            _exit(write(out[1], &result, 1) == 1 ? 0 : 1);
        const int self = static_cast<int>(syscall(__NR_pidfd_open, getpid(), 0));
        if (self < 0) _exit(1);
        const pid_t worker = fork();
        if (worker == 0) {
            if (parent_dies) {  // wait until the parent is gone before arming
                pollfd p{self, POLLIN, 0};
                if (poll(&p, 1, 5000) != 1) _exit(1);
            }
            result = aegis::die_with_parent(self) ? 'A' : 'R';
            _exit(write(out[1], &result, 1) == 1 ? 0 : 1);
        }
        if (!parent_dies) waitpid(worker, nullptr, 0);
        _exit(0);
    }
    close(out[1]);
    char result = 0;
    if (parent < 0 || read(out[0], &result, 1) != 1) result = 0;
    close(out[0]);
    waitpid(parent, nullptr, 0);
    return result;
}

int main() {
    // poll() silently ignores negative descriptors, which would look like "alive".
    if (aegis::die_with_parent(-1)) {
        std::puts("FAIL: accepted pidfd -1");
        return 1;
    }
    bool skipped = false;
    for (bool pid_ns : {false, true}) {
        for (bool dies : {false, true}) {
            const char got = run(pid_ns, dies);
            if (got == 'S') { skipped = true; continue; }
            std::printf("pid_ns=%d parent_dies=%d -> %c\n", pid_ns, dies, got ? got : '?');
            if (got != (dies ? 'R' : 'A')) return 1;
        }
    }
    return skipped ? 3 : 0;
}
