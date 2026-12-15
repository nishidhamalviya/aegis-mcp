// Proves that CHECK() stays active when NDEBUG is defined (as in Release builds) and
// that a failed CHECK produces a failing exit code. CMake compiles this file with
// -DNDEBUG in every build type, so the Debug test run also covers the Release case.
#include "test_check.hpp"

#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <string>

#ifndef NDEBUG
#error "test_check_selftest must be compiled with NDEBUG to prove CHECK works in Release"
#endif

namespace {

// Runs a deliberately failing CHECK in a child process and returns its exit status and
// everything it wrote to stderr.
int run_failing_child(std::string& captured_stderr) {
    int pipe_fds[2];
    if (::pipe(pipe_fds) != 0) return -1;

    const pid_t child = ::fork();
    if (child < 0) return -1;
    if (child == 0) {
        ::close(pipe_fds[0]);
        ::dup2(pipe_fds[1], STDERR_FILENO);
        ::close(pipe_fds[1]);
        CHECK(1 == 2);                   // must fail
        CHECK(true);                     // must not mask the failure
        ::_exit(aegis_test::finish("selftest child"));
    }

    ::close(pipe_fds[1]);
    char buffer[512];
    ssize_t n;
    while ((n = ::read(pipe_fds[0], buffer, sizeof buffer)) > 0)
        captured_stderr.append(buffer, static_cast<std::size_t>(n));
    ::close(pipe_fds[0]);

    int status = 0;
    if (::waitpid(child, &status, 0) != child) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

}  // namespace

int main() {
    // The expression must run exactly once even though NDEBUG is defined.
    int evaluations = 0;
    CHECK(++evaluations == 1);
    CHECK(evaluations == 1);

    // A failing CHECK, REQUIRE-less, must make the process exit non-zero and say what failed.
    std::string output;
    const int status = run_failing_child(output);
    CHECK(status == 1);
    CHECK(output.find("CHECK FAILED: 1 == 2") != std::string::npos);
    CHECK(output.find("test_check_selftest.cpp") != std::string::npos);
    CHECK(output.find("1 check(s) FAILED") != std::string::npos);

    // Commas inside the expression (templates, calls) must not break the macro.
    CHECK(std::string("a,b").find(',') == 1);

    // This process saw no failures, so it exits 0; the child's failure did not leak here.
    return aegis_test::finish("check macro self-test");
}
