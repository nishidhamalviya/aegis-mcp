// Empty Landlock ruleset: new pathname opens are denied, descriptors opened before
// the restriction stay readable. Exit 3 = cannot be tested here (skip).
#include "filesystem.hpp"
#include "test_check.hpp"

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

constexpr char CONTENTS[] = "opened before restriction";
constexpr ssize_t SIZE = sizeof(CONTENTS) - 1;

// Runs in the child only, because the restriction cannot be undone.
int restricted_child(const char* path) {
    const int held = ::open(path, O_RDONLY | O_CLOEXEC);
    CHECK(held >= 0);
    if (held < 0)
        return aegis_test::finish("empty_landlock child");

    const aegis::FsResult result = aegis::restrict_filesystem_empty();

    if (result.status == aegis::FsStatus::Unavailable) {
        std::fprintf(stderr, "SKIP: Landlock unavailable (errno=%d: %s)\n",
                     result.error, std::strerror(result.error));
        return 3;
    }

    CHECK(result.status == aegis::FsStatus::Applied);
    if (result.status != aegis::FsStatus::Applied) {
        std::fprintf(stderr, "FAIL: Landlock restriction failed (status=%d, errno=%d)\n",
                     static_cast<int>(result.status), result.error);
        return 1;
    }
    CHECK(result.error == 0);
    CHECK(result.applied.empty());

    errno = 0;
    const int reopened = ::open(path, O_RDONLY | O_CLOEXEC);
    const int open_error = errno;
    CHECK(reopened < 0);
    CHECK(open_error == EACCES);
    if (reopened >= 0)
        ::close(reopened);

    char buffer[sizeof(CONTENTS)] = {};
    CHECK(::read(held, buffer, sizeof(buffer)) == SIZE);
    CHECK(std::memcmp(buffer, CONTENTS, SIZE) == 0);
    ::close(held);

    return aegis_test::finish("empty_landlock child");
}

}  // namespace

int main() {
    char path[] = "/tmp/aegis-empty-landlock-XXXXXX";
    const int fd = ::mkstemp(path);
    if (fd < 0) {
        std::perror("mkstemp");
        return 1;
    }
    const bool written = ::write(fd, CONTENTS, SIZE) == SIZE;
    ::close(fd);
    if (!written) {
        ::unlink(path);
        return 1;
    }

    std::fflush(nullptr);
    const pid_t child = ::fork();
    if (child == 0) {
        const int code = restricted_child(path);
        std::fflush(nullptr);
        ::_exit(code);
    }

    int status = 0;
    const bool waited = child > 0 && ::waitpid(child, &status, 0) == child;
    ::unlink(path);  // the parent is unrestricted, so it can clean up

    CHECK(waited);
    if (waited) {
        CHECK(WIFEXITED(status));
        if (WIFEXITED(status)) {
            if (WEXITSTATUS(status) == 3)
                return 3;
            CHECK(WEXITSTATUS(status) == 0);
        }
    }

    return aegis_test::finish("empty_landlock tests");
}
