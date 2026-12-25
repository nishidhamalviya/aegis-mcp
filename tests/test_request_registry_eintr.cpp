// Deterministic EINTR fault-injection tests for RequestRegistry directory and marker openat().
#include "request_registry.hpp"
#include "test_check.hpp"

#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <system_error>

namespace fs = std::filesystem;

namespace hook {
std::atomic<int> fail_count{0};
std::atomic<int> fail_errno{EINTR};
std::atomic<int> calls{0};
std::string target_name;

void reset(const std::string& name = "", int count = 0, int err = EINTR) {
    target_name = name;
    fail_count = count;
    fail_errno = err;
    calls = 0;
}
}  // namespace hook

extern "C" int openat(int dirfd, const char* pathname, int flags, ...) {
    using Fn = int (*)(int, const char*, int, ...);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "openat"));

    mode_t mode = 0;
    const bool has_mode = (flags & O_CREAT) != 0 || (flags & O_TMPFILE) == O_TMPFILE;
    if (has_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, unsigned int));
        va_end(ap);
    }

    const bool matched =
        pathname != nullptr && !hook::target_name.empty() &&
        hook::target_name == pathname;
    if (matched && hook::fail_count.load() > 0) {
        ++hook::calls;
        hook::fail_count.fetch_sub(1);
        errno = hook::fail_errno.load();
        return -1;
    }
    if (matched && hook::calls.load() > 0) {
        ++hook::calls;
    }

    return has_mode ? real(dirfd, pathname, flags, mode) : real(dirfd, pathname, flags);
}

namespace {

int open_fd_count() {
    DIR* dir = ::opendir("/proc/self/fd");
    if (!dir) return -1;
    int count = 0;
    while (::readdir(dir) != nullptr) ++count;
    ::closedir(dir);
    return count;
}

}  // namespace

int main() {
    char pattern[] = "/tmp/aegis-reg-eintr-XXXXXX";
    REQUIRE(::mkdtemp(pattern) != nullptr);
    const std::string dir = pattern;
    REQUIRE(::chmod(dir.c_str(), 0700) == 0);
    const int fds_before = open_fd_count();

    // 1. Single EINTR on directory openat(".") recovers cleanly.
    hook::reset(".", 1, EINTR);
    {
        aegis::RequestRegistry reg(dir);
        CHECK(hook::calls.load() == 2);
        CHECK(reg.claim("req-one") == aegis::RequestRegistry::Claim::Claimed);
        CHECK(reg.claim("req-one") == aegis::RequestRegistry::Claim::Duplicate);
    }
    CHECK(open_fd_count() == fds_before);

    // 2. Seven consecutive EINTRs (boundary MAX_OPENAT_EINTR_RETRIES - 1) recover cleanly.
    hook::reset(".", 7, EINTR);
    {
        aegis::RequestRegistry reg(dir);
        CHECK(hook::calls.load() == 8);
        CHECK(reg.claim("req-seven") == aegis::RequestRegistry::Claim::Claimed);
    }
    CHECK(open_fd_count() == fds_before);

    // 3. Eight consecutive EINTRs exhaust bounded retries and fail closed with EINTR.
    hook::reset(".", 8, EINTR);
    int caught_errno = 0;
    std::string caught_msg;
    try {
        aegis::RequestRegistry reg(dir);
    } catch (const std::system_error& e) {
        caught_errno = e.code().value();
        caught_msg = e.what();
    }
    CHECK(caught_errno == EINTR);
    CHECK(caught_msg.find("mode 0700") == std::string::npos);
    CHECK(hook::calls.load() == 8);
    CHECK(open_fd_count() == fds_before);

    // 4. Non-EINTR error (EACCES) fails immediately without retrying and preserves errno.
    hook::reset(".", 5, EACCES);
    caught_errno = 0;
    caught_msg.clear();
    try {
        aegis::RequestRegistry reg(dir);
    } catch (const std::system_error& e) {
        caught_errno = e.code().value();
        caught_msg = e.what();
    }
    CHECK(caught_errno == EACCES);
    CHECK(caught_msg.find("mode 0700") == std::string::npos);
    CHECK(hook::calls.load() == 1);
    CHECK(open_fd_count() == fds_before);

    // 5. Marker openat EINTR during claim() recovers cleanly without corrupting state.
    hook::reset();
    {
        aegis::RequestRegistry reg(dir);
        hook::reset("req-marker", 2, EINTR);
        CHECK(reg.claim("req-marker") == aegis::RequestRegistry::Claim::Claimed);
        CHECK(hook::calls.load() == 3);
        hook::reset("req-marker", 0, EINTR);
        CHECK(reg.claim("req-marker") == aegis::RequestRegistry::Claim::Duplicate);

        // Exhausted EINTR on claim() fails closed and leaves no marker behind.
        hook::reset("req-exhaust", 8, EINTR);
        CHECK(reg.claim("req-exhaust") == aegis::RequestRegistry::Claim::Error);
        CHECK(hook::calls.load() == 8);
        CHECK(!fs::exists(dir + "/req-exhaust"));
    }
    CHECK(open_fd_count() == fds_before);

    std::error_code ignored;
    fs::remove_all(dir, ignored);
    return aegis_test::finish("request_registry_eintr tests");
}
