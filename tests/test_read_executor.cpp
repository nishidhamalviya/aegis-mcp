// Bounded read executor tests.
//
// The executor reads through an already-open ReadGrant descriptor with pread(). Every
// grant here is issued by authorize_tool(), with the private scratch directory as the
// only read-only scope.
// A test-local pread() wrapper (see "pread() fault injection") makes EINTR, short reads and
// mid-stream errors deterministic; everything else runs against real files and the real call.
#include "read_executor.hpp"
#include "limits.hpp"
#include "test_check.hpp"
#include "test_access.hpp"
#include "tool_authorizer.hpp"

#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using aegis::MAX_READ_BYTES;
using aegis::read_bounded;
using aegis::ReadGrant;
using aegis::ReadResult;

namespace {

std::string base;  // private scratch directory for the whole test

// ---- pread() fault injection ----------------------------------------------------------
//
// Real regular files do not return EINTR or short counts on demand, so the executor's
// retry loop could not otherwise be tested deterministically. This test binary defines
// its own pread(); the linker binds the executor's call to it. It forwards to the real
// system call unless an InjectScope is active, and while one is active it can interrupt
// calls, shorten them, fail after N successes, or over-report, and it records what the
// executor asked for. Production code contains no test hooks.
struct Injection {
    bool active = false;
    bool interrupt_odd_calls = false;  // odd-numbered calls fail with EINTR
    std::size_t max_chunk = 0;         // 0: no limit; otherwise cap each real read
    long fail_after_successes = -1;    // -1: never; otherwise fail once this many succeeded
    int fail_errno = 0;
    bool over_report = false;          // claim to have read more bytes than requested

    int last_fd = -1;                  // descriptor the executor passed in
    long calls = 0;
    long successes = 0;
    std::size_t delivered = 0;         // bytes handed back so far
    std::size_t largest_request = 0;
    bool offset_mismatch = false;      // a call whose offset was not "bytes delivered so far"
};
Injection inject;

struct InjectScope {
    InjectScope() { inject = Injection{}; inject.active = true; }
    ~InjectScope() { inject = Injection{}; }
};

extern "C" ssize_t pread(int fd, void* buf, size_t count, off_t offset) {
    if (!inject.active) {
        return static_cast<ssize_t>(::syscall(SYS_pread64, fd, buf, count, offset));
    }
    ++inject.calls;
    inject.last_fd = fd;
    if (offset < 0 || static_cast<std::size_t>(offset) != inject.delivered) {
        inject.offset_mismatch = true;
    }
    if (count > inject.largest_request) inject.largest_request = count;

    if (inject.interrupt_odd_calls && inject.calls % 2 == 1) {
        errno = EINTR;
        return -1;
    }
    if (inject.fail_after_successes >= 0 && inject.successes >= inject.fail_after_successes) {
        errno = inject.fail_errno;
        return -1;
    }
    if (inject.over_report) return static_cast<ssize_t>(count) + 1;

    const std::size_t ask =
        inject.max_chunk != 0 && count > inject.max_chunk ? inject.max_chunk : count;
    const ssize_t n = static_cast<ssize_t>(::syscall(SYS_pread64, fd, buf, ask, offset));
    if (n >= 0) {
        ++inject.successes;
        inject.delivered += static_cast<std::size_t>(n);
    }
    return n;
}

// Deterministic, non-repeating-at-small-scale bytes, so a misplaced or duplicated
// chunk cannot compare equal by accident. Includes NUL and high-bit bytes.
std::string pattern(std::size_t size) {
    std::string data(size, '\0');
    unsigned state = 12345u;
    for (std::size_t i = 0; i < size; ++i) {
        state = state * 1103515245u + 12345u;
        data[i] = static_cast<char>((state >> 16) & 0xff);
    }
    return data;
}

void write_bytes(const std::string& path, const std::string& bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    REQUIRE(out.good());
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    out.flush();
    REQUIRE(out.good());
}

// Keeps the result that owns a grant alive, and stands in for the grant.
struct Authorized {
    aegis::AuthorizationResult result;
    operator const ReadGrant&() const { return *result.grant(); }
};

// A genuine grant for a file directly or indirectly inside the scratch directory.
Authorized grant_for(const std::string& path) {
    struct stat info {};
    REQUIRE(::stat(base.c_str(), &info) == 0);

    aegis::Policy policy;
    policy.read_only = std::vector<aegis::AllowedDir>{{base, info.st_dev, info.st_ino}};

    aegis::ToolRequest request;
    request.tool = "filesystem.read";
    request.arguments = {{"path", path}};

    aegis::AuthorizationResult result = aegis::authorize_tool(request, policy, aegis::TestAccess::key());
    REQUIRE(result.decision() == aegis::Decision::Allow);
    REQUIRE(result.grant() != nullptr);
    return Authorized{std::move(result)};
}

// ReadGrant exposes no descriptor, so learn it by watching the executor's pread().
int descriptor_of(const ReadGrant& grant) {
    InjectScope scope;
    REQUIRE(read_bounded(grant).ok);
    REQUIRE(inject.last_fd >= 0);
    return inject.last_fd;
}

std::string make_file(const std::string& name, const std::string& bytes) {
    const std::string path = base + "/" + name;
    write_bytes(path, bytes);
    return path;
}

// A successful result has no error, and a failed one has no content at all.
void expect_success(const ReadResult& r, const std::string& expected, bool truncated,
                    const std::string& what) {
    CHECK_MSG(r.ok, "should succeed: " + what);
    CHECK_MSG(r.error == 0, "success carries no errno: " + what);
    CHECK_MSG(r.error_message.empty(), "success carries no error text: " + what);
    CHECK_MSG(r.truncated == truncated, "truncated flag: " + what);
    CHECK_MSG(r.content.size() == expected.size(), "content size: " + what);
    CHECK_MSG(r.content == expected, "content bytes: " + what);
}

void expect_failure(const ReadResult& r, int error, const std::string& what) {
    CHECK_MSG(!r.ok, "should fail: " + what);
    CHECK_MSG(r.error == error, "errno: " + what);
    CHECK_MSG(!r.error_message.empty(), "a failure must say why: " + what);
    CHECK_MSG(r.content.empty(), "a failure must return no content: " + what);
    CHECK_MSG(!r.truncated, "a failure is never marked truncated: " + what);
}

void test_limit_constant() {
    CHECK(MAX_READ_BYTES == 65536u);
    const ReadResult fresh;
    CHECK(!fresh.ok);
    CHECK(fresh.content.empty());
    CHECK(!fresh.truncated);
    CHECK(fresh.error == 0);
}

void test_small_file() {
    const std::string text = "hello, read executor\nsecond line\n";
    const Authorized grant = grant_for(make_file("small.txt", text));
    expect_success(read_bounded(grant), text, false, "small file");

    const std::string one = "x";
    expect_success(read_bounded(grant_for(make_file("one.txt", one))), one, false,
                   "single byte");
}

void test_empty_file() {
    const Authorized grant = grant_for(make_file("empty.bin", ""));
    expect_success(read_bounded(grant), "", false, "empty file");
}

void test_binary_content() {
    // Every byte value, including NUL, in order, then a run that is mostly NUL and 0xff.
    std::string bytes;
    for (int round = 0; round < 4; ++round) {
        for (int b = 0; b < 256; ++b) bytes.push_back(static_cast<char>(b));
    }
    bytes.append(std::string(100, '\0'));
    bytes.append(std::string(100, '\xff'));
    bytes.push_back('\0');  // ends on a NUL byte: content must not be cut at it
    expect_success(read_bounded(grant_for(make_file("binary.bin", bytes))), bytes, false,
                   "binary data");

    const std::string only_nul(1000, '\0');
    expect_success(read_bounded(grant_for(make_file("nul.bin", only_nul))), only_nul, false,
                   "file of only NUL bytes");
}

void test_size_boundaries() {
    const std::string exact = pattern(MAX_READ_BYTES);
    expect_success(read_bounded(grant_for(make_file("exact.bin", exact))), exact, false,
                   "exactly 64 KiB is whole and not truncated");

    const std::string below = pattern(MAX_READ_BYTES - 1);
    expect_success(read_bounded(grant_for(make_file("below.bin", below))), below, false,
                   "64 KiB minus one byte");

    const std::string above = pattern(MAX_READ_BYTES + 1);
    expect_success(read_bounded(grant_for(make_file("above.bin", above))),
                   above.substr(0, MAX_READ_BYTES), true, "64 KiB plus one byte is truncated");

    const std::string large = pattern(MAX_READ_BYTES * 4 + 123);
    const ReadResult big = read_bounded(grant_for(make_file("large.bin", large)));
    expect_success(big, large.substr(0, MAX_READ_BYTES), true, "file much larger than 64 KiB");
    CHECK(big.content.size() == MAX_READ_BYTES);
}

void test_huge_sparse_file() {
    // A file far beyond 64 KiB and beyond 32-bit offsets, made sparse so it costs no
    // disk space. The read must stay bounded and must not overflow any offset.
    const std::string path = base + "/sparse.bin";
    const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    REQUIRE(fd >= 0);
    const off_t huge = static_cast<off_t>(1) << 33;  // 8 GiB
    const bool sized = ::ftruncate(fd, huge) == 0;
    ::close(fd);
    if (!sized) return;  // this filesystem cannot make such a file; nothing to test

    const ReadResult r = read_bounded(grant_for(path));
    expect_success(r, std::string(MAX_READ_BYTES, '\0'), true, "8 GiB sparse file");
}

void test_repeated_reads() {
    const std::string bytes = pattern(MAX_READ_BYTES + 500);
    const Authorized grant = grant_for(make_file("repeat.bin", bytes));
    const std::string expected = bytes.substr(0, MAX_READ_BYTES);

    for (int i = 0; i < 5; ++i) {
        expect_success(read_bounded(grant), expected, true,
                       "repeat read " + std::to_string(i));
    }

    // Reading a different grant in between does not disturb this one.
    const std::string other = "other file";
    expect_success(read_bounded(grant_for(make_file("other.txt", other))), other, false,
                   "interleaved read of another grant");
    expect_success(read_bounded(grant), expected, true, "read after interleaving");
}

void test_file_offset_untouched() {
    const std::string text = "0123456789abcdef";
    const Authorized grant = grant_for(make_file("offset.txt", text));
    const int fd = descriptor_of(grant);

    // Fresh descriptor: offset 0 before and after.
    CHECK(::lseek(fd, 0, SEEK_CUR) == 0);
    expect_success(read_bounded(grant), text, false, "read at offset 0");
    CHECK_MSG(::lseek(fd, 0, SEEK_CUR) == 0, "offset still 0 after the read");

    // Mid-file offset: the read still starts at zero, and the offset is not moved.
    REQUIRE(::lseek(fd, 5, SEEK_SET) == 5);
    expect_success(read_bounded(grant), text, false, "read ignores a mid-file offset");
    CHECK_MSG(::lseek(fd, 0, SEEK_CUR) == 5, "offset still 5 after the read");

    // Offset beyond the end of the file is also left alone.
    REQUIRE(::lseek(fd, 1000, SEEK_SET) == 1000);
    expect_success(read_bounded(grant), text, false, "read ignores an offset past EOF");
    CHECK_MSG(::lseek(fd, 0, SEEK_CUR) == 1000, "offset still 1000 after the read");

    // A large file leaves the offset alone too, including on the truncating path.
    const std::string big = pattern(MAX_READ_BYTES + 10);
    const Authorized big_grant = grant_for(make_file("offset_big.bin", big));
    const int big_fd = descriptor_of(big_grant);
    REQUIRE(::lseek(big_fd, 77, SEEK_SET) == 77);
    expect_success(read_bounded(big_grant), big.substr(0, MAX_READ_BYTES), true,
                   "truncating read ignores offset");
    CHECK_MSG(::lseek(big_fd, 0, SEEK_CUR) == 77,
              "offset unchanged after a truncating read");
}

void test_pinned_inode_semantics() {
    // Documented behaviour: the descriptor pins the inode, not the contents.
    const std::string original = "original contents";
    const std::string path = make_file("pinned.txt", original);
    const Authorized grant = grant_for(path);
    expect_success(read_bounded(grant), original, false, "before changes");

    // Unlinking and replacing the pathname cannot redirect the grant.
    REQUIRE(::unlink(path.c_str()) == 0);
    write_bytes(path, "a different file at the same path");
    expect_success(read_bounded(grant), original, false, "after unlink and replacement");

    // Rewriting the same inode in place IS visible: this is not a snapshot.
    const std::string in_place = base + "/inplace.txt";
    write_bytes(in_place, "AAAAAAAA");
    const Authorized live = grant_for(in_place);
    expect_success(read_bounded(live), "AAAAAAAA", false, "before in-place write");
    const int wfd = ::open(in_place.c_str(), O_WRONLY | O_CLOEXEC);
    REQUIRE(wfd >= 0);
    REQUIRE(::pwrite(wfd, "BBBB", 4, 0) == 4);
    ::close(wfd);
    expect_success(read_bounded(live), "BBBBAAAA", false, "after in-place write");
}

void test_eintr_and_partial_reads() {
    const std::string small = pattern(1000);
    const std::string exact = pattern(MAX_READ_BYTES);
    const std::string over = pattern(MAX_READ_BYTES + 100);

    {   // Every other call is interrupted: the executor retries without losing data.
        InjectScope scope;
        inject.interrupt_odd_calls = true;
        const Authorized grant = grant_for(make_file("eintr.bin", small));
        expect_success(read_bounded(grant), small, false, "EINTR on every other call");
        CHECK_MSG(inject.calls >= 4, "EINTR path was really exercised");
        CHECK_MSG(!inject.offset_mismatch, "retry after EINTR keeps the same offset");
    }
    {
        InjectScope scope;
        inject.interrupt_odd_calls = true;
        const Authorized grant = grant_for(make_file("eintr_big.bin", over));
        expect_success(read_bounded(grant), over.substr(0, MAX_READ_BYTES), true,
                       "EINTR while truncating a large file");
        CHECK_MSG(!inject.offset_mismatch, "offsets stay contiguous under EINTR");
    }
    {   // Short reads of 7 bytes: many calls, offsets must advance by what was returned.
        InjectScope scope;
        inject.max_chunk = 7;
        const Authorized grant = grant_for(make_file("short_big.bin", over));
        expect_success(read_bounded(grant), over.substr(0, MAX_READ_BYTES), true,
                       "7-byte short reads of a large file");
        CHECK_MSG(inject.calls > 9000, "short-read path was really exercised");
        CHECK_MSG(!inject.offset_mismatch, "offsets advance by exactly the bytes returned");
        CHECK_MSG(inject.largest_request <= MAX_READ_BYTES + 1, "never requests past limit + 1");
    }
    {   // Exactly the limit, read in odd-sized pieces, is still whole and not truncated.
        InjectScope scope;
        inject.max_chunk = 4097;
        const Authorized grant = grant_for(make_file("short_exact.bin", exact));
        expect_success(read_bounded(grant), exact, false, "exactly 64 KiB in short reads");
        CHECK_MSG(!inject.offset_mismatch, "offsets contiguous for exact-limit file");
    }
    {   // One byte at a time, combined with EINTR.
        InjectScope scope;
        inject.max_chunk = 1;
        inject.interrupt_odd_calls = true;
        const std::string text = "abc";
        const Authorized grant = grant_for(make_file("one_byte.txt", text));
        expect_success(read_bounded(grant), text, false, "1-byte reads with EINTR");
        CHECK_MSG(!inject.offset_mismatch, "offsets contiguous with 1-byte reads and EINTR");
    }
    {   // The first request starts at offset 0 and is bounded by limit + 1 on a big file.
        InjectScope scope;
        const Authorized grant = grant_for(make_file("first_request.bin", over));
        expect_success(read_bounded(grant), over.substr(0, MAX_READ_BYTES), true,
                       "unrestricted read of a large file");
        CHECK_MSG(!inject.offset_mismatch, "first request is at offset 0");
        CHECK_MSG(inject.largest_request == MAX_READ_BYTES + 1,
                  "one probe byte beyond the limit is requested, no more");
    }
}

void test_error_after_partial_data() {
    const std::string small = pattern(1000);
    const std::string exact = pattern(MAX_READ_BYTES);
    const std::string over = pattern(MAX_READ_BYTES + 100);

    {   // Data was read, then the next call fails: no partial content may be returned.
        InjectScope scope;
        inject.max_chunk = 100;
        inject.fail_after_successes = 1;
        inject.fail_errno = EIO;
        const Authorized grant = grant_for(make_file("fail_partial.bin", small));
        expect_failure(read_bounded(grant), EIO, "error after 100 bytes were read");
        CHECK_MSG(inject.delivered == 100, "the failure really came after partial data");
    }
    {   // The whole limit was read; the probe for more data then fails. Still a failure.
        InjectScope scope;
        inject.fail_after_successes = 1;
        inject.fail_errno = EIO;
        const Authorized grant = grant_for(make_file("fail_probe.bin", exact));
        expect_failure(read_bounded(grant), EIO, "error on the final end-of-file probe");
        CHECK_MSG(inject.delivered == MAX_READ_BYTES, "all content was read before the failure");
    }
    {   // Failure on the very first call, and EINTR followed by a real error.
        InjectScope scope;
        inject.fail_after_successes = 0;
        inject.fail_errno = EACCES;
        const Authorized grant = grant_for(make_file("fail_first.bin", small));
        expect_failure(read_bounded(grant), EACCES, "error on the first call");
    }
    {
        InjectScope scope;
        inject.interrupt_odd_calls = true;
        inject.fail_after_successes = 0;
        inject.fail_errno = EIO;
        const Authorized grant = grant_for(make_file("eintr_then_fail.bin", small));
        expect_failure(read_bounded(grant), EIO, "EINTR followed by a real error");
        CHECK_MSG(inject.calls == 2, "EINTR retried once, then the error ended the read");
    }
    {   // A kernel that reports more bytes than requested cannot be trusted.
        InjectScope scope;
        inject.over_report = true;
        const Authorized grant = grant_for(make_file("over_report.bin", small));
        expect_failure(read_bounded(grant), EIO, "pread() claiming more than requested");
    }
}

void test_grant_follows_result_move() {
    // Moving a result transfers its grant; the source has nothing to read with.
    Authorized source = grant_for(make_file("moved.txt", "data"));
    const Authorized target = std::move(source);
    CHECK(source.result.grant() == nullptr);

    InjectScope scope;
    expect_success(read_bounded(target), "data", false, "grant after its result moved");
    CHECK_MSG(inject.calls > 0, "the moved grant was really read");
}

void test_worker_limit_enforcement_options() {
    // Verify LimitEnforcementOptions used by filesystem workers:
    // RLIMIT_NPROC=0, RLIMIT_FSIZE=0, RLIMIT_CORE=0, RLIMIT_STACK=8 MiB.
    const pid_t pid = ::fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        aegis::Limits limits;
        limits.cpu_seconds = {2, true};
        limits.memory_mb = {128, true};
        limits.max_processes = {4, ::getuid() != 0};
        limits.max_file_size_kb = {64, true};
        limits.max_open_files = {16, true};

        aegis::LimitEnforcementOptions opts;
        opts.forbid_processes = true;
        opts.forbid_file_writes = true;
        opts.stack_bytes = 8ULL * 1024ULL * 1024ULL;

        std::string detail;
        if (!aegis::apply_limits(limits, opts, detail)) _exit(10);

        struct rlimit r{};
        if (::getrlimit(RLIMIT_NPROC, &r) != 0 || r.rlim_cur != 0 || r.rlim_max != 0) _exit(11);
        if (::getrlimit(RLIMIT_FSIZE, &r) != 0 || r.rlim_cur != 0 || r.rlim_max != 0) _exit(12);
        if (::getrlimit(RLIMIT_CORE, &r) != 0 || r.rlim_cur != 0 || r.rlim_max != 0) _exit(13);
        if (::getrlimit(RLIMIT_STACK, &r) != 0 || r.rlim_max > opts.stack_bytes) _exit(14);

        const pid_t f = ::fork();
        if (f == 0) _exit(99);
        if (f >= 0 || errno != EAGAIN) _exit(15);

        std::signal(SIGXFSZ, SIG_IGN);
        const std::string fpath = base + "/fsize_zero.bin";
        const int fd = ::open(fpath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0) _exit(16);
        const char byte = 'x';
        const ssize_t w = ::write(fd, &byte, 1);
        const int werr = errno;
        ::close(fd);
        if (w != -1 || werr != EFBIG) _exit(17);
        _exit(0);
    }
    int st = 0;
    REQUIRE(::waitpid(pid, &st, 0) == pid);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // Lowered inherited hard limits fail validate_limits_against_current() when required.
    const auto check_hard_reject = [](int res, rlim_t cap, const aegis::Limits& lim) {
        const pid_t p = ::fork();
        REQUIRE(p >= 0);
        if (p == 0) {
            const struct rlimit low{cap, cap};
            if (::setrlimit(res, &low) != 0) _exit(90);
            std::string err;
            _exit(aegis::validate_limits_against_current(lim, err) ? 1 : 0);
        }
        int s = 0;
        REQUIRE(::waitpid(p, &s, 0) == p);
        return WIFEXITED(s) && WEXITSTATUS(s) == 0;
    };
    { aegis::Limits l; l.max_open_files = {32, true}; CHECK(check_hard_reject(RLIMIT_NOFILE, 24, l)); }
    { aegis::Limits l; l.cpu_seconds = {2, true}; CHECK(check_hard_reject(RLIMIT_CPU, 1, l)); }
    { aegis::Limits l; l.max_file_size_kb = {16, true}; CHECK(check_hard_reject(RLIMIT_FSIZE, 4096, l)); }
    { aegis::Limits l; l.memory_mb = {512, true}; CHECK(check_hard_reject(RLIMIT_AS, 256ULL * 1024ULL * 1024ULL, l)); }
}

}  // namespace

int main() {
    ::alarm(120);  // overall watchdog: a hang is a failure

    char pattern_dir[] = "/tmp/aegis-read-executor-XXXXXX";
    char* created = ::mkdtemp(pattern_dir);
    REQUIRE(created != nullptr);
    base = created;

    test_limit_constant();
    test_small_file();
    test_empty_file();
    test_binary_content();
    test_size_boundaries();
    test_huge_sparse_file();
    test_repeated_reads();
    test_file_offset_untouched();
    test_pinned_inode_semantics();
    test_eintr_and_partial_reads();
    test_error_after_partial_data();
    test_grant_follows_result_move();
    test_worker_limit_enforcement_options();

    std::error_code ignored;
    fs::remove_all(base, ignored);
    return aegis_test::finish("read_executor tests");
}
