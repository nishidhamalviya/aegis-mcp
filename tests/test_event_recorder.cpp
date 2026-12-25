// Event recorder tests: safe open, serialized appends, rollback of partial writes.
#include "event_recorder.hpp"
#include "test_check.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <dlfcn.h>
#include <sched.h>

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

// ---------------------------------------------------------------------------
// System call hooks. Defining these symbols in the test executable makes the recorder's
// calls to write(), fdatasync() and ftruncate() reach the functions below first, which
// lets the tests force short writes, EINTR, a full disk, and failing syncs exactly when
// they want to, instead of hoping the kernel does it. They only touch regular files, and
// only while a test has switched a mode on.
// ---------------------------------------------------------------------------
namespace hook {
enum Mode { Normal, ShortWrites, EintrEverySecondCall, FailAfterBudget, ZeroProgress };

std::atomic<int> mode{Normal};
std::atomic<long> budget{0};           // bytes still allowed in FailAfterBudget mode
std::atomic<long> calls{0};
std::atomic<int> sync_calls{0};
std::atomic<int> directory_sync_calls{0};
std::atomic<int> file_sync_calls{0};
std::atomic<int> fsync_sequence{0};
std::atomic<int> file_sync_order{0};
std::atomic<int> directory_sync_order{0};
std::atomic<int> truncate_calls{0};
std::atomic<bool> fail_sync{false};
std::atomic<bool> fail_directory_sync{false};
std::atomic<bool> fail_truncate{false};
std::atomic<int> openat_fail_count{0};
std::atomic<int> openat_errno{EINTR};
std::atomic<int> openat_calls{0};
std::atomic<int> openat_required_flags{0};
std::atomic<int> openat_excluded_flags{0};
std::string openat_target_name;

bool is_regular_file(int fd) {
    static auto real_fstat = reinterpret_cast<int (*)(int, struct stat*)>(dlsym(RTLD_NEXT, "fstat"));
    struct stat info {};
    return real_fstat != nullptr && real_fstat(fd, &info) == 0 && S_ISREG(info.st_mode);
}

void reset() {
    mode = Normal; budget = 0; calls = 0; sync_calls = 0;
    directory_sync_calls = 0; file_sync_calls = 0;
    fsync_sequence = 0; file_sync_order = 0; directory_sync_order = 0;
    truncate_calls = 0;
    fail_sync = false; fail_directory_sync = false; fail_truncate = false;
    openat_fail_count = 0; openat_errno = EINTR; openat_calls = 0;
    openat_required_flags = 0; openat_excluded_flags = 0;
    openat_target_name.clear();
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

    const int req_flags = hook::openat_required_flags.load();
    const int exc_flags = hook::openat_excluded_flags.load();
    const bool target_match =
        !hook::openat_target_name.empty() &&
        hook::openat_target_name == pathname &&
        (flags & req_flags) == req_flags &&
        (flags & exc_flags) == 0;
    if (target_match && hook::openat_fail_count.load() > 0) {
        ++hook::openat_calls;
        hook::openat_fail_count.fetch_sub(1);
        errno = hook::openat_errno.load();
        return -1;
    }
    if (target_match && hook::openat_calls.load() > 0) {
        ++hook::openat_calls;
    }

    return has_mode ? real(dirfd, pathname, flags, mode) : real(dirfd, pathname, flags);
}

extern "C" ssize_t write(int fd, const void* buffer, size_t count) {
    using Fn = ssize_t (*)(int, const void*, size_t);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "write"));

    const int mode = hook::mode.load();
    if (mode == hook::Normal || !hook::is_regular_file(fd)) return real(fd, buffer, count);

    const long call = ++hook::calls;
    switch (mode) {
        case hook::ShortWrites:
            ::sched_yield();  // give a competing writer every chance to slip in
            return real(fd, buffer, count < 13 ? count : 13);
        case hook::EintrEverySecondCall:
            if (call % 2 == 0) { errno = EINTR; return -1; }
            return real(fd, buffer, count < 4096 ? count : 4096);
        case hook::FailAfterBudget: {
            const long left = hook::budget.load();
            if (left <= 0) { errno = ENOSPC; return -1; }
            const size_t allowed = count < static_cast<size_t>(left) ? count : static_cast<size_t>(left);
            const ssize_t done = real(fd, buffer, allowed);
            if (done > 0) hook::budget -= done;
            return done;
        }
        case hook::ZeroProgress:
            return 0;
    }
    return real(fd, buffer, count);
}

extern "C" int fsync(int fd) {
    using Fn = int (*)(int);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "fsync"));

    struct stat info {};
    if (::fstat(fd, &info) == 0) {
        if (S_ISDIR(info.st_mode)) {
            ++hook::directory_sync_calls;
            hook::directory_sync_order = ++hook::fsync_sequence;
            if (hook::fail_directory_sync.load()) {
                errno = EIO;
                return -1;
            }
        } else if (S_ISREG(info.st_mode)) {
            ++hook::file_sync_calls;
            hook::file_sync_order = ++hook::fsync_sequence;
        }
    }
    return real(fd);
}

extern "C" int fdatasync(int fd) {
    using Fn = int (*)(int);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "fdatasync"));
    ++hook::sync_calls;
    if (hook::fail_sync.load()) { errno = EIO; return -1; }
    return real(fd);
}

extern "C" int ftruncate(int fd, off_t length) noexcept {
    using Fn = int (*)(int, off_t);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "ftruncate"));
    ++hook::truncate_calls;
    if (hook::fail_truncate.load()) { errno = EIO; return -1; }
    return real(fd, length);
}

namespace {

std::string base;  // private (0700) scratch directory

std::string fresh_dir(const std::string& name, mode_t mode = 0700) {
    const std::string path = base + "/" + name;
    fs::create_directory(path);
    ::chmod(path.c_str(), mode);  // independent of the umask
    return path;
}

aegis::SecurityEvent make_event(const std::string& id, std::size_t padding = 0) {
    aegis::SecurityEvent event;
    event.request_id = id;
    event.agent_id = "agent-001";
    event.tool = "filesystem.read";
    event.correlation_id = "corr-" + id;
    event.parent_context = {"task", "task-001"};
    if (padding) event.normalized_arguments = {{"pad", std::string(padding, 'x')}};
    return event;
}

std::vector<std::string> read_lines(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(input, line)) lines.push_back(line);
    return lines;
}

std::string slurp(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

// Every line is a complete JSON object; returns the request ids in file order.
std::vector<std::string> valid_ids(const std::string& path, bool& all_valid) {
    all_valid = true;
    std::vector<std::string> ids;
    for (const std::string& line : read_lines(path)) {
        const nlohmann::json event = nlohmann::json::parse(line, nullptr, false);
        if (event.is_discarded() || !event.is_object() || !event.contains("request_id")) {
            all_valid = false;
            continue;
        }
        ids.push_back(event.at("request_id"));
    }
    return ids;
}

bool opens(const std::string& path) {
    try {
        aegis::EventRecorder recorder(path);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

void expect_open_fails(const std::string& path, const std::string& what) {
    ::alarm(20);  // opening must never block; a hang becomes a failure
    const bool ok = opens(path);
    ::alarm(0);
    CHECK_MSG(!ok, "constructor must reject: " + what);
}

void test_exclusive_lifetime_lock() {
    const std::string dir = fresh_dir("exclusive_lock");
    const std::string path = dir + "/events.log";

    {
        aegis::EventRecorder owner(path);
        CHECK(!owner.failed());
        owner.record(make_event("owner-record"));
        expect_open_fails(path, "a log already owned after its first record");
    }

    // Destruction closes the descriptor and releases the lifetime lock.
    CHECK(opens(path));
}

void test_basic_and_original_behaviour() {
    const std::string dir = fresh_dir("basic");
    const std::string path = dir + "/events.log";

    {
        aegis::EventRecorder recorder(path);
        CHECK(!recorder.failed());
        recorder.record(make_event("req-001"));
        aegis::SecurityEvent second = make_event("req-002");
        second.tool = "filesystem.write";
        recorder.record(second);
    }

    struct stat info {};
    REQUIRE(::stat(path.c_str(), &info) == 0);
    CHECK((info.st_mode & 0777) == 0600);
    CHECK(info.st_nlink == 1);

    const std::vector<std::string> lines = read_lines(path);
    REQUIRE(lines.size() == 2);
    const nlohmann::json first = nlohmann::json::parse(lines[0]);
    CHECK(first.contains("request_id") && first.contains("timestamp"));
    CHECK(first.at("parent_context").at("type") == "task");
    CHECK(first.at("correlation_id") == "corr-req-001");
    CHECK(first.at("decision") == "deny" && first.at("outcome") == "rejected");

    // Reopening appends; nothing earlier is lost.
    {
        aegis::EventRecorder recorder(path);
        recorder.record(make_event("req-003"));
    }
    bool valid = false;
    const std::vector<std::string> ids = valid_ids(path, valid);
    CHECK(valid);
    CHECK((ids == std::vector<std::string>{"req-001", "req-002", "req-003"}));

    // Original check: a symlink at the log path is refused.
    const std::string link = dir + "/events-link";
    fs::create_symlink(path, link);
    CHECK(!opens(link));
}

void test_creation_mode_ignores_umask() {
    const std::string dir = fresh_dir("umask");
    for (mode_t mask : {mode_t(0), mode_t(0777)}) {
        const mode_t old = ::umask(mask);
        const std::string path = dir + "/open-umask-" + std::to_string(mask) + ".log";
        {
            aegis::EventRecorder recorder(path);
        }
        ::umask(old);

        struct stat info {};
        REQUIRE(::stat(path.c_str(), &info) == 0);
        CHECK((info.st_mode & 0777) == 0600);
    }
}

void test_path_validation() {
    const std::string dir = fresh_dir("paths");
    expect_open_fails("", "empty path");
    expect_open_fails("events.log", "relative path");
    expect_open_fails("./events.log", "dot-relative path");
    expect_open_fails(dir + "/", "trailing slash");
    expect_open_fails(dir + "//events.log", "empty component");
    expect_open_fails(dir + "/./events.log", "dot component");
    expect_open_fails(dir + "/../paths/events.log", "dot-dot component");
    expect_open_fails(dir + "/..", "dot-dot as the file name");
    expect_open_fails(dir + "/" + std::string(256, 'a'), "256-byte file name");
    expect_open_fails(dir + "/missing/events.log", "missing parent directory");
    expect_open_fails("/", "root");
    expect_open_fails(dir + std::string("/events.log\0/x", 14), "embedded NUL in the middle");
    expect_open_fails(dir + std::string("/events.log\0", 12), "trailing NUL");

    // A NUL must not truncate the path into some other file.
    CHECK(!fs::exists(dir + "/events.log"));

    // The system temporary directory is shared and not ours.
    expect_open_fails("/tmp/aegis-event-test-direct-" + std::to_string(::getpid()),
                      "log directly in /tmp");
    CHECK(!fs::exists("/tmp/aegis-event-test-direct-" + std::to_string(::getpid())));
}

void test_file_types_never_block() {
    const std::string dir = fresh_dir("types");

    CHECK(::mkfifo((dir + "/fifo").c_str(), 0600) == 0);
    expect_open_fails(dir + "/fifo", "FIFO without a reader");

    // Even with a reader attached, a FIFO is not a log.
    {
        const int reader = ::open((dir + "/fifo").c_str(), O_RDONLY | O_NONBLOCK);
        REQUIRE(reader >= 0);
        expect_open_fails(dir + "/fifo", "FIFO with a reader");
        ::close(reader);
    }

    fs::create_directory(dir + "/directory");
    expect_open_fails(dir + "/directory", "directory");

    {
        const int sock = ::socket(AF_UNIX, SOCK_STREAM, 0);
        REQUIRE(sock >= 0);
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::strncpy(address.sun_path, (dir + "/sock").c_str(), sizeof address.sun_path - 1);
        CHECK(::bind(sock, reinterpret_cast<sockaddr*>(&address), sizeof address) == 0);
        expect_open_fails(dir + "/sock", "unix socket");
        ::close(sock);
    }

    {
        std::ofstream(dir + "/target") << "";
        ::chmod((dir + "/target").c_str(), 0600);
    }
    fs::create_symlink(dir + "/target", dir + "/link_to_file");
    expect_open_fails(dir + "/link_to_file", "symlink to a regular file");
    fs::create_symlink(dir + "/nothing", dir + "/dangling");
    expect_open_fails(dir + "/dangling", "dangling symlink");
    CHECK(!fs::exists(dir + "/nothing"));  // and nothing was created through it
    fs::create_symlink(dir + "/fifo", dir + "/link_to_fifo");
    expect_open_fails(dir + "/link_to_fifo", "symlink to a FIFO");

    // Character devices need privileges to create; /dev/null is the one available to all.
    expect_open_fails("/dev/null", "character device");
}

void test_parent_directory_trust() {
    const std::string dir = fresh_dir("parents");

    fs::create_directory(dir + "/real");
    ::chmod((dir + "/real").c_str(), 0700);
    fs::create_directory_symlink(dir + "/real", dir + "/linkdir");
    expect_open_fails(dir + "/linkdir/events.log", "symlinked parent directory");
    CHECK(!fs::exists(dir + "/real/events.log"));

    fs::create_directory(dir + "/outer");
    ::chmod((dir + "/outer").c_str(), 0700);
    fs::create_directory(dir + "/outer/inner");
    ::chmod((dir + "/outer/inner").c_str(), 0700);
    fs::create_directory_symlink(dir + "/outer", dir + "/outer_link");
    expect_open_fails(dir + "/outer_link/inner/events.log", "symlink in an earlier component");

    for (mode_t bad : {mode_t(0777), mode_t(0770), mode_t(0707), mode_t(0720), mode_t(0702)}) {
        const std::string d = fresh_dir("perm" + std::to_string(bad), bad);
        expect_open_fails(d + "/events.log", "parent directory mode " + std::to_string(bad));
        CHECK(!fs::exists(d + "/events.log"));
    }
    for (mode_t good : {mode_t(0700), mode_t(0750), mode_t(0755), mode_t(0500 | 0200)}) {
        const std::string d = fresh_dir("ok" + std::to_string(good), good);
        CHECK_MSG(opens(d + "/events.log"), "parent directory mode " + std::to_string(good));
    }

    // Wrong owner (only meaningful as root, which may chown).
    if (::geteuid() == 0) {
        const std::string d = fresh_dir("foreign_parent");
        CHECK(::chown(d.c_str(), 65534, 65534) == 0);
        expect_open_fails(d + "/events.log", "parent directory owned by another user");
    }
}

void test_existing_file_requirements() {
    const std::string dir = fresh_dir("existing");

    for (mode_t bad : {mode_t(0644), mode_t(0640), mode_t(0604), mode_t(0666), mode_t(0620), mode_t(0700)}) {
        const std::string path = dir + "/mode" + std::to_string(bad);
        std::ofstream(path) << "";
        ::chmod(path.c_str(), bad);
        expect_open_fails(path, "existing log with mode " + std::to_string(bad));
    }

    // Hard links: the log must have exactly one name.
    const std::string original = dir + "/original.log";
    std::ofstream(original) << "";
    ::chmod(original.c_str(), 0600);
    fs::create_hard_link(original, dir + "/second_name.log");
    expect_open_fails(original, "existing log with two hard links");
    expect_open_fails(dir + "/second_name.log", "the other name of a hard-linked log");

    // Another user's file (root only).
    if (::geteuid() == 0) {
        const std::string foreign = dir + "/foreign.log";
        std::ofstream(foreign) << "";
        ::chmod(foreign.c_str(), 0600);
        CHECK(::chown(foreign.c_str(), 65534, 65534) == 0);
        expect_open_fails(foreign, "log owned by another user");
    }

    // An empty regular file with the right mode is accepted.
    const std::string good = dir + "/good.log";
    std::ofstream(good) << "";
    ::chmod(good.c_str(), 0600);
    CHECK(opens(good));
}

void test_directory_entry_must_be_synchronized() {
    const std::string dir = fresh_dir("directory_sync");
    const std::string path = dir + "/events.log";

    hook::reset();
    hook::fail_directory_sync = true;
    expect_open_fails(path, "directory synchronization failure");
    CHECK_MSG(hook::file_sync_calls.load() == 1,
              "startup must synchronize the log file");
    CHECK_MSG(hook::directory_sync_calls.load() == 1,
              "startup must synchronize the parent directory");
    CHECK(hook::file_sync_order.load() < hook::directory_sync_order.load());
    CHECK(fs::exists(path));

    // A later startup retries the directory synchronization and succeeds.
    hook::reset();
    {
        aegis::EventRecorder recorder(path);
        CHECK(!recorder.failed());
        recorder.record(make_event("directory-sync-retry"));
    }
    CHECK(hook::file_sync_calls.load() == 1);
    CHECK(hook::directory_sync_calls.load() == 1);
    CHECK(hook::file_sync_order.load() < hook::directory_sync_order.load());
    hook::reset();
}

void test_incomplete_tail_is_refused() {
    const std::string dir = fresh_dir("torn");
    const std::string path = dir + "/events.log";

    std::ofstream(path, std::ios::binary) << "{\"request_id\":\"old\"}\n{\"request_id\":\"to";
    ::chmod(path.c_str(), 0600);
    const std::string before = slurp(path);
    expect_open_fails(path, "log whose last record is incomplete");
    CHECK(slurp(path) == before);  // and nothing was appended to it

    std::ofstream(path, std::ios::binary | std::ios::trunc) << "{\"request_id\":\"old\"}\n";
    ::chmod(path.c_str(), 0600);
    CHECK(opens(path));
}

void test_log_changes_after_open_disable_the_recorder() {
    const std::string dir = fresh_dir("tamper");

    {
        const std::string path = dir + "/hardlink.log";
        aegis::EventRecorder recorder(path);
        recorder.record(make_event("before"));
        fs::create_hard_link(path, dir + "/extra_name.log");

        bool threw = false;
        try { recorder.record(make_event("after")); } catch (const std::exception&) { threw = true; }
        CHECK(threw);
        CHECK(recorder.failed());
        CHECK(slurp(path).find("after") == std::string::npos);

        threw = false;  // once disabled, it stays disabled even if the cause is undone
        fs::remove(dir + "/extra_name.log");
        try { recorder.record(make_event("later")); } catch (const std::exception&) { threw = true; }
        CHECK(threw);
    }
    {
        const std::string path = dir + "/chmod.log";
        aegis::EventRecorder recorder(path);
        recorder.record(make_event("before"));
        CHECK(::chmod(path.c_str(), 0700) == 0);

        bool threw = false;
        try { recorder.record(make_event("after")); } catch (const std::exception&) { threw = true; }
        CHECK(threw);
        CHECK(recorder.failed());
        bool valid = false;
        CHECK(valid_ids(path, valid) == std::vector<std::string>{"before"} && valid);
    }
    {
        const std::string path = dir + "/replaced.log";
        const std::string moved = dir + "/original.log";
        aegis::EventRecorder recorder(path);
        recorder.record(make_event("before"));

        fs::rename(path, moved);
        std::ofstream(path) << "";
        CHECK(::chmod(path.c_str(), 0600) == 0);

        bool threw = false;
        try { recorder.record(make_event("after")); } catch (const std::exception&) { threw = true; }
        CHECK(threw);
        CHECK(recorder.failed());
        bool valid = false;
        CHECK(valid_ids(moved, valid) == std::vector<std::string>{"before"} && valid);
        CHECK(slurp(path).empty());
    }
}

void test_rejected_records_leave_the_log_intact() {
    const std::string dir = fresh_dir("rejected");
    const std::string path = dir + "/events.log";
    aegis::EventRecorder recorder(path);
    recorder.record(make_event("good-1"));
    const std::string before = slurp(path);

    // Invalid UTF-8 cannot be serialized: refused before anything is written.
    aegis::SecurityEvent bad = make_event("bad-utf8");
    bad.tool = "tool-\xff\xfe";
    bool threw = false;
    try { recorder.record(bad); } catch (const std::exception&) { threw = true; }
    CHECK(threw);
    CHECK(slurp(path) == before);
    CHECK(!recorder.failed());

    // Oversized records are refused, not truncated.
    threw = false;
    try { recorder.record(make_event("huge", 2 * 1024 * 1024)); } catch (const std::exception&) { threw = true; }
    CHECK(threw);
    CHECK(slurp(path) == before);
    CHECK(!recorder.failed());

    // The recorder is still usable afterwards.
    recorder.record(make_event("good-2"));
    bool valid = false;
    CHECK((valid_ids(path, valid) == std::vector<std::string>{"good-1", "good-2"}) && valid);

    // Newlines and control characters inside strings cannot forge extra records.
    aegis::SecurityEvent forged = make_event("forge");
    forged.tool = "x\n{\"request_id\":\"injected\"}\r\n";
    recorder.record(forged);
    CHECK((valid_ids(path, valid) ==
           std::vector<std::string>{"good-1", "good-2", "forge"}) && valid);
}

// Runs in a forked child so RLIMIT_FSIZE affects only the child.
int partial_write_child(const std::string& path) {
    ::signal(SIGXFSZ, SIG_IGN);  // exceeding the limit must be an error, not a signal death

    aegis::EventRecorder recorder(path);
    recorder.record(make_event("kept"));
    const std::string good = slurp(path);

    rlimit limit{};
    REQUIRE(::getrlimit(RLIMIT_FSIZE, &limit) == 0);
    limit.rlim_cur = good.size() + 150;  // room for part of the next record only
    REQUIRE(::setrlimit(RLIMIT_FSIZE, &limit) == 0);

    bool threw = false;
    try { recorder.record(make_event("too-big", 4000)); } catch (const std::exception&) { threw = true; }
    CHECK(threw);                           // never reports success for an incomplete record
    CHECK(slurp(path) == good);             // the partial bytes were rolled back
    CHECK(!recorder.failed());              // rollback worked, so the recorder is still sound

    // Lift the limit: the next record is appended cleanly after the rolled-back one.
    limit.rlim_cur = limit.rlim_max;
    REQUIRE(::setrlimit(RLIMIT_FSIZE, &limit) == 0);
    recorder.record(make_event("after"));
    bool valid = false;
    CHECK((valid_ids(path, valid) == std::vector<std::string>{"kept", "after"}) && valid);
    return aegis_test::failure_count().load() == 0 ? 0 : 1;
}

void test_partial_write_is_rolled_back() {
    const std::string dir = fresh_dir("partial");
    const std::string path = dir + "/events.log";

    const pid_t child = ::fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        int code = 1;
        try { code = partial_write_child(path); } catch (...) { code = 1; }
        std::fflush(nullptr);
        ::_exit(code);
    }
    int status = 0;
    REQUIRE(::waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    bool valid = false;
    CHECK((valid_ids(path, valid) == std::vector<std::string>{"kept", "after"}) && valid);
}


bool throws_on_record(aegis::EventRecorder& recorder, const aegis::SecurityEvent& event) {
    try {
        recorder.record(event);
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

void test_success_means_synced() {
    const std::string dir = fresh_dir("sync");
    const std::string path = dir + "/events.log";
    aegis::EventRecorder recorder(path);

    hook::reset();
    for (int i = 0; i < 3; ++i) recorder.record(make_event("s" + std::to_string(i)));
    CHECK_MSG(hook::sync_calls.load() == 3, "fdatasync must run once per reported record");

    // A failed fdatasync does not roll back the completed append. The record may
    // remain visible, but its persistence is indeterminate and no later record
    // may be appended by this recorder.
    hook::fail_sync = true;
    CHECK(throws_on_record(recorder, make_event("unsynced")));
    CHECK(recorder.failed());
    hook::fail_sync = false;
    bool valid_after_failure = false;
    CHECK((valid_ids(path, valid_after_failure) ==
           std::vector<std::string>{"s0", "s1", "s2", "unsynced"}) && valid_after_failure);
    const std::string after_failure = slurp(path);
    CHECK(throws_on_record(recorder, make_event("later")));
    CHECK(slurp(path) == after_failure);
    hook::reset();
}

void test_short_writes_complete_the_record() {
    const std::string dir = fresh_dir("short");
    const std::string path = dir + "/events.log";
    aegis::EventRecorder recorder(path);

    hook::reset();
    hook::mode = hook::ShortWrites;  // every write() moves at most 13 bytes
    recorder.record(make_event("short-1", 3000));
    recorder.record(make_event("short-2"));
    hook::reset();

    CHECK(!recorder.failed());
    bool valid = false;
    CHECK((valid_ids(path, valid) == std::vector<std::string>{"short-1", "short-2"}) && valid);
}

void test_eintr_is_retried() {
    const std::string dir = fresh_dir("eintr_hook");
    const std::string path = dir + "/events.log";
    aegis::EventRecorder recorder(path);

    hook::reset();
    hook::mode = hook::EintrEverySecondCall;  // alternate calls fail with EINTR
    recorder.record(make_event("interrupted-1", 20000));
    recorder.record(make_event("interrupted-2"));
    hook::reset();

    CHECK(!recorder.failed());
    bool valid = false;
    CHECK((valid_ids(path, valid) == std::vector<std::string>{"interrupted-1", "interrupted-2"}) && valid);
}

void test_zero_progress_is_a_failure() {
    const std::string dir = fresh_dir("zero");
    const std::string path = dir + "/events.log";
    aegis::EventRecorder recorder(path);
    recorder.record(make_event("kept"));
    const std::string good = slurp(path);

    hook::reset();
    hook::mode = hook::ZeroProgress;  // write() returns 0 forever: must not spin or succeed
    ::alarm(20);
    CHECK(throws_on_record(recorder, make_event("stuck")));
    ::alarm(0);
    hook::reset();

    CHECK(slurp(path) == good);
    CHECK(!recorder.failed());
}

void test_disk_full_is_rolled_back() {
    const std::string dir = fresh_dir("full");
    const std::string path = dir + "/events.log";
    aegis::EventRecorder recorder(path);
    recorder.record(make_event("kept"));
    const std::string good = slurp(path);

    hook::reset();
    hook::mode = hook::FailAfterBudget;
    hook::budget = 100;  // part of the next record reaches the file, then ENOSPC
    CHECK(throws_on_record(recorder, make_event("partial", 2000)));
    CHECK_MSG(hook::truncate_calls.load() == 1, "the partial record must be truncated away");
    hook::reset();

    CHECK_MSG(slurp(path) == good, "the file must be exactly what it was before the failed record");
    CHECK(!recorder.failed());

    recorder.record(make_event("after"));  // the log is still usable
    bool valid = false;
    CHECK((valid_ids(path, valid) == std::vector<std::string>{"kept", "after"}) && valid);
}


void test_rollback_must_be_synchronized() {
    const std::string dir = fresh_dir("rollback_sync");
    const std::string path = dir + "/events.log";
    aegis::EventRecorder recorder(path);
    recorder.record(make_event("kept"));
    const std::string good = slurp(path);

    hook::reset();
    hook::mode = hook::FailAfterBudget;
    hook::budget = 100;
    hook::fail_sync = true;

    CHECK(throws_on_record(recorder, make_event("partial", 2000)));
    CHECK_MSG(hook::truncate_calls.load() == 1, "rollback truncation must occur");
    CHECK_MSG(hook::sync_calls.load() == 1, "rollback must be synchronized");
    CHECK(recorder.failed());

    hook::reset();

    CHECK(slurp(path) == good);
    CHECK(throws_on_record(recorder, make_event("must-not-follow")));
    CHECK(slurp(path) == good);
}

void test_unrecoverable_partial_write_disables_the_recorder() {
    const std::string dir = fresh_dir("stuck_partial");
    const std::string path = dir + "/events.log";
    aegis::EventRecorder recorder(path);
    recorder.record(make_event("kept"));

    hook::reset();
    hook::mode = hook::FailAfterBudget;
    hook::budget = 100;
    hook::fail_truncate = true;  // the partial bytes cannot be removed
    CHECK(throws_on_record(recorder, make_event("partial", 2000)));
    hook::reset();

    CHECK_MSG(recorder.failed(), "a log with an unremovable partial record must be closed to writers");
    const std::string damaged = slurp(path);
    CHECK(throws_on_record(recorder, make_event("must-not-follow-damage")));
    CHECK(slurp(path) == damaged);

    // A newly opened recorder also refuses the damaged log.
    expect_open_fails(path, "log that ends in a partial record");
}

void test_writers_do_not_interleave() {
    const std::string dir = fresh_dir("processes");
    const std::string path = dir + "/events.log";

    hook::reset();
    hook::mode = hook::ShortWrites;

    // A second process must fail to open the log while its owner is alive.
    {
        aegis::EventRecorder owner(path);
        const pid_t child = ::fork();
        REQUIRE(child >= 0);
        if (child == 0) {
            try {
                aegis::EventRecorder contender(path);
                ::_exit(1);
            } catch (...) {
                ::_exit(0);
            }
        }

        int status = 0;
        REQUIRE(::waitpid(child, &status, 0) == child);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        owner.record(make_event("owner-process", 2000));
    }

    // Once the owner exits, a new recorder can acquire the log.
    {
        aegis::EventRecorder reopened(path);
        reopened.record(make_event("after-owner", 2000));
    }

    bool valid = false;
    std::vector<std::string> ids = valid_ids(path, valid);
    CHECK_MSG(valid, "records before and after lock release must be complete");
    CHECK(ids.size() == 2);
    CHECK(std::set<std::string>(ids.begin(), ids.end()).size() == ids.size());

    // Threads sharing one recorder.
    constexpr int THREADS = 8, PER_THREAD = 6;
    const std::string tpath = dir + "/threads.log";
    aegis::EventRecorder shared(tpath);
    std::vector<std::thread> threads;
    std::atomic<int> thrown{0};
    std::atomic<bool> recording{true};
    std::atomic<bool> reader_ready{false};
    std::atomic<unsigned int> status_reads{0};
    std::thread status_reader([&] {
        (void)shared.failed();
        status_reads.fetch_add(1, std::memory_order_relaxed);
        reader_ready.store(true, std::memory_order_release);
        while (recording.load(std::memory_order_acquire)) {
            (void)shared.failed();
            status_reads.fetch_add(1, std::memory_order_relaxed);
        }
    });
    while (!reader_ready.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }
    for (int t = 0; t < THREADS; ++t) {
        threads.emplace_back([&, t] {
            for (int i = 0; i < PER_THREAD; ++i) {
                try {
                    shared.record(make_event("t" + std::to_string(t) + "-" + std::to_string(i), 2000));
                } catch (...) { ++thrown; }
            }
        });
    }
    for (std::thread& thread : threads) thread.join();
    recording.store(false, std::memory_order_release);
    status_reader.join();
    CHECK(status_reads.load() > 0);
    CHECK(thrown.load() == 0);
    ids = valid_ids(tpath, valid);
    CHECK_MSG(valid, "every line written by concurrent threads must be a complete record");
    CHECK(ids.size() == static_cast<std::size_t>(THREADS * PER_THREAD));
    CHECK(std::set<std::string>(ids.begin(), ids.end()).size() == ids.size());
    CHECK(!shared.failed());
    hook::reset();
}

void on_alarm(int) {}

void test_interrupted_system_calls() {
    const std::string dir = fresh_dir("eintr");
    const std::string path = dir + "/events.log";

    struct sigaction action {};
    action.sa_handler = on_alarm;
    ::sigemptyset(&action.sa_mask);
    action.sa_flags = 0;  // no SA_RESTART: interrupted calls return EINTR
    struct sigaction previous {};
    REQUIRE(::sigaction(SIGALRM, &action, &previous) == 0);

    itimerval timer{};
    timer.it_interval.tv_usec = 200;
    timer.it_value.tv_usec = 200;
    REQUIRE(::setitimer(ITIMER_REAL, &timer, nullptr) == 0);

    int failures = 0;
    {
        aegis::EventRecorder recorder(path);
        for (int i = 0; i < 100; ++i) {
            try { recorder.record(make_event("e" + std::to_string(i), 100000)); }
            catch (const std::exception&) { ++failures; }
        }
        CHECK(!recorder.failed());
    }

    itimerval off{};
    ::setitimer(ITIMER_REAL, &off, nullptr);
    ::sigaction(SIGALRM, &previous, nullptr);

    CHECK_MSG(failures == 0, "signals must not turn into failed or partial records");
    bool valid = false;
    CHECK(valid_ids(path, valid).size() == 100);
    CHECK(valid);
}

void test_moves() {
    const std::string dir = fresh_dir("moves");
    const std::string a_path = dir + "/a.log";
    const std::string b_path = dir + "/b.log";

    aegis::EventRecorder first(a_path);
    first.record(make_event("one"));

    aegis::EventRecorder second(std::move(first));
    expect_open_fails(a_path, "move construction must preserve the lifetime lock");
    second.record(make_event("two"));
    bool threw = false;
    try { first.record(make_event("moved-from")); } catch (const std::exception&) { threw = true; }
    CHECK(threw);

    aegis::EventRecorder third(b_path);
    third = std::move(second);
    expect_open_fails(a_path, "move assignment must preserve the source lifetime lock");
    CHECK(opens(b_path));  // move assignment released the destination's old lock
    third.record(make_event("three"));

    bool valid = false;
    CHECK((valid_ids(a_path, valid) == std::vector<std::string>{"one", "two", "three"}) && valid);
    CHECK(read_lines(b_path).empty());

    aegis::EventRecorder& alias = third;
    third = std::move(alias);  // self-move must not close the descriptor or release its lock
    expect_open_fails(a_path, "self-move must preserve the lifetime lock");
    third.record(make_event("four"));
    CHECK(valid_ids(a_path, valid).size() == 4);
}

int count_open_fds() {
    DIR* dir = ::opendir("/proc/self/fd");
    if (!dir) return -1;
    int count = 0;
    while (::readdir(dir) != nullptr) ++count;
    ::closedir(dir);
    return count;
}

void test_openat_eintr_recovery() {
    const std::string dir = fresh_dir("openat_eintr");
    const std::string p1 = dir + "/one.log";
    const std::string p2 = dir + "/seven.log";
    const std::string p3 = dir + "/eight.log";
    const std::string p4 = dir + "/eacces.log";
    const int fds_before = count_open_fds();

    // 1. Single EINTR on directory openat(".") recovers cleanly.
    hook::reset();
    hook::openat_target_name = ".";
    hook::openat_required_flags = O_DIRECTORY;
    hook::openat_errno = EINTR;
    hook::openat_fail_count = 1;
    {
        aegis::EventRecorder recorder(p1);
        recorder.record(make_event("after-1-eintr"));
    }
    CHECK(hook::openat_calls.load() == 2);
    CHECK(hook::openat_fail_count.load() == 0);
    bool valid = false;
    CHECK((valid_ids(p1, valid) == std::vector<std::string>{"after-1-eintr"}) && valid);

    // 2. Seven consecutive EINTRs (boundary MAX_OPENAT_EINTR_RETRIES - 1) recover cleanly.
    hook::reset();
    hook::openat_target_name = ".";
    hook::openat_required_flags = O_DIRECTORY;
    hook::openat_errno = EINTR;
    hook::openat_fail_count = 7;
    {
        aegis::EventRecorder recorder(p2);
        recorder.record(make_event("after-7-eintr"));
    }
    CHECK(hook::openat_calls.load() == 8);
    CHECK(hook::openat_fail_count.load() == 0);
    CHECK((valid_ids(p2, valid) == std::vector<std::string>{"after-7-eintr"}) && valid);

    // 3. Eight consecutive EINTRs exhaust bounded retries and fail closed without creating log.
    hook::reset();
    hook::openat_target_name = ".";
    hook::openat_required_flags = O_DIRECTORY;
    hook::openat_errno = EINTR;
    hook::openat_fail_count = 8;
    int caught_errno = 0;
    try {
        aegis::EventRecorder recorder(p3);
    } catch (const std::system_error& e) {
        caught_errno = e.code().value();
    }
    CHECK(caught_errno == EINTR);
    CHECK(hook::openat_calls.load() == 8);
    CHECK(!fs::exists(p3));
    CHECK(count_open_fds() == fds_before);

    // 4. Non-EINTR error (EACCES) fails immediately without retrying.
    hook::reset();
    hook::openat_target_name = ".";
    hook::openat_required_flags = O_DIRECTORY;
    hook::openat_errno = EACCES;
    hook::openat_fail_count = 5;
    caught_errno = 0;
    try {
        aegis::EventRecorder recorder(p4);
    } catch (const std::system_error& e) {
        caught_errno = e.code().value();
    }
    CHECK(caught_errno == EACCES);
    CHECK(hook::openat_calls.load() == 1);
    CHECK(!fs::exists(p4));
    CHECK(count_open_fds() == fds_before);

    // 5. Log-file creation openat(name, O_CREAT | O_EXCL): recovery, exhaustion, non-EINTR.
    const std::string c1 = dir + "/create-ok.log";
    hook::reset();
    hook::openat_target_name = "create-ok.log";
    hook::openat_required_flags = O_CREAT | O_EXCL;
    hook::openat_errno = EINTR;
    hook::openat_fail_count = 2;
    {
        aegis::EventRecorder recorder(c1);
        recorder.record(make_event("created-after-eintr"));
    }
    CHECK(hook::openat_calls.load() == 3);
    CHECK((valid_ids(c1, valid) == std::vector<std::string>{"created-after-eintr"}) && valid);
    CHECK(count_open_fds() == fds_before);

    const std::string c2 = dir + "/create-exhaust.log";
    hook::reset();
    hook::openat_target_name = "create-exhaust.log";
    hook::openat_required_flags = O_CREAT | O_EXCL;
    hook::openat_errno = EINTR;
    hook::openat_fail_count = 8;
    caught_errno = 0;
    try {
        aegis::EventRecorder recorder(c2);
    } catch (const std::system_error& e) {
        caught_errno = e.code().value();
    }
    CHECK(caught_errno == EINTR);
    CHECK(hook::openat_calls.load() == 8);
    CHECK(!fs::exists(c2));
    CHECK(count_open_fds() == fds_before);

    const std::string c3 = dir + "/create-eacces.log";
    hook::reset();
    hook::openat_target_name = "create-eacces.log";
    hook::openat_required_flags = O_CREAT | O_EXCL;
    hook::openat_errno = EACCES;
    hook::openat_fail_count = 5;
    caught_errno = 0;
    try {
        aegis::EventRecorder recorder(c3);
    } catch (const std::system_error& e) {
        caught_errno = e.code().value();
    }
    CHECK(caught_errno == EACCES);
    CHECK(hook::openat_calls.load() == 1);
    CHECK(!fs::exists(c3));
    CHECK(count_open_fds() == fds_before);

    // 6. Existing-log reopen openat(name, flags without O_CREAT): recovery, exhaustion, non-EINTR.
    hook::reset();
    hook::openat_target_name = "create-ok.log";
    hook::openat_excluded_flags = O_CREAT;
    hook::openat_errno = EINTR;
    hook::openat_fail_count = 2;
    {
        aegis::EventRecorder recorder(c1);
        recorder.record(make_event("reopened-after-eintr"));
    }
    CHECK(hook::openat_calls.load() == 3);
    CHECK((valid_ids(c1, valid) ==
           std::vector<std::string>{"created-after-eintr", "reopened-after-eintr"}) && valid);
    CHECK(count_open_fds() == fds_before);

    hook::reset();
    hook::openat_target_name = "create-ok.log";
    hook::openat_excluded_flags = O_CREAT;
    hook::openat_errno = EINTR;
    hook::openat_fail_count = 8;
    caught_errno = 0;
    try {
        aegis::EventRecorder recorder(c1);
    } catch (const std::system_error& e) {
        caught_errno = e.code().value();
    }
    CHECK(caught_errno == EINTR);
    CHECK(hook::openat_calls.load() == 8);
    CHECK((valid_ids(c1, valid) ==
           std::vector<std::string>{"created-after-eintr", "reopened-after-eintr"}) && valid);
    CHECK(count_open_fds() == fds_before);

    hook::reset();
    hook::openat_target_name = "create-ok.log";
    hook::openat_excluded_flags = O_CREAT;
    hook::openat_errno = EACCES;
    hook::openat_fail_count = 5;
    caught_errno = 0;
    try {
        aegis::EventRecorder recorder(c1);
    } catch (const std::system_error& e) {
        caught_errno = e.code().value();
    }
    CHECK(caught_errno == EACCES);
    CHECK(hook::openat_calls.load() == 1);
    CHECK((valid_ids(c1, valid) ==
           std::vector<std::string>{"created-after-eintr", "reopened-after-eintr"}) && valid);
    CHECK(count_open_fds() == fds_before);

    hook::reset();
}

}  // namespace

int main() {
    ::alarm(240);  // overall watchdog: a hang is a failure

    char pattern[] = "/tmp/aegis-event-test-XXXXXX";
    REQUIRE(::mkdtemp(pattern) != nullptr);
    base = pattern;

    test_basic_and_original_behaviour();
    test_exclusive_lifetime_lock();
    test_creation_mode_ignores_umask();
    test_path_validation();
    test_file_types_never_block();
    test_parent_directory_trust();
    test_existing_file_requirements();
    test_directory_entry_must_be_synchronized();
    test_incomplete_tail_is_refused();
    test_log_changes_after_open_disable_the_recorder();
    test_rejected_records_leave_the_log_intact();
    test_partial_write_is_rolled_back();
    test_success_means_synced();
    test_short_writes_complete_the_record();
    test_eintr_is_retried();
    test_zero_progress_is_a_failure();
    test_disk_full_is_rolled_back();
    test_rollback_must_be_synchronized();
    test_unrecoverable_partial_write_disables_the_recorder();
    test_writers_do_not_interleave();
    test_interrupted_system_calls();
    test_openat_eintr_recovery();
    test_moves();

    std::error_code ignored;
    fs::remove_all(base, ignored);
    return aegis_test::finish("event_recorder tests");
}
