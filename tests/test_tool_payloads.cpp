// Malformed directory records and worker responses. Needs no kernel isolation.
#include "isolated_read_executor.hpp"
#include "test_check.hpp"
#include "unique_fd.hpp"

#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>

using aegis::ReadResult;
using aegis::StatWire;

namespace {

// One linux_dirent64 record; length 0 means "the correct aligned length".
std::string record(const std::string& name, std::uint16_t length = 0,
                   bool terminated = true) {
    const std::size_t natural = (19 + name.size() + 1 + 7) / 8 * 8;
    std::string out(natural, terminated ? '\0' : 'x');
    const std::uint16_t stated = length ? length : static_cast<std::uint16_t>(natural);
    std::memcpy(out.data() + 16, &stated, sizeof(stated));
    out[18] = 8;
    std::memcpy(out.data() + 19, name.data(), name.size());
    return out;
}

bool accepts(const std::string& buffer) {
    ReadResult payload;
    std::size_t count = 0;
    return aegis::append_directory_records(buffer.data(), buffer.size(), payload, count);
}

ReadResult payload(const std::string& content) {
    ReadResult result;
    result.ok = true;
    result.content = content;
    return result;
}

ReadResult stat_payload(const StatWire& wire) {
    return payload(std::string(reinterpret_cast<const char*>(&wire), sizeof(wire)));
}

void test_records() {
    CHECK(accepts(record("a") + record("bb")));
    CHECK(!accepts(std::string(10, '\0')));               // short header
    CHECK(!accepts(record("a", 8)));                       // length below header
    CHECK(!accepts(record("a", 4096)));                    // past the buffer
    CHECK(!accepts(record("a", 23)));                      // misaligned
    CHECK(!accepts(record("abcd", 0, false)));             // unterminated name
    CHECK(!accepts(record("")));
    CHECK(!accepts(record("a/b")));
    CHECK(!accepts(record(std::string(256, 'n'))));
    CHECK(!accepts(record("ok") + record("bad", 4096)));   // later record
}

void test_list_payload() {
    using namespace std::string_literals;
    CHECK(aegis::parse_list_payload(payload("fa\0db\0"s)).entries.size() == 2);
    for (const std::string& bad :
         {"fa"s, "za\0"s, "f\0"s, "f.\0"s, "f..\0"s, "fa/b\0"s,
          "f"s + std::string(256, 'n') + "\0"s, std::string(64 * 1024 + 1, 'f')}) {
        const auto result = aegis::parse_list_payload(payload(bad));
        CHECK(!result.ok && result.entries.empty());
    }
    std::string many;
    for (int i = 0; i < 1001; ++i) many += "fa\0"s;
    CHECK(!aegis::parse_list_payload(payload(many)).ok);
    ReadResult failed = payload("fa\0"s);
    failed.ok = false;
    CHECK(!aegis::parse_list_payload(failed).ok);
}

void test_stat_payload() {
    const StatWire good{S_IFREG | 04755, 0, 5, -1};
    const auto parsed = aegis::parse_stat_payload(stat_payload(good));
    CHECK(parsed.ok && parsed.metadata.mode == 0755 && parsed.metadata.size == 5);

    for (const StatWire& bad :
         {StatWire{S_IFREG | 0600, 1, 5, 0},               // reserved field
          StatWire{S_IFIFO | 0600, 0, 0, 0},               // wrong type
          StatWire{S_IFREG | 0x10000U, 0, 0, 0},           // unknown mode bits
          StatWire{S_IFREG | 0600, 0, UINT64_MAX, 0}}) {   // negative off_t
        CHECK(!aegis::parse_stat_payload(stat_payload(bad)).ok);
    }
    auto wrong = stat_payload(good);
    wrong.content.pop_back();
    CHECK(!aegis::parse_stat_payload(wrong).ok);
    wrong = stat_payload(good);
    wrong.content.push_back('\0');
    CHECK(!aegis::parse_stat_payload(wrong).ok);
    wrong = stat_payload(good);
    wrong.truncated = true;
    CHECK(!aegis::parse_stat_payload(wrong).ok);
}

void test_isolated_limit_prechecks() {
    using namespace std::chrono_literals;
    const aegis::UniqueFd fd(::open("/dev/null", O_RDONLY | O_CLOEXEC));
    REQUIRE(fd.valid());
    const auto noop = [](int) { return ReadResult{}; };

    // Out-of-range limits fail closed before fork() with EINVAL.
    for (int which = 0; which < 10; ++which) {
        aegis::Limits bad;
        switch (which) {
            case 0: bad.cpu_seconds = {aegis::MIN_CPU_SECONDS - 1, true}; break;
            case 1: bad.cpu_seconds = {aegis::MAX_CPU_SECONDS + 1, true}; break;
            case 2: bad.memory_mb = {aegis::MIN_MEMORY_MB - 1, true}; break;
            case 3: bad.memory_mb = {aegis::MAX_MEMORY_MB + 1, true}; break;
            case 4: bad.max_processes = {aegis::MIN_MAX_PROCESSES - 1, true}; break;
            case 5: bad.max_processes = {aegis::MAX_MAX_PROCESSES + 1, true}; break;
            case 6: bad.max_file_size_kb = {aegis::MIN_MAX_FILE_SIZE_KB - 1, true}; break;
            case 7: bad.max_file_size_kb = {aegis::MAX_MAX_FILE_SIZE_KB + 1, true}; break;
            case 8: bad.max_open_files = {aegis::MIN_MAX_OPEN_FILES - 1, true}; break;
            case 9: bad.max_open_files = {aegis::MAX_MAX_OPEN_FILES + 1, true}; break;
        }
        const auto res = aegis::run_isolated(
            fd.get(), bad, aegis::WorkerProfile::Read, noop, 1s);
        CHECK(!res.ok && res.error == EINVAL && res.content.empty());
    }

    // Required limits above inherited hard limits fail closed before fork() with EPERM.
    const auto check_hard = [&](int resource, rlim_t cap, const aegis::Limits& lim) {
        const pid_t p = ::fork();
        REQUIRE(p >= 0);
        if (p == 0) {
            const struct rlimit low{cap, cap};
            if (::setrlimit(resource, &low) != 0) _exit(90);
            const auto res = aegis::run_isolated(
                fd.get(), lim, aegis::WorkerProfile::Read, noop, 1s);
            _exit((!res.ok && res.error == EPERM && res.content.empty()) ? 0 : 1);
        }
        int st = 0;
        REQUIRE(::waitpid(p, &st, 0) == p);
        return WIFEXITED(st) && WEXITSTATUS(st) == 0;
    };
    { aegis::Limits l; l.max_open_files = {32, true}; CHECK(check_hard(RLIMIT_NOFILE, 24, l)); }
    { aegis::Limits l; l.cpu_seconds = {2, true}; CHECK(check_hard(RLIMIT_CPU, 1, l)); }
    { aegis::Limits l; l.max_file_size_kb = {16, true}; CHECK(check_hard(RLIMIT_FSIZE, 4096, l)); }
    { aegis::Limits l; l.memory_mb = {512, true}; CHECK(check_hard(RLIMIT_AS, 256ULL * 1024ULL * 1024ULL, l)); }
}

}  // namespace

int main() {
    test_records();
    test_list_payload();
    test_stat_payload();
    test_isolated_limit_prechecks();
    return aegis_test::finish("tool payload tests");
}
