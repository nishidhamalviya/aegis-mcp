#include "database_types.hpp"
#include "test_check.hpp"

#include <sys/random.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

using aegis::DatabaseAuditContext;
using aegis::DatabaseAuditKey;
using aegis::DatabaseParameter;
using aegis::Sha256Digest;

// Test-local getrandom() interposer for deterministic EINTR, transient EAGAIN,
// short-read, zero-read, and persistent-failure tests. Matches the pattern
// used in tests/test_read_executor.cpp (no test hooks in production code).
struct RandomInject {
    bool active = false;
    int eintr_count = 0;
    int eagain_count = 0;
    int fail_errno = 0;
    bool return_zero = false;
    std::size_t max_chunk = 0;
    int calls = 0;
};
RandomInject rng_inject;

struct RandomInjectScope {
    RandomInjectScope() { rng_inject = RandomInject{}; rng_inject.active = true; }
    ~RandomInjectScope() { rng_inject = RandomInject{}; }
};

}  // namespace

extern "C" ssize_t getrandom(void* buf, size_t buflen, unsigned int flags) {
    if (!rng_inject.active) {
        return static_cast<ssize_t>(::syscall(SYS_getrandom, buf, buflen, flags));
    }
    ++rng_inject.calls;
    if (rng_inject.eintr_count > 0) {
        --rng_inject.eintr_count;
        errno = EINTR;
        return -1;
    }
    if (rng_inject.eagain_count > 0) {
        --rng_inject.eagain_count;
        errno = EAGAIN;
        return -1;
    }
    if (rng_inject.fail_errno != 0) {
        errno = rng_inject.fail_errno;
        return -1;
    }
    if (rng_inject.return_zero) {
        return 0;
    }
    const size_t ask =
        (rng_inject.max_chunk > 0 && buflen > rng_inject.max_chunk)
            ? rng_inject.max_chunk
            : buflen;
    return static_cast<ssize_t>(::syscall(SYS_getrandom, buf, ask, flags));
}

namespace {

std::string hex(const Sha256Digest& digest) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(digest.size() * 2);
    for (const std::uint8_t b : digest) {
        out.push_back(HEX[(b >> 4) & 0x0fu]);
        out.push_back(HEX[b & 0x0fu]);
    }
    return out;
}

std::vector<std::uint8_t> bytes(const std::string& s) {
    return std::vector<std::uint8_t>(s.begin(), s.end());
}

std::vector<std::uint8_t> from_hex(const std::string& h) {
    std::vector<std::uint8_t> out;
    for (std::size_t i = 0; i < h.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>(std::stoul(h.substr(i, 2), nullptr, 16)));
    }
    return out;
}

void test_limits() {
    CHECK(aegis::MAX_DATABASE_BYTES == 16ULL * 1024ULL * 1024ULL);
    CHECK(aegis::MAX_SQL_BYTES == 16ULL * 1024ULL);
    CHECK(aegis::MAX_SQL_PARAMETERS == 64ULL);
    CHECK(aegis::MAX_PARAMETER_BYTES == 64ULL * 1024ULL);
    CHECK(aegis::MAX_TOTAL_PARAMETER_BYTES == 256ULL * 1024ULL);
    CHECK(aegis::MAX_RESULT_ROWS == 1000ULL);
    CHECK(aegis::MAX_RESULT_COLUMNS == 32ULL);
    CHECK(aegis::MAX_CELL_BYTES == 64ULL * 1024ULL);
    CHECK(aegis::MAX_RESULT_BYTES == 1ULL * 1024ULL * 1024ULL);
    CHECK(aegis::DATABASE_TIMEOUT == std::chrono::milliseconds{500});
}

void test_sha256_and_hmac_vectors() {
    // FIPS 180-4 SHA-256 test vectors.
    CHECK(hex(aegis::sha256(nullptr, 0)) ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    {
        const auto m = bytes("abc");
        CHECK(hex(aegis::sha256(m.data(), m.size())) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
    {
        const auto m = bytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        CHECK(hex(aegis::sha256(m.data(), m.size())) ==
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }
    {
        const auto m = bytes(
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
            "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu");
        CHECK(hex(aegis::sha256(m.data(), m.size())) ==
              "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");
    }
    {
        const std::vector<std::uint8_t> m(1000000, 'a');
        CHECK(hex(aegis::sha256(m.data(), m.size())) ==
              "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    // SHA-256 block-boundary lengths (55, 56, 63, 64, 65, 119, 120, 128).
    struct Boundary { std::size_t len; const char* digest; };
    const Boundary boundaries[] = {
        {55,  "5f25f149aa92e3e13093aed8216072fae623f35e26ca605b6cce17e04b7ccf44"},
        {56,  "301c69927f1603720c9f847b7e5e3bef77a7b9f75344490fe9039f13c36b842a"},
        {63,  "939765b120205cbedae2ed31256b1967c38b6bdd9b0220535224cbc0b906d333"},
        {64,  "cc7321cce5e4409bd8077d58422e1214969059bbd40b4eeb0de0a642f40f7282"},
        {65,  "b8de0db62b6c87db61345504a8038bf973d987e8d2111abd8beb407c0bf3d9db"},
        {119, "a96851d641310ce032ff832b6f08125878deed2a825fe515dd1ba414afe95f7e"},
        {120, "60ec7f280e45d0c7bf77b70ff16958b1c1701a9fb7faa12b798207cf120ec6ee"},
        {128, "349d65e9ba1de7b0a13f9a3eadcc5b0202f15d6008fe9477f2a7b80f6194b20f"},
    };
    for (const Boundary& b : boundaries) {
        const std::vector<std::uint8_t> m(b.len, 'Z');
        CHECK(hex(aegis::sha256(m.data(), m.size())) == b.digest);
    }

    // RFC 4231 HMAC-SHA256 Test Cases 1-7.
    {
        const std::vector<std::uint8_t> key(20, 0x0b);
        const auto data = bytes("Hi There");
        CHECK(hex(aegis::hmac_sha256(key.data(), key.size(), data.data(), data.size())) ==
              "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    }
    {
        const auto key = bytes("Jefe");
        const auto data = bytes("what do ya want for nothing?");
        CHECK(hex(aegis::hmac_sha256(key.data(), key.size(), data.data(), data.size())) ==
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }
    {
        const std::vector<std::uint8_t> key(20, 0xaa);
        const std::vector<std::uint8_t> data(50, 0xdd);
        CHECK(hex(aegis::hmac_sha256(key.data(), key.size(), data.data(), data.size())) ==
              "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
    }
    {
        const auto key = from_hex("0102030405060708090a0b0c0d0e0f10111213141516171819");
        const std::vector<std::uint8_t> data(50, 0xcd);
        CHECK(hex(aegis::hmac_sha256(key.data(), key.size(), data.data(), data.size())) ==
              "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
    }
    {
        const std::vector<std::uint8_t> key(20, 0x0c);
        const auto data = bytes("Test With Truncation");
        CHECK(hex(aegis::hmac_sha256(key.data(), key.size(), data.data(), data.size())).substr(0, 32) ==
              "a3b6167473100ee06e0c796c2955552b");
    }
    {
        const std::vector<std::uint8_t> key(131, 0xaa);
        const auto data = bytes("Test Using Larger Than Block-Size Key - Hash Key First");
        CHECK(hex(aegis::hmac_sha256(key.data(), key.size(), data.data(), data.size())) ==
              "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }
    {
        const std::vector<std::uint8_t> key(131, 0xaa);
        const auto data = bytes(
            "This is a test using a larger than block-size key and a larger than "
            "block-size data. The key needs to be hashed before being used by the "
            "HMAC algorithm.");
        CHECK(hex(aegis::hmac_sha256(key.data(), key.size(), data.data(), data.size())) ==
              "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
    }

    // Key block boundaries (empty, 64, 65).
    CHECK(hex(aegis::hmac_sha256(nullptr, 0, nullptr, 0)) ==
          "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad");
    {
        const std::vector<std::uint8_t> k64(64, 0x42);
        const std::vector<std::uint8_t> k65(65, 0x42);
        const std::vector<std::uint8_t> data(64, 0x24);
        CHECK(hex(aegis::hmac_sha256(k64.data(), k64.size(), data.data(), data.size())) ==
              "3691c90dd57dc64336912254bc27eb336a46ca6fad0987d11776b3696de31531");
        CHECK(hex(aegis::hmac_sha256(k65.data(), k65.size(), data.data(), data.size())) ==
              "0c6fe8cf0bf87bb5e4a983db6cf298831ff4163141954e320be00c75efa8799e");
    }

    // Null pointer with non-zero length must throw std::invalid_argument (no UB).
    bool threw = false;
    try { (void)aegis::sha256(nullptr, 1); } catch (const std::invalid_argument&) { threw = true; }
    CHECK(threw);
    threw = false;
    try { (void)aegis::hmac_sha256(nullptr, 1, nullptr, 0); } catch (const std::invalid_argument&) { threw = true; }
    CHECK(threw);
    threw = false;
    try { (void)aegis::hmac_sha256(nullptr, 0, nullptr, 1); } catch (const std::invalid_argument&) { threw = true; }
    CHECK(threw);
}

void test_audit_context_and_fork_isolation() {
    std::string error;
    auto c1 = DatabaseAuditContext::create(error);
    auto c2 = DatabaseAuditContext::create(error);
    REQUIRE(c1.has_value() && c1->valid());
    REQUIRE(c2.has_value() && c2->valid());

    const std::string d1 = c1->digest("SELECT ?", {std::string("value")});
    CHECK(d1.size() == std::string("hmac-sha256:").size() + 64);
    CHECK(d1.rfind("hmac-sha256:", 0) == 0);
    // Stable for lifetime of context; distinct across contexts.
    CHECK(d1 == c1->digest("SELECT ?", {std::string("value")}));
    CHECK(d1 != c2->digest("SELECT ?", {std::string("value")}));

    // Concurrent digest calls against one context.
    std::atomic<bool> ok{true};
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([&]() {
            for (int i = 0; i < 200; ++i) {
                if (c1->digest("SELECT ?", {std::string("value")}) != d1) {
                    ok.store(false);
                }
            }
        });
    }
    for (auto& th : threads) th.join();
    CHECK(ok.load());

    // Fork isolation: MADV_WIPEONFORK must zero the child's key page, so the
    // child's digest must differ from the parent's digest.
    int pfd[2];
    REQUIRE(::pipe(pfd) == 0);
    const pid_t pid = ::fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        ::close(pfd[0]);
        const std::string child_digest = c1->digest("SELECT ?", {std::string("value")});
        const DatabaseAuditKey zero_key{};
        const std::string zero_digest =
            aegis::compute_database_query_digest(zero_key, "SELECT ?", {std::string("value")});
        const char verdict = (child_digest != d1 && child_digest == zero_digest) ? 'W' : 'L';
        const ssize_t ignored = ::write(pfd[1], &verdict, 1);
        (void)ignored;
        ::close(pfd[1]);
        _exit(0);
    }
    ::close(pfd[1]);
    char verdict = 'L';
    CHECK(::read(pfd[0], &verdict, 1) == 1);
    ::close(pfd[0]);
    int status = 0;
    CHECK(::waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK_MSG(verdict == 'W', "MADV_WIPEONFORK must wipe key page in forked child");

    // Move semantics and self-move safety.
    DatabaseAuditContext* self_ptr = &*c1;
    *c1 = std::move(*self_ptr);
    CHECK(c1->valid());
    CHECK(c1->digest("SELECT ?", {std::string("value")}) == d1);

    DatabaseAuditContext moved(std::move(*c1));
    CHECK(!c1->valid());
    CHECK(moved.valid());
    CHECK(moved.digest("SELECT ?", {std::string("value")}) == d1);
    bool threw = false;
    try { (void)c1->digest("SELECT 1", {}); } catch (const std::logic_error&) { threw = true; }
    CHECK(threw);
}

void test_random_failure_and_recovery() {
    DatabaseAuditKey key{};
    std::string error;

    // EINTR retry recovers.
    {
        RandomInjectScope scope;
        rng_inject.eintr_count = 3;
        CHECK(aegis::generate_database_audit_key(key));
        CHECK(rng_inject.calls >= 4);
    }
    // Transient EAGAIN recovers.
    {
        RandomInjectScope scope;
        rng_inject.eagain_count = 3;
        CHECK(aegis::generate_database_audit_key(key));
        CHECK(rng_inject.calls >= 4);
    }
    // Short reads complete the full 32-byte key.
    {
        RandomInjectScope scope;
        rng_inject.max_chunk = 7;
        CHECK(aegis::generate_database_audit_key(key));
        CHECK(rng_inject.calls >= 5);
    }
    // Persistent EAGAIN fails closed and zeroes output.
    {
        RandomInjectScope scope;
        rng_inject.eagain_count = 100;
        key.fill(0x5a);
        CHECK(!aegis::generate_database_audit_key(key));
        CHECK(key == DatabaseAuditKey{});
    }
    // Hard error fails closed on both key generation and DatabaseAuditContext::create.
    {
        RandomInjectScope scope;
        rng_inject.fail_errno = EIO;
        key.fill(0xa5);
        CHECK(!aegis::generate_database_audit_key(key));
        CHECK(key == DatabaseAuditKey{});
        CHECK(!DatabaseAuditContext::create(error).has_value());
        CHECK(!error.empty());
    }
    // Zero return from getrandom fails closed.
    {
        RandomInjectScope scope;
        rng_inject.return_zero = true;
        key.fill(0x3c);
        CHECK(!aegis::generate_database_audit_key(key));
        CHECK(key == DatabaseAuditKey{});
    }
}

void test_digest_properties_and_zeroization() {
    DatabaseAuditKey k1{};
    DatabaseAuditKey k2{};
    REQUIRE(aegis::generate_database_audit_key(k1));
    REQUIRE(aegis::generate_database_audit_key(k2));
    CHECK(k1 != k2);
    CHECK(k1 != DatabaseAuditKey{});

    // Type separation: null vs int(0) vs real(0.0) vs text("0").
    const std::string d_null = aegis::compute_database_query_digest(k1, "SELECT ?", {std::monostate{}});
    const std::string d_int = aegis::compute_database_query_digest(k1, "SELECT ?", {std::int64_t{0}});
    const std::string d_real = aegis::compute_database_query_digest(k1, "SELECT ?", {0.0});
    const std::string d_neg_zero = aegis::compute_database_query_digest(k1, "SELECT ?", {-0.0});
    const std::string d_text = aegis::compute_database_query_digest(k1, "SELECT ?", {std::string("0")});
    CHECK(d_null != d_int);
    CHECK(d_null != d_real);
    CHECK(d_null != d_text);
    CHECK(d_int != d_real);
    CHECK(d_int != d_text);
    CHECK(d_real != d_text);
    // Documented deterministic IEEE-754 bit-pattern behavior for -0.0 vs +0.0.
    CHECK(d_real != d_neg_zero);
    CHECK(d_neg_zero == aegis::compute_database_query_digest(k1, "SELECT ?", {-0.0}));

    // Order and length-prefix sensitivity.
    CHECK(aegis::compute_database_query_digest(k1, "SELECT ?, ?", {std::string("a"), std::string("b")}) !=
          aegis::compute_database_query_digest(k1, "SELECT ?, ?", {std::string("b"), std::string("a")}));
    CHECK(aegis::compute_database_query_digest(k1, "SELECT ?, ?", {std::string("ab"), std::string("c")}) !=
          aegis::compute_database_query_digest(k1, "SELECT ?, ?", {std::string("a"), std::string("bc")}));

    // Raw SQL and secret parameter values must never appear in the digest.
    const std::string secret_sql = "SELECT secret_column FROM payroll WHERE ssn = ?";
    const std::string secret_param = "super-sensitive-value-12345";
    const std::string d_secret = aegis::compute_database_query_digest(k1, secret_sql, {secret_param});
    CHECK(d_secret.find("secret_column") == std::string::npos);
    CHECK(d_secret.find("payroll") == std::string::npos);
    CHECK(d_secret.find(secret_param) == std::string::npos);

    // Explicit zeroization of SSO and heap strings and parameter vectors.
    std::string sso = "secret12";
    aegis::secure_wipe_string(sso);
    CHECK(sso.empty());
    std::string heap(128, 'S');
    aegis::secure_wipe_string(heap);
    CHECK(heap.empty());

    std::vector<DatabaseParameter> params = {std::string("secret-param"), std::int64_t{42}, 3.5};
    aegis::secure_wipe_parameters(params);
    CHECK(params.empty());
}

void test_parameter_validation_and_utf8() {
    std::vector<DatabaseParameter> out;
    std::size_t total = 0;
    std::string error;

    // Valid mixed types including multibyte UTF-8.
    const nlohmann::json mixed = nlohmann::json::array({
        nullptr,
        std::int64_t{-42},
        std::numeric_limits<std::int64_t>::max(),
        std::numeric_limits<std::int64_t>::min(),
        3.14159,
        std::string("h\xc3\xa9llo \xe4\xb8\x96\xe7\x95\x8c \xf0\x9f\x98\x80")
    });
    REQUIRE(aegis::validate_database_parameters(mixed, out, total, error));
    CHECK(out.size() == 6);
    CHECK(total == 0 + 8 + 8 + 8 + 8 + std::get<std::string>(out[5]).size());

    // Boundaries: 64/65 params, 64 KiB/64 KiB+1 param, 256 KiB/256 KiB+1 total.
    nlohmann::json max_count = nlohmann::json::array();
    for (std::size_t i = 0; i < aegis::MAX_SQL_PARAMETERS; ++i) max_count.push_back(nullptr);
    CHECK(aegis::validate_database_parameters(max_count, out, total, error));
    max_count.push_back(nullptr);
    CHECK(!aegis::validate_database_parameters(max_count, out, total, error));
    CHECK(out.empty());

    const std::string max_param(aegis::MAX_PARAMETER_BYTES, 'a');
    CHECK(aegis::validate_database_parameters(nlohmann::json::array({max_param}), out, total, error));
    CHECK(total == aegis::MAX_PARAMETER_BYTES);
    CHECK(!aegis::validate_database_parameters(
        nlohmann::json::array({std::string(aegis::MAX_PARAMETER_BYTES + 1, 'a')}), out, total, error));
    CHECK(out.empty());

    nlohmann::json max_total = nlohmann::json::array({max_param, max_param, max_param, max_param});
    CHECK(aegis::validate_database_parameters(max_total, out, total, error));
    CHECK(total == aegis::MAX_TOTAL_PARAMETER_BYTES);
    max_total.push_back("x");
    CHECK(!aegis::validate_database_parameters(max_total, out, total, error));
    CHECK(out.empty());

    // Rejected types: bool, object, array, binary/BLOB, uint64 > INT64_MAX, NaN, Inf, NUL.
    CHECK(!aegis::validate_database_parameters(nlohmann::json::object(), out, total, error));
    CHECK(!aegis::validate_database_parameters(nlohmann::json::array({true}), out, total, error));
    CHECK(!aegis::validate_database_parameters(nlohmann::json::array({false}), out, total, error));
    CHECK(!aegis::validate_database_parameters(nlohmann::json::array({nlohmann::json::object()}), out, total, error));
    CHECK(!aegis::validate_database_parameters(nlohmann::json::array({nlohmann::json::array()}), out, total, error));
    CHECK(!aegis::validate_database_parameters(
        nlohmann::json::array({nlohmann::json::binary({1, 2, 3})}), out, total, error));
    CHECK(!aegis::validate_database_parameters(
        nlohmann::json::array({static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) + 1ULL}),
        out, total, error));
    CHECK(!aegis::validate_database_parameters(
        nlohmann::json::array({std::numeric_limits<std::uint64_t>::max()}), out, total, error));
    CHECK(!aegis::validate_database_parameters(
        nlohmann::json::array({std::numeric_limits<double>::quiet_NaN()}), out, total, error));
    CHECK(!aegis::validate_database_parameters(
        nlohmann::json::array({std::numeric_limits<double>::infinity()}), out, total, error));
    CHECK(!aegis::validate_database_parameters(
        nlohmann::json::array({-std::numeric_limits<double>::infinity()}), out, total, error));
    CHECK(!aegis::validate_database_parameters(
        nlohmann::json::array({std::string("a\0b", 3)}), out, total, error));

    // Invalid UTF-8 sequences (overlong, surrogate, > U+10FFFF, truncated, continuation).
    const std::vector<std::string> bad_utf8 = {
        std::string("\xc0\xaf", 2),
        std::string("\xe0\x80\xaf", 3),
        std::string("\xed\xa0\x80", 3),
        std::string("\xf0\x80\x80\xaf", 4),
        std::string("\xf4\x90\x80\x80", 4),
        std::string("\xe2\x82", 2),
        std::string("\x80", 1),
        std::string("\xff", 1),
    };
    for (const std::string& bad : bad_utf8) {
        CHECK(!aegis::is_valid_utf8(bad));
        CHECK(!aegis::validate_database_parameters(nlohmann::json::array({bad}), out, total, error));
        CHECK(out.empty());
    }

    // Control-character helper checks.
    CHECK(aegis::has_ascii_control(std::string("/tmp/a\nb", 8)));
    CHECK(aegis::has_ascii_control(std::string("/tmp/a\rb", 8)));
    CHECK(aegis::has_ascii_control(std::string("/tmp/a\tb", 8)));
    CHECK(aegis::has_ascii_control(std::string("/tmp/a\x1b""b", 8)));
    CHECK(aegis::has_ascii_control(std::string("/tmp/a\x7f""b", 8)));
    CHECK(aegis::has_ascii_control(std::string("/tmp/a\0b", 8)));
    CHECK(!aegis::has_ascii_control("/tmp/valid-file_1.db"));
}

}  // namespace

int main() {
    test_limits();
    test_sha256_and_hmac_vectors();
    test_audit_context_and_fork_isolation();
    test_random_failure_and_recovery();
    test_digest_properties_and_zeroization();
    test_parameter_validation_and_utf8();
    return aegis_test::finish("database_types tests");
}
