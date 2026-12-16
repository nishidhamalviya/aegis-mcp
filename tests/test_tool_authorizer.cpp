// Authorizer and read-capability tests.
//
// The authorizer must decide from what the filesystem really contains (resolved
// beneath a verified directory descriptor), never from how a path string is spelled.
#include "read_capability.hpp"
#include "read_executor.hpp"
#include "test_check.hpp"
#include "tool_authorizer.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using aegis::Decision;
using Result = aegis::AuthorizationResult;

// AuthorizationResult can be neither built nor altered from non-friend code. These
// are concepts so that an inaccessible member is "false" instead of a hard error.
template <class T>
concept ExposesFields = requires(T t) { t.grant_; } || requires(T t) { t.reason_; } ||
                        requires(T t) { t.resource_labels_; } ||
                        requires(T t) { t.normalized_arguments_; };
template <class T>
concept TemporaryGivesView = requires(T t) { std::move(t).grant(); } ||
                             requires(T t) { std::move(t).reason(); } ||
                             requires(T t) { std::move(t).resource_labels(); } ||
                             requires(T t) { std::move(t).normalized_arguments(); };

static_assert(!ExposesFields<Result>);
static_assert(!TemporaryGivesView<Result>);
static_assert(!std::is_default_constructible_v<Result>);
static_assert(!std::is_copy_constructible_v<Result>);
static_assert(!std::is_copy_assignable_v<Result>);
static_assert(!std::is_aggregate_v<Result>);
static_assert(!std::is_constructible_v<Result, std::string>);
static_assert(!std::is_constructible_v<Result, aegis::ReadGrant, nlohmann::json,
                                       std::vector<std::string>, std::string>);
static_assert(std::is_nothrow_move_constructible_v<Result>);
static_assert(std::is_nothrow_move_assignable_v<Result>);
static_assert(std::is_same_v<decltype(std::declval<Result&>().grant()),
                             const aegis::ReadGrant*>);
static_assert(std::is_same_v<decltype(std::declval<Result&>().reason()), const std::string&>);

// The capability boundary, checked at compile time from non-friend code.
static_assert(!std::is_default_constructible_v<aegis::ReadGrant>);
static_assert(!std::is_copy_constructible_v<aegis::ReadGrant>);
static_assert(!std::is_copy_assignable_v<aegis::ReadGrant>);
static_assert(!std::is_aggregate_v<aegis::ReadGrant>);
static_assert(!std::is_constructible_v<aegis::ReadGrant, aegis::UniqueFd, std::string,
                                       std::string>);
static_assert(std::is_nothrow_move_constructible_v<aegis::ReadGrant>);
static_assert(std::is_nothrow_move_assignable_v<aegis::ReadGrant>);

namespace {

std::string base;  // private scratch directory for the whole test

void write_text(const std::string& path, const std::string& text) {
    std::ofstream(path, std::ios::binary) << text;
}

aegis::AllowedDir identity_of(const std::string& path) {
    struct stat info {};
    REQUIRE(::stat(path.c_str(), &info) == 0);
    return {path, info.st_dev, info.st_ino};
}

aegis::Policy policy_for(const std::vector<std::string>& directories) {
    aegis::Policy policy;
    policy.read_only = std::vector<aegis::AllowedDir>{};
    for (const std::string& d : directories) policy.read_only->push_back(identity_of(d));
    return policy;
}

aegis::AuthorizationResult authorize(const std::string& tool, const nlohmann::json& arguments,
                                     const aegis::Policy& policy) {
    aegis::ToolRequest request;
    request.tool = tool;
    request.arguments = arguments;
    return aegis::authorize_tool(request, policy);
}

aegis::AuthorizationResult read_path(const std::string& path, const aegis::Policy& policy) {
    return authorize("filesystem.read", {{"path", path}}, policy);
}

// Reads through the grant and returns the file's text; "<failed:ERRNO>" otherwise.
std::string text_of(const aegis::ReadGrant& grant) {
    const aegis::ReadResult read = aegis::read_bounded(grant);
    if (!read.ok) return "<failed:" + std::to_string(read.error) + ">";
    return read.content;
}

std::string read_through(const aegis::AuthorizationResult& result) {
    REQUIRE(result.grant() != nullptr);
    return text_of(*result.grant());
}

bool consistent(const Result& result) {
    return (result.decision() == Decision::Allow) == (result.grant() != nullptr);
}

std::size_t open_descriptors() {
    std::size_t count = 0;
    for (const auto& entry : fs::directory_iterator("/proc/self/fd")) {
        (void)entry;
        ++count;
    }
    return count;
}

void expect_moved_from(const Result& result) {
    CHECK(consistent(result));
    CHECK(result.decision() == Decision::Deny);
    CHECK(result.grant() == nullptr);
    CHECK(result.reason().empty());
    CHECK(result.resource_labels().empty());
    CHECK(result.normalized_arguments().is_null());
}

void expect_deny(const std::string& path, const aegis::Policy& policy, const std::string& what) {
    const aegis::AuthorizationResult result = read_path(path, policy);
    CHECK_MSG(consistent(result), "decision and grant must agree: " + what);
    CHECK_MSG(result.decision() == Decision::Deny, "should deny: " + what);
    CHECK_MSG(result.grant() == nullptr, "a denial must carry no grant: " + what);
    CHECK_MSG(result.resource_labels().empty(), "a denial must carry no resource labels: " + what);
    CHECK_MSG(!result.reason().empty(), "a denial must say why: " + what);
}

constexpr const char* UNIFORM =
    "target is not a regular file reachable inside a verified read-only scope";

struct Fixture {
    std::string scope;    // the permitted directory
    std::string outside;  // a sibling directory the policy does not grant
    aegis::Policy policy;
};

Fixture make_fixture() {
    Fixture f;
    f.scope = base + "/scope";
    f.outside = base + "/outside";
    fs::create_directory(f.scope);
    fs::create_directory(f.outside);
    write_text(f.scope + "/report.txt", "report");
    fs::create_directory(f.scope + "/sub");
    write_text(f.scope + "/sub/nested.txt", "nested");
    write_text(f.outside + "/secret.txt", "secret");
    f.policy = policy_for({f.scope});
    return f;
}

void test_original_behaviour(const Fixture& f) {
    aegis::Policy unconfigured;
    expect_deny(f.scope + "/report.txt", unconfigured, "missing filesystem configuration");

    aegis::Policy empty;
    empty.read_only = std::vector<aegis::AllowedDir>{};
    expect_deny(f.scope + "/report.txt", empty, "empty scope list");

    const aegis::AuthorizationResult allowed = read_path(f.scope + "/report.txt", f.policy);
    CHECK(allowed.decision() == Decision::Allow);
    CHECK(allowed.normalized_arguments().at("path") == f.scope + "/report.txt");
    CHECK(!allowed.resource_labels().empty());
    CHECK(allowed.resource_labels().front() == "filesystem.read:" + f.scope);

    expect_deny(f.scope + "-other/file.txt", f.policy, "sibling-prefix path");

    // A sibling whose name is the scope's name plus characters that happen to spell an
    // existing file inside the scope. A bare string-prefix test would accept it and
    // then drop one character, silently authorizing a different file.
    write_text(f.scope + "Xreport.txt", "sibling file, not in scope");
    expect_deny(f.scope + "Xreport.txt", f.policy, "sibling file named scope + one character + name");
    fs::create_directory(f.scope + "X");
    write_text(f.scope + "X/report.txt", "sibling directory file");
    expect_deny(f.scope + "X/report.txt", f.policy, "sibling directory sharing the scope's name prefix");
    expect_deny(f.scope + "/../outside.txt", f.policy, "parent traversal");
    expect_deny("report.txt", f.policy, "relative path");

    const aegis::AuthorizationResult extra = authorize(
        "filesystem.read", {{"path", f.scope + "/report.txt"}, {"mode", "write"}}, f.policy);
    CHECK(extra.decision() == Decision::Deny);

    CHECK(authorize("shell.run", {{"path", f.scope + "/report.txt"}}, f.policy).decision() ==
          Decision::Deny);

    // A configured identity that does not match the directory on disk must deny.
    aegis::Policy wrong = f.policy;
    wrong.read_only->front().ino += 1;
    expect_deny(f.scope + "/report.txt", wrong, "mismatched configured inode");
    wrong = f.policy;
    wrong.read_only->front().dev += 1;
    expect_deny(f.scope + "/report.txt", wrong, "mismatched configured device");
}

void test_allow_returns_a_working_grant(const Fixture& f) {
    aegis::AuthorizationResult top = read_path(f.scope + "/report.txt", f.policy);
    CHECK(top.decision() == Decision::Allow);
    REQUIRE(top.grant() != nullptr);
    CHECK(read_through(top) == "report");

    const aegis::AuthorizationResult nested = read_path(f.scope + "/sub/nested.txt", f.policy);
    CHECK(nested.decision() == Decision::Allow);
    REQUIRE(nested.grant() != nullptr);
    CHECK(read_through(nested) == "nested");

}

void test_result_moves(const Fixture& f) {
    const std::string top = f.scope + "/report.txt";
    const std::string nested = f.scope + "/sub/nested.txt";
    const std::size_t before = open_descriptors();
    {
        // Move construction carries every field and leaves the source a Deny.
        Result source = read_path(top, f.policy);
        CHECK(consistent(source));
        Result moved = std::move(source);
        CHECK(consistent(moved));
        CHECK(moved.decision() == Decision::Allow);
        CHECK(moved.normalized_arguments().at("path") == top);
        CHECK(moved.resource_labels().size() == 1);
        CHECK(!moved.reason().empty());
        CHECK(read_through(moved) == "report");
        expect_moved_from(source);
        CHECK(open_descriptors() == before + 1);

        // Moving from a moved-from result stays a Deny.
        const Result again = std::move(source);
        CHECK(again.decision() == Decision::Deny && again.grant() == nullptr);

        // Allow over Allow closes the descriptor that was replaced.
        Result other = read_path(nested, f.policy);
        CHECK(open_descriptors() == before + 2);
        other = std::move(moved);
        CHECK(open_descriptors() == before + 1);
        CHECK(read_through(other) == "report");
        expect_moved_from(moved);

        // Self-move changes nothing.
        Result& alias = other;
        other = std::move(alias);
        CHECK(consistent(other));
        CHECK(read_through(other) == "report");

        // Deny over Allow removes the grant and closes its descriptor.
        Result denied = read_path(f.scope + "/missing", f.policy);
        other = std::move(denied);
        CHECK(consistent(other));
        CHECK(other.decision() == Decision::Deny);
        CHECK(other.reason() == UNIFORM);
        CHECK(open_descriptors() == before);
        expect_moved_from(denied);

        // Allow can be moved back into a moved-from result.
        denied = read_path(top, f.policy);
        CHECK(consistent(denied));
        CHECK(read_through(denied) == "report");
    }
    CHECK(open_descriptors() == before);
}

void test_symlinks(const Fixture& f) {
    fs::create_symlink(f.outside + "/secret.txt", f.scope + "/link_to_outside_file");
    expect_deny(f.scope + "/link_to_outside_file", f.policy, "symlink file to outside");

    fs::create_symlink(f.scope + "/report.txt", f.scope + "/link_to_inside_file");
    expect_deny(f.scope + "/link_to_inside_file", f.policy,
                "symlink file to a file that is itself inside the scope");

    fs::create_symlink(f.outside, f.scope + "/link_to_outside_dir");
    expect_deny(f.scope + "/link_to_outside_dir/secret.txt", f.policy, "symlinked directory");

    fs::create_symlink(f.scope + "/sub", f.scope + "/link_to_inside_dir");
    expect_deny(f.scope + "/link_to_inside_dir/nested.txt", f.policy,
                "symlinked directory that stays inside the scope");

    fs::create_symlink(f.scope + "/does-not-exist", f.scope + "/dangling");
    expect_deny(f.scope + "/dangling", f.policy, "dangling symlink");

    fs::create_symlink("/etc/passwd", f.scope + "/link_to_passwd");
    expect_deny(f.scope + "/link_to_passwd", f.policy, "symlink to /etc/passwd");

    fs::create_symlink("../outside/secret.txt", f.scope + "/relative_escape");
    expect_deny(f.scope + "/relative_escape", f.policy, "relative symlink escaping the scope");

    fs::create_symlink("/", f.scope + "/link_to_root");
    expect_deny(f.scope + "/link_to_root/etc/passwd", f.policy, "symlink to /");

    fs::create_symlink(f.scope + "/loop_b", f.scope + "/loop_a");
    fs::create_symlink(f.scope + "/loop_a", f.scope + "/loop_b");
    expect_deny(f.scope + "/loop_a", f.policy, "symlink loop");

    // The error must be identical for every cause: no existence oracle.
    const std::vector<std::string> causes = {
        f.scope + "/link_to_outside_file", f.scope + "/dangling",
        f.scope + "/nonexistent.txt",      f.scope + "/sub",
        f.scope + "/link_to_outside_dir/secret.txt"};
    for (const std::string& path : causes) {
        const aegis::AuthorizationResult result = read_path(path, f.policy);
        CHECK_MSG(result.reason() == UNIFORM, "uniform reason for " + path);
    }

    // The scope directory itself, or a parent of it, being a symlink is refused.
    fs::create_symlink(f.scope, base + "/scope_link");
    aegis::AllowedDir via_link = identity_of(f.scope);
    via_link.path = base + "/scope_link";
    aegis::Policy link_policy;
    link_policy.read_only = std::vector<aegis::AllowedDir>{via_link};
    expect_deny(base + "/scope_link/report.txt", link_policy, "scope configured through a symlink");

    fs::create_symlink(base, base + "/base_link");
    aegis::AllowedDir via_parent = identity_of(f.scope);
    via_parent.path = base + "/base_link/scope";
    aegis::Policy parent_policy;
    parent_policy.read_only = std::vector<aegis::AllowedDir>{via_parent};
    expect_deny(base + "/base_link/scope/report.txt", parent_policy,
                "scope path with a symlinked parent");
}

void test_unsafe_targets(const Fixture& f) {
    expect_deny(f.scope + "/nonexistent.txt", f.policy, "nonexistent target");
    expect_deny(f.scope + "/nonexistent/deeper/file.txt", f.policy, "nonexistent directories");
    expect_deny(f.scope + "/sub", f.policy, "directory target");
    expect_deny(f.scope, f.policy, "the scope directory itself");
    expect_deny(f.scope + "/", f.policy, "scope with trailing slash");
    expect_deny(f.scope + "/report.txt/", f.policy, "file with trailing slash");
    expect_deny(f.scope + "/report.txt/extra", f.policy, "path through a regular file");

    CHECK(::mkfifo((f.scope + "/pipe").c_str(), 0600) == 0);
    ::alarm(20);  // a regression that blocks on the FIFO must fail, not hang forever
    expect_deny(f.scope + "/pipe", f.policy, "FIFO target");
    ::alarm(0);
}

void test_lexical_rejections(const Fixture& f) {
    expect_deny("", f.policy, "empty path");
    expect_deny("/", f.policy, "root");
    expect_deny(f.scope + "//report.txt", f.policy, "empty component");
    expect_deny(f.scope + "/./report.txt", f.policy, "dot component");
    expect_deny(f.scope + "/sub/../report.txt", f.policy, "dot-dot that stays inside");
    expect_deny(f.scope + "/sub/..", f.policy, "trailing dot-dot");
    expect_deny(f.outside + "/secret.txt", f.policy, "existing file in an ungranted directory");
    expect_deny("/etc/passwd", f.policy, "/etc/passwd");
    expect_deny(f.scope + std::string("/report.txt\0", 12), f.policy, "trailing NUL");
    expect_deny(f.scope + std::string("/x\0/../../outside/secret.txt", 28), f.policy,
                "embedded NUL");
    expect_deny(f.scope + "/" + std::string(256, 'a'), f.policy, "256-byte component");
    expect_deny(f.scope + "/" + std::string(5000, 'a'), f.policy, "path over 4096 bytes");
    expect_deny("/proc/self/root/" + f.scope.substr(1) + "/report.txt", f.policy,
                "proc magic link path");
    expect_deny(f.scope + "/report.txt\n", f.policy, "trailing newline names a different file");
    expect_deny(f.scope + "/REPORT.TXT", f.policy, "different case");
}

void test_tool_names(const Fixture& f) {
    const nlohmann::json args = {{"path", f.scope + "/report.txt"}};
    const std::vector<std::string> not_enabled = {
        "database.query", "shell.run", "shell.exec", "filesystem.write", "filesystem.delete",
        "filesystem.readx", "filesystem.read.all", "filesystem", "Filesystem.read",
        "FILESYSTEM.READ", "filesystem.read ", " filesystem.read", "filesystem.read\n",
        "filesystem.read\t", std::string("filesystem.read\0", 16), std::string("filesystem.read\0x", 17),
        "filesystem_read", "filesystem/read", "database.query;filesystem.read", "database",
        "db.query", "", "*", "filesystem.*"};
    for (const std::string& tool : not_enabled) {
        const aegis::AuthorizationResult result = authorize(tool, args, f.policy);
        CHECK_MSG(result.decision() == Decision::Deny, "tool must be denied: [" + tool + "]");
        CHECK_MSG(result.reason() == "tool is not enabled", "tool reason for [" + tool + "]");
        CHECK_MSG(result.grant() == nullptr, "no grant for denied tool [" + tool + "]");
    }
    CHECK(authorize("filesystem.read", args, f.policy).decision() == Decision::Allow);
}

void test_argument_shapes(const Fixture& f) {
    const std::string path = f.scope + "/report.txt";
    const std::vector<nlohmann::json> bad = {
        nlohmann::json::object(),
        nlohmann::json::array({path}),
        nlohmann::json(path),
        nlohmann::json(nullptr),
        {{"path", 1}},
        {{"path", nullptr}},
        {{"path", nlohmann::json::array({path})}},
        {{"path", {{"x", path}}}},
        {{"Path", path}},
        {{"file", path}},
        {{"path", path}, {"extra", 1}},
        {{"path", path}, {"path2", path}},
    };
    for (const nlohmann::json& arguments : bad) {
        const aegis::AuthorizationResult result = authorize("filesystem.read", arguments, f.policy);
        CHECK_MSG(result.decision() == Decision::Deny, "arguments must be denied: " + arguments.dump());
        CHECK_MSG(result.grant() == nullptr, "no grant: " + arguments.dump());
    }
}

void test_directory_replacement() {
    const std::string scope = base + "/swap";
    fs::create_directory(scope);
    write_text(scope + "/good.txt", "original");
    const aegis::Policy policy = policy_for({scope});

    const aegis::AuthorizationResult before = read_path(scope + "/good.txt", policy);
    REQUIRE(before.decision() == Decision::Allow);

    // Rename the approved directory away and put an attacker's directory at the same name.
    fs::rename(scope, base + "/swap.moved");
    fs::create_directory(scope);
    write_text(scope + "/good.txt", "attacker");

    // A new request sees a different directory: denied.
    expect_deny(scope + "/good.txt", policy, "directory replaced after the policy was loaded");

    // The grant issued earlier is pinned to the directory that was approved. It still
    // reads the approved file and can never reach the attacker's directory.
    CHECK(read_through(before) == "original");

    // Replace the directory with a symlink to an unrelated directory.
    fs::remove_all(scope);
    fs::create_directory_symlink(base + "/outside", scope);
    expect_deny(scope + "/secret.txt", policy, "directory replaced by a symlink");
    CHECK(read_through(before) == "original");

    // Remove the directory entirely.
    fs::remove(scope);
    expect_deny(scope + "/good.txt", policy, "directory removed");
}

void test_file_replacement_after_authorization() {
    const std::string scope = base + "/filesswap";
    fs::create_directory(scope);
    const aegis::Policy policy = policy_for({scope});

    // Replacing the pathname must not redirect an existing grant.
    {
        write_text(scope + "/f.txt", "authorized");
        const aegis::AuthorizationResult result = read_path(scope + "/f.txt", policy);
        REQUIRE(result.decision() == Decision::Allow);

        write_text(scope + "/other.txt", "substitute");
        fs::rename(scope + "/other.txt", scope + "/f.txt");

        CHECK(read_through(result) == "authorized");
    }

    // A symlink replacement cannot redirect the retained descriptor.
    {
        write_text(scope + "/g.txt", "authorized");
        const aegis::AuthorizationResult result = read_path(scope + "/g.txt", policy);
        REQUIRE(result.decision() == Decision::Allow);

        fs::create_symlink(base + "/outside/secret.txt", scope + "/swap_link");
        fs::rename(scope + "/swap_link", scope + "/g.txt");

        CHECK(read_through(result) == "authorized");
    }

    // A FIFO replacement cannot block or redirect the retained descriptor.
    {
        write_text(scope + "/h.txt", "authorized");
        const aegis::AuthorizationResult result = read_path(scope + "/h.txt", policy);
        REQUIRE(result.decision() == Decision::Allow);

        CHECK(::mkfifo((scope + "/swap_fifo").c_str(), 0600) == 0);
        fs::rename(scope + "/swap_fifo", scope + "/h.txt");

        CHECK(read_through(result) == "authorized");
    }

    // Replacing the pathname with a directory cannot redirect the grant.
    {
        write_text(scope + "/d.txt", "authorized");
        const aegis::AuthorizationResult result = read_path(scope + "/d.txt", policy);
        REQUIRE(result.decision() == Decision::Allow);

        fs::create_directory(scope + "/swap_dir");
        fs::remove(scope + "/d.txt");
        fs::rename(scope + "/swap_dir", scope + "/d.txt");

        CHECK(read_through(result) == "authorized");
    }

    // Unlinking the pathname does not invalidate the already-open descriptor.
    {
        write_text(scope + "/m.txt", "authorized");
        const aegis::AuthorizationResult result = read_path(scope + "/m.txt", policy);
        REQUIRE(result.decision() == Decision::Allow);

        fs::remove(scope + "/m.txt");
        CHECK(read_through(result) == "authorized");
    }

    // A FIFO present at authorization time must still be denied.
    {
        CHECK(::mkfifo((scope + "/initial_fifo").c_str(), 0600) == 0);
        expect_deny(scope + "/initial_fifo", policy, "FIFO at authorization time");
    }
}

void test_multiple_scopes() {
    const std::string a = base + "/multi_a";
    const std::string b = base + "/multi_a/inner";
    const std::string c = base + "/multi_c";
    fs::create_directories(b);
    fs::create_directory(c);
    write_text(a + "/top.txt", "top");
    write_text(b + "/deep.txt", "deep");
    write_text(c + "/other.txt", "other");

    const aegis::Policy policy = policy_for({a, b, c});
    CHECK(read_path(a + "/top.txt", policy).decision() == Decision::Allow);
    CHECK(read_path(b + "/deep.txt", policy).decision() == Decision::Allow);
    CHECK(read_path(c + "/other.txt", policy).decision() == Decision::Allow);
    expect_deny(base + "/multi_cx/other.txt", policy, "prefix of a scope name is not inside it");

    // A scope whose identity no longer matches denies, even though another scope listed
    // later would have matched the same path.
    aegis::Policy stale = policy;
    stale.read_only->front().ino += 1;
    expect_deny(b + "/deep.txt", stale, "stale outer scope fails closed");
}

void test_defaults_and_directory_helpers() {
    CHECK(aegis::is_clean_relative_path("a"));
    CHECK(aegis::is_clean_relative_path("a/b.txt"));
    CHECK(aegis::is_clean_relative_path(std::string(255, 'a')));
    CHECK(!aegis::is_clean_relative_path(""));
    CHECK(!aegis::is_clean_relative_path("/a"));
    CHECK(!aegis::is_clean_relative_path("a/"));
    CHECK(!aegis::is_clean_relative_path("a//b"));
    CHECK(!aegis::is_clean_relative_path("./a"));
    CHECK(!aegis::is_clean_relative_path("a/./b"));
    CHECK(!aegis::is_clean_relative_path("../a"));
    CHECK(!aegis::is_clean_relative_path("a/.."));
    CHECK(!aegis::is_clean_relative_path(std::string("a\0b", 3)));
    CHECK(!aegis::is_clean_relative_path(std::string(256, 'a')));

    // open_verified_directory on its own.
    const std::string scope = base + "/scope";
    aegis::UniqueFd dir;
    int error = 0;
    CHECK(aegis::open_verified_directory(identity_of(scope), dir, error));
    CHECK(dir.valid());

    // Exercise the kernel magic-link restriction directly. The relative path
    // is lexically clean, but /proc/self/fd/N is a procfs magic link.
    const int proc_fd = ::open("/proc", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (proc_fd >= 0) {
        const int target_fd = ::open((scope + "/report.txt").c_str(),
                                     O_RDONLY | O_CLOEXEC);
        REQUIRE(target_fd >= 0);
        const std::string magic_path =
            "self/fd/" + std::to_string(target_fd);
        aegis::UniqueFd magic_result =
            aegis::open_regular_file(proc_fd, magic_path, error);
        CHECK(!magic_result.valid());
        CHECK(error == ELOOP);
        ::close(target_fd);
        ::close(proc_fd);
    }

    // open_regular_file resolves safely beneath the verified directory.
    aegis::UniqueFd file =
        aegis::open_regular_file(dir.get(), "report.txt", error);
    CHECK(file.valid());

    // The descriptor that authorize_tool() retains comes from this function and
    // must not leak across exec.
    const int flags = ::fcntl(file.get(), F_GETFD);
    CHECK(flags >= 0 && (flags & FD_CLOEXEC) != 0);

    CHECK(!aegis::open_regular_file(dir.get(), "../outside/secret.txt", error).valid());
    CHECK(error == EINVAL);
    CHECK(!aegis::open_regular_file(dir.get(), "/etc/passwd", error).valid());
    CHECK(!aegis::open_regular_file(dir.get(), "sub", error).valid());
    CHECK(!aegis::open_regular_file(dir.get(), "missing", error).valid());
    CHECK(error == ENOENT);
    CHECK(!aegis::open_regular_file(-1, "report.txt", error).valid());
    CHECK(!aegis::open_regular_file(dir.get(), "link_to_outside_file", error).valid());
    CHECK(error == ELOOP);

    aegis::AllowedDir wrong = identity_of(scope);
    wrong.ino += 1;
    aegis::UniqueFd untouched;
    CHECK(!aegis::open_verified_directory(wrong, untouched, error));
    CHECK(error == ESTALE);
    CHECK(!untouched.valid());

    aegis::AllowedDir file_as_dir = identity_of(scope + "/report.txt");
    CHECK(!aegis::open_verified_directory(file_as_dir, untouched, error));
}

}  // namespace

int main() {
    ::alarm(120);  // overall watchdog: a hang is a failure

    char pattern[] = "/tmp/aegis-authorizer-XXXXXX";
    char* created = ::mkdtemp(pattern);
    REQUIRE(created != nullptr);
    base = created;

    const Fixture f = make_fixture();
    test_original_behaviour(f);
    test_allow_returns_a_working_grant(f);
    test_result_moves(f);
    test_symlinks(f);
    test_unsafe_targets(f);
    test_lexical_rejections(f);
    test_tool_names(f);
    test_argument_shapes(f);
    test_directory_replacement();
    test_file_replacement_after_authorization();
    test_multiple_scopes();
    test_defaults_and_directory_helpers();

    std::error_code ignored;
    fs::remove_all(base, ignored);
    return aegis_test::finish("tool_authorizer tests");
}
