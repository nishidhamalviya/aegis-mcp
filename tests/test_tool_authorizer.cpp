// Authorizer and read-capability tests.
//
// The authorizer must decide from what the filesystem really contains (resolved
// beneath a verified directory descriptor), never from how a path string is spelled.
#define AEGIS_TEST_GRANT_INTERNALS
#include "database_types.hpp"
#include "read_capability.hpp"
#include "read_executor.hpp"
#include "test_check.hpp"
#include "test_access.hpp"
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
static_assert(!std::is_default_constructible_v<aegis::ShellGrant>);
static_assert(!std::is_copy_constructible_v<aegis::ShellGrant>);
static_assert(!std::is_copy_assignable_v<aegis::ShellGrant>);
static_assert(std::is_nothrow_move_constructible_v<aegis::ShellGrant>);
static_assert(std::is_nothrow_move_assignable_v<aegis::ShellGrant>);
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
static_assert(!std::is_default_constructible_v<aegis::StatGrant>);
static_assert(!std::is_copy_constructible_v<aegis::StatGrant>);
static_assert(!std::is_copy_assignable_v<aegis::StatGrant>);
static_assert(!std::is_constructible_v<aegis::StatGrant, aegis::UniqueFd>);
static_assert(std::is_nothrow_move_constructible_v<aegis::StatGrant>);
static_assert(std::is_nothrow_move_assignable_v<aegis::StatGrant>);
static_assert(!std::is_default_constructible_v<aegis::ListGrant>);
static_assert(!std::is_copy_constructible_v<aegis::ListGrant>);
static_assert(!std::is_copy_assignable_v<aegis::ListGrant>);
static_assert(!std::is_constructible_v<aegis::ListGrant, aegis::UniqueFd>);
static_assert(std::is_nothrow_move_constructible_v<aegis::ListGrant>);
static_assert(std::is_nothrow_move_assignable_v<aegis::ListGrant>);
static_assert(!std::is_default_constructible_v<aegis::DatabaseGrant>);
static_assert(!std::is_copy_constructible_v<aegis::DatabaseGrant>);
static_assert(!std::is_copy_assignable_v<aegis::DatabaseGrant>);
static_assert(!std::is_constructible_v<aegis::DatabaseGrant, aegis::UniqueFd>);
static_assert(std::is_nothrow_move_constructible_v<aegis::DatabaseGrant>);
static_assert(std::is_nothrow_move_assignable_v<aegis::DatabaseGrant>);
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

aegis::AllowedDatabase database_identity_of(const std::string& path) {
    struct stat info {};
    REQUIRE(::stat(path.c_str(), &info) == 0);
    return {path, info.st_dev, info.st_ino};
}

aegis::Policy database_policy_for(const std::string& path) {
    aegis::Policy policy;
    policy.database_read_only =
        std::vector<aegis::AllowedDatabase>{database_identity_of(path)};
    return policy;
}

aegis::AuthorizationResult authorize(const std::string& tool, const nlohmann::json& arguments,
                                     const aegis::Policy& policy) {
    aegis::ToolRequest request;
    request.tool = tool;
    request.arguments = arguments;
    return aegis::authorize_tool(request, policy, aegis::TestAccess::key());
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
    const int grants =
        (result.grant() != nullptr) +
        (result.stat_grant() != nullptr) +
        (result.list_grant() != nullptr) +
        (result.database_grant() != nullptr);
    return (result.decision() == Decision::Allow) == (grants == 1) &&
           grants <= 1;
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
        "shell.exec", "filesystem.write", "filesystem.delete",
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

    const auto database = authorize(
        "database.query",
        {{"path", f.scope + "/report.txt"}, {"sql", "SELECT 1"}},
        f.policy);
    CHECK(database.decision() == Decision::Deny);
    CHECK(database.reason() == "database read-only scope is not configured");
    CHECK(database.database_grant() == nullptr);

    const auto shell = authorize(
        "shell.run",
        {{"command", f.scope + "/report.txt"}},
        f.policy);
    CHECK(shell.decision() == Decision::Deny);
    CHECK(shell.reason() == "shell command policy is not configured");
    CHECK(shell.shell_grant() == nullptr);
}

void test_database_authorization() {
    std::string key_error;
    const auto audit_ctx = aegis::DatabaseAuditContext::create(key_error);
    const auto other_ctx = aegis::DatabaseAuditContext::create(key_error);
    REQUIRE(audit_ctx.has_value() && other_ctx.has_value());

    const auto authorize_db = [&](const nlohmann::json& args, const aegis::Policy& p) {
        aegis::ToolRequest req;
        req.tool = "database.query";
        req.arguments = args;
        return aegis::authorize_tool(req, p, aegis::TestAccess::key(*audit_ctx));
    };

    const std::string path = base + "/authorizer-sample.db";
    const std::string other = base + "/authorizer-other.db";
    write_text(path, "nonempty database placeholder");
    write_text(other, "another database placeholder");
    REQUIRE(::chmod(path.c_str(), 0600) == 0);
    REQUIRE(::chmod(other.c_str(), 0600) == 0);

    const aegis::Policy policy = database_policy_for(path);
    const std::string secret_sql = "SELECT secret_col FROM private_table WHERE token = ?";
    const std::string secret_param = "never-audit-this-secret-value";
    const nlohmann::json valid = {
        {"path", path},
        {"sql", secret_sql}
    };

    {
        const Result result = authorize_db(valid, policy);
        CHECK(consistent(result));
        REQUIRE(result.decision() == Decision::Allow);
        CHECK(result.grant() == nullptr);
        CHECK(result.stat_grant() == nullptr);
        CHECK(result.list_grant() == nullptr);
        CHECK(result.database_grant() != nullptr);
        CHECK(!aegis::TestAccess::database_grant_fd_nonblocking(*result.database_grant()));
        const auto& norm = result.normalized_arguments();
        CHECK(norm.at("path") == path);
        CHECK(norm.at("sql_bytes") == secret_sql.size());
        CHECK(norm.at("parameter_count") == 0);
        CHECK(norm.at("parameter_bytes") == 0);
        REQUIRE(norm.contains("query_digest") && norm.at("query_digest").is_string());
        const std::string digest = norm.at("query_digest").get<std::string>();
        CHECK(digest.size() == std::string("hmac-sha256:").size() + 64);
        CHECK(digest.rfind("hmac-sha256:", 0) == 0);
        CHECK(!norm.contains("sql"));
        CHECK(!norm.contains("parameters"));
        const std::string norm_dump = norm.dump();
        CHECK(norm_dump.find("secret_col") == std::string::npos);
        CHECK(norm_dump.find("private_table") == std::string::npos);
        CHECK(result.resource_labels() ==
              std::vector<std::string>{"database.query:" + path});
        CHECK(digest == audit_ctx->digest(secret_sql, {}));
        CHECK(digest != other_ctx->digest(secret_sql, {}));
    }

    // Missing audit context must fail closed for database.query.
    {
        const Result no_ctx = authorize("database.query", valid, policy);
        CHECK(no_ctx.decision() == Decision::Deny);
        CHECK(no_ctx.reason() == "database audit key is not available");
        CHECK(no_ctx.database_grant() == nullptr);
    }

    // Empty parameter array, max count, max single param, and max total param boundaries.
    {
        CHECK(authorize_db(
            {{"path", path}, {"sql", "SELECT 1"}, {"parameters", nlohmann::json::array()}},
            policy).decision() == Decision::Allow);

        nlohmann::json max_count = nlohmann::json::array();
        for (std::size_t i = 0; i < aegis::MAX_SQL_PARAMETERS; ++i) max_count.push_back(nullptr);
        CHECK(authorize_db(
            {{"path", path}, {"sql", "SELECT 1"}, {"parameters", max_count}},
            policy).decision() == Decision::Allow);

        const std::string max_param(aegis::MAX_PARAMETER_BYTES, 'p');
        CHECK(authorize_db(
            {{"path", path}, {"sql", "SELECT ?"}, {"parameters", nlohmann::json::array({max_param})}},
            policy).decision() == Decision::Allow);
        CHECK(authorize_db(
            {{"path", path}, {"sql", "SELECT ?,?,?,?"},
             {"parameters", nlohmann::json::array({max_param, max_param, max_param, max_param})}},
            policy).decision() == Decision::Allow);
    }

    // Parameters are validated, digested with the audit key, and never logged raw.
    {
        const Result with_params = authorize_db(
            {{"path", path},
             {"sql", secret_sql},
             {"parameters", nlohmann::json::array({secret_param, 7, nullptr, 1.5})}},
            policy);
        CHECK(consistent(with_params));
        REQUIRE(with_params.decision() == Decision::Allow);
        const auto& norm = with_params.normalized_arguments();
        CHECK(!norm.contains("sql"));
        CHECK(!norm.contains("parameters"));
        CHECK(norm.at("parameter_count") == 4);
        CHECK(norm.at("parameter_bytes") == secret_param.size() + 8 + 0 + 8);
        const std::string norm_dump = norm.dump();
        CHECK(norm_dump.find(secret_param) == std::string::npos);
        CHECK(norm_dump.find("private_table") == std::string::npos);

        const Result different_params = authorize_db(
            {{"path", path},
             {"sql", secret_sql},
             {"parameters", nlohmann::json::array({"other-value", 7, nullptr, 1.5})}},
            policy);
        REQUIRE(different_params.decision() == Decision::Allow);
        CHECK(norm.at("query_digest") !=
              different_params.normalized_arguments().at("query_digest"));
    }

    // Exact MAX_SQL_BYTES is accepted.
    {
        const Result exact_sql = authorize_db(
            {{"path", path}, {"sql", std::string(aegis::MAX_SQL_BYTES, 'x')}},
            policy);
        CHECK(exact_sql.decision() == Decision::Allow);
        CHECK(exact_sql.normalized_arguments().at("sql_bytes") == aegis::MAX_SQL_BYTES);
    }

    // DatabaseGrant lifecycle, self-move, overwritten-fd close, SSO wipe, and leak check.
    {
        const std::size_t before = open_descriptors();
        CHECK(aegis::TestAccess::database_grant_lifecycle_checks(policy, path, *audit_ctx));
        CHECK(open_descriptors() == before);
    }

    {
        aegis::Policy absent;
        const Result result = authorize_db(valid, absent);
        CHECK(result.decision() == Decision::Deny);
        CHECK(result.reason() == "database read-only scope is not configured");
        CHECK(result.database_grant() == nullptr);
    }

    {
        const Result result = authorize_db({{"path", other}, {"sql", "SELECT 1"}}, policy);
        CHECK(result.decision() == Decision::Deny);
        CHECK(result.reason() ==
              "database path does not match a configured read-only database");
        CHECK(result.database_grant() == nullptr);
    }

    nlohmann::json too_many_params = nlohmann::json::array();
    for (std::size_t i = 0; i <= aegis::MAX_SQL_PARAMETERS; ++i) {
        too_many_params.push_back(nullptr);
    }
    const std::string max_param(aegis::MAX_PARAMETER_BYTES, 'p');
    const std::vector<nlohmann::json> malformed = {
        nlohmann::json::object(),
        nlohmann::json::array({path, "SELECT 1"}),
        {{"path", path}},
        {{"sql", "SELECT 1"}},
        {{"path", 1}, {"sql", "SELECT 1"}},
        {{"path", path}, {"sql", 1}},
        {{"path", path}, {"sql", "SELECT 1"}, {"parameters", nullptr}},
        {{"path", path}, {"sql", "SELECT 1"}, {"parameters", "not-array"}},
        {{"path", path}, {"sql", "SELECT 1"}, {"unexpected", true}},
        {{"path", path}, {"sql", ""}},
        {{"path", path}, {"sql", "   \t\r\n\v\f  "}},
        {{"path", path}, {"sql", std::string("\xc0\xaf", 2)}},
        {{"path", path}, {"sql", std::string("SELECT 1\0", 9)}},
        {{"path", path}, {"sql", std::string(aegis::MAX_SQL_BYTES + 1, 'x')}},
        {{"path", path}, {"sql", "SELECT 1"}, {"parameters", too_many_params}},
        {{"path", path}, {"sql", "SELECT ?"},
         {"parameters", nlohmann::json::array({std::string(aegis::MAX_PARAMETER_BYTES + 1, 'p')})}},
        {{"path", path}, {"sql", "SELECT ?, ?, ?, ?, ?"},
         {"parameters", nlohmann::json::array({max_param, max_param, max_param, max_param, "x"})}},
        {{"path", path}, {"sql", "SELECT ?"}, {"parameters", nlohmann::json::array({true})}},
        {{"path", path}, {"sql", "SELECT ?"}, {"parameters", nlohmann::json::array({nlohmann::json::object()})}},
        {{"path", path}, {"sql", "SELECT ?"}, {"parameters", nlohmann::json::array({nlohmann::json::array()})}},
        {{"path", path}, {"sql", "SELECT ?"}, {"parameters", nlohmann::json::array({nlohmann::json::binary({1, 2})})}},
        {{"path", path}, {"sql", "SELECT ?"},
         {"parameters", nlohmann::json::array({static_cast<std::uint64_t>(INT64_MAX) + 1ULL})}},
        {{"path", path}, {"sql", "SELECT ?"},
         {"parameters", nlohmann::json::array({std::numeric_limits<double>::quiet_NaN()})}},
        {{"path", path}, {"sql", "SELECT ?"},
         {"parameters", nlohmann::json::array({std::numeric_limits<double>::infinity()})}},
        {{"path", path}, {"sql", "SELECT ?"}, {"parameters", nlohmann::json::array({std::string("\xed\xa0\x80", 3)})}},
        {{"path", path}, {"sql", "SELECT ?"}, {"parameters", nlohmann::json::array({std::string("a\0b", 3)})}},
        {{"path", "relative.db"}, {"sql", "SELECT 1"}},
        {{"path", base + "/a\nb.db"}, {"sql", "SELECT 1"}},
        {{"path", base + "/a\rb.db"}, {"sql", "SELECT 1"}},
        {{"path", base + "/a\tb.db"}, {"sql", "SELECT 1"}},
        {{"path", base + "/a\x1b" "b.db"}, {"sql", "SELECT 1"}},
        {{"path", base + "/a\x7f" "b.db"}, {"sql", "SELECT 1"}},
        {{"path", base + std::string("/a\0b.db", 7)}, {"sql", "SELECT 1"}}
    };

    for (const auto& arguments : malformed) {
        const Result result = authorize_db(arguments, policy);
        CHECK_MSG(result.decision() == Decision::Deny,
                  "malformed database request must be denied");
        CHECK(result.database_grant() == nullptr);
        CHECK(!result.normalized_arguments().contains("sql"));
        CHECK(!result.normalized_arguments().contains("parameters"));
    }

    // Post-policy-load permission widening (group/world writable) must fail closed.
    {
        REQUIRE(::chmod(path.c_str(), 0620) == 0);
        CHECK(authorize_db(valid, policy).decision() == Decision::Deny);
        REQUIRE(::chmod(path.c_str(), 0602) == 0);
        CHECK(authorize_db(valid, policy).decision() == Decision::Deny);
        REQUIRE(::chmod(path.c_str(), 0600) == 0);
        CHECK(authorize_db(valid, policy).decision() == Decision::Allow);
    }

    // Hard-linked database file (link count != 1) must fail closed.
    {
        const std::string hard_a = base + "/authorizer-hard-a.db";
        const std::string hard_b = base + "/authorizer-hard-b.db";
        write_text(hard_a, "nonempty");
        REQUIRE(::chmod(hard_a.c_str(), 0600) == 0);
        const aegis::Policy hard_policy = database_policy_for(hard_a);
        fs::create_hard_link(hard_a, hard_b);
        const Result result = authorize_db({{"path", hard_a}, {"sql", "SELECT 1"}}, hard_policy);
        CHECK(result.decision() == Decision::Deny);
        CHECK(result.reason() ==
              "database file could not be opened with the configured identity");
        CHECK(result.database_grant() == nullptr);
    }

    // Exact MAX_DATABASE_BYTES accepted; MAX_DATABASE_BYTES + 1 denied.
    {
        const std::string exact_db = base + "/authorizer-exact-max.db";
        write_text(exact_db, "x");
        REQUIRE(::chmod(exact_db.c_str(), 0600) == 0);
        fs::resize_file(exact_db, aegis::MAX_DATABASE_BYTES);
        const aegis::Policy exact_policy = database_policy_for(exact_db);
        CHECK(authorize_db({{"path", exact_db}, {"sql", "SELECT 1"}}, exact_policy).decision() == Decision::Allow);

        const std::string big_db = base + "/authorizer-too-big.db";
        write_text(big_db, "x");
        REQUIRE(::chmod(big_db.c_str(), 0600) == 0);
        fs::resize_file(big_db, aegis::MAX_DATABASE_BYTES + 1);
        const aegis::Policy big_policy = database_policy_for(big_db);
        CHECK(authorize_db({{"path", big_db}, {"sql", "SELECT 1"}}, big_policy).decision() == Decision::Deny);
    }

    // A configured pathname replaced with a different inode must fail closed.
    const std::string replacement = base + "/authorizer-replacement.db";
    write_text(replacement, "replacement file");
    REQUIRE(::chmod(replacement.c_str(), 0600) == 0);
    fs::rename(replacement, path);

    {
        const Result result = authorize_db(valid, policy);
        CHECK(result.decision() == Decision::Deny);
        CHECK(result.reason() ==
              "database file could not be opened with the configured identity");
        CHECK(result.database_grant() == nullptr);
    }

    // A symlink at the configured pathname must also fail closed.
    fs::remove(path);
    fs::create_symlink(other, path);
    {
        const Result result = authorize_db(valid, policy);
        CHECK(result.decision() == Decision::Deny);
        CHECK(result.database_grant() == nullptr);
    }
}

void test_stat_and_list_authorization(const Fixture& f) {
    // Scope directory itself: stat and list allowed, read denied.
    {
        const Result st = authorize("filesystem.stat", {{"path", f.scope}}, f.policy);
        CHECK(consistent(st));
        REQUIRE(st.decision() == Decision::Allow);
        CHECK(st.stat_grant() != nullptr);
        CHECK(st.resource_labels() == std::vector<std::string>{"filesystem.stat:" + f.scope});

        const Result ls = authorize("filesystem.list", {{"path", f.scope}}, f.policy);
        CHECK(consistent(ls));
        REQUIRE(ls.decision() == Decision::Allow);
        CHECK(ls.list_grant() != nullptr);
        CHECK(ls.resource_labels() == std::vector<std::string>{"filesystem.list:" + f.scope});

        const Result rd = authorize("filesystem.read", {{"path", f.scope}}, f.policy);
        CHECK(consistent(rd));
        CHECK(rd.decision() == Decision::Deny);
    }

    // Regular file: stat allowed, list denied.
    {
        const std::string file = f.scope + "/report.txt";
        const Result st = authorize("filesystem.stat", {{"path", file}}, f.policy);
        CHECK(consistent(st));
        REQUIRE(st.decision() == Decision::Allow);
        CHECK(st.stat_grant() != nullptr);

        const Result ls = authorize("filesystem.list", {{"path", file}}, f.policy);
        CHECK(consistent(ls));
        CHECK(ls.decision() == Decision::Deny);
    }

    // Symlink, FIFO, missing, outside, traversal, and control chars denied.
    const std::string fifo = f.scope + "/fifo-stat-test";
    ::unlink(fifo.c_str());
    REQUIRE(::mkfifo(fifo.c_str(), 0600) == 0);
    for (const char* tool : {"filesystem.stat", "filesystem.list"}) {
        for (const std::string& bad_path : {
                 fifo,
                 f.scope + "/missing",
                 f.outside + "/secret.txt",
                 f.scope + "/sub/../../outside/secret.txt",
                 f.scope + "/a\nb",
                 f.scope + "/a\x7f" "b"}) {
            const Result res = authorize(tool, {{"path", bad_path}}, f.policy);
            CHECK(consistent(res));
            CHECK_MSG(res.decision() == Decision::Deny,
                      std::string(tool) + " must deny " + bad_path);
        }
    }
    ::unlink(fifo.c_str());
}

void test_shell_authorization() {
    const std::string exe = base + "/auth-shell-exe";
    fs::copy_file("/usr/bin/echo", exe, fs::copy_options::overwrite_existing);
    REQUIRE(::chmod(exe.c_str(), 0700) == 0);
    struct stat st {};
    REQUIRE(::stat(exe.c_str(), &st) == 0);

    aegis::Policy policy;
    policy.shell_commands = std::vector<aegis::AllowedShellCommand>{
        {exe, st.st_dev, st.st_ino, 2, {"--ok", "hello"}, true}
    };

    std::string ctx_err;
    auto audit_ctx = aegis::DatabaseAuditContext::create(ctx_err);
    REQUIRE(audit_ctx.has_value());

    auto auth = [&](const nlohmann::json& arguments, const aegis::Policy& p,
                    bool with_ctx = true) {
        aegis::ToolRequest req;
        req.tool = "shell.run";
        req.arguments = arguments;
        return aegis::authorize_tool(
            req, p, with_ctx ? aegis::TestAccess::key(*audit_ctx)
                             : aegis::TestAccess::key());
    };

    // Valid invocation produces ShellGrant and keyed digest with no raw args/stdin.
    const std::string secret_arg = "hello";
    const std::string secret_stdin = "SECRET-STDIN-TOKEN-123";
    const Result ok = auth(
        {{"command", exe}, {"args", {"--ok", secret_arg}}, {"stdin", secret_stdin}},
        policy);
    CHECK(ok.decision() == Decision::Allow);
    CHECK(ok.shell_grant() != nullptr);
    CHECK(ok.grant() == nullptr && ok.database_grant() == nullptr);
    const std::string norm = ok.normalized_arguments().dump();
    CHECK(norm.find("hmac-sha256:") != std::string::npos);
    CHECK(norm.find(secret_stdin) == std::string::npos);
    CHECK(norm.find("--ok") == std::string::npos);
    CHECK(ok.normalized_arguments().at("arg_count") == 2);
    CHECK(ok.normalized_arguments().at("stdin_bytes") == secret_stdin.size());
    CHECK(ok.resource_labels() == std::vector<std::string>{"shell.run:" + exe});

    // Missing audit context fails closed.
    CHECK(auth({{"command", exe}}, policy, false).decision() == Decision::Deny);

    // Missing policy fails closed.
    CHECK(auth({{"command", exe}}, aegis::Policy{}).decision() == Decision::Deny);

    // Unallowlisted executable, disallowed arg, too many args, extra keys, control chars,
    // shell command strings, script paths, and combined-flag smuggling.
    CHECK(auth({{"command", "/usr/bin/id"}}, policy).decision() == Decision::Deny);
    CHECK(auth({{"command", exe}, {"args", {"--bad"}}}, policy).decision() == Decision::Deny);
    CHECK(auth({{"command", exe}, {"args", {"--ok", "hello", "--ok"}}}, policy).decision() ==
          Decision::Deny);
    CHECK(auth({{"command", exe}, {"args", {"hello; id"}}}, policy).decision() == Decision::Deny);
    CHECK(auth({{"command", exe}, {"args", {"$(id)"}}}, policy).decision() == Decision::Deny);
    CHECK(auth({{"command", exe}, {"args", {"/tmp/evil.sh"}}}, policy).decision() == Decision::Deny);
    CHECK(auth({{"command", exe}, {"args", {"--ok --bad"}}}, policy).decision() == Decision::Deny);
    CHECK(auth({{"command", exe}, {"env", {{"X", "1"}}}}, policy).decision() == Decision::Deny);
    CHECK(auth({{"command", exe}, {"cwd", "/tmp"}}, policy).decision() == Decision::Deny);
    CHECK(auth({{"command", exe + "\n"}}, policy).decision() == Decision::Deny);
    CHECK(auth({{"command", exe}, {"stdin", std::string("a\0b", 3)}}, policy).decision() ==
          Decision::Deny);
    CHECK(auth({{"command", exe}, {"args", {std::string("\xc0\xaf", 2)}}}, policy).decision() ==
          Decision::Deny);

    // Defense-in-depth on programmatically constructed Policy:
    // 1. max_args > 0 with empty allowed_args denied.
    {
        aegis::Policy wildcard = policy;
        (*wildcard.shell_commands)[0].allowed_args.clear();
        CHECK(auth({{"command", exe}, {"args", {"hello"}}}, wildcard).decision() == Decision::Deny);
        CHECK(auth({{"command", exe}}, wildcard).decision() == Decision::Deny);
    }
    // 2. Dangerous interpreter flag denied even if placed in allowed_args programmatically.
    {
        aegis::Policy flagged = policy;
        (*flagged.shell_commands)[0].allowed_args.push_back("-c");
        (*flagged.shell_commands)[0].allowed_args.push_back("--eval=1");
        CHECK(auth({{"command", exe}, {"args", {"-c"}}}, flagged).decision() == Decision::Deny);
        CHECK(auth({{"command", exe}, {"args", {"--eval=1"}}}, flagged).decision() == Decision::Deny);
    }
    // 3. Blocked interpreter basename denied even if placed in Policy programmatically.
    {
        const std::string bash_copy = base + "/bash";
        fs::copy_file("/usr/bin/echo", bash_copy, fs::copy_options::overwrite_existing);
        REQUIRE(::chmod(bash_copy.c_str(), 0700) == 0);
        struct stat bst {};
        REQUIRE(::stat(bash_copy.c_str(), &bst) == 0);
        aegis::Policy interp_policy;
        interp_policy.shell_commands = std::vector<aegis::AllowedShellCommand>{
            {bash_copy, bst.st_dev, bst.st_ino, 0, {}, false}
        };
        CHECK(auth({{"command", bash_copy}}, interp_policy).decision() == Decision::Deny);
    }
    // 4. Non-ELF (#!) script denied even if placed in Policy programmatically.
    {
        const std::string script = base + "/script-wrapper";
        write_text(script, "#!/bin/true\n");
        REQUIRE(::chmod(script.c_str(), 0700) == 0);
        struct stat sst {};
        REQUIRE(::stat(script.c_str(), &sst) == 0);
        aegis::Policy script_policy;
        script_policy.shell_commands = std::vector<aegis::AllowedShellCommand>{
            {script, sst.st_dev, sst.st_ino, 0, {}, false}
        };
        CHECK(auth({{"command", script}}, script_policy).decision() == Decision::Deny);
    }

    // allow_stdin = false rejects non-empty stdin, permits empty/absent.
    aegis::Policy no_stdin = policy;
    (*no_stdin.shell_commands)[0].allow_stdin = false;
    CHECK(auth({{"command", exe}, {"stdin", "data"}}, no_stdin).decision() == Decision::Deny);
    CHECK(auth({{"command", exe}, {"stdin", ""}}, no_stdin).decision() == Decision::Allow);

    // Post-policy-load chmod to group-writable fails closed.
    REQUIRE(::chmod(exe.c_str(), 0720) == 0);
    CHECK(auth({{"command", exe}}, policy).decision() == Decision::Deny);
    REQUIRE(::chmod(exe.c_str(), 0700) == 0);
    CHECK(auth({{"command", exe}}, policy).decision() == Decision::Allow);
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

void test_policy_limits_validation(const Fixture& f) {
    aegis::Policy min_policy = f.policy;
    min_policy.limits.cpu_seconds = {aegis::MIN_CPU_SECONDS, true};
    min_policy.limits.memory_mb = {aegis::MIN_MEMORY_MB, true};
    min_policy.limits.max_processes = {aegis::MIN_MAX_PROCESSES, true};
    min_policy.limits.max_file_size_kb = {aegis::MIN_MAX_FILE_SIZE_KB, true};
    min_policy.limits.max_open_files = {aegis::MIN_MAX_OPEN_FILES, true};
    CHECK(read_path(f.scope + "/report.txt", min_policy).decision() == Decision::Allow);

    aegis::Policy max_policy = f.policy;
    max_policy.limits.cpu_seconds = {aegis::MAX_CPU_SECONDS, true};
    max_policy.limits.memory_mb = {aegis::MAX_MEMORY_MB, true};
    max_policy.limits.max_processes = {aegis::MAX_MAX_PROCESSES, true};
    max_policy.limits.max_file_size_kb = {aegis::MAX_MAX_FILE_SIZE_KB, true};
    max_policy.limits.max_open_files = {aegis::MAX_MAX_OPEN_FILES, true};
    CHECK(read_path(f.scope + "/report.txt", max_policy).decision() == Decision::Allow);

    for (int which = 0; which < 10; ++which) {
        aegis::Policy bad = f.policy;
        switch (which) {
            case 0: bad.limits.cpu_seconds = {aegis::MIN_CPU_SECONDS - 1, true}; break;
            case 1: bad.limits.cpu_seconds = {aegis::MAX_CPU_SECONDS + 1, true}; break;
            case 2: bad.limits.memory_mb = {aegis::MIN_MEMORY_MB - 1, true}; break;
            case 3: bad.limits.memory_mb = {aegis::MAX_MEMORY_MB + 1, true}; break;
            case 4: bad.limits.max_processes = {aegis::MIN_MAX_PROCESSES - 1, true}; break;
            case 5: bad.limits.max_processes = {aegis::MAX_MAX_PROCESSES + 1, true}; break;
            case 6: bad.limits.max_file_size_kb = {aegis::MIN_MAX_FILE_SIZE_KB - 1, true}; break;
            case 7: bad.limits.max_file_size_kb = {aegis::MAX_MAX_FILE_SIZE_KB + 1, true}; break;
            case 8: bad.limits.max_open_files = {aegis::MIN_MAX_OPEN_FILES - 1, true}; break;
            case 9: bad.limits.max_open_files = {aegis::MAX_MAX_OPEN_FILES + 1, true}; break;
        }
        const aegis::AuthorizationResult res = read_path(f.scope + "/report.txt", bad);
        CHECK(res.decision() == Decision::Deny && !res.grant());
    }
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
    test_stat_and_list_authorization(f);
    test_database_authorization();
    test_shell_authorization();
    test_argument_shapes(f);
    test_directory_replacement();
    test_file_replacement_after_authorization();
    test_multiple_scopes();
    test_defaults_and_directory_helpers();
    test_policy_limits_validation(f);

    std::error_code ignored;
    fs::remove_all(base, ignored);
    if (!aegis::TestAccess::execution_ticket_checks()) return 1;
    return aegis_test::finish("tool_authorizer tests");
}
