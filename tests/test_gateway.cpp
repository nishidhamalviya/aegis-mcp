// Gateway tests with injected executors, a real recorder, registry and authorizer.
// Audit failures are forced by changing the log's mode, which the recorder refuses.
#include "gateway_internal.hpp"
#include "isolated_read_executor.hpp"
#include "shell_executor.hpp"
#include "test_check.hpp"
#include "tool_authorizer.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using aegis::GatewayStatus;

namespace {

std::string base;

std::string request(const std::string& id, const std::string& path,
                    const std::string& tool = "filesystem.read",
                    const std::string& agent = "agent-1") {
    const nlohmann::json j = {
        {"version", 1}, {"request_id", id}, {"agent_id", agent}, {"tool", tool},
        {"arguments", {{"path", path}}},
        {"parent_context", {{"type", "task"}, {"id", "task-1"}}},
        {"correlation_id", "corr-1"}};
    return j.dump();
}

std::vector<nlohmann::json> events(const std::string& log) {
    std::ifstream input(log);
    std::vector<nlohmann::json> out;
    std::string line;
    while (std::getline(input, line)) out.push_back(nlohmann::json::parse(line));
    return out;
}

struct Env {
    std::string root, scope, file, log, state;
    aegis::Policy policy;
    int calls = 0;

    explicit Env(const std::string& name)
        : root(base + "/" + name), scope(root + "/scope"), file(scope + "/a.txt"),
          log(root + "/audit.log"), state(root + "/state") {
        REQUIRE(::mkdir(root.c_str(), 0700) == 0);
        REQUIRE(::mkdir(scope.c_str(), 0700) == 0);
        REQUIRE(::mkdir(state.c_str(), 0700) == 0);
        REQUIRE(::chmod(state.c_str(), 0700) == 0);
        std::ofstream(file) << "hello";
        struct stat info {};
        REQUIRE(::stat(scope.c_str(), &info) == 0);
        policy.read_only = std::vector<aegis::AllowedDir>{{scope, info.st_dev, info.st_ino}};
    }

    aegis::ToolExecutors counting() {
        return {[this](const aegis::ReadGrant&, const aegis::Limits&, const aegis::ExecutionTicket&) {
            ++calls;
            return aegis::ReadResult{true, "hello", false, 0, ""};
        }};
    }
};

#ifdef AEGIS_TESTING
#error "test_gateway must be compiled without AEGIS_TESTING to verify production API visibility"
#endif

static_assert(!std::is_default_constructible_v<aegis::AuthorizationKey>,
              "production callers cannot construct AuthorizationKey");
static_assert(!std::is_constructible_v<aegis::AuthorizationKey, const aegis::DatabaseAuditContext*>,
              "production callers cannot construct AuthorizationKey from audit context");
static_assert(!std::is_constructible_v<aegis::AuthorizationKey, std::nullptr_t>,
              "production callers cannot construct AuthorizationKey from nullptr");
static_assert(!std::is_default_constructible_v<aegis::ExecutionTicket>,
              "production callers cannot construct ExecutionTicket");
static_assert(!std::is_constructible_v<aegis::ExecutionTicket, std::string, std::string>,
              "production callers cannot construct ExecutionTicket");
static_assert(!std::is_copy_constructible_v<aegis::ExecutionTicket>,
              "ExecutionTicket cannot be copied");
static_assert(!std::is_move_constructible_v<aegis::ExecutionTicket>,
              "ExecutionTicket cannot be moved");

static_assert(!std::is_default_constructible_v<aegis::AuthorizationResult>,
              "production callers cannot default-construct AuthorizationResult");
static_assert(!std::is_copy_constructible_v<aegis::AuthorizationResult>,
              "AuthorizationResult cannot be copied");
static_assert(!std::is_constructible_v<aegis::AuthorizationResult, std::string>,
              "production callers cannot construct AuthorizationResult");

static_assert(!std::is_default_constructible_v<aegis::ReadGrant>,
              "production callers cannot default-construct ReadGrant");
static_assert(!std::is_copy_constructible_v<aegis::ReadGrant>,
              "ReadGrant cannot be copied");
static_assert(!std::is_constructible_v<aegis::ReadGrant, aegis::UniqueFd, std::string, std::string>,
              "production callers cannot manufacture ReadGrant");

static_assert(!std::is_default_constructible_v<aegis::StatGrant>,
              "production callers cannot default-construct StatGrant");
static_assert(!std::is_copy_constructible_v<aegis::StatGrant>,
              "StatGrant cannot be copied");
static_assert(!std::is_constructible_v<aegis::StatGrant, aegis::UniqueFd>,
              "production callers cannot manufacture StatGrant");

static_assert(!std::is_default_constructible_v<aegis::ListGrant>,
              "production callers cannot default-construct ListGrant");
static_assert(!std::is_copy_constructible_v<aegis::ListGrant>,
              "ListGrant cannot be copied");
static_assert(!std::is_constructible_v<aegis::ListGrant, aegis::UniqueFd>,
              "production callers cannot manufacture ListGrant");

static_assert(!std::is_default_constructible_v<aegis::DatabaseGrant>,
              "production callers cannot default-construct DatabaseGrant");
static_assert(!std::is_copy_constructible_v<aegis::DatabaseGrant>,
              "DatabaseGrant cannot be copied");

static_assert(!std::is_default_constructible_v<aegis::ShellGrant>,
              "production callers cannot default-construct ShellGrant");
static_assert(!std::is_copy_constructible_v<aegis::ShellGrant>,
              "ShellGrant cannot be copied");

template <typename = void>
constexpr bool can_call_tool_authorizer_access = requires(
    const aegis::ToolRequest& req, const aegis::Policy& pol, aegis::AuthorizationKey key) {
    aegis::ToolAuthorizerAccess::authorize(req, pol, std::move(key));
};
static_assert(!can_call_tool_authorizer_access<>,
              "production callers cannot invoke ToolAuthorizerAccess::authorize");

template <typename = void>
constexpr bool can_call_read_executor_access = requires(const aegis::ReadGrant& grant) {
    aegis::ReadExecutorAccess::read_bounded(grant);
};
static_assert(!can_call_read_executor_access<>,
              "production callers cannot bypass isolated_read_bounded");

template <typename = void>
constexpr bool can_call_database_grant_access = requires(
    const aegis::DatabaseGrant& grant,
    const aegis::PinnedWorkerExecutable& worker,
    const aegis::DatabaseWorkerExecutionRequest& req,
    std::chrono::steady_clock::time_point deadline) {
    aegis::DatabaseGrantAccess::execute_in_worker(grant, worker, req, deadline);
};
static_assert(!can_call_database_grant_access<>,
              "production callers cannot bypass isolated_database_query");

template <typename = void>
constexpr bool can_call_shell_grant_access = requires(
    const aegis::ShellGrant& grant,
    const aegis::Limits& limits,
    std::chrono::steady_clock::time_point deadline) {
    aegis::ShellGrantAccess::run(grant, limits, deadline, true);
};
static_assert(!can_call_shell_grant_access<>,
              "production callers cannot bypass isolated_shell_run");

template <typename = void>
constexpr bool can_call_isolated_worker_access = requires(
    int fd,
    const aegis::Limits& limits,
    aegis::WorkerProfile profile,
    const std::function<aegis::ReadResult(int)>& body,
    std::chrono::milliseconds timeout) {
    aegis::IsolatedWorkerAccess::run_isolated(fd, limits, profile, body, timeout);
};
static_assert(!can_call_isolated_worker_access<>,
              "production callers cannot invoke IsolatedWorkerAccess::run_isolated");

void test_success_and_ordering() {
    Env env("success");
    aegis::EventRecorder recorder(env.log);
    aegis::RequestRegistry registry(env.state);
    bool pending_first = false;
    bool read_ticket_ok = false;
    aegis::Gateway gateway(env.policy, recorder, registry,
                           {[&](const aegis::ReadGrant&, const aegis::Limits&, const aegis::ExecutionTicket& ticket) {
                               const auto seen = events(env.log);
                               pending_first = seen.size() == 1 &&
                                               seen[0].at("outcome") == "pending";
                               read_ticket_ok = ticket.tool() == "filesystem.read" &&
                                                !ticket.consume("filesystem.stat") &&
                                                ticket.consume("filesystem.read") &&
                                                !ticket.consume("filesystem.read");
                               return aegis::ReadResult{true, "hello", false, 0, ""};
                           }});
    const auto response = gateway.handle(request("r1", env.file));
    CHECK(response.status == GatewayStatus::Success);
    CHECK(response.content == "hello");
    CHECK(response.executed);
    CHECK(pending_first);
    CHECK(read_ticket_ok);
    const auto seen = events(env.log);
    REQUIRE(seen.size() == 2);
    CHECK(seen[1].at("outcome") == "success");
    CHECK(seen[1].at("decision") == "allow");
}

void test_rejections_never_execute() {
    Env env("rejections");
    aegis::EventRecorder recorder(env.log);
    aegis::RequestRegistry registry(env.state);
    aegis::Gateway gateway(env.policy, recorder, registry, env.counting());

    CHECK(gateway.handle("not json").status == GatewayStatus::InvalidRequest);
    CHECK(gateway.handle(std::string(70000, 'x')).status == GatewayStatus::InvalidRequest);
    CHECK(gateway.handle(request("r1", env.file, "shell.run")).status == GatewayStatus::Denied);
    CHECK(gateway.handle(request("r2", env.file, "sqlite.query")).status ==
          GatewayStatus::Denied);
    CHECK(gateway.handle(request("r3", "relative")).status == GatewayStatus::InvalidRequest);
    CHECK(gateway.handle(request("r4", env.file + "\n")).status ==
          GatewayStatus::InvalidRequest);
    CHECK(gateway.handle(request("r5", env.log)).status == GatewayStatus::Denied);
    auto extra = nlohmann::json::parse(request("r6", env.file));
    extra["arguments"]["mode"] = "write";
    CHECK(gateway.handle(extra.dump()).status == GatewayStatus::InvalidRequest);

    CHECK(env.calls == 0);
    const auto seen = events(env.log);
    REQUIRE(seen.size() == 8);
    const std::vector<std::string> expected_codes = {
        "invalid_envelope", "invalid_envelope",
        "tool_not_enabled", "tool_not_enabled",
        "invalid_arguments", "invalid_arguments",
        "authorization_denied", "invalid_arguments"
    };
    for (std::size_t i = 0; i < seen.size(); ++i) {
        CHECK(seen[i].at("outcome") == "rejected");
        CHECK(seen[i].at("rejection_code") == expected_codes[i]);
    }
    CHECK(!gateway.disabled());
}

void test_duplicates_persist() {
    Env env("duplicates");
    {
        aegis::EventRecorder recorder(env.log);
        aegis::RequestRegistry registry(env.state);
        aegis::Gateway gateway(env.policy, recorder, registry, env.counting());
        CHECK(gateway.handle(request("r1", env.file)).status == GatewayStatus::Success);
        CHECK(gateway.handle(request("r1", env.file)).status ==
              GatewayStatus::DuplicateRequest);
        // A denied request must not reserve an ID before authorization.
        CHECK(gateway.handle(request("r2", env.log)).status == GatewayStatus::Denied);
    }
    aegis::EventRecorder recorder(env.log);
    aegis::RequestRegistry registry(env.state);
    aegis::Gateway gateway(env.policy, recorder, registry, env.counting());
    CHECK(gateway.handle(request("r1", env.file, "filesystem.read", "other")).status ==
          GatewayStatus::DuplicateRequest);
    CHECK(gateway.handle(request("r2", env.file)).status == GatewayStatus::Success);
    CHECK(env.calls == 2);

    const auto seen = events(env.log);
    REQUIRE(seen.size() == 7);
    CHECK(seen[2].at("rejection_code") == "duplicate_request");
    CHECK(seen[3].at("rejection_code") == "authorization_denied");
    CHECK(seen[4].at("rejection_code") == "duplicate_request");
    CHECK(seen[5].at("outcome") == "pending");
    CHECK(seen[6].at("outcome") == "success");
}


void test_policy_limits_reach_executor() {
    Env env("policy_limits");
    env.policy.limits.cpu_seconds = {7, true};
    env.policy.limits.memory_mb = {384, true};
    env.policy.limits.max_processes = {11, true};
    env.policy.limits.max_file_size_kb = {2048, true};
    env.policy.limits.max_open_files = {24, true};
    aegis::EventRecorder recorder(env.log);
    aegis::RequestRegistry registry(env.state);
    auto limits_match = [](const aegis::Limits& limits) {
        return limits.cpu_seconds.value == 7 && limits.cpu_seconds.required &&
               limits.memory_mb.value == 384 && limits.memory_mb.required &&
               limits.max_processes.value == 11 && limits.max_processes.required &&
               limits.max_file_size_kb.value == 2048 && limits.max_file_size_kb.required &&
               limits.max_open_files.value == 24 && limits.max_open_files.required;
    };
    bool read_received = false;
    bool stat_received = false;
    bool list_received = false;
    aegis::ToolExecutors executors;
    executors.filesystem_read =
        [&](const aegis::ReadGrant&, const aegis::Limits& limits, const aegis::ExecutionTicket&) {
            read_received = limits_match(limits);
            return aegis::ReadResult{true, "hello", false, 0, ""};
        };
    executors.filesystem_stat =
        [&](const aegis::StatGrant&, const aegis::Limits& limits, const aegis::ExecutionTicket&) {
            stat_received = limits_match(limits);
            return aegis::StatResult{true, {"file", 0600, 5, 100}};
        };
    executors.filesystem_list =
        [&](const aegis::ListGrant&, const aegis::Limits& limits, const aegis::ExecutionTicket&) {
            list_received = limits_match(limits);
            return aegis::ListResult{true, false, {{"a.txt", "file"}}};
        };
    aegis::Gateway gateway(env.policy, recorder, registry, executors);
    CHECK(gateway.handle(request("limits-1", env.file)).status == GatewayStatus::Success);
    CHECK(gateway.handle(request("limits-2", env.file, "filesystem.stat")).status == GatewayStatus::Success);
    CHECK(gateway.handle(request("limits-3", env.scope, "filesystem.list")).status == GatewayStatus::Success);
    CHECK(read_received && stat_received && list_received);

    // Gateway rejects construction with out-of-range policy.limits (all 10 boundaries).
    for (int which = 0; which < 10; ++which) {
        aegis::Policy bad = env.policy;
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
        bool threw = false;
        try {
            aegis::Gateway rejected_gw(bad, recorder, registry, env.counting());
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CHECK(threw);
    }
}

void test_pending_audit_failure_blocks_execution() {
    Env env("pending");
    aegis::EventRecorder recorder(env.log);
    aegis::RequestRegistry registry(env.state);
    aegis::Gateway gateway(env.policy, recorder, registry, env.counting());
    REQUIRE(::chmod(env.log.c_str(), 0640) == 0);

    const auto response = gateway.handle(request("r1", env.file));
    CHECK(response.status == GatewayStatus::AuditFailure);
    CHECK(!response.executed);
    CHECK(response.content.empty());
    CHECK(env.calls == 0);
    CHECK(gateway.disabled());

    REQUIRE(::chmod(env.log.c_str(), 0600) == 0);
    CHECK(gateway.handle(request("r2", env.file)).status == GatewayStatus::AuditFailure);
    CHECK(env.calls == 0);
}

void test_final_audit_failure_withholds_result() {
    Env env("final");
    aegis::EventRecorder recorder(env.log);
    aegis::RequestRegistry registry(env.state);
    aegis::Gateway gateway(env.policy, recorder, registry,
                           {[&](const aegis::ReadGrant&, const aegis::Limits&, const aegis::ExecutionTicket&) {
                               REQUIRE(::chmod(env.log.c_str(), 0640) == 0);
                               return aegis::ReadResult{true, "hello", false, 0, ""};
                           }});
    const auto response = gateway.handle(request("r1", env.file));
    CHECK(response.status == GatewayStatus::AuditFailure);
    CHECK(response.executed);
    CHECK(response.content.empty());
    CHECK(gateway.disabled());
    const auto seen = events(env.log);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].at("outcome") == "pending");
}

void test_bad_executors() {
    Env env("executors");
    aegis::EventRecorder recorder(env.log);
    aegis::RequestRegistry registry(env.state);
    int mode = 0;

    aegis::Gateway gateway(env.policy, recorder, registry,
                           {[&](const aegis::ReadGrant&, const aegis::Limits&, const aegis::ExecutionTicket&) -> aegis::ReadResult {
                               aegis::ReadResult result;
                               switch (mode) {
                                   case 0:
                                       throw std::runtime_error("boom");
                                   case 1: // Oversized success.
                                       result.ok = true;
                                       result.content.assign(aegis::MAX_READ_BYTES + 1, 'x');
                                       return result;
                                   case 2: // Failure with content.
                                       result.error = EIO;
                                       result.error_message = "read failed";
                                       result.content = "bad";
                                       return result;
                                   case 3: // Success with errno.
                                       result.ok = true;
                                       result.error = EIO;
                                       result.content = "data";
                                       return result;
                                   case 4: // Success with error message.
                                       result.ok = true;
                                       result.error_message = "unexpected";
                                       result.content = "data";
                                       return result;
                                   case 5: // Truncated but shorter than the limit.
                                       result.ok = true;
                                       result.truncated = true;
                                       result.content = "short";
                                       return result;
                                   case 6: // Valid failure.
                                       result.error = EIO;
                                       result.error_message = "read failed";
                                       return result;
                                   case 7: // Valid success.
                                       result.ok = true;
                                       result.content = "valid";
                                       return result;
                               }
                               return result;
                           }});

    for (mode = 0; mode < 6; ++mode) {
        const auto response =
            gateway.handle(request("bad" + std::to_string(mode), env.file));
        CHECK(response.status == GatewayStatus::ExecutionFailed);
        CHECK(response.content.empty());
    }

    const auto valid_failure =
        gateway.handle(request("valid-failure", env.file));
    CHECK(valid_failure.status == GatewayStatus::ExecutionFailed);
    CHECK(valid_failure.content.empty());

    mode = 7;
    const auto valid_success =
        gateway.handle(request("valid-success", env.file));
    CHECK(valid_success.status == GatewayStatus::Success);
    CHECK(valid_success.content == "valid");
    CHECK(!valid_success.truncated);

    const auto seen = events(env.log);
    REQUIRE(seen.size() == 16);
    for (std::size_t i = 1; i < seen.size(); i += 2) {
        CHECK(seen[i].at("outcome") ==
              (i == 15 ? "success" : "failure"));
    }

    bool threw = false;
    try {
        aegis::Gateway missing(env.policy, recorder, registry, {});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);
}

void test_registry_requirements() {
    Env env("registry");
    const auto refused = [](const std::string& path) {
        try {
            aegis::RequestRegistry registry(path);
        } catch (const std::exception&) {
            return true;
        }
        return false;
    };
    CHECK(refused("relative"));
    CHECK(refused(env.root + "/missing"));
    CHECK(refused(env.scope + "/../state"));
    CHECK(refused(env.file));
    REQUIRE(::symlink(env.state.c_str(), (env.root + "/link").c_str()) == 0);
    CHECK(refused(env.root + "/link"));

    aegis::EventRecorder recorder(env.log);
    aegis::RequestRegistry registry(env.state);
    CHECK(registry.claim("../x") == aegis::RequestRegistry::Claim::Error);
    aegis::Gateway gateway(env.policy, recorder, registry, env.counting());
    REQUIRE(::chmod(env.state.c_str(), 0755) == 0);
    CHECK(gateway.handle(request("r1", env.file)).status == GatewayStatus::RegistryFailure);
    CHECK(env.calls == 0);
    CHECK(refused(env.state));
    const auto seen = events(env.log);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].at("rejection_code") == "registry_failure");
    REQUIRE(::chmod(env.state.c_str(), 0700) == 0);

    CHECK(aegis::inside_read_scope(env.policy, env.scope));
    CHECK(aegis::inside_read_scope(env.policy, env.scope + "/x"));
    CHECK(!aegis::inside_read_scope(env.policy, env.scope + "x"));
}

void test_listing_contract() {
    Env env("listing");
    aegis::EventRecorder recorder(env.log);
    aegis::RequestRegistry registry(env.state);
    aegis::ListResult injected;
    aegis::ToolExecutors executors = env.counting();
    executors.filesystem_list = [&](const aegis::ListGrant&, const aegis::Limits&, const aegis::ExecutionTicket&) {
        return injected;
    };
    aegis::Gateway gateway(env.policy, recorder, registry, executors);
    int number = 0;
    const auto run = [&](std::vector<aegis::DirectoryEntry> entries) {
        injected = {true, false, std::move(entries)};
        return gateway.handle(request("l" + std::to_string(++number), env.scope,
                                      "filesystem.list"));
    };
    const auto rejected = [&](std::vector<aegis::DirectoryEntry> entries) {
        const auto response = run(std::move(entries));
        return response.status == GatewayStatus::ExecutionFailed &&
               !response.entries.has_value() &&
               events(env.log).back().at("outcome") == "failure";
    };

    // Exactly 64 KiB (256 entries of 254 + 2 bytes) is accepted; one more is not.
    std::vector<aegis::DirectoryEntry> full(256, {std::string(254, 'n'), "file"});
    CHECK(run(full).status == GatewayStatus::Success);
    full.push_back({"a", "file"});
    CHECK(rejected(full));
    CHECK(rejected(std::vector<aegis::DirectoryEntry>(1001, {"a", "file"})));
    for (const std::string& name :
         {std::string(), std::string("."), std::string(".."), std::string("a/b"),
          std::string("a\0b", 3), std::string(256, 'n')}) {
        CHECK(rejected({{"good", "file"}, {name, "file"}}));
    }
    CHECK(rejected({{"a", "socket"}}));
    CHECK(rejected({{"a", ""}}));
}

void test_stat_contract() {
    Env env("stat");
    aegis::EventRecorder recorder(env.log);
    aegis::RequestRegistry registry(env.state);
    aegis::StatResult injected;
    aegis::ToolExecutors executors = env.counting();
    executors.filesystem_stat = [&](const aegis::StatGrant&, const aegis::Limits&, const aegis::ExecutionTicket&) {
        return injected;
    };
    aegis::Gateway gateway(env.policy, recorder, registry, executors);
    int number = 0;
    const auto run = [&](bool ok, aegis::FileMetadata metadata) {
        injected = {ok, std::move(metadata)};
        return gateway.handle(request("s" + std::to_string(++number), env.file,
                                      "filesystem.stat"));
    };

    // Boundary values are accepted.
    for (const aegis::FileMetadata& good :
         {aegis::FileMetadata{"file", 0, 0, -1},
          aegis::FileMetadata{"directory", 0777,
                              static_cast<std::uint64_t>(INT64_MAX), 0}}) {
        const auto response = run(true, good);
        CHECK(response.status == GatewayStatus::Success);
        CHECK(response.metadata.has_value());
        CHECK(events(env.log).back().at("outcome") == "success");
    }

    const auto rejected = [&](bool ok, const aegis::FileMetadata& bad) {
        const auto response = run(ok, bad);
        const auto last = events(env.log).back();
        return response.status == GatewayStatus::ExecutionFailed && response.executed &&
               !response.metadata.has_value() && last.at("decision") == "allow" &&
               last.at("outcome") == "failure";
    };
    for (const std::string type : {"", "symlink", "other", "File", "file "}) {
        CHECK(rejected(true, {type, 0600, 1, 0}));
    }
    for (const std::uint32_t mode : {01000U, 02000U, 04000U, 0100644U, UINT32_MAX}) {
        CHECK(rejected(true, {"file", mode, 1, 0}));
    }
    CHECK(rejected(true, {"file", 0600, static_cast<std::uint64_t>(INT64_MAX) + 1, 0}));
    CHECK(rejected(true, {"file", 0600, UINT64_MAX, 0}));
    CHECK(rejected(false, {"file", 0600, 1, 0}));  // valid data, but not ok
}

void test_filesystem_stat_list_dispatch() {
    Env env("stat_list_dispatch");
    aegis::EventRecorder recorder(env.log);
    aegis::RequestRegistry registry(env.state);

    // Without stat/list executors configured, both tools fail closed as denied.
    {
        aegis::Gateway read_only(env.policy, recorder, registry, env.counting());
        const auto s = read_only.handle(request("d1", env.file, "filesystem.stat"));
        const auto l = read_only.handle(request("d2", env.scope, "filesystem.list"));
        CHECK(s.status == GatewayStatus::Denied && !s.executed);
        CHECK(l.status == GatewayStatus::Denied && !l.executed);
        CHECK(env.calls == 0);
    }

    bool stat_ticket_ok = false;
    bool list_ticket_ok = false;
    bool throw_mode = false;
    bool truncated_empty = false;
    aegis::ToolExecutors executors = env.counting();
    executors.filesystem_stat =
        [&](const aegis::StatGrant&, const aegis::Limits&, const aegis::ExecutionTicket& ticket) {
            stat_ticket_ok = ticket.request_id() == "sd1" &&
                             ticket.tool() == "filesystem.stat" &&
                             !ticket.consume("filesystem.read") &&
                             ticket.consume("filesystem.stat") &&
                             !ticket.consume("filesystem.stat");
            if (throw_mode) throw std::runtime_error("boom");
            return aegis::StatResult{true, {"file", 0600, 5, 100}};
        };
    executors.filesystem_list =
        [&](const aegis::ListGrant&, const aegis::Limits&, const aegis::ExecutionTicket& ticket) {
            list_ticket_ok = ticket.request_id() == "ld1" &&
                             ticket.tool() == "filesystem.list" &&
                             !ticket.consume("filesystem.stat") &&
                             ticket.consume("filesystem.list") &&
                             !ticket.consume("filesystem.list");
            if (throw_mode) throw std::runtime_error("boom");
            if (truncated_empty) return aegis::ListResult{true, true, {}};
            return aegis::ListResult{true, true, {{"a.txt", "file"}}};
        };

    aegis::Gateway gateway(env.policy, recorder, registry, executors);
    const auto s = gateway.handle(request("sd1", env.file, "filesystem.stat"));
    CHECK(s.status == GatewayStatus::Success && s.executed && s.metadata.has_value());
    CHECK(stat_ticket_ok);
    const auto s_dup = gateway.handle(request("sd1", env.file, "filesystem.stat"));
    CHECK(s_dup.status == GatewayStatus::DuplicateRequest && !s_dup.executed);

    const auto l = gateway.handle(request("ld1", env.scope, "filesystem.list"));
    CHECK(l.status == GatewayStatus::Success && l.executed && l.truncated &&
          l.entries.has_value() && l.entries->size() == 1);
    CHECK(list_ticket_ok);
    const auto l_dup = gateway.handle(request("ld1", env.scope, "filesystem.list"));
    CHECK(l_dup.status == GatewayStatus::DuplicateRequest && !l_dup.executed);

    truncated_empty = true;
    const auto l_bad = gateway.handle(request("ld2", env.scope, "filesystem.list"));
    CHECK(l_bad.status == GatewayStatus::ExecutionFailed && !l_bad.entries.has_value());
    truncated_empty = false;

    throw_mode = true;
    const auto s_err = gateway.handle(request("sd2", env.file, "filesystem.stat"));
    const auto l_err = gateway.handle(request("ld3", env.scope, "filesystem.list"));
    CHECK(s_err.status == GatewayStatus::ExecutionFailed && !s_err.metadata.has_value());
    CHECK(l_err.status == GatewayStatus::ExecutionFailed && !l_err.entries.has_value());
}

std::string db_request(const std::string& id, const nlohmann::json& arguments,
                       const std::string& corr = "corr-db") {
    return nlohmann::json{
        {"version", 1},
        {"request_id", id},
        {"agent_id", "agent-1"},
        {"tool", "database.query"},
        {"arguments", arguments},
        {"parent_context", {{"type", "task"}, {"id", "task-1"}}},
        {"correlation_id", corr}
    }.dump();
}

void test_database_gateway() {
    Env env("db_gateway");
    const std::string db_path = base + "/gw-sample.db";
    {
        std::ofstream out(db_path, std::ios::binary | std::ios::trunc);
        REQUIRE(out.good());
        out << "SQLite test placeholder for gateway dispatch";
        out.flush();
        REQUIRE(out.good());
    }
    REQUIRE(::chmod(db_path.c_str(), 0600) == 0);
    struct stat st {};
    REQUIRE(::stat(db_path.c_str(), &st) == 0);
    env.policy.database_read_only = std::vector<aegis::AllowedDatabase>{
        {db_path, st.st_dev, st.st_ino, std::vector<std::string>{"items"}}
    };

    const std::string secret_sql = "SELECT secret_col FROM items WHERE token = ?";
    const std::string secret_param = "NEVER-LOG-PARAM-999";
    const std::string secret_result = "NEVER-LOG-RESULT-888";

    // Disabled when database_query executor is not wired.
    {
        aegis::EventRecorder recorder(env.log);
        aegis::RequestRegistry registry(env.state);
        aegis::Gateway gw(env.policy, recorder, registry, env.counting());
        const auto resp = gw.handle(
            db_request("db-dis-1", {{"path", db_path}, {"sql", secret_sql}}));
        CHECK(resp.status == GatewayStatus::Denied && !resp.executed);
    }

    // Separate env for clean audit/state.
    Env env2("db_gateway_ok");
    env2.policy.database_read_only = env.policy.database_read_only;
    env2.policy.limits.cpu_seconds = {4, true};
    env2.policy.limits.memory_mb = {128, true};
    env2.policy.limits.max_processes = {6, true};
    env2.policy.limits.max_file_size_kb = {64, true};
    env2.policy.limits.max_open_files = {10, true};

    int db_calls = 0;
    bool ticket_ok = false;
    bool deadline_ok = false;
    bool db_limits_ok = false;
    std::chrono::steady_clock::time_point call_before;
    aegis::DatabaseWorkerExecutionResult injected;
    bool throw_mode = false;
    bool fail_final_audit = false;

    aegis::ToolExecutors executors = env.counting();
    executors.database_query =
        [&](const aegis::DatabaseGrant&, const aegis::Limits& limits,
            const aegis::ExecutionTicket& ticket,
            const std::string& corr_id,
            std::chrono::steady_clock::time_point deadline) {
            ++db_calls;
            db_limits_ok =
                limits.cpu_seconds.value == 4 && limits.cpu_seconds.required &&
                limits.memory_mb.value == 128 && limits.memory_mb.required &&
                limits.max_processes.value == 6 && limits.max_processes.required &&
                limits.max_file_size_kb.value == 64 && limits.max_file_size_kb.required &&
                limits.max_open_files.value == 10 && limits.max_open_files.required;
            ticket_ok = ticket.tool() == "database.query" &&
                        !ticket.consume("filesystem.read") &&
                        ticket.consume("database.query") &&
                        !ticket.consume("database.query");
            const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            deadline_ok = (corr_id == "corr-db") && rem_ms > 0 && rem_ms <= 500;
            if (fail_final_audit) {
                REQUIRE(::chmod(env2.log.c_str(), 0640) == 0);
            }
            if (throw_mode) throw std::runtime_error("db boom");
            return injected;
        };

    aegis::EventRecorder recorder(env2.log);
    aegis::RequestRegistry registry(env2.state);
    aegis::Gateway gateway(env2.policy, recorder, registry, executors);

    // Malformed requests (including caller trying to pass allowed_tables) fail
    // before authorization and never leak SQL or parameters into audit logs.
    const std::vector<nlohmann::json> bad_args = {
        {{"path", db_path}, {"sql", secret_sql}, {"allowed_tables", {"secrets"}}},
        {{"path", db_path}, {"sql", secret_sql}, {"extra", true}},
        {{"path", db_path}, {"sql", ""}},
        {{"path", db_path}, {"sql", secret_sql}, {"parameters", "bad"}},
        {{"path", base + "/a\nb.db"}, {"sql", secret_sql}},
    };
    int bad_n = 0;
    for (const auto& args : bad_args) {
        const auto resp = gateway.handle(db_request("db-bad-" + std::to_string(++bad_n), args));
        CHECK(resp.status == GatewayStatus::InvalidRequest && !resp.executed);
    }
    CHECK(db_calls == 0);

    // Valid query: pending -> success, ticket & 500 ms deadline verified, zero leakage.
    injected = {};
    injected.ok = true;
    injected.columns = {"name"};
    injected.rows = {{secret_result}};
    injected.result_bytes = 4 + secret_result.size();
    injected.vm_instructions_used = 1000;
    call_before = std::chrono::steady_clock::now();
    const auto ok_resp = gateway.handle(db_request(
        "db-ok-1",
        {{"path", db_path}, {"sql", secret_sql}, {"parameters", nlohmann::json::array({secret_param})}}));
    CHECK(ok_resp.status == GatewayStatus::Success && ok_resp.executed);
    REQUIRE(ok_resp.database_result.has_value());
    CHECK(ok_resp.database_result->columns == std::vector<std::string>{"name"});
    CHECK(ticket_ok && deadline_ok && db_limits_ok && db_calls == 1);

    // Replay protection.
    const auto dup = gateway.handle(db_request(
        "db-ok-1", {{"path", db_path}, {"sql", secret_sql}}));
    CHECK(dup.status == GatewayStatus::DuplicateRequest && !dup.executed && db_calls == 1);

    // Ensure audit log NEVER contains raw SQL, parameter values, or query results.
    {
        std::ifstream log_in(env2.log);
        const std::string log_text((std::istreambuf_iterator<char>(log_in)),
                                   std::istreambuf_iterator<char>());
        CHECK(log_text.find("secret_col") == std::string::npos);
        CHECK(log_text.find(secret_param) == std::string::npos);
        CHECK(log_text.find(secret_result) == std::string::npos);
        CHECK(log_text.find("hmac-sha256:") != std::string::npos);
    }

    // Independent Gateway response validation rejects malformed results.
    const auto reject_bad_result = [&](const std::string& id,
                                       aegis::DatabaseWorkerExecutionResult bad) {
        injected = std::move(bad);
        call_before = std::chrono::steady_clock::now();
        const auto r = gateway.handle(db_request(id, {{"path", db_path}, {"sql", "SELECT 1"}}));
        return r.status == GatewayStatus::ExecutionFailed && !r.database_result.has_value();
    };
    {
        aegis::DatabaseWorkerExecutionResult bad;
        bad.ok = true; bad.error = EIO; bad.columns = {"a"}; bad.rows = {{std::int64_t{1}}};
        CHECK(reject_bad_result("db-r1", bad));
    }
    {
        aegis::DatabaseWorkerExecutionResult bad;
        bad.ok = true; bad.columns = {}; bad.rows = {};
        CHECK(reject_bad_result("db-r2", bad));
    }
    {
        aegis::DatabaseWorkerExecutionResult bad;
        bad.ok = true; bad.columns = {"a", "b"}; bad.rows = {{std::int64_t{1}}};
        CHECK(reject_bad_result("db-r3", bad));
    }
    {
        aegis::DatabaseWorkerExecutionResult bad;
        bad.ok = true; bad.columns = {"a"}; bad.rows = {{std::numeric_limits<double>::quiet_NaN()}};
        CHECK(reject_bad_result("db-r4", bad));
    }
    {
        aegis::DatabaseWorkerExecutionResult bad;
        bad.ok = true; bad.columns = {"a"}; bad.rows = {{std::string("bad\0nul", 7)}};
        CHECK(reject_bad_result("db-r5", bad));
    }
    {
        aegis::DatabaseWorkerExecutionResult bad;
        bad.ok = true; bad.columns = {"a"}; bad.rows = {{std::string("\xff", 1)}};
        CHECK(reject_bad_result("db-r6", bad));
    }
    {
        aegis::DatabaseWorkerExecutionResult bad;
        bad.ok = true; bad.columns = {"a"};
        bad.rows = {{std::string(aegis::MAX_CELL_BYTES + 1, 'x')}};
        CHECK(reject_bad_result("db-r7", bad));
    }
    {
        aegis::DatabaseWorkerExecutionResult bad;
        bad.ok = false; bad.error = ETIMEDOUT;
        injected = bad;
        call_before = std::chrono::steady_clock::now();
        const auto r = gateway.handle(db_request("db-to", {{"path", db_path}, {"sql", "SELECT 1"}}));
        CHECK(r.status == GatewayStatus::ExecutionFailed &&
              r.reason == "database query timed out" &&
              !r.database_result.has_value());
    }

    // Executor exception fails closed.
    throw_mode = true;
    call_before = std::chrono::steady_clock::now();
    const auto ex = gateway.handle(db_request("db-ex", {{"path", db_path}, {"sql", "SELECT 1"}}));
    CHECK(ex.status == GatewayStatus::ExecutionFailed && !ex.database_result.has_value());
    throw_mode = false;

    // Final audit failure withholds result.
    injected = {};
    injected.ok = true;
    injected.columns = {"a"};
    injected.rows = {{std::int64_t{1}}};
    injected.result_bytes = 9;
    fail_final_audit = true;
    call_before = std::chrono::steady_clock::now();
    const auto af = gateway.handle(db_request("db-af", {{"path", db_path}, {"sql", "SELECT 1"}}));
    CHECK(af.status == GatewayStatus::AuditFailure && !af.database_result.has_value());
    REQUIRE(::chmod(env2.log.c_str(), 0600) == 0);
}

void test_shell_gateway() {
    Env env("shell_gateway");
    const std::string exe = base + "/gw-shell-exe";
    fs::copy_file("/usr/bin/echo", exe, fs::copy_options::overwrite_existing);
    REQUIRE(::chmod(exe.c_str(), 0700) == 0);
    struct stat st {};
    REQUIRE(::stat(exe.c_str(), &st) == 0);
    env.policy.shell_commands = std::vector<aegis::AllowedShellCommand>{
        {exe, st.st_dev, st.st_ino, 2, {"--safe", "arg"}, true}
    };

    auto sh_req = [&](const std::string& id, const nlohmann::json& args) {
        return nlohmann::json{
            {"version", 1}, {"request_id", id}, {"agent_id", "agent-1"},
            {"tool", "shell.run"}, {"arguments", args},
            {"parent_context", {{"type", "task"}, {"id", "task-1"}}},
            {"correlation_id", "corr-sh"}
        }.dump();
    };

    // Disabled when shell_run executor is not wired.
    {
        aegis::EventRecorder recorder(env.log);
        aegis::RequestRegistry registry(env.state);
        aegis::Gateway gw(env.policy, recorder, registry, env.counting());
        CHECK(gw.handle(sh_req("sh-dis-1", {{"command", exe}})).status ==
              GatewayStatus::Denied);
    }

    Env env2("shell_gateway_ok");
    env2.policy.shell_commands = env.policy.shell_commands;
    env2.policy.limits.cpu_seconds = {3, true};
    env2.policy.limits.memory_mb = {128, true};
    env2.policy.limits.max_processes = {5, true};
    env2.policy.limits.max_file_size_kb = {32, true};
    env2.policy.limits.max_open_files = {9, true};

    int calls = 0;
    bool ticket_ok = false;
    bool deadline_ok = false;
    bool shell_limits_ok = false;
    bool throw_mode = false;
    bool fail_final_audit = false;
    aegis::ShellResult injected;

    aegis::ToolExecutors executors = env2.counting();
    executors.shell_run =
        [&](const aegis::ShellGrant&, const aegis::Limits& limits,
            const aegis::ExecutionTicket& ticket,
            std::chrono::steady_clock::time_point deadline) {
            ++calls;
            shell_limits_ok =
                limits.cpu_seconds.value == 3 && limits.cpu_seconds.required &&
                limits.memory_mb.value == 128 && limits.memory_mb.required &&
                limits.max_processes.value == 5 && limits.max_processes.required &&
                limits.max_file_size_kb.value == 32 && limits.max_file_size_kb.required &&
                limits.max_open_files.value == 9 && limits.max_open_files.required;
            ticket_ok = ticket.tool() == "shell.run" &&
                        !ticket.consume("filesystem.read") &&
                        ticket.consume("shell.run") &&
                        !ticket.consume("shell.run");
            const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            deadline_ok = rem_ms > 0 && rem_ms <= 1000;
            if (fail_final_audit) {
                REQUIRE(::chmod(env2.log.c_str(), 0640) == 0);
            }
            if (throw_mode) throw std::runtime_error("shell boom");
            return injected;
        };

    aegis::EventRecorder recorder(env2.log);
    aegis::RequestRegistry registry(env2.state);
    aegis::Gateway gateway(env2.policy, recorder, registry, executors);

    const std::string secret_stdin = "NEVER-LOG-SHELL-STDIN-555";
    const std::string secret_stdout = "NEVER-LOG-SHELL-STDOUT-666";

    // Malformed requests (env, cwd, control chars, unknown keys) fail pre-policy.
    const std::vector<nlohmann::json> bad = {
        {{"command", exe}, {"env", {{"PATH", "/tmp"}}}},
        {{"command", exe}, {"cwd", "/tmp"}},
        {{"command", exe}, {"timeout", 9999}},
        {{"command", exe + "\n"}},
        {{"command", "relative"}},
        {{"command", exe}, {"args", {"--safe"}, }, {"stdin", std::string("a\0b", 3)}},
    };
    int n = 0;
    for (const auto& a : bad) {
        const auto r = gateway.handle(sh_req("sh-bad-" + std::to_string(++n), a));
        CHECK(r.status == GatewayStatus::InvalidRequest && !r.executed);
    }
    CHECK(calls == 0);

    // Valid execution: pending -> success, keyed digest, no raw stdin/stdout/args.
    injected = {};
    injected.ok = true;
    injected.exit_code = 0;
    injected.stdout_data = secret_stdout;
    const auto ok = gateway.handle(
        sh_req("sh-ok-1", {{"command", exe}, {"args", {"--safe"}}, {"stdin", secret_stdin}}));
    CHECK(ok.status == GatewayStatus::Success && ok.executed);
    REQUIRE(ok.shell_result.has_value());
    CHECK(ok.shell_result->stdout_data == secret_stdout);
    CHECK(ticket_ok && deadline_ok && shell_limits_ok && calls == 1);

    // Replay protection.
    const auto dup = gateway.handle(sh_req("sh-ok-1", {{"command", exe}}));
    CHECK(dup.status == GatewayStatus::DuplicateRequest && !dup.executed && calls == 1);

    // Non-leakage check in audit log.
    {
        std::ifstream log_in(env2.log);
        const std::string log_text((std::istreambuf_iterator<char>(log_in)),
                                   std::istreambuf_iterator<char>());
        CHECK(log_text.find(secret_stdin) == std::string::npos);
        CHECK(log_text.find(secret_stdout) == std::string::npos);
        CHECK(log_text.find("--safe") == std::string::npos);
        CHECK(log_text.find("hmac-sha256:") != std::string::npos);
    }

    // Independent response validation.
    auto reject_res = [&](const std::string& id, aegis::ShellResult bad_res) {
        injected = std::move(bad_res);
        const auto r = gateway.handle(sh_req(id, {{"command", exe}}));
        return r.status == GatewayStatus::ExecutionFailed && !r.shell_result.has_value();
    };
    { aegis::ShellResult r; r.ok = true; r.error = EIO; CHECK(reject_res("sh-r1", r)); }
    { aegis::ShellResult r; r.ok = true; r.exit_code = 256; CHECK(reject_res("sh-r2", r)); }
    { aegis::ShellResult r; r.ok = true; r.exit_code = -1; CHECK(reject_res("sh-r3", r)); }
    { aegis::ShellResult r; r.ok = true; r.error_message = "oops"; CHECK(reject_res("sh-r4", r)); }
    {
        aegis::ShellResult r; r.ok = true;
        r.stdout_data.assign(aegis::MAX_SHELL_STDOUT_BYTES + 1, 'x');
        CHECK(reject_res("sh-r5", r));
    }
    {
        aegis::ShellResult r; r.ok = true;
        r.stderr_data.assign(aegis::MAX_SHELL_STDERR_BYTES + 1, 'x');
        CHECK(reject_res("sh-r6", r));
    }
    {
        aegis::ShellResult r; r.ok = false; r.error = ETIMEDOUT;
        r.failure_kind = aegis::ShellFailureKind::Timeout;
        injected = r;
        const auto tr = gateway.handle(sh_req("sh-to", {{"command", exe}}));
        CHECK(tr.status == GatewayStatus::ExecutionFailed &&
              tr.reason == "shell command timed out" &&
              !tr.shell_result.has_value());
    }
    {
        aegis::ShellResult r; r.ok = false; r.error = EPERM;
        r.failure_kind = aegis::ShellFailureKind::SetupFailed;
        injected = r;
        const auto tr = gateway.handle(sh_req("sh-setup", {{"command", exe}}));
        CHECK(tr.status == GatewayStatus::ExecutionFailed &&
              tr.reason == "shell worker setup failed" &&
              !tr.shell_result.has_value());
    }
    {
        aegis::ShellResult r; r.ok = false; r.error = ENOEXEC;
        r.failure_kind = aegis::ShellFailureKind::ExecFailed;
        injected = r;
        const auto tr = gateway.handle(sh_req("sh-exec", {{"command", exe}}));
        CHECK(tr.status == GatewayStatus::ExecutionFailed &&
              tr.reason == "shell executable failed to start" &&
              !tr.shell_result.has_value());
    }
    {
        aegis::ShellResult r; r.ok = false; r.error = ECHILD; r.term_signal = SIGTERM;
        r.failure_kind = aegis::ShellFailureKind::Signaled;
        injected = r;
        const auto tr = gateway.handle(sh_req("sh-sig", {{"command", exe}}));
        CHECK(tr.status == GatewayStatus::ExecutionFailed &&
              tr.reason == "shell command terminated by signal" &&
              !tr.shell_result.has_value());
    }
    {
        aegis::ShellResult r; r.ok = false; r.error = EFBIG;
        r.failure_kind = aegis::ShellFailureKind::OutputOverflow;
        injected = r;
        const auto tr = gateway.handle(sh_req("sh-ovf", {{"command", exe}}));
        CHECK(tr.status == GatewayStatus::ExecutionFailed &&
              tr.reason == "shell command output exceeded limit" &&
              !tr.shell_result.has_value());
    }
    // Silent exit code 120..127 with ok=true must be preserved faithfully as Success.
    {
        aegis::ShellResult r; r.ok = true; r.exit_code = 122;
        r.failure_kind = aegis::ShellFailureKind::None;
        injected = r;
        const auto tr = gateway.handle(sh_req("sh-122", {{"command", exe}}));
        CHECK(tr.status == GatewayStatus::Success && tr.shell_result.has_value() &&
              tr.shell_result->exit_code == 122);
    }

    // Executor exception fails closed.
    throw_mode = true;
    const auto ex = gateway.handle(sh_req("sh-ex", {{"command", exe}}));
    CHECK(ex.status == GatewayStatus::ExecutionFailed && !ex.shell_result.has_value());
    throw_mode = false;

    // Final audit failure withholds result.
    injected = {};
    injected.ok = true;
    injected.stdout_data = "secret";
    fail_final_audit = true;
    const auto af = gateway.handle(sh_req("sh-af", {{"command", exe}}));
    CHECK(af.status == GatewayStatus::AuditFailure && !af.shell_result.has_value());
    REQUIRE(::chmod(env2.log.c_str(), 0600) == 0);
}

}  // namespace

int main() {
    ::alarm(60);
    char pattern[] = "/tmp/aegis-gateway-XXXXXX";
    REQUIRE(::mkdtemp(pattern) != nullptr);
    base = pattern;

    test_success_and_ordering();
    test_rejections_never_execute();
    test_duplicates_persist();
    test_policy_limits_reach_executor();
    test_pending_audit_failure_blocks_execution();
    test_final_audit_failure_withholds_result();
    test_bad_executors();
    test_registry_requirements();
    test_listing_contract();
    test_stat_contract();
    test_filesystem_stat_list_dispatch();
    test_database_gateway();
    test_shell_gateway();

    std::error_code ignored;
    fs::remove_all(base, ignored);
    return aegis_test::finish("gateway tests");
}
