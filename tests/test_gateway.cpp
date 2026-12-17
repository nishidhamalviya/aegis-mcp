// Gateway tests with injected executors, a real recorder, registry and authorizer.
// Audit failures are forced by changing the log's mode, which the recorder refuses.
#include "gateway.hpp"
#include "test_check.hpp"

#include <sys/stat.h>
#include <unistd.h>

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
        return {[this](const aegis::ReadGrant& grant) {
            ++calls;
            return aegis::read_bounded(grant);
        }};
    }
};

void test_success_and_ordering() {
    Env env("success");
    aegis::EventRecorder recorder(env.log);
    aegis::RequestRegistry registry(env.state);
    bool pending_first = false;
    aegis::Gateway gateway(env.policy, recorder, registry,
                           {[&](const aegis::ReadGrant& grant) {
                               const auto seen = events(env.log);
                               pending_first = seen.size() == 1 &&
                                               seen[0].at("outcome") == "pending";
                               return aegis::read_bounded(grant);
                           }});
    const auto response = gateway.handle(request("r1", env.file));
    CHECK(response.status == GatewayStatus::Success);
    CHECK(response.content == "hello");
    CHECK(response.executed);
    CHECK(pending_first);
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
        // A denied request consumes its id too.
        CHECK(gateway.handle(request("r2", env.log)).status == GatewayStatus::Denied);
    }
    aegis::EventRecorder recorder(env.log);
    aegis::RequestRegistry registry(env.state);
    aegis::Gateway gateway(env.policy, recorder, registry, env.counting());
    CHECK(gateway.handle(request("r1", env.file, "filesystem.read", "other")).status ==
          GatewayStatus::DuplicateRequest);
    CHECK(gateway.handle(request("r2", env.file)).status == GatewayStatus::DuplicateRequest);
    CHECK(env.calls == 1);

    const auto seen = events(env.log);
    REQUIRE(seen.size() == 6);
    CHECK(seen[2].at("rejection_code") == "duplicate_request");
    CHECK(seen[3].at("rejection_code") == "authorization_denied");
    CHECK(seen[4].at("rejection_code") == "duplicate_request");
    CHECK(seen[5].at("rejection_code") == "duplicate_request");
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
                           {[&](const aegis::ReadGrant& grant) {
                               REQUIRE(::chmod(env.log.c_str(), 0640) == 0);
                               return aegis::read_bounded(grant);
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
                           {[&](const aegis::ReadGrant&) -> aegis::ReadResult {
                               if (mode == 0) throw std::runtime_error("boom");
                               aegis::ReadResult result;
                               result.ok = mode == 1;
                               result.content.assign(
                                   mode == 1 ? aegis::MAX_READ_BYTES + 1 : 4, 'x');
                               return result;
                           }});
    for (mode = 0; mode < 3; ++mode) {
        const auto response =
            gateway.handle(request("r" + std::to_string(mode), env.file));
        CHECK(response.status == GatewayStatus::ExecutionFailed);
        CHECK(response.content.empty());
    }
    const auto seen = events(env.log);
    REQUIRE(seen.size() == 6);
    CHECK(seen[5].at("outcome") == "failure");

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

}  // namespace

int main() {
    ::alarm(60);
    char pattern[] = "/tmp/aegis-gateway-XXXXXX";
    REQUIRE(::mkdtemp(pattern) != nullptr);
    base = pattern;

    test_success_and_ordering();
    test_rejections_never_execute();
    test_duplicates_persist();
    test_pending_audit_failure_blocks_execution();
    test_final_audit_failure_withholds_result();
    test_bad_executors();
    test_registry_requirements();

    std::error_code ignored;
    fs::remove_all(base, ignored);
    return aegis_test::finish("gateway tests");
}
