// Event model and timestamp tests.
#include "event_time.hpp"
#include "security_event.hpp"
#include "test_check.hpp"

#include <clocale>
#include <ctime>
#include <locale>
#include <regex>
#include <string>
#include <vector>

namespace {

void test_original_serialization() {
    aegis::SecurityEvent event;

    event.request_id = "req-001";
    event.agent_id = "agent-001";
    event.tool = "filesystem.read";
    event.parent_context = {"task", "task-001"};
    event.decision = aegis::Decision::Allow;
    event.outcome = aegis::Outcome::Pending;
    event.correlation_id = "corr-001";

    const nlohmann::json output = event;

    CHECK(output.at("request_id") == "req-001");
    CHECK(output.at("agent_id") == "agent-001");
    CHECK(output.at("tool") == "filesystem.read");
    CHECK(output.at("decision") == "allow");
    CHECK(output.at("outcome") == "pending");
    CHECK(output.at("parent_context").at("type") == "task");
    CHECK(output.at("parent_context").at("id") == "task-001");
    CHECK(output.at("correlation_id") == "corr-001");

    const std::string timestamp = output.at("timestamp");
    CHECK(timestamp.size() == 20);
    CHECK(timestamp.back() == 'Z');
}

void test_defaults_fail_closed() {
    const aegis::SecurityEvent event;
    CHECK(event.decision == aegis::Decision::Deny);
    CHECK(event.outcome == aegis::Outcome::Rejected);
    CHECK(event.normalized_arguments.is_object() && event.normalized_arguments.empty());
    CHECK(event.resource_labels.empty());
    CHECK(event.request_id.empty() && event.correlation_id.empty());

    const nlohmann::json output = event;
    CHECK(output.at("decision") == "deny");
    CHECK(output.at("outcome") == "rejected");
    CHECK(output.at("rejection_code").is_null());

    // A value outside the enum (memory corruption, a future version) must still read as
    // a denial, never as an allow.
    CHECK(std::string(aegis::to_string(static_cast<aegis::Decision>(99))) == "deny");
    CHECK(std::string(aegis::to_string(static_cast<aegis::Outcome>(99))) == "rejected");

    CHECK(std::string(aegis::to_string(aegis::Decision::Allow)) == "allow");
    CHECK(std::string(aegis::to_string(aegis::Decision::Deny)) == "deny");
    CHECK(std::string(aegis::to_string(aegis::Outcome::Pending)) == "pending");
    CHECK(std::string(aegis::to_string(aegis::Outcome::Success)) == "success");
    CHECK(std::string(aegis::to_string(aegis::Outcome::Failure)) == "failure");
    CHECK(std::string(aegis::to_string(aegis::Outcome::Rejected)) == "rejected");
}

void test_all_fields_round_trip() {
    aegis::SecurityEvent event;
    event.request_id = "req-9";
    event.agent_id = "agent-9";
    event.tool = "filesystem.read";
    event.normalized_arguments = {{"path", "/data/a.txt"}};
    event.resource_labels = {"filesystem.read:/data", "second"};
    event.parent_context = {"session", "sess-7"};
    event.decision = aegis::Decision::Allow;
    event.outcome = aegis::Outcome::Success;
    event.correlation_id = "corr-9";

    const nlohmann::json first = event;
    const nlohmann::json second = event;
    CHECK(first == second);  // serialization is deterministic

    const std::vector<std::string> keys = {
        "request_id", "agent_id", "tool", "normalized_arguments", "resource_labels",
        "timestamp", "parent_context", "decision", "outcome", "correlation_id",
        "rejection_code"};
    CHECK(first.size() == keys.size());
    for (const std::string& key : keys) CHECK_MSG(first.contains(key), "missing key " + key);

    CHECK(first.at("normalized_arguments").at("path") == "/data/a.txt");
    CHECK(first.at("resource_labels") == nlohmann::json::array({"filesystem.read:/data", "second"}));
    CHECK(first.at("parent_context").at("type") == "session");
    CHECK(first.at("parent_context").at("id") == "sess-7");
    CHECK(first.at("correlation_id") == "corr-9");
    CHECK(first.at("rejection_code").is_null());

    event.rejection_code = aegis::RejectionCode::AuthorizationDenied;
    CHECK(nlohmann::json(event).at("rejection_code") == "authorization_denied");

    // One line, no matter what the strings contain.
    event.tool = "line1\nline2\r\t\"quoted\"\\";
    CHECK(nlohmann::json(event).dump().find('\n') == std::string::npos);
    CHECK(nlohmann::json::parse(nlohmann::json(event).dump()).at("tool") == event.tool);
}

void test_timestamp_format() {
    CHECK(aegis::format_utc_timestamp(0) == "1970-01-01T00:00:00Z");
    CHECK(aegis::format_utc_timestamp(86399) == "1970-01-01T23:59:59Z");
    CHECK(aegis::format_utc_timestamp(951782400) == "2000-02-29T00:00:00Z");   // leap day
    CHECK(aegis::format_utc_timestamp(1700000000) == "2023-11-14T22:13:20Z");
    CHECK(aegis::format_utc_timestamp(4102444799) == "2099-12-31T23:59:59Z");

    const std::regex shape("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$");
    CHECK(std::regex_match(aegis::utc_timestamp(), shape));
    CHECK(std::regex_match(aegis::SecurityEvent().timestamp, shape));
}

void test_timestamp_ignores_global_locale() {
    const std::string expected = aegis::format_utc_timestamp(1700000000);

    // Try locales that change digits, grouping or separators; at least the "C.UTF-8" /
    // grouping one usually exists. Missing locales are skipped, never faked.
    int exercised = 0;
    for (const char* name : {"de_DE.UTF-8", "fr_FR.UTF-8", "ar_SA.UTF-8", "fa_IR.UTF-8",
                             "hi_IN.UTF-8", "en_IN.UTF-8", "C.UTF-8", "en_US.UTF-8"}) {
        std::locale previous;
        try {
            std::locale::global(std::locale(name));
        } catch (const std::runtime_error&) {
            continue;
        }
        ++exercised;
        CHECK_MSG(aegis::format_utc_timestamp(1700000000) == expected,
                  std::string("timestamp changed under locale ") + name);
        std::locale::global(previous);
    }
    std::printf("timestamp locale test exercised %d locale(s)\n", exercised);

    // A global locale with a numpunct facet that adds grouping to every number is
    // available everywhere, so this one always runs.
    struct Grouping : std::numpunct<char> {
        char do_thousands_sep() const override { return ','; }
        std::string do_grouping() const override { return "\1"; }  // a separator after every digit
    };
    const std::locale hostile(std::locale::classic(), new Grouping);
    const std::locale previous = std::locale::global(hostile);
    CHECK(aegis::format_utc_timestamp(1700000000) == expected);
    CHECK(aegis::format_utc_timestamp(0) == "1970-01-01T00:00:00Z");
    std::locale::global(previous);

    // A global locale whose time formatting is hostile. Without the classic-locale
    // imbue in format_utc_timestamp() the output would come out as "HOSTILE".
    struct HostileTime : std::time_put<char> {
        iter_type do_put(iter_type out, std::ios_base&, char, const std::tm*, char,
                         char) const override {
            for (const char* c = "HOSTILE"; *c; ++c) *out++ = *c;
            return out;
        }
    };
    const std::locale hostile_time(std::locale::classic(), new HostileTime);
    const std::locale before = std::locale::global(hostile_time);
    CHECK(aegis::format_utc_timestamp(1700000000) == expected);
    std::locale::global(before);
}

}  // namespace

int main() {
    test_original_serialization();
    test_defaults_fail_closed();
    test_all_fields_round_trip();
    test_timestamp_format();
    test_timestamp_ignores_global_locale();
    return aegis_test::finish("security_event tests");
}
