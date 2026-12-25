// aegis_gateway: newline-delimited JSON requests on stdin, one JSON response per
// line on stdout. Separate from the `sandbox` probe; this process is NOT sandboxed.
#include "database_worker_supervisor.hpp"
#include "gateway_internal.hpp"
#include "isolated_read_executor.hpp"
#include "shell_executor.hpp"
#include "tool_request.hpp"

#include <nlohmann/json.hpp>

#include <sys/stat.h>

#include <chrono>
#include <csignal>
#include <cstdio>
#include <exception>
#include <memory>
#include <optional>
#include <string>

namespace {

constexpr std::size_t MAX_LINE_BYTES = aegis::MAX_REQUEST_BYTES;

constexpr int EXIT_STARTUP = 2;
constexpr int EXIT_AUDIT = 3;
constexpr int EXIT_IO = 4;

enum class LineStatus { Line, End, TooLong, Error };

// Stop immediately when a peer exceeds the protocol limit. Do not drain an
// attacker-controlled stream looking for a newline.
LineStatus read_line(std::string& line) {
    line.clear();
    bool any = false;
    int c;
    while ((c = std::getchar()) != EOF) {
        if (c == '\n') return LineStatus::Line;
        if (line.size() == MAX_LINE_BYTES) return LineStatus::TooLong;
        line.push_back(static_cast<char>(c));
        any = true;
    }
    if (std::ferror(stdin)) return LineStatus::Error;
    return any ? LineStatus::Line : LineStatus::End;
}

std::string base64(const std::string& bytes) {
    static constexpr char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve((bytes.size() + 2) / 3 * 4);
    for (std::size_t i = 0; i < bytes.size(); i += 3) {
        const std::size_t left = bytes.size() - i;
        unsigned value = static_cast<unsigned char>(bytes[i]) << 16;
        if (left > 1) value |= static_cast<unsigned char>(bytes[i + 1]) << 8;
        if (left > 2) value |= static_cast<unsigned char>(bytes[i + 2]);
        out.push_back(table[(value >> 18) & 63]);
        out.push_back(table[(value >> 12) & 63]);
        out.push_back(left > 1 ? table[(value >> 6) & 63] : '=');
        out.push_back(left > 2 ? table[value & 63] : '=');
    }
    return out;
}

bool write_response(const aegis::GatewayResponse& response) {
    nlohmann::json out = {
        {"status", aegis::to_string(response.status)},
        {"request_id", response.request_id},
        {"correlation_id", response.correlation_id},
        {"reason", response.reason},
        {"executed", response.executed}
    };
    if (response.status == aegis::GatewayStatus::Success) {
        if (response.metadata) {
            out["metadata"] = {{"type", response.metadata->type},
                               {"mode", response.metadata->mode},
                               {"size", response.metadata->size},
                               {"modified_seconds", response.metadata->modified_seconds}};
        } else if (response.entries) {
            // Names are raw bytes, so they are encoded like file content.
            out["entries"] = nlohmann::json::array();
            for (const aegis::DirectoryEntry& entry : *response.entries) {
                out["entries"].push_back(
                    {{"name_base64", base64(entry.name)}, {"type", entry.type}});
            }
            out["truncated"] = response.truncated;
        } else if (response.database_result) {
            nlohmann::json rows = nlohmann::json::array();
            for (const auto& row : response.database_result->rows) {
                nlohmann::json jrow = nlohmann::json::array();
                for (const aegis::DatabaseParameter& cell : row) {
                    if (std::holds_alternative<std::monostate>(cell)) {
                        jrow.push_back(nullptr);
                    } else if (const auto* iv = std::get_if<std::int64_t>(&cell)) {
                        jrow.push_back(*iv);
                    } else if (const auto* dv = std::get_if<double>(&cell)) {
                        jrow.push_back(*dv);
                    } else if (const auto* sv = std::get_if<std::string>(&cell)) {
                        jrow.push_back(*sv);
                    }
                }
                rows.push_back(std::move(jrow));
            }
            out["database"] = {
                {"columns", response.database_result->columns},
                {"rows", std::move(rows)},
                {"result_bytes", response.database_result->result_bytes},
                {"vm_instructions_used", response.database_result->vm_instructions_used}
            };
        } else if (response.shell_result) {
            out["shell"] = {
                {"exit_code", response.shell_result->exit_code},
                {"stdout_base64", base64(response.shell_result->stdout_data)},
                {"stderr_base64", base64(response.shell_result->stderr_data)}
            };
        } else {
            out["content_base64"] = base64(response.content);
            out["truncated"] = response.truncated;
        }
    }
    const std::string text = out.dump() + "\n";
    return std::fwrite(text.data(), 1, text.size(), stdout) == text.size() &&
           std::fflush(stdout) == 0;
}

int run(const std::string& policy_path, const std::string& log_path,
        const std::string& state_path, const std::string& db_worker_path) {
    aegis::Policy policy;
    std::string error;
    if (!aegis::load_policy(policy_path, policy, error)) {
        std::fprintf(stderr, "[gateway] policy rejected: %s\n", error.c_str());
        return EXIT_STARTUP;
    }
    // Checked before anything is created. The constructors below reject
    // non-canonical paths and symlinks, which would defeat this comparison.
    if (aegis::inside_read_scope(policy, log_path) ||
        aegis::inside_read_scope(policy, state_path)) {
        std::fprintf(stderr,
                     "[gateway] audit log and request state must be outside read scopes\n");
        return EXIT_STARTUP;
    }

    std::shared_ptr<aegis::PinnedWorkerExecutable> pinned_db_worker;
    if (!db_worker_path.empty()) {
        std::optional<aegis::PinnedWorkerExecutable> pinned =
            aegis::PinnedWorkerExecutable::open(db_worker_path, error);
        if (!pinned.has_value()) {
            std::fprintf(stderr, "[gateway] db worker rejected: %s\n", error.c_str());
            return EXIT_STARTUP;
        }
        pinned_db_worker = std::make_shared<aegis::PinnedWorkerExecutable>(std::move(*pinned));
    }

    aegis::EventRecorder recorder(log_path);
    aegis::RequestRegistry registry(state_path);
    aegis::ToolExecutors executors;
    executors.filesystem_read =
        [](const aegis::ReadGrant& grant, const aegis::Limits& limits, const aegis::ExecutionTicket& ticket) {
            return aegis::isolated_read_bounded(grant, limits, ticket);
        };
    executors.filesystem_stat =
        [](const aegis::StatGrant& grant, const aegis::Limits& limits, const aegis::ExecutionTicket& ticket) {
            return aegis::isolated_stat(grant, limits, ticket);
        };
    executors.filesystem_list =
        [](const aegis::ListGrant& grant, const aegis::Limits& limits, const aegis::ExecutionTicket& ticket) {
            return aegis::isolated_list(grant, limits, ticket);
        };
    if (pinned_db_worker) {
        executors.database_query =
            [pinned_db_worker](const aegis::DatabaseGrant& grant, const aegis::Limits& limits,
                               const aegis::ExecutionTicket& ticket,
                               const std::string& correlation_id,
                               std::chrono::steady_clock::time_point deadline) {
                return aegis::isolated_database_query(
                    grant, *pinned_db_worker, limits, ticket, correlation_id, deadline);
            };
    }
    if (policy.shell_commands.has_value()) {
        executors.shell_run =
            [](const aegis::ShellGrant& grant, const aegis::Limits& limits,
               const aegis::ExecutionTicket& ticket,
               std::chrono::steady_clock::time_point deadline) {
                return aegis::isolated_shell_run(grant, limits, ticket, deadline);
            };
    }
    aegis::Gateway gateway(std::move(policy), recorder, registry, std::move(executors));

    std::string line;
    for (;;) {
        const LineStatus status = read_line(line);
        if (status == LineStatus::End) return 0;
        if (status == LineStatus::TooLong || status == LineStatus::Error)
            return EXIT_IO;
        const aegis::GatewayResponse response = gateway.handle(line);
        if (!write_response(response)) return EXIT_IO;
        if (gateway.disabled()) return EXIT_AUDIT;
    }
}

}  // namespace

int main(int argc, char** argv) {
    const bool seven_args = (argc == 7);
    const bool nine_args = (argc == 9 && std::string(argv[7]) == "--db-worker");
    if ((!seven_args && !nine_args) ||
        std::string(argv[1]) != "--policy" ||
        std::string(argv[3]) != "--audit-log" ||
        std::string(argv[5]) != "--request-state") {
        std::fprintf(stderr,
                     "usage: aegis_gateway --policy FILE --audit-log ABSOLUTE_FILE "
                     "--request-state ABSOLUTE_DIR [--db-worker ABSOLUTE_EXE]\n");
        return EXIT_STARTUP;
    }
    std::signal(SIGPIPE, SIG_IGN);  // report a closed stdout as a write error
    ::umask(077);
    try {
        return run(argv[2], argv[4], argv[6], nine_args ? argv[8] : std::string());
    } catch (const std::exception& exception) {
        std::fprintf(stderr, "[gateway] fatal: %s\n",
                     aegis::printable(exception.what()).c_str());
        return EXIT_STARTUP;
    }
}
