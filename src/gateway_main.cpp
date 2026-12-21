// aegis_gateway: newline-delimited JSON requests on stdin, one JSON response per
// line on stdout. Separate from the `sandbox` probe; this process is NOT sandboxed.
#include "gateway_internal.hpp"
#include "isolated_read_executor.hpp"

#include <nlohmann/json.hpp>

#include <sys/stat.h>

#include <csignal>
#include <cstdio>
#include <exception>
#include <string>

namespace {

constexpr std::size_t MAX_LINE_BYTES = 64 * 1024;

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
        out["content_base64"] = base64(response.content);
        out["truncated"] = response.truncated;
    }
    const std::string text = out.dump() + "\n";
    return std::fwrite(text.data(), 1, text.size(), stdout) == text.size() &&
           std::fflush(stdout) == 0;
}

int run(const std::string& policy_path, const std::string& log_path,
        const std::string& state_path) {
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

    aegis::EventRecorder recorder(log_path);
    aegis::RequestRegistry registry(state_path);
    aegis::Gateway gateway(std::move(policy), recorder, registry,
                           {[](const aegis::ReadGrant& grant, const aegis::Limits& limits) {
                               return aegis::isolated_read_bounded(grant, limits);
                           }});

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
    if (argc != 7 || std::string(argv[1]) != "--policy" ||
        std::string(argv[3]) != "--audit-log" || std::string(argv[5]) != "--request-state") {
        std::fprintf(stderr,
                     "usage: aegis_gateway --policy FILE --audit-log ABSOLUTE_FILE "
                     "--request-state ABSOLUTE_DIR\n");
        return EXIT_STARTUP;
    }
    std::signal(SIGPIPE, SIG_IGN);  // report a closed stdout as a write error
    ::umask(077);
    try {
        return run(argv[2], argv[4], argv[6]);
    } catch (const std::exception& exception) {
        std::fprintf(stderr, "[gateway] fatal: %s\n",
                     aegis::printable(exception.what()).c_str());
        return EXIT_STARTUP;
    }
}
