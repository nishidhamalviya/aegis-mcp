#pragma once

#include "database_types.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace aegis {

// Hard limits for shell.run. Limit violations fail the complete command;
// truncation is never permitted.
inline constexpr std::size_t MAX_SHELL_COMMANDS = 16;
inline constexpr std::size_t MAX_SHELL_ARGS = 16;
inline constexpr std::size_t MAX_SHELL_ALLOWED_ARGS = 64;
inline constexpr std::size_t MAX_SHELL_ARG_BYTES = 1024;
inline constexpr std::size_t MAX_SHELL_TOTAL_ARG_BYTES = 8ULL * 1024ULL;
inline constexpr std::size_t MAX_SHELL_STDIN_BYTES = 16ULL * 1024ULL;
inline constexpr std::size_t MAX_SHELL_STDOUT_BYTES = 64ULL * 1024ULL;
inline constexpr std::size_t MAX_SHELL_STDERR_BYTES = 16ULL * 1024ULL;
inline constexpr std::chrono::milliseconds SHELL_TIMEOUT{1000};

// Computes a domain-separated, length-prefixed HMAC-SHA256 digest over a
// shell.run invocation (executable, args, stdin) for safe audit correlation.
// Raw args and stdin are never written to audit events.
[[nodiscard]] inline std::string compute_shell_command_digest_message(
    const std::string& command,
    const std::vector<std::string>& args,
    const std::string& stdin_data) {
    auto append_u64 = [](std::string& out, std::uint64_t v) {
        for (int i = 0; i < 8; ++i) {
            out.push_back(static_cast<char>((v >> (i * 8)) & 0xffu));
        }
    };
    static constexpr char TAG[] = "aegis.shell.run.v1";
    std::string msg;
    msg.reserve(sizeof(TAG) + 24 + command.size() + stdin_data.size() + args.size() * 16);
    msg.append(TAG, sizeof(TAG));  // includes NUL separator
    append_u64(msg, static_cast<std::uint64_t>(command.size()));
    msg.append(command);
    append_u64(msg, static_cast<std::uint64_t>(args.size()));
    for (const std::string& arg : args) {
        append_u64(msg, static_cast<std::uint64_t>(arg.size()));
        msg.append(arg);
    }
    append_u64(msg, static_cast<std::uint64_t>(stdin_data.size()));
    msg.append(stdin_data);
    return msg;
}

}  // namespace aegis
