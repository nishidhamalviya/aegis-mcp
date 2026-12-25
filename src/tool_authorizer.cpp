#include "tool_authorizer.hpp"
#include "limits.hpp"
#include "shell_elf.hpp"
#include "database_types.hpp"
#include "shell_types.hpp"

#include <sys/stat.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace aegis {
namespace {

constexpr std::size_t MAX_PATH_BYTES = 4096;
constexpr std::size_t MAX_COMPONENT_BYTES = 255;

struct ScopeWipeString {
    std::string& value;
    ~ScopeWipeString() { secure_wipe_string(value); }
};

struct ScopeWipeParameters {
    std::vector<DatabaseParameter>& values;
    ~ScopeWipeParameters() { secure_wipe_parameters(values); }
};

bool is_whitespace_only(std::string_view text) noexcept {
    return std::all_of(text.begin(), text.end(), [](unsigned char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
               c == '\v' || c == '\f';
    });
}

// What authorize_impl() decided. It deliberately cannot hold a ReadGrant: only
// authorize_tool() may create one.
struct InternalResult {
    Decision decision = Decision::Deny;
    nlohmann::json normalized_arguments = nlohmann::json::object();
    std::vector<std::string> resource_labels;
    std::string reason;

    // Set only on Allow.
    UniqueFd file;
    UniqueFd database_parent_dir;
    std::string database_basename;
    bool database = false;
    bool shell = false;
    std::string database_path;
    dev_t database_dev = 0;
    ino_t database_ino = 0;
    std::uint64_t database_size = 0;
    std::string database_sql;
    std::vector<DatabaseParameter> database_parameters;
    std::optional<std::vector<std::string>> database_allowed_tables;
    std::string database_query_digest;
    std::string shell_executable;
    dev_t shell_dev = 0;
    ino_t shell_ino = 0;
    std::uint64_t shell_size = 0;
    std::vector<std::string> shell_args;
    std::string shell_stdin;
    std::string shell_command_digest;
    std::string directory_path;
    std::string relative_path;

    ~InternalResult() { clear_database_fields(); }

    InternalResult() = default;
    InternalResult(const InternalResult&) = delete;
    InternalResult& operator=(const InternalResult&) = delete;
    InternalResult(InternalResult&& other) noexcept
        : decision(other.decision),
          normalized_arguments(std::move(other.normalized_arguments)),
          resource_labels(std::move(other.resource_labels)),
          reason(std::move(other.reason)),
          file(std::move(other.file)),
          database_parent_dir(std::move(other.database_parent_dir)),
          database_basename(std::move(other.database_basename)),
          database(other.database),
          shell(other.shell),
          database_path(std::move(other.database_path)),
          database_dev(other.database_dev),
          database_ino(other.database_ino),
          database_size(other.database_size),
          database_sql(std::move(other.database_sql)),
          database_parameters(std::move(other.database_parameters)),
          database_allowed_tables(std::move(other.database_allowed_tables)),
          database_query_digest(std::move(other.database_query_digest)),
          shell_executable(std::move(other.shell_executable)),
          shell_dev(other.shell_dev),
          shell_ino(other.shell_ino),
          shell_size(other.shell_size),
          shell_args(std::move(other.shell_args)),
          shell_stdin(std::move(other.shell_stdin)),
          shell_command_digest(std::move(other.shell_command_digest)),
          directory_path(std::move(other.directory_path)),
          relative_path(std::move(other.relative_path)) {
        other.clear_database_fields();
        other.database = false;
        other.shell = false;
    }

    void clear_database_fields() noexcept {
        secure_wipe_string(database_basename);
        secure_wipe_string(database_path);
        secure_zero(&database_dev, sizeof(database_dev));
        secure_zero(&database_ino, sizeof(database_ino));
        secure_zero(&database_size, sizeof(database_size));
        secure_wipe_string(database_sql);
        secure_wipe_parameters(database_parameters);
        if (database_allowed_tables.has_value()) {
            for (std::string& t : *database_allowed_tables) secure_wipe_string(t);
            database_allowed_tables->clear();
            database_allowed_tables.reset();
        }
        secure_wipe_string(database_query_digest);
        secure_wipe_string(shell_executable);
        secure_zero(&shell_dev, sizeof(shell_dev));
        secure_zero(&shell_ino, sizeof(shell_ino));
        secure_zero(&shell_size, sizeof(shell_size));
        for (std::string& a : shell_args) secure_wipe_string(a);
        shell_args.clear();
        secure_wipe_string(shell_stdin);
        secure_wipe_string(shell_command_digest);
    }
};

InternalResult deny(const std::string& reason) {
    InternalResult result;
    result.decision = Decision::Deny;
    result.reason = reason;
    return result;
}

// Lexical shape check. This only rejects requests that are malformed on their face;
// it never grants anything. The grant comes from resolving the target beneath a
// verified directory descriptor.
bool valid_absolute_path(const std::string& path) {
    if (path.empty() || path.size() >= MAX_PATH_BYTES ||
        path.front() != '/' || path.back() == '/' ||
        has_ascii_control(path)) {
        return false;
    }

    std::size_t start = 1;

    while (start < path.size()) {
        const std::size_t end = path.find('/', start);
        const std::size_t length =
            (end == std::string::npos ? path.size() : end) - start;

        if (length == 0 || length > MAX_COMPONENT_BYTES) {
            return false;
        }

        const std::string component = path.substr(start, length);

        if (component == "." || component == "..") {
            return false;
        }

        if (end == std::string::npos) {
            break;
        }

        start = end + 1;
    }

    return true;
}

// Candidate selection only: "is this path spelled as being below that directory".
// A match here never authorizes anything by itself.
bool lexically_below(
    const std::string& path,
    const std::string& directory
) {
    return !directory.empty() &&
           path.size() > directory.size() &&
           path.compare(0, directory.size(), directory) == 0 &&
           path[directory.size()] == '/';
}

InternalResult authorize_impl(
    const ToolRequest& request,
    const Policy& policy,
    bool has_audit_context
) {
    std::string limit_error;
    if (!validate_limits(policy.limits, limit_error)) {
        return deny("policy resource limits are invalid");
    }

    if (request.tool == "database.query") {
        const auto& args = request.arguments;
        if (!args.is_object() ||
            (args.size() != 2 && args.size() != 3) ||
            !args.contains("path") || !args.at("path").is_string() ||
            !args.contains("sql") || !args.at("sql").is_string() ||
            (args.size() == 3 &&
             (!args.contains("parameters") || !args.at("parameters").is_array()))) {
            return deny(
                "database.query requires string path and sql, with optional array parameters");
        }

        const std::string& path_ref = args.at("path").get_ref<const std::string&>();
        if (!valid_absolute_path(path_ref)) {
            return deny("database path must be absolute and contain no control characters, empty, dot, or parent components");
        }

        std::string sql = args.at("sql").get<std::string>();
        ScopeWipeString wipe_sql{sql};
        if (sql.empty() || sql.size() > MAX_SQL_BYTES ||
            sql.find('\0') != std::string::npos ||
            !is_valid_utf8(sql) ||
            is_whitespace_only(sql)) {
            return deny("database query is empty, malformed, or exceeds the allowed size");
        }

        std::vector<DatabaseParameter> parameters;
        ScopeWipeParameters wipe_params{parameters};
        std::size_t total_parameter_bytes = 0;
        if (args.contains("parameters")) {
            std::string param_error;
            if (!validate_database_parameters(args.at("parameters"), parameters,
                                              total_parameter_bytes, param_error)) {
                return deny(param_error);
            }
        }

        if (!policy.database_read_only.has_value()) {
            return deny("database read-only scope is not configured");
        }

        const AllowedDatabase* configured = nullptr;
        for (const AllowedDatabase& database : *policy.database_read_only) {
            if (database.path == path_ref) {
                configured = &database;
                break;
            }
        }
        if (configured == nullptr) {
            return deny("database path does not match a configured read-only database");
        }

        if (!has_audit_context) {
            return deny("database audit key is not available");
        }

        const std::size_t slash = path_ref.rfind('/');
        const std::string parent_path =
            slash == 0 ? std::string("/") : path_ref.substr(0, slash);
        const std::string basename = path_ref.substr(slash + 1);

        struct open_how parent_how {};
        parent_how.flags = O_RDONLY | O_DIRECTORY | O_NONBLOCK | O_NOFOLLOW |
                           O_NOCTTY | O_CLOEXEC;
        parent_how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;

        int raw_parent_fd = -1;
        for (int attempt = 0; attempt < 8; ++attempt) {
            raw_parent_fd = static_cast<int>(
                ::syscall(SYS_openat2, AT_FDCWD, parent_path.c_str(),
                          &parent_how, sizeof(parent_how)));
            if (raw_parent_fd >= 0 || (errno != EINTR && errno != EAGAIN)) break;
        }
        if (raw_parent_fd < 0) {
            return deny("database file could not be opened with the configured identity");
        }
        UniqueFd parent_dir(raw_parent_fd);

        // Resolve the database file strictly beneath the pinned parent directory
        // (RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV).
        UniqueFd database_file = open_beneath(
            parent_dir.get(), basename, O_RDONLY | O_NONBLOCK | O_NOCTTY);
        if (!database_file.valid()) {
            return deny("database file could not be opened with the configured identity");
        }

        struct stat info {};
        if (::fstat(database_file.get(), &info) != 0 ||
            !S_ISREG(info.st_mode) ||
            info.st_uid != ::getuid() ||
            (info.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
            info.st_nlink != 1 ||
            info.st_size <= 0 ||
            static_cast<std::uint64_t>(info.st_size) > MAX_DATABASE_BYTES ||
            info.st_dev != configured->dev || info.st_ino != configured->ino) {
            return deny("database file could not be opened with the configured identity");
        }

        // A verified regular file cannot block on read. Clear O_NONBLOCK before
        // retaining the descriptor.
        const int fd_flags = ::fcntl(database_file.get(), F_GETFL);
        if (fd_flags < 0 ||
            ::fcntl(database_file.get(), F_SETFL, fd_flags & ~O_NONBLOCK) < 0) {
            return deny("database file could not be opened with the configured identity");
        }

        const std::size_t sql_bytes = sql.size();
        const std::size_t parameter_count = parameters.size();

        InternalResult result;
        result.decision = Decision::Allow;
        result.database = true;
        result.file = std::move(database_file);
        result.database_parent_dir = std::move(parent_dir);
        result.database_basename = basename;
        result.database_path = path_ref;
        result.database_dev = info.st_dev;
        result.database_ino = info.st_ino;
        result.database_size = static_cast<std::uint64_t>(info.st_size);
        result.database_sql = std::move(sql);
        result.database_parameters = std::move(parameters);
        result.database_allowed_tables = configured->allowed_tables;
        // Audit metadata only: query_digest is populated by authorize_tool()
        // so authorize_impl() never accesses the audit key directly.
        result.normalized_arguments = {
            {"path", path_ref},
            {"sql_bytes", sql_bytes},
            {"parameter_count", parameter_count},
            {"parameter_bytes", total_parameter_bytes}
        };
        result.resource_labels = {"database.query:" + path_ref};
        result.reason = "database file matches an exact configured read-only identity";
        return result;
    }

    if (request.tool == "shell.run") {
        const auto& args_obj = request.arguments;
        if (!args_obj.is_object() || args_obj.empty() || args_obj.size() > 3 ||
            !args_obj.contains("command") || !args_obj.at("command").is_string()) {
            return deny("shell.run requires string command, with optional array args and string stdin");
        }
        for (const auto& item : args_obj.items()) {
            if (item.key() != "command" && item.key() != "args" && item.key() != "stdin") {
                return deny("shell.run contains an unsupported argument");
            }
        }
        if (args_obj.contains("args") && !args_obj.at("args").is_array()) {
            return deny("shell.run args must be an array");
        }
        if (args_obj.contains("stdin") && !args_obj.at("stdin").is_string()) {
            return deny("shell.run stdin must be a string");
        }

        const std::string& command = args_obj.at("command").get_ref<const std::string&>();
        if (!valid_absolute_path(command)) {
            return deny("shell command must be an absolute canonical path without control characters");
        }

        std::vector<std::string> cmd_args;
        std::size_t total_arg_bytes = 0;
        if (args_obj.contains("args")) {
            const auto& arr = args_obj.at("args");
            if (arr.size() > MAX_SHELL_ARGS) {
                return deny("shell command exceeds maximum argument count");
            }
            for (const auto& entry : arr) {
                if (!entry.is_string()) {
                    return deny("shell command arguments must be strings");
                }
                const std::string& s = entry.get_ref<const std::string&>();
                if (s.size() > MAX_SHELL_ARG_BYTES ||
                    s.find('\0') != std::string::npos ||
                    !is_valid_utf8(s)) {
                    return deny("shell command argument is invalid or exceeds size limit");
                }
                if (s.size() > MAX_SHELL_TOTAL_ARG_BYTES - total_arg_bytes) {
                    return deny("shell command arguments exceed total size limit");
                }
                total_arg_bytes += s.size();
                cmd_args.push_back(s);
            }
        }

        std::string stdin_data;
        ScopeWipeString wipe_stdin{stdin_data};
        if (args_obj.contains("stdin")) {
            const std::string& s = args_obj.at("stdin").get_ref<const std::string&>();
            if (s.size() > MAX_SHELL_STDIN_BYTES ||
                s.find('\0') != std::string::npos ||
                !is_valid_utf8(s)) {
                return deny("shell command stdin is invalid or exceeds size limit");
            }
            stdin_data = s;
        }

        if (!policy.shell_commands.has_value()) {
            return deny("shell command policy is not configured");
        }
        const AllowedShellCommand* configured = nullptr;
        for (const AllowedShellCommand& entry : *policy.shell_commands) {
            if (entry.executable == command) {
                configured = &entry;
                break;
            }
        }
        if (configured == nullptr) {
            return deny("shell command is not permitted by policy");
        }
        if (is_blocked_shell_interpreter(command)) {
            return deny("shell command executable is a blocked interpreter or wrapper");
        }
        if (cmd_args.size() > configured->max_args) {
            return deny("shell command exceeds policy argument count limit");
        }
        if (configured->max_args > 0 && configured->allowed_args.empty()) {
            return deny("shell command policy must specify explicit allowed_args when max_args > 0");
        }
        for (const std::string& a : cmd_args) {
            if (is_dangerous_shell_arg(a)) {
                return deny("shell command argument is a forbidden interpreter flag");
            }
            if (std::find(configured->allowed_args.begin(),
                          configured->allowed_args.end(), a) ==
                configured->allowed_args.end()) {
                return deny("shell command argument is not permitted by policy");
            }
        }
        if (!stdin_data.empty() && !configured->allow_stdin) {
            return deny("shell command stdin is not permitted by policy");
        }
        if (!has_audit_context) {
            return deny("shell audit key is not available");
        }

        struct open_how how {};
        how.flags = O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC;
        how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
        int raw_fd = -1;
        for (int attempt = 0; attempt < 8; ++attempt) {
            raw_fd = static_cast<int>(
                ::syscall(SYS_openat2, AT_FDCWD, command.c_str(), &how, sizeof(how)));
            if (raw_fd >= 0 || (errno != EINTR && errno != EAGAIN)) break;
        }
        if (raw_fd < 0) {
            return deny("shell executable could not be opened with configured identity");
        }
        UniqueFd exec_file(raw_fd);
        struct stat info {};
        if (::fstat(exec_file.get(), &info) != 0 ||
            !S_ISREG(info.st_mode) ||
            info.st_nlink == 0 ||
            (info.st_uid != ::getuid() && info.st_uid != 0) ||
            (info.st_mode & (S_ISUID | S_ISGID)) != 0 ||
            (info.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
            (info.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) == 0 ||
            info.st_size <= 0 ||
            info.st_dev != configured->dev || info.st_ino != configured->ino) {
            return deny("shell executable could not be opened with configured identity");
        }
        ShellElfInfo elf_info;
        std::string elf_err;
        if (!parse_shell_elf64(exec_file.get(), static_cast<std::uint64_t>(info.st_size),
                               elf_info, elf_err)) {
            return deny("shell executable failed format validation");
        }

        const std::size_t arg_count = cmd_args.size();
        const std::size_t stdin_bytes = stdin_data.size();

        InternalResult result;
        result.decision = Decision::Allow;
        result.shell = true;
        result.file = std::move(exec_file);
        result.shell_executable = command;
        result.shell_dev = info.st_dev;
        result.shell_ino = info.st_ino;
        result.shell_size = static_cast<std::uint64_t>(info.st_size);
        result.shell_args = std::move(cmd_args);
        result.shell_stdin = std::move(stdin_data);
        // Audit metadata only: command_digest is populated by authorize_tool().
        result.normalized_arguments = {
            {"command", command},
            {"arg_count", arg_count},
            {"stdin_bytes", stdin_bytes}
        };
        result.resource_labels = {"shell.run:" + command};
        result.reason = "shell command matches configured allowlisted executable";
        return result;
    }

    const bool read = request.tool == "filesystem.read";
    const bool stat_tool = request.tool == "filesystem.stat";
    const bool list = request.tool == "filesystem.list";
    if (!read && !stat_tool && !list) {
        return deny("tool is not enabled");
    }

    if (!request.arguments.is_object() ||
        request.arguments.size() != 1 ||
        !request.arguments.contains("path") ||
        !request.arguments.at("path").is_string()) {
        return deny(request.tool + " requires exactly one string argument: path");
    }

    const std::string path =
        request.arguments.at("path").get<std::string>();

    if (!valid_absolute_path(path)) {
        return deny("path must be absolute and contain no empty, dot, or parent components");
    }

    if (!policy.read_only.has_value()) {
        return deny("filesystem read-only scope is not configured");
    }

    for (const AllowedDir& directory : *policy.read_only) {
        // stat and list may name the scope directory itself; read may not.
        const bool is_scope = !read && path == directory.path;
        if (!is_scope && !lexically_below(path, directory.path)) {
            continue;
        }

        // Pin the directory the policy approved. If the path now names anything else
        // (replaced, renamed, symlinked), fail closed without trying other scopes.
        UniqueFd directory_fd;
        int error = 0;
        if (!open_verified_directory(directory, directory_fd, error)) {
            return deny("configured directory identity could not be verified");
        }

        const std::string relative =
            is_scope ? "." : path.substr(directory.path.size() + 1);

        UniqueFd file;
        if (read) {
            file = open_regular_file(directory_fd.get(), relative, error);
        } else if (list) {
            file = open_beneath(directory_fd.get(), relative,
                                O_RDONLY | O_DIRECTORY | O_NONBLOCK);
        } else {
            file = open_beneath(directory_fd.get(), relative, O_PATH);
            struct stat info {};
            if (file.valid() && (::fstat(file.get(), &info) != 0 ||
                                 !(S_ISREG(info.st_mode) || S_ISDIR(info.st_mode)))) {
                file = UniqueFd();
            }
        }
        if (!file.valid()) {
            // One reason for every cause (missing, symlink, directory, FIFO, escape),
            // so the answer is not an oracle for what exists on disk.
            return deny(read
                ? "target is not a regular file reachable inside a verified read-only scope"
                : "target is not reachable inside a verified read-only scope");
        }

        InternalResult result;
        result.decision = Decision::Allow;
        result.normalized_arguments = {{"path", path}};
        result.resource_labels = {
            request.tool + ":" + directory.path
        };
        result.reason = "target is inside a verified read-only scope";

        result.file = std::move(file);
        result.directory_path = directory.path;
        result.relative_path = relative;
        return result;
    }

    return deny("path is outside all configured read-only scopes");
}

}  // namespace

AuthorizationResult ToolAuthorizerAccess::authorize(
    const ToolRequest& request,
    const Policy& policy,
    AuthorizationKey key
) {
    // Any failure is a denial. If even building the denial fails (out of memory),
    // the exception propagates to the caller: an exception is never an Allow, and
    // callers must treat it as a denial.
    try {
        InternalResult internal =
            authorize_impl(request, policy, key.has_database_audit_context());

        if (internal.decision != Decision::Allow) {
            return AuthorizationResult(std::move(internal.reason));
        }

        // An Allow without a descriptor would be a bug. Fail closed.
        if (!internal.file.valid()) {
            return AuthorizationResult(std::string("internal error"));
        }

        const auto allow = [&](auto grant) {
            return AuthorizationResult(std::move(grant),
                                       std::move(internal.normalized_arguments),
                                       std::move(internal.resource_labels),
                                       std::move(internal.reason));
        };
        if (internal.database) {
            std::string query_digest = key.digest_database_query(
                internal.database_sql, internal.database_parameters);
            ScopeWipeString wipe_digest{query_digest};
            if (query_digest.empty()) {
                return AuthorizationResult(std::string("database audit key is not available"));
            }
            internal.database_query_digest = query_digest;
            internal.normalized_arguments["query_digest"] = std::move(query_digest);
            return allow(DatabaseGrant(
                std::move(internal.file),
                std::move(internal.database_parent_dir),
                std::move(internal.database_basename),
                std::move(internal.database_path),
                internal.database_dev,
                internal.database_ino,
                internal.database_size,
                std::move(internal.database_sql),
                std::move(internal.database_parameters),
                std::move(internal.database_allowed_tables),
                std::move(internal.database_query_digest)));
        }
        if (internal.shell) {
            std::string msg = compute_shell_command_digest_message(
                internal.shell_executable, internal.shell_args, internal.shell_stdin);
            ScopeWipeString wipe_msg{msg};
            std::string cmd_digest = key.digest_audit_message(msg);
            ScopeWipeString wipe_digest{cmd_digest};
            if (cmd_digest.empty()) {
                return AuthorizationResult(std::string("shell audit key is not available"));
            }
            internal.shell_command_digest = cmd_digest;
            internal.normalized_arguments["command_digest"] = std::move(cmd_digest);
            return allow(ShellGrant(
                std::move(internal.file),
                std::move(internal.shell_executable),
                internal.shell_dev,
                internal.shell_ino,
                internal.shell_size,
                std::move(internal.shell_args),
                std::move(internal.shell_stdin),
                std::move(internal.shell_command_digest)));
        }
        if (request.tool == "filesystem.stat") {
            return allow(StatGrant(std::move(internal.file)));
        }
        if (request.tool == "filesystem.list") {
            return allow(ListGrant(std::move(internal.file)));
        }
        return allow(ReadGrant(std::move(internal.file),
                               std::move(internal.directory_path),
                               std::move(internal.relative_path)));
    } catch (...) {
        return AuthorizationResult(std::string("internal error"));
    }
}

#ifdef AEGIS_TESTING
AuthorizationResult authorize_tool(
    const ToolRequest& request,
    const Policy& policy,
    AuthorizationKey key
) {
    return ToolAuthorizerAccess::authorize(request, policy, std::move(key));
}
#endif

}  // namespace aegis
