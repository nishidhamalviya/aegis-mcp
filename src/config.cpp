#include "config.hpp"
#include "database_types.hpp"
#include "shell_elf.hpp"
#include "shell_types.hpp"
#include <nlohmann/json.hpp>
#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <set>
#include <stdexcept>

namespace aegis {
namespace {
using nlohmann::json;

constexpr size_t max_file_bytes = 64 * 1024;
constexpr size_t max_directories = 16;
constexpr size_t max_databases = 16;

struct Invalid : std::runtime_error {
    using std::runtime_error::runtime_error;
};
[[noreturn]] void reject(const std::string& why) { throw Invalid(why); }

struct Fd {
    int fd;
    ~Fd() { if (fd >= 0) close(fd); }
};

// Reads the policy file and returns its text and canonical path.
std::string read_policy_file(const std::string& path, std::string& canonical) {
    // O_NONBLOCK: a FIFO must be rejected, not waited for.
    const Fd file{open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)};
    if (file.fd < 0) reject(std::string("cannot open the file: ") + std::strerror(errno));
    struct stat st{};
    if (fstat(file.fd, &st)) reject("cannot inspect the file");
    if (!S_ISREG(st.st_mode)) reject("not a regular file");
    if (st.st_uid != getuid() && st.st_uid != 0) reject("file is not owned by you or root");
    if (st.st_mode & (S_IWGRP | S_IWOTH)) reject("file is group- or world-writable");

    std::string text(max_file_bytes + 1, '\0');
    size_t size = 0;
    while (size < text.size()) {
        const ssize_t n = read(file.fd, text.data() + size, text.size() - size);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) reject("cannot read the file");
        if (n == 0) break;
        size += static_cast<size_t>(n);
    }
    if (size > max_file_bytes) reject("file is larger than 64 KiB");
    text.resize(size);

    char resolved[PATH_MAX];
    const std::string link = "/proc/self/fd/" + std::to_string(file.fd);
    const ssize_t n = readlink(link.c_str(), resolved, sizeof resolved);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof resolved) reject("cannot resolve the file path");
    canonical.assign(resolved, static_cast<size_t>(n));
    return text;
}

// nlohmann-json keeps the last of two duplicate keys, and treats a NUL byte as
// the end of input. Both would hide part of a policy, so both are rejected.
json parse(const std::string& text) {
    if (text.find('\0') != std::string::npos) reject("file contains a NUL byte");
    std::vector<std::set<std::string>> keys;
    const auto check = [&](int depth, json::parse_event_t event, json& parsed) {
        if (depth > 5) reject("nested too deeply");
        if (event == json::parse_event_t::object_start) keys.emplace_back();
        else if (event == json::parse_event_t::object_end) keys.pop_back();
        else if (event == json::parse_event_t::key) {
            const auto key = parsed.get<std::string>();
            if (!keys.back().insert(key).second) reject("duplicate key \"" + key + "\"");
        }
        return true;
    };
    try {
        return json::parse(text, check);
    } catch (const json::parse_error& e) {
        reject("malformed JSON near byte " + std::to_string(e.byte));
    } catch (const json::exception&) {
        reject("malformed JSON");  // for example a number too large to represent
    }
}

void only_keys(const json& object, const std::string& where,
               std::initializer_list<const char*> allowed) {
    if (!object.is_object()) reject(where + " must be an object");
    for (const auto& item : object.items()) {
        bool known = false;
        for (const char* key : allowed) known |= item.key() == key;
        if (!known) reject("unsupported key \"" + item.key() + "\" in " + where);
    }
}

// Integers only: 1.0, 1e3, "1", true, null and negatives are all refused.
void read_limit(const json& limits, const char* key, std::uint64_t min, std::uint64_t max,
                Limit& out) {
    if (!limits.contains(key)) return;
    const json& value = limits.at(key);
    if (!value.is_number_unsigned() || value.get<std::uint64_t>() < min ||
        value.get<std::uint64_t>() > max)
        reject(std::string(key) + " must be an integer from " + std::to_string(min) + " to " +
               std::to_string(max));
    out = {value.get<std::uint64_t>(), true};
}

// True if `path` is `dir` or lies beneath it (component-boundary aware:
// "/data/db-other" is NOT within "/data/db").
bool within(const std::string& path, const std::string& dir) {
    if (dir.empty()) return false;
    if (dir == "/") return !path.empty() && path.front() == '/';
    return path.size() >= dir.size() &&
           path.compare(0, dir.size(), dir) == 0 &&
           (path.size() == dir.size() || path[dir.size()] == '/');
}

// Kernel-resolved path for an already-open descriptor (no symlink traversal).
std::string fd_canonical_path(int fd, const char* what) {
    char resolved[PATH_MAX];
    const std::string link = "/proc/self/fd/" + std::to_string(fd);
    const ssize_t n = readlink(link.c_str(), resolved, sizeof resolved);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof resolved)
        reject(std::string("cannot resolve ") + what);
    return std::string(resolved, static_cast<size_t>(n));
}

// Rejects when a verified database file (or any of its ancestor directories)
// matches a configured filesystem.read_only directory by canonical path or
// (dev, ino), without following symlinks.
void check_database_outside_read_scopes(
    const std::string& db_path,
    const std::vector<AllowedDir>& read_dirs) {
    if (read_dirs.empty()) return;

    const auto reject_overlap = [&](const AllowedDir& dir) {
        reject("database file \"" + db_path +
               "\" overlaps with filesystem.read_only directory \"" + dir.path + "\"");
    };

    for (const AllowedDir& dir : read_dirs) {
        if (within(db_path, dir.path)) reject_overlap(dir);
    }

    const std::size_t slash = db_path.rfind('/');
    const std::string parent_path =
        slash == 0 ? std::string("/") : db_path.substr(0, slash);

    open_how how{};
    how.flags = O_RDONLY | O_DIRECTORY | O_NONBLOCK | O_NOFOLLOW |
                O_NOCTTY | O_CLOEXEC;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    int raw_fd = -1;
    for (int attempt = 0; attempt < 8; ++attempt) {
        raw_fd = static_cast<int>(
            syscall(SYS_openat2, AT_FDCWD, parent_path.c_str(), &how, sizeof(how)));
        if (raw_fd >= 0 || (errno != EINTR && errno != EAGAIN)) break;
    }
    if (raw_fd < 0)
        reject("cannot verify database parent directory against filesystem.read_only");
    Fd cur{raw_fd};

    const std::string canonical_parent =
        fd_canonical_path(cur.fd, "database parent directory");
    const std::string canonical_db =
        canonical_parent == "/" ? ("/" + db_path.substr(slash + 1))
                                : (canonical_parent + db_path.substr(slash));
    for (const AllowedDir& dir : read_dirs) {
        if (within(canonical_db, dir.path)) reject_overlap(dir);
    }

    // Walk ancestor directory descriptors without following symlinks to catch
    // equivalent directory identities (e.g., bind mounts at another path).
    for (int depth = 0; depth < 256; ++depth) {
        struct stat st{};
        if (fstat(cur.fd, &st) != 0)
            reject("cannot inspect database ancestor directory");
        for (const AllowedDir& dir : read_dirs) {
            if (st.st_dev == dir.dev && st.st_ino == dir.ino) {
                reject_overlap(dir);
            }
        }
        const int next_fd =
            openat(cur.fd, "..", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0)
            reject("cannot walk database ancestor directories");
        struct stat next_st{};
        if (fstat(next_fd, &next_st) != 0) {
            close(next_fd);
            reject("cannot inspect database ancestor directory");
        }
        if (next_st.st_dev == st.st_dev && next_st.st_ino == st.st_ino) {
            close(next_fd);
            return;  // reached filesystem root
        }
        close(cur.fd);
        cur.fd = next_fd;
    }
    reject("database path exceeds maximum ancestor verification depth");
}

// From the password database, not $HOME, which the caller controls.
std::string home_directory() {
    const passwd* user = getpwuid(getuid());
    if (!user || !user->pw_dir || user->pw_dir[0] != '/') reject("cannot determine your home directory");
    char resolved[PATH_MAX];
    return realpath(user->pw_dir, resolved) ? resolved : user->pw_dir;
}

AllowedDir check_directory(const std::string& path, const std::string& home) {
    const std::string name = "directory \"" + path + "\" ";
    if (path.find('\0') != std::string::npos) reject("directory path contains a NUL character");
    if (path.empty() || path[0] != '/') reject(name + "is not an absolute path");
    if (path == "/") reject(name + "is the whole filesystem");
    if (path.size() >= PATH_MAX) reject("directory path is too long");
    for (size_t start = 1; start <= path.size();) {
        size_t end = path.find('/', start);
        if (end == std::string::npos) end = path.size();
        const std::string part = path.substr(start, end - start);
        if (part.empty() || part == "." || part == "..") reject(name + "is not in canonical form");
        if (part[0] == '.') reject(name + "is or is inside a hidden directory");
        start = end + 1;
    }
    for (const char* system : {"/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64",
                               "/libx32", "/proc", "/root", "/run", "/sbin", "/sys", "/usr", "/var"})
        if (within(path, system)) reject(name + "is a system path");
    for (const char* shared : {"/home", "/media", "/mnt", "/opt", "/srv", "/tmp"})
        if (path == shared) reject(name + "is too broad");
    if (within(home, path)) reject(name + "contains your whole home directory");

    const Fd dir{open_dir_no_symlinks(path.c_str())};
    if (dir.fd < 0)
        reject(name + (errno == ELOOP ? std::string("contains a symlink")
                                      : "cannot be opened: " + std::string(std::strerror(errno))));
    struct stat st{};
    if (fstat(dir.fd, &st)) reject(name + "cannot be inspected");
    if (st.st_uid != getuid()) reject(name + "is not owned by you");
    return {path, st.st_dev, st.st_ino};
}


AllowedDatabase check_database(const std::string& path,
                               const std::string& config_path) {
    const std::string name = "database file \"" + path + "\" ";

    if (path.find('\0') != std::string::npos)
        reject("database path contains a NUL character");
    if (has_ascii_control(path))
        reject("database path contains a control character");
    if (path.empty() || path[0] != '/')
        reject(name + "is not an absolute path");
    if (path.size() >= PATH_MAX)
        reject("database path is too long");

    for (size_t start = 1; start <= path.size();) {
        size_t end = path.find('/', start);
        if (end == std::string::npos) end = path.size();

        const std::string part = path.substr(start, end - start);
        if (part.empty() || part == "." || part == "..")
            reject(name + "is not in canonical form");
        if (part[0] == '.')
            reject(name + "is or is inside a hidden directory");

        start = end + 1;
    }

    if (path == config_path)
        reject(name + "is the policy file");

    for (const char* system : {
            "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32",
            "/lib64", "/libx32", "/proc", "/root", "/run",
            "/sbin", "/sys", "/usr", "/var"}) {
        if (within(path, system))
            reject(name + "is a system path");
    }

    open_how how{};
    how.flags = O_RDONLY | O_NONBLOCK | O_NOFOLLOW |
                O_NOCTTY | O_CLOEXEC;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;

    int raw_fd = -1;
    for (int attempt = 0; attempt < 8; ++attempt) {
        raw_fd = static_cast<int>(
            syscall(SYS_openat2, AT_FDCWD, path.c_str(), &how, sizeof(how))
        );
        if (raw_fd >= 0 || (errno != EINTR && errno != EAGAIN)) break;
    }
    const Fd file{raw_fd};

    if (file.fd < 0) {
        reject(name + (errno == ELOOP
            ? "contains a symlink"
            : "cannot be opened: " + std::string(std::strerror(errno))));
    }

    struct stat st{};
    if (fstat(file.fd, &st))
        reject(name + "cannot be inspected");
    if (!S_ISREG(st.st_mode))
        reject(name + "is not a regular file");
    if (st.st_uid != getuid())
        reject(name + "is not owned by you");
    if (st.st_mode & (S_IWGRP | S_IWOTH))
        reject(name + "is group- or world-writable");
    if (st.st_nlink != 1)
        reject(name + "must have link count 1");
    if (st.st_size <= 0)
        reject(name + "is empty");
    if (static_cast<std::uint64_t>(st.st_size) > MAX_DATABASE_BYTES)
        reject(name + "exceeds the 16 MiB size limit");

    return {path, st.st_dev, st.st_ino};
}

AllowedShellCommand check_shell_command(const json& entry) {
    only_keys(entry, "shell.commands entry",
              {"executable", "max_args", "allowed_args", "allow_stdin"});
    if (!entry.contains("executable") || !entry.at("executable").is_string())
        reject("shell command executable must be a string");
    const std::string path = entry.at("executable").get<std::string>();
    if (path.empty() || path[0] != '/')
        reject("shell command executable must be an absolute path");
    if (path.size() >= PATH_MAX)
        reject("shell command executable path is too long");
    if (has_ascii_control(path))
        reject("shell command executable path contains a control character");
    for (size_t start = 1; start <= path.size();) {
        size_t end = path.find('/', start);
        if (end == std::string::npos) end = path.size();
        const std::string part = path.substr(start, end - start);
        if (part.empty() || part == "." || part == "..")
            reject("shell command executable path is not in canonical form");
        start = end + 1;
    }

    if (is_blocked_shell_interpreter(path))
        reject("shell command executable is a blocked interpreter or wrapper");

    open_how how{};
    how.flags = O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    int raw_fd = -1;
    for (int attempt = 0; attempt < 8; ++attempt) {
        raw_fd = static_cast<int>(
            syscall(SYS_openat2, AT_FDCWD, path.c_str(), &how, sizeof(how)));
        if (raw_fd >= 0 || (errno != EINTR && errno != EAGAIN)) break;
    }
    const Fd file{raw_fd};
    if (file.fd < 0)
        reject("shell command executable cannot be opened safely");

    struct stat st{};
    if (fstat(file.fd, &st) != 0 || !S_ISREG(st.st_mode))
        reject("shell command executable is not a regular file");
    if (st.st_nlink == 0)
        reject("shell command executable is unlinked");
    if (st.st_uid != getuid() && st.st_uid != 0)
        reject("shell command executable is not owned by you or root");
    if (st.st_mode & (S_ISUID | S_ISGID))
        reject("shell command executable must not be setuid or setgid");
    if (st.st_mode & (S_IWGRP | S_IWOTH))
        reject("shell command executable is group- or world-writable");
    if ((st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) == 0)
        reject("shell command executable is not executable");
    if (st.st_size <= 0)
        reject("shell command executable is empty");

    ShellElfInfo elf_info;
    std::string elf_error;
    if (!parse_shell_elf64(file.fd, static_cast<std::uint64_t>(st.st_size),
                           elf_info, elf_error)) {
        reject(elf_error);
    }

    AllowedShellCommand cmd;
    cmd.executable = path;
    cmd.dev = st.st_dev;
    cmd.ino = st.st_ino;

    if (entry.contains("max_args")) {
        const json& ma = entry.at("max_args");
        if (!ma.is_number_unsigned() || ma.get<std::uint64_t>() > MAX_SHELL_ARGS)
            reject("shell command max_args must be an integer from 0 to 16");
        cmd.max_args = static_cast<std::size_t>(ma.get<std::uint64_t>());
    }
    if (entry.contains("allowed_args")) {
        const json& aa = entry.at("allowed_args");
        if (!aa.is_array() || aa.size() > MAX_SHELL_ALLOWED_ARGS)
            reject("shell command allowed_args must be an array of at most 64 strings");
        for (const json& a : aa) {
            if (!a.is_string())
                reject("shell command allowed_args must contain only strings");
            const std::string arg = a.get<std::string>();
            if (arg.size() > MAX_SHELL_ARG_BYTES ||
                arg.find('\0') != std::string::npos ||
                !is_valid_utf8(arg)) {
                reject("shell command allowed_args contains an invalid argument");
            }
            if (is_dangerous_shell_arg(arg))
                reject("shell command allowed_args contains a forbidden interpreter flag");
            cmd.allowed_args.push_back(arg);
        }
    }
    if (cmd.max_args > 0 && cmd.allowed_args.empty())
        reject("shell command with max_args > 0 requires explicit allowed_args");
    if (cmd.max_args == 0 && !cmd.allowed_args.empty())
        reject("shell command allowed_args must be empty when max_args is 0");
    if (entry.contains("allow_stdin")) {
        if (!entry.at("allow_stdin").is_boolean())
            reject("shell command allow_stdin must be a boolean");
        cmd.allow_stdin = entry.at("allow_stdin").get<bool>();
    }
    return cmd;
}

Policy build(const json& root, const std::string& config_path) {
    only_keys(root, "the policy",
              {"version", "network", "filesystem", "database", "shell", "limits"});
    if (!root.contains("version") || !root.at("version").is_number_unsigned() ||
        root.at("version").get<std::uint64_t>() != 1)
        reject("version is required and must be 1");
    // Network isolation is mandatory; the key exists only to state it.
    if (root.contains("network") && root.at("network") != json("none"))
        reject("network must be \"none\"");

    Policy policy;
    if (root.contains("limits")) {
        const json& limits = root.at("limits");
        only_keys(limits, "limits", {"cpu_seconds", "memory_mb", "max_processes",
                                     "max_file_size_kb", "max_open_files"});
        Limits& out = policy.limits;
        read_limit(limits, "cpu_seconds", MIN_CPU_SECONDS, MAX_CPU_SECONDS, out.cpu_seconds);
        read_limit(limits, "memory_mb", MIN_MEMORY_MB, MAX_MEMORY_MB, out.memory_mb);
        read_limit(limits, "max_processes", MIN_MAX_PROCESSES, MAX_MAX_PROCESSES, out.max_processes);
        read_limit(limits, "max_file_size_kb", MIN_MAX_FILE_SIZE_KB, MAX_MAX_FILE_SIZE_KB, out.max_file_size_kb);
        read_limit(limits, "max_open_files", MIN_MAX_OPEN_FILES, MAX_MAX_OPEN_FILES, out.max_open_files);
        if (out.max_processes.required && getuid() == 0)
            reject("max_processes cannot be enforced for root");
    }
    if (root.contains("filesystem")) {
        const json& filesystem = root.at("filesystem");
        only_keys(filesystem, "filesystem", {"read_only"});
        if (!filesystem.contains("read_only") || !filesystem.at("read_only").is_array())
            reject("filesystem.read_only must be an array");
        const json& list = filesystem.at("read_only");
        if (list.size() > max_directories) reject("more than 16 directories");
        policy.read_only.emplace();
        const std::string home = list.empty() ? std::string() : home_directory();
        for (const json& entry : list) {
            if (!entry.is_string()) reject("filesystem.read_only must contain only strings");
            const AllowedDir dir = check_directory(entry.get<std::string>(), home);
            for (const AllowedDir& other : *policy.read_only)
                if (other.dev == dir.dev && other.ino == dir.ino)
                    reject("duplicate directory \"" + dir.path + "\"");
            if (within(config_path, dir.path)) reject("the policy file is inside an allowed directory");
            policy.read_only->push_back(dir);
        }
    }

    if (root.contains("database")) {
        const json& database = root.at("database");
        only_keys(database, "database", {"read_only", "allowed_tables"});

        if (!database.contains("read_only") ||
            !database.at("read_only").is_array())
            reject("database.read_only must be an array");

        const json& list = database.at("read_only");
        if (list.size() > max_databases)
            reject("more than 16 database files");

        policy.database_read_only.emplace();

        for (const json& entry : list) {
            if (!entry.is_string())
                reject("database.read_only must contain only strings");

            const AllowedDatabase db =
                check_database(entry.get<std::string>(), config_path);

            if (policy.read_only.has_value()) {
                check_database_outside_read_scopes(db.path, *policy.read_only);
            }

            for (const AllowedDatabase& other : *policy.database_read_only) {
                if (other.dev == db.dev && other.ino == db.ino)
                    reject("duplicate database file \"" + db.path + "\"");
            }

            policy.database_read_only->push_back(db);
        }

        if (database.contains("allowed_tables")) {
            const json& tables_map = database.at("allowed_tables");
            if (!tables_map.is_object())
                reject("database.allowed_tables must be an object");
            for (const auto& item : tables_map.items()) {
                AllowedDatabase* target = nullptr;
                for (AllowedDatabase& db : *policy.database_read_only) {
                    if (db.path == item.key()) {
                        target = &db;
                        break;
                    }
                }
                if (target == nullptr)
                    reject("database.allowed_tables references an unconfigured database");
                if (!item.value().is_array() || item.value().size() > 64)
                    reject("database.allowed_tables entries must be arrays of at most 64 table names");
                target->allowed_tables.emplace();
                for (const json& t : item.value()) {
                    if (!t.is_string())
                        reject("database.allowed_tables must contain only strings");
                    const std::string name = t.get<std::string>();
                    if (name.empty() || name.size() > 128 ||
                        name.find('\0') != std::string::npos ||
                        has_ascii_control(name) || !is_valid_utf8(name)) {
                        reject("database.allowed_tables contains an invalid table name");
                    }
                    target->allowed_tables->push_back(name);
                }
            }
        }
    }

    if (root.contains("shell")) {
        const json& shell = root.at("shell");
        only_keys(shell, "shell", {"commands"});
        if (!shell.contains("commands") || !shell.at("commands").is_array())
            reject("shell.commands must be an array");
        const json& list = shell.at("commands");
        if (list.size() > MAX_SHELL_COMMANDS)
            reject("more than 16 shell commands");
        policy.shell_commands.emplace();
        for (const json& entry : list) {
            AllowedShellCommand cmd = check_shell_command(entry);
            for (const AllowedShellCommand& other : *policy.shell_commands) {
                if (other.dev == cmd.dev && other.ino == cmd.ino)
                    reject("duplicate shell command \"" + cmd.executable + "\"");
            }
            policy.shell_commands->push_back(std::move(cmd));
        }
    }

   return policy;
}
}  // namespace

std::string printable(const std::string& text) {
    std::string out = text;
    for (char& c : out)
        if (c < ' ' || c > '~') c = '?';
    return out;
}

bool load_policy(const std::string& path, Policy& out, std::string& error) {
    try {
        std::string canonical;
        const std::string text = read_policy_file(path, canonical);
        out = build(parse(text), canonical);
        return true;
    } catch (const std::exception& e) {  // fail closed on anything, bad_alloc included
        error = printable(e.what());
        return false;
    }
}
}  // namespace aegis
