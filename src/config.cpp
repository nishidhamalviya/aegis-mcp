#include "config.hpp"
#include <nlohmann/json.hpp>
#include <fcntl.h>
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
        if (depth > 3) reject("nested too deeply");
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

// True if `path` is `dir` or lies beneath it.
bool within(const std::string& path, const std::string& dir) {
    return path.compare(0, dir.size(), dir) == 0 &&
           (path.size() == dir.size() || path[dir.size()] == '/');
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

Policy build(const json& root, const std::string& config_path) {
    only_keys(root, "the policy", {"version", "network", "filesystem", "limits"});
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
        read_limit(limits, "cpu_seconds", 1, 60, out.cpu_seconds);
        read_limit(limits, "memory_mb", 64, 2048, out.memory_mb);
        read_limit(limits, "max_processes", 1, 256, out.max_processes);
        read_limit(limits, "max_file_size_kb", 1, 102400, out.max_file_size_kb);
        read_limit(limits, "max_open_files", 4, 256, out.max_open_files);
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
