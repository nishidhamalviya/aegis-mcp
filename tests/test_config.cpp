// Policy validation and directory enforcement. usage: test_config parse|directories|landlock|owner-file|owner-directory
// Exit 3 = cannot be tested here (skip).
#include "config.hpp"
#include <fcntl.h>
#include <pwd.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string_view>

namespace fs = std::filesystem;
using aegis::Policy;

static int failures = 0;
static std::string base;  // a fresh directory owned by us

static void check(bool ok, const std::string& what) {
    if (!ok) { std::printf("FAIL: %s\n", what.c_str()); ++failures; }
}
static std::string write_file(const std::string& text, mode_t mode = 0600,
                              const std::string& path = "") {
    const std::string file = path.empty() ? base + "/policy.json" : path;
    fs::remove(file);
    std::ofstream(file, std::ios::binary) << text;
    chmod(file.c_str(), mode);
    return file;
}
static void accepted(const std::string& text, Policy* out = nullptr) {
    Policy policy;
    std::string error;
    const bool ok = aegis::load_policy(write_file(text), policy, error);
    check(ok, "should accept " + text + ": " + error);
    if (out) *out = policy;
}
// `reason` must appear in the message, so each case fails for the intended cause.
static void rejected_file(const std::string& file, const std::string& reason,
                          const std::string& what) {
    Policy policy;
    policy.limits.cpu_seconds.value = 7;
    std::string error;
    const bool ok = aegis::load_policy(file, policy, error);
    check(!ok, "should reject " + what);
    if (ok) return;
    check(error.find(reason) != std::string::npos,
          what + ": expected \"" + reason + "\", got \"" + error + "\"");
    check(policy.limits.cpu_seconds.value == 7, what + ": output modified");
}
static void rejected(const std::string& text, const std::string& reason) {
    rejected_file(write_file(text), reason, text.substr(0, 80));
}
static std::string limit(const std::string& key, const std::string& value) {
    return "{\"version\":1,\"limits\":{\"" + key + "\":" + value + "}}";
}
static std::string dirs(const std::string& list) {
    return "{\"version\":1,\"filesystem\":{\"read_only\":[" + list + "]}}";
}
static std::string quoted(const std::string& path) { return "\"" + path + "\""; }

static void parse() {
    Policy policy;
    accepted("{\"version\":1}", &policy);
    check(!policy.read_only && !policy.limits.cpu_seconds.required &&
          policy.limits.cpu_seconds.value == 1 && policy.limits.memory_mb.value == 256 &&
          policy.limits.max_processes.value == 32 && policy.limits.max_open_files.value == 16 &&
          policy.limits.max_file_size_kb.value == 1024, "omitted settings keep the defaults");
    accepted("{\"version\":1,\"network\":\"none\",\"limits\":{}}");
    accepted(dirs(""), &policy);
    check(policy.read_only && policy.read_only->empty(), "empty list grants nothing");

    struct Range { const char* key; unsigned min, max; };
    for (const Range r : {Range{"cpu_seconds", 1, 60}, {"memory_mb", 64, 2048},
                          {"max_processes", 1, 256}, {"max_file_size_kb", 1, 102400},
                          {"max_open_files", 4, 256}}) {
        const std::string key = r.key;
        if (key == "max_processes" && getuid() == 0) {
            rejected(limit(key, "8"), "cannot be enforced for root");
            continue;
        }
        accepted(limit(key, std::to_string(r.min)));
        accepted(limit(key, std::to_string(r.max)));
        rejected(limit(key, std::to_string(r.min - 1)), "must be an integer");
        rejected(limit(key, std::to_string(r.max + 1)), "must be an integer");
        for (const char* bad : {"-1", "-0", "8.0", "8.5", "1e1", "\"8\"", "true", "null", "[8]",
                                "{}", "18446744073709551616", "18446744073709551617"})
            rejected(limit(key, bad), "must be an integer");
    }
    for (const char* bad : {"", "{", "{\"version\":1,}", "{\"version\":1} x", "{\"version\":1}{}",
                            "// c\n{\"version\":1}", "{'version':1}", "{\"version\":01}",
                            "{\"version\":NaN}", "{\"version\":1e999}", "\xff\xfe"})
        rejected(bad, "malformed JSON");
    rejected(std::string("{\"version\":1}\0{", 15), "NUL byte");
    for (const char* bad : {"[]", "1", "\"x\"", "null"}) rejected(bad, "must be an object");
    for (const char* bad : {"{}", "{\"version\":2}", "{\"version\":0}", "{\"version\":\"1\"}",
                            "{\"version\":1.0}"})
        rejected(bad, "version is required");
    rejected("{\"version\":1,\"version\":1}", "duplicate key");
    rejected("{\"version\":1,\"limits\":{\"cpu_seconds\":1,\"cpu_seconds\":60}}", "duplicate key");
    rejected("{\"version\":1,\"limits\":{},\"limits\":{}}", "duplicate key");
    rejected("{\"version\":1,\"limits\":{\"cpu_seconds\":1,\"cpu\\u005fseconds\":2}}", "duplicate key");
    rejected("{\"version\":1,\"syscalls\":[]}", "unsupported key");
    rejected("{\"version\":1,\"Limits\":{}}", "unsupported key");
    rejected(limit("cores", "1"), "unsupported key");
    rejected("{\"version\":1,\"filesystem\":{\"read_only\":[],\"read_write\":[]}}", "unsupported key");
    for (const char* bad : {"\"host\"", "\"None\"", "true", "null", "[\"none\"]"})
        rejected(std::string("{\"version\":1,\"network\":") + bad + "}", "network must be");
    rejected("{\"version\":1,\"limits\":[]}", "limits must be an object");
    rejected("{\"version\":1,\"filesystem\":[]}", "filesystem must be an object");
    rejected("{\"version\":1,\"filesystem\":{}}", "must be an array");
    rejected("{\"version\":1,\"filesystem\":{\"read_only\":\"/a\"}}", "must be an array");
    rejected(dirs("1"), "only strings");
    rejected(std::string(60000, '['), "nested too deeply");
    rejected("{\"version\":1}" + std::string(65536, ' '), "larger than 64 KiB");
    accepted("{\"version\":1}" + std::string(65536 - 13, ' '));

    // Error messages must not pass terminal control bytes through.
    Policy unused;
    std::string error;
    aegis::load_policy(write_file("{\"version\":1,\"\\u001b[2J\":1}"), unused, error);
    check(error.find('\x1b') == std::string::npos && !error.empty(), "unprintable error");

    // The policy file itself.
    const std::string good = "{\"version\":1}";
    for (mode_t mode : {0620, 0602, 0666})
        rejected_file(write_file(good, mode), "writable", "mode " + std::to_string(mode));
    rejected_file(base + "/missing", "cannot open", "missing file");
    rejected_file(base, "not a regular file", "directory as file");
    rejected_file("/dev/null", "not a regular file", "device as file");
    const std::string fifo = base + "/fifo";
    check(!mkfifo(fifo.c_str(), 0600), "mkfifo");
    rejected_file(fifo, "not a regular file", "FIFO");
    const std::string link = base + "/link.json";
    fs::create_symlink(write_file(good), link);
    rejected_file(link, "cannot open", "symlinked file");
}

static void directories() {
    const std::string a = base + "/data", b = base + "/more";
    fs::create_directory(a);
    fs::create_directory(b);
    fs::create_directory(base + "/.secret");
    fs::create_directories(base + "/.secret/inner");
    fs::create_directory_symlink(a, base + "/link");
    fs::create_directories(a + "/sub");
    std::ofstream(base + "/file");

    Policy policy;
    accepted(dirs(quoted(a) + "," + quoted(b)), &policy);
    struct stat st{};
    check(policy.read_only && policy.read_only->size() == 2 && !stat(a.c_str(), &st) &&
          (*policy.read_only)[0].path == a && (*policy.read_only)[0].ino == st.st_ino,
          "directory identity recorded");

    const auto bad = [](const std::string& path, const std::string& reason) {
        rejected(dirs(quoted(path)), reason);
    };
    bad("", "absolute");
    bad("data", "absolute");
    bad("~/data", "absolute");
    bad("/", "whole filesystem");
    for (const std::string& path : {a + "/", a + "//sub", a + "/./sub", a + "/sub/..",
                                    std::string("//etc")})
        bad(path, "canonical");
    bad(base + "/.secret", "hidden");
    bad(base + "/.secret/inner", "hidden");
    for (const char* path : {"/etc", "/etc/ssl", "/proc", "/sys", "/dev/shm", "/root", "/usr/share",
                             "/var/tmp", "/run", "/boot", "/lib64"})
        bad(path, "system path");
    for (const char* path : {"/tmp", "/home", "/mnt", "/opt"}) bad(path, "too broad");
    if (const passwd* user = getpwuid(getuid()); user && getuid() != 0)
        bad(user->pw_dir, "home directory");
    bad(base + "/link", "symlink");
    bad(base + "/link/sub", "symlink");
    bad(base + "/missing", "cannot be opened");
    bad(base + "/file", "cannot be opened");
    rejected(dirs(quoted(a + "\\u0000/../x")), "NUL");
    rejected(dirs(quoted(a) + "," + quoted(a)), "duplicate directory");
    std::string many;
    for (int i = 0; i < 17; ++i) {
        fs::create_directory(base + "/n" + std::to_string(i));
        many += (i ? "," : "") + quoted(base + "/n" + std::to_string(i));
        if (i == 15) accepted(dirs(many));
    }
    rejected(dirs(many), "more than 16");
    rejected_file(write_file(dirs(quoted(a)), 0600, a + "/policy.json"),
                  "inside an allowed directory", "policy inside allowed directory");
    rejected_file(write_file(dirs(quoted(a)), 0600, a + "/sub/policy.json"),
                  "inside an allowed directory", "policy deep inside allowed directory");
}

template <class F> static int in_child(F body) {
    std::fflush(stdout);
    const pid_t pid = fork();
    if (pid == 0) { const int code = body(); std::fflush(stdout); _exit(code); }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return 1;
    return WEXITSTATUS(status);
}

// A policy file belonging to neither the caller nor root. Without root to chown
// one, a user namespace that maps only ourselves makes root's files look foreign.
static int owner_file() {
    if (getuid() == 0) {
        const std::string other = write_file("{\"version\":1}");
        check(!chown(other.c_str(), 65534, 65534), "chown");
        rejected_file(other, "not owned by you or root", "someone else's file");
        return 0;
    }
    std::fflush(stdout);
    const uid_t uid = getuid();
    const int code = in_child([&] {
        if (unshare(CLONE_NEWUSER)) return 3;
        const std::string map = std::to_string(uid) + " " + std::to_string(uid) + " 1";
        std::ofstream("/proc/self/uid_map") << map;
        if (getuid() != uid) return 3;
        rejected_file("/etc/passwd", "not owned by you or root", "someone else's file");
        return failures ? 1 : 0;
    });
    if (code == 3) return 3;
    check(code == 0, "foreign file accepted");
    return 0;
}

static int owner_directory() {
    if (getuid() != 0) return 3;  // needs chown
    const std::string other = base + "/other";
    fs::create_directory(other);
    check(!chown(other.c_str(), 65534, 65534), "chown");
    rejected(dirs(quoted(other)), "not owned by you");
    return 0;
}

static int landlock() {
    const std::string a = base + "/data";
    const std::string b = base + "/more";
    const std::string outside = base + "/outside";

    for (const std::string& d : {a, b, outside}) {
        fs::create_directory(d);
        std::ofstream(d + "/f") << "x";
    }

    fs::create_symlink(outside + "/f", a + "/escape");

    Policy policy;
    accepted(dirs(quoted(a) + "," + quoted(b)), &policy);

    const std::string denied = outside + "/f";

    const auto opens = [](const std::string& path, int flags) {
        const int fd = open(path.c_str(), flags, 0600);
        if (fd >= 0) close(fd);
        return fd >= 0;
    };

    const int code = in_child([&] {
        const auto result =
            aegis::restrict_filesystem(*policy.read_only, denied.c_str());

        if (result.status == aegis::FsStatus::Unavailable)
            return 3;

        if (result.status != aegis::FsStatus::Applied)
            return 1;

        const bool ok =
            opens(a + "/f", O_RDONLY) &&
            opens(b + "/f", O_RDONLY) &&
            !opens(denied, O_RDONLY) &&
            !opens(a + "/escape", O_RDONLY) &&
            !opens("/etc/passwd", O_RDONLY) &&
            !opens(a + "/f", O_WRONLY) &&
            !opens(a + "/f", O_WRONLY | O_TRUNC) &&
            (::truncate((a + "/f").c_str(), 0) < 0 && errno == EACCES) &&
            !opens(a + "/new", O_WRONLY | O_CREAT) &&
            unlink((a + "/f").c_str()) != 0;

        return ok ? 0 : 1;
    });

    if (code == 3) return 3;

    check(code == 0,
          "allowed directories are read-only and nothing else is reachable");

    // O_PATH can open this directory, but O_RDONLY must fail for its owner.
    // This exercises the post-enforcement verification failure path.
    if (geteuid() != 0) {
        const std::string no_read = base + "/no-read";
        fs::create_directory(no_read);

        struct stat st{};
        const int fd = aegis::open_dir_no_symlinks(no_read.c_str());
        const bool identity_ok = fd >= 0 && fstat(fd, &st) == 0;
        if (fd >= 0) close(fd);

        check(identity_ok, "no-read directory identity captured");

        if (identity_ok) {
            const auto original_permissions =
                fs::status(no_read).permissions();

            fs::permissions(no_read, fs::perms::none);

            const aegis::AllowedDir nr{
                no_read, st.st_dev, st.st_ino
            };

            const int reopen_code = in_child([&] {
                const auto result =
                    aegis::restrict_filesystem({nr}, denied.c_str());

                return result.status == aegis::FsStatus::Failed &&
                       result.error == EACCES ? 0 : 1;
            });

            fs::permissions(no_read, original_permissions);
            check(reopen_code == 0,
                  "post-enforcement reopen failure is fatal");
        }
    }

    // The canary check fails if the denied file is actually allowed.
    check(in_child([&] {
        const auto result = aegis::restrict_filesystem({}, denied.c_str());

        return result.status == aegis::FsStatus::Applied &&
               !opens(a + "/f", O_RDONLY) ? 0 : 1;
    }) == 0, "empty list grants nothing");

    check(in_child([&] {
        const auto result =
            aegis::restrict_filesystem(*policy.read_only, (a + "/f").c_str());

        return result.status == aegis::FsStatus::Failed &&
               result.error == EINVAL ? 0 : 1;
    }) == 0, "readable canary accepted");

    // A directory replaced after validation must be refused.
    fs::rename(a, base + "/old");
    fs::create_directory(a);

    check(in_child([&] {
        const auto result =
            aegis::restrict_filesystem(*policy.read_only, denied.c_str());

        return result.status == aegis::FsStatus::Failed &&
               result.error == ESTALE ? 0 : 1;
    }) == 0, "replaced directory accepted");

    fs::remove(a);
    fs::create_directory_symlink(base + "/old", a);

    check(in_child([&] {
        const auto result =
            aegis::restrict_filesystem(*policy.read_only, denied.c_str());

        return result.status == aegis::FsStatus::Failed &&
               result.error == ELOOP ? 0 : 1;
    }) == 0, "directory swapped for a symlink accepted");

    return 0;
}
int main(int argc, char** argv) {
    const std::string_view which = argc == 2 ? argv[1] : "";
    char dir[] = "/tmp/aegis-config-XXXXXX";
    if (!mkdtemp(dir)) return 2;
    base = dir;
    int code = 0;
    if (which == "parse") parse();
    else if (which == "directories") directories();
    else if (which == "landlock") code = landlock();
    else if (which == "owner-file") code = owner_file();
    else if (which == "owner-directory") code = owner_directory();
    else code = 2;
    fs::remove_all(base);
    if (failures) return 1;
    if (!code) std::puts("PASS");
    return code;
}
