// Each limit, exercised until the kernel refuses. usage: limits_check <name>
// Exit 3 = cannot be tested here (skip).
#include "limits.hpp"
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <string_view>

using aegis::Limits;

static bool apply(const Limits& limits) {
    std::string detail;
    const bool ok = aegis::apply_limits(limits, detail);
    std::printf("%s: %s\n", ok ? "applied" : "refused", detail.c_str());
    std::fflush(stdout);
    return ok;
}
static bool is(__rlimit_resource_t what, rlim_t value) {
    rlimit r{};
    return !getrlimit(what, &r) && r.rlim_cur == value && r.rlim_max == value;
}

static int defaults() {
    if (!apply({})) return 1;
    return is(RLIMIT_CPU, 1) && is(RLIMIT_AS, 256u << 20) && is(RLIMIT_NPROC, 32) &&
           is(RLIMIT_NOFILE, 16) && is(RLIMIT_FSIZE, 1u << 20) && is(RLIMIT_CORE, 0) ? 0 : 1;
}

static int cpu() {
    const pid_t pid = fork();
    if (pid == 0) {
        Limits limits;
        limits.cpu_seconds = {1, true};
        if (!apply(limits)) _exit(1);
        for (volatile bool spin = true; spin;) {}
        _exit(1);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid) return 1;
    return WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL ? 0 : 1;
}

static int memory() {
    Limits limits;
    limits.memory_mb = {64, true};
    if (!apply(limits)) return 1;
    const auto map = [](size_t mib) {
        return mmap(nullptr, mib << 20, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) != MAP_FAILED;
    };
    return map(16) && !map(64) && errno == ENOMEM ? 0 : 1;
}

static int processes() {
    Limits limits;
    limits.max_processes = {1, true};
    if (getuid() == 0) return apply(limits) ? 1 : 0;  // unenforceable, so it must be refused
    if (!apply(limits)) return 1;
    const pid_t pid = fork();
    if (pid == 0) _exit(0);
    return pid < 0 && errno == EAGAIN ? 0 : 1;
}

static int files() {
    Limits limits;
    limits.max_open_files = {8, true};
    if (!apply(limits)) return 1;
    int last = -1, fd;
    while ((fd = open("/dev/null", O_RDONLY)) >= 0) last = fd;
    return errno == EMFILE && last == 7 ? 0 : 1;
}

static int file_size() {
    char path[] = "/tmp/aegis-fsize-XXXXXX";
    const int fd = mkstemp(path);
    if (fd < 0) return 1;
    unlink(path);
    std::signal(SIGXFSZ, SIG_IGN);
    Limits limits;
    limits.max_file_size_kb = {4, true};
    if (!apply(limits)) return 1;
    char block[8192] = {};
    if (write(fd, block, sizeof block) != 4096) return 1;
    return write(fd, block, 1) == -1 && errno == EFBIG ? 0 : 1;
}

// A policy value above the inherited hard limit fails; a default is lowered.
static int hard_limit() {
    const rlimit low{12, 12};
    if (setrlimit(RLIMIT_NOFILE, &low)) return 3;
    Limits required;
    required.max_open_files = {13, true};
    std::string detail;
    if (aegis::apply_limits(required, detail) ||
        detail.find("max_open_files=13 exceeds") == std::string::npos) return 1;
    if (!apply({})) return 1;
    return is(RLIMIT_NOFILE, 12) ? 0 : 1;
}

int main(int argc, char** argv) {
    const std::string_view which = argc == 2 ? argv[1] : "";
    if (which == "defaults") return defaults();
    if (which == "cpu") return cpu();
    if (which == "memory") return memory();
    if (which == "processes") return processes();
    if (which == "files") return files();
    if (which == "file_size") return file_size();
    if (which == "hard_limit") return hard_limit();
    return 2;
}
