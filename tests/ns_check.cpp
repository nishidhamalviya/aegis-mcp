// Namespace helpers. usage: ns_check id-maps|mount-private|pid-identity|read-link|put
// Exit 3 = cannot create namespaces here (skip).
#include "namespaces.hpp"
#include <sched.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string_view>

static int fail(const char* why) {
    std::printf("FAIL: %s\n", why);
    return 1;
}

template <class F> static int in_child(F body) {
    std::fflush(stdout);
    const pid_t pid = fork();
    if (pid == 0) { const int code = body(); std::fflush(stdout); _exit(code); }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return 1;
    return WEXITSTATUS(status);
}

// A fake /proc/self in which the first `present` map files exist.
static int id_maps() {
    const char* names[] = {"setgroups", "uid_map", "gid_map"};
    for (int present = 0; present <= 3; ++present) {
        char dir[] = "/tmp/aegis-maps-XXXXXX";
        if (!mkdtemp(dir)) return fail("mkdtemp");
        for (int i = 0; i < present; ++i) std::ofstream(std::string(dir) + "/" + names[i]);
        const bool ok = aegis::write_id_maps(dir, 1000, 1000);
        for (int i = 0; i < present; ++i) unlink((std::string(dir) + "/" + names[i]).c_str());
        rmdir(dir);
        if (ok != (present == 3)) return fail("partial mapping not detected");
    }
    return 0;
}

static bool propagating_mounts() {
    std::ifstream in("/proc/self/mountinfo");
    for (std::string line; std::getline(in, line);) {
        const std::string optional = line.substr(0, line.find(" - "));
        if (optional.find(" shared:") != std::string::npos ||
            optional.find(" master:") != std::string::npos) return true;
    }
    return false;
}

// Builds its own shared mounts first, so the host's setup does not matter.
static int mount_private() {
    const uid_t uid = getuid();
    const gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) ||
        !aegis::write_id_maps("/proc/self", uid, gid) ||
        mount(nullptr, "/", nullptr, MS_REC | MS_SHARED, nullptr)) return 3;
    if (!propagating_mounts()) return fail("setup made no shared mounts");
    return in_child([] {
        const aegis::Namespaces ns = aegis::isolate();
        if (!ns.mount || ns.private_failed) return fail("isolate failed");
        return propagating_mounts() ? fail("mounts still propagate") : 0;
    });
}

static int pid_identity() {
    const std::string original = aegis::pid_identity();
    if (original.empty()) return fail("cannot read identity");
    if (aegis::pid_isolated(original)) return fail("host accepted");
    if (unshare(CLONE_NEWUSER | CLONE_NEWPID)) return 3;
    const int first = in_child([&] {  // PID 1
        if (!aegis::pid_isolated(original)) return fail("new namespace rejected");
        // PID 1, but the same identity: only the comparison can reject this.
        if (aegis::pid_isolated(aegis::pid_identity())) return fail("same identity accepted");
        if (aegis::pid_isolated("")) return fail("unknown original accepted");
        // New identity, but not PID 1: only the PID check can reject this.
        return in_child([&] {
            return aegis::pid_isolated(original) ? fail("non-init accepted") : 0;
        });
    });
    return first;
}

static int read_link() {
    char dir[] = "/tmp/aegis-link-XXXXXX";
    if (!mkdtemp(dir)) return fail("mkdtemp");
    const std::string link = std::string(dir) + "/l";
    int code = 0;
    for (size_t length : {1, 63, 64, 65, 200}) {
        const std::string target(length, 'x');
        if (symlink(target.c_str(), link.c_str())) { code = fail("symlink"); break; }
        const std::string got = aegis::read_link(link);
        unlink(link.c_str());
        if (got != (length < 64 ? target : "")) { code = fail("truncated result accepted"); break; }
    }
    if (!code && !aegis::read_link(link).empty()) code = fail("missing link accepted");
    rmdir(dir);
    return code;
}

// Shared with the SIGALRM handler. handler_fd is opened before the timer is armed.
static volatile std::sig_atomic_t handler_fd = -1, signals = 0, drain_on_signal = 0;

// Unblocks put() only after it has been interrupted several times: drains the full
// FIFO, or tells the helper process to open a reader. Calls only read(), write()
// and _exit(), which are async-signal-safe, and preserves errno.
static void on_alarm(int) {
    const int saved = errno;
    signals = signals + 1;  // ++ on volatile is deprecated in C++20
    if (signals == 3) {
        if (drain_on_signal) {
            char buf[4096];
            while (read(handler_fd, buf, sizeof buf) > 0) {}
        } else if (write(handler_fd, "g", 1) != 1) {
            _exit(1);
        }
    }
    errno = saved;
}

static bool interrupted_put(const std::string& path) {
    struct sigaction action{};
    action.sa_handler = on_alarm;  // no SA_RESTART: blocked calls return EINTR
    sigaction(SIGALRM, &action, nullptr);
    signals = 0;
    const itimerval every{{0, 20000}, {0, 20000}}, off{};
    setitimer(ITIMER_REAL, &every, nullptr);
    const bool ok = aegis::put(path, "payload");
    setitimer(ITIMER_REAL, &off, nullptr);
    return ok && signals >= 3;
}

static int put_check() {
    char dir[] = "/tmp/aegis-put-XXXXXX";
    if (!mkdtemp(dir)) return fail("mkdtemp");
    const std::string file = std::string(dir) + "/f", fifo = std::string(dir) + "/p";
    if (aegis::put(file, "x") || errno != ENOENT) return fail("missing file: errno");

    // EINTR from open(): a FIFO with no reader until the helper opens one.
    if (mkfifo(fifo.c_str(), 0600)) return fail("mkfifo");
    int go[2];
    if (pipe(go)) return fail("pipe");
    const pid_t helper = fork();
    if (helper < 0) return fail("fork");
    if (helper == 0) {
        close(go[1]);
        char byte, data[16] = {};
        if (read(go[0], &byte, 1) != 1) _exit(1);
        const int reader = open(fifo.c_str(), O_RDONLY);
        size_t got = 0;
        for (ssize_t n; (n = read(reader, data + got, sizeof data - got)) > 0;) got += static_cast<size_t>(n);
        _exit(std::string_view(data, got) == "payload" ? 0 : 1);
    }
    close(go[0]);
    handler_fd = go[1];
    const bool opened = interrupted_put(fifo);
    close(go[1]);
    if (!opened) kill(helper, SIGKILL);
    int status = 0;
    if (waitpid(helper, &status, 0) != helper || !opened) return fail("EINTR in open not retried");
    if (!WIFEXITED(status) || WEXITSTATUS(status)) return fail("helper did not receive the payload");

    // EINTR from write(): the FIFO is already full.
    const int reader = open(fifo.c_str(), O_RDONLY | O_NONBLOCK);
    const int filler = open(fifo.c_str(), O_WRONLY | O_NONBLOCK);
    if (reader < 0 || filler < 0) return fail("open fifo");
    char block[4096] = {};
    while (write(filler, block, sizeof block) > 0) {}
    while (write(filler, block, 1) > 0) {}
    handler_fd = reader;
    drain_on_signal = 1;
    if (!interrupted_put(fifo)) return fail("EINTR in write not retried");
    close(filler);
    close(reader);

    // Short write: the file size limit allows 4 of 10 bytes.
    std::ofstream(file).close();
    const int code = in_child([&] {
        std::signal(SIGXFSZ, SIG_IGN);
        const rlimit small{4, 4};
        if (setrlimit(RLIMIT_FSIZE, &small)) return 1;
        if (aegis::put(file, "0123456789") || errno != EIO) return 1;
        struct stat st{};  // exactly one write: nothing was appended afterwards
        return stat(file.c_str(), &st) || st.st_size != 4 ? 1 : 0;
    });
    unlink(file.c_str());
    unlink(fifo.c_str());
    rmdir(dir);
    return code ? fail("short write") : 0;
}

int main(int argc, char** argv) {
    const std::string_view which = argc == 2 ? argv[1] : "";
    if (which == "id-maps") return id_maps();
    if (which == "mount-private") return mount_private();
    if (which == "pid-identity") return pid_identity();
    if (which == "read-link") return read_link();
    if (which == "put") return put_check();
    return 2;
}
