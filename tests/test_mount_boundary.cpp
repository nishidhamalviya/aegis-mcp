#include <fcntl.h>
#include <linux/openat2.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace {

bool write_proc_file(const char* path, const std::string& value) {
    const int fd = ::open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const ssize_t n = ::write(fd, value.data(), value.size());
    const int saved = errno;
    ::close(fd);
    errno = saved;
    return n == static_cast<ssize_t>(value.size());
}

int skip(const char* reason) {
    std::fprintf(stderr, "SKIP: %s (errno=%d: %s)\n",
                 reason, errno, std::strerror(errno));
    return 3;
}

int openat2_call(int dirfd, const char* path,
                 const struct open_how& how) {
    return static_cast<int>(
        ::syscall(SYS_openat2, dirfd, path, &how, sizeof(how)));
}

}  // namespace

int main() {
    const uid_t uid = ::getuid();
    const gid_t gid = ::getgid();

    if (::unshare(CLONE_NEWUSER) != 0)
        return skip("cannot create user namespace");

    if (!write_proc_file("/proc/self/setgroups", "deny"))
        return skip("cannot configure setgroups");

    if (!write_proc_file("/proc/self/uid_map",
                         "0 " + std::to_string(uid) + " 1\n"))
        return skip("cannot configure uid map");

    if (!write_proc_file("/proc/self/gid_map",
                         "0 " + std::to_string(gid) + " 1\n"))
        return skip("cannot configure gid map");

    if (::unshare(CLONE_NEWNS) != 0)
        return skip("cannot create mount namespace");

    if (::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0)
        return skip("cannot make mounts private");

    char pattern[] = "/tmp/aegis-mount-test-XXXXXX";
    char* base = ::mkdtemp(pattern);
    if (!base) return 1;

    const std::string allowed = std::string(base) + "/allowed";
    const std::string source = std::string(base) + "/source";
    const std::string target = allowed + "/mounted";

    if (::mkdir(allowed.c_str(), 0700) != 0 ||
        ::mkdir(source.c_str(), 0700) != 0 ||
        ::mkdir(target.c_str(), 0700) != 0)
        return 1;

    const std::string source_file = source + "/secret.txt";
    const int file = ::open(source_file.c_str(),
                            O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    if (file < 0) return 1;
    const char contents[] = "outside mount";
    if (::write(file, contents, sizeof(contents)) !=
        static_cast<ssize_t>(sizeof(contents)))
        return 1;
    ::close(file);

    if (::mount(source.c_str(), target.c_str(), nullptr, MS_BIND, nullptr) != 0)
        return skip("cannot create bind mount");

    const int root = ::open(allowed.c_str(),
                            O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (root < 0) return 1;

    struct open_how how {};
    how.flags = O_RDONLY | O_CLOEXEC;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_XDEV |
                  RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;

    errno = 0;
    const int result = openat2_call(root, "mounted/secret.txt", how);
    const int saved = errno;

    if (result >= 0) {
        ::close(result);
        std::fprintf(stderr, "FAIL: openat2 crossed a bind mount\n");
        return 1;
    }

    if (saved != EXDEV) {
        std::fprintf(stderr, "FAIL: expected EXDEV, got errno=%d (%s)\n",
                     saved, std::strerror(saved));
        return 1;
    }

    ::close(root);
    std::puts("PASS: RESOLVE_NO_XDEV rejected traversal across bind mount");
    return 0;
}
