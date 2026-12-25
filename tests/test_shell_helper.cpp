// Dedicated test-only ELF64 helper for test_shell_executor.
// NOT installed and NOT linked into any production target.
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

extern char** environ;

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    const char* mode = argv[1];

    if (std::strcmp(mode, "exit") == 0 && argc == 3) {
        return std::atoi(argv[2]);
    }
    if (std::strcmp(mode, "env") == 0) {
        int count = 0;
        if (environ) {
            while (environ[count] != nullptr) ++count;
        }
        std::printf("%d\n", count);
        return 0;
    }
    if (std::strcmp(mode, "pid") == 0) {
        std::printf("%d\n", static_cast<int>(::getpid()));
        return 0;
    }
    if (std::strcmp(mode, "fds") == 0) {
        int open_extra = 0;
        for (int fd = 3; fd < 64; ++fd) {
            if (::fcntl(fd, F_GETFD) != -1) {
                std::printf("%d\n", fd);
                ++open_extra;
            }
        }
        std::printf("extra=%d\n", open_extra);
        return open_extra == 0 ? 0 : 1;
    }
    if (std::strcmp(mode, "sigsegv") == 0) {
        volatile int* bad = nullptr;
        *bad = 1;
        return 99;
    }
    if (std::strcmp(mode, "stdout-flood") == 0) {
        std::string chunk(4096, 'A');
        for (int i = 0; i < 20; ++i) {
            (void)::write(STDOUT_FILENO, chunk.data(), chunk.size());
        }
        return 0;
    }
    if (std::strcmp(mode, "stderr-flood") == 0) {
        std::string chunk(4096, 'E');
        for (int i = 0; i < 6; ++i) {
            (void)::write(STDERR_FILENO, chunk.data(), chunk.size());
        }
        return 0;
    }
    if (std::strcmp(mode, "stdin-echo") == 0) {
        char buf[1024];
        for (;;) {
            const ssize_t n = ::read(STDIN_FILENO, buf, sizeof(buf));
            if (n == 0) break;
            if (n < 0) {
                if (errno == EINTR) continue;
                return 3;
            }
            if (::write(STDOUT_FILENO, buf, static_cast<std::size_t>(n)) != n) return 4;
        }
        return 0;
    }
    if (std::strcmp(mode, "probe-open") == 0 && argc == 3) {
        errno = 0;
        const int fd = ::open(argv[2], O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ::close(fd);
            std::puts("OPEN_OK");
            return 0;
        }
        std::printf("ERR=%d\n", errno);
        return 1;
    }
    if (std::strcmp(mode, "probe-write") == 0 && argc == 3) {
        errno = 0;
        const int fd = ::open(argv[2], O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
        if (fd >= 0) {
            ::close(fd);
            std::puts("WRITE_OK");
            return 0;
        }
        std::printf("ERR=%d\n", errno);
        return 1;
    }
    if (std::strcmp(mode, "probe-list") == 0 && argc == 3) {
        errno = 0;
        DIR* d = ::opendir(argv[2]);
        if (d != nullptr) {
            ::closedir(d);
            std::puts("LIST_OK");
            return 0;
        }
        std::printf("ERR=%d\n", errno);
        return 1;
    }
    if (std::strcmp(mode, "probe-socket") == 0) {
        errno = 0;
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0) {
            ::close(fd);
            std::puts("SOCK_OK");
            return 0;
        }
        std::printf("ERR=%d\n", errno);
        return 1;
    }
    if (std::strcmp(mode, "probe-fork") == 0) {
        errno = 0;
        const pid_t p = ::fork();
        if (p == 0) ::_exit(0);
        if (p > 0) {
            std::puts("FORK_OK");
            return 0;
        }
        std::printf("ERR=%d\n", errno);
        return 1;
    }
    if (std::strcmp(mode, "probe-exec") == 0) {
        errno = 0;
        char* const a[] = {const_cast<char*>("/usr/bin/echo"), nullptr};
        char* const e[] = {nullptr};
        ::execve("/usr/bin/echo", a, e);
        std::printf("ERR=%d\n", errno);
        return 1;
    }
    if (std::strcmp(mode, "sleep5") == 0) {
        ::sleep(5);
        return 0;
    }
    if (std::strcmp(mode, "cpu-burn") == 0) {
        for (volatile bool spin = true; spin;) {}
        return 99;
    }
    if (std::strcmp(mode, "rlimits") == 0) {
        struct rlimit c{}, a{}, p{}, f{}, s{}, co{}, st{};
        if (::getrlimit(RLIMIT_CPU, &c) || ::getrlimit(RLIMIT_AS, &a) ||
            ::getrlimit(RLIMIT_NPROC, &p) || ::getrlimit(RLIMIT_NOFILE, &f) ||
            ::getrlimit(RLIMIT_FSIZE, &s) || ::getrlimit(RLIMIT_CORE, &co) ||
            ::getrlimit(RLIMIT_STACK, &st)) {
            return 3;
        }
        std::printf("cpu=%llu/%llu as=%llu/%llu nproc=%llu/%llu nofile=%llu/%llu "
                    "fsize=%llu/%llu core=%llu/%llu stack=%llu/%llu\n",
                    static_cast<unsigned long long>(c.rlim_cur),
                    static_cast<unsigned long long>(c.rlim_max),
                    static_cast<unsigned long long>(a.rlim_cur),
                    static_cast<unsigned long long>(a.rlim_max),
                    static_cast<unsigned long long>(p.rlim_cur),
                    static_cast<unsigned long long>(p.rlim_max),
                    static_cast<unsigned long long>(f.rlim_cur),
                    static_cast<unsigned long long>(f.rlim_max),
                    static_cast<unsigned long long>(s.rlim_cur),
                    static_cast<unsigned long long>(s.rlim_max),
                    static_cast<unsigned long long>(co.rlim_cur),
                    static_cast<unsigned long long>(co.rlim_max),
                    static_cast<unsigned long long>(st.rlim_cur),
                    static_cast<unsigned long long>(st.rlim_max));
        return 0;
    }
    if (std::strcmp(mode, "probe-raise-rlimits") == 0) {
        int raised = 0;
        for (int res : {RLIMIT_CPU, RLIMIT_AS, RLIMIT_NOFILE,
                        RLIMIT_NPROC, RLIMIT_FSIZE, RLIMIT_CORE}) {
            struct rlimit cur{};
            if (::getrlimit(res, &cur) != 0) return 3;
            struct rlimit higher{cur.rlim_max + 1, cur.rlim_max + 1};
            if (::setrlimit(res, &higher) == 0) ++raised;
            if (::syscall(SYS_prlimit64, 0, res, &higher, nullptr) == 0) ++raised;
        }
        std::printf("raised=%d\n", raised);
        return raised == 0 ? 0 : 1;
    }
    if (std::strcmp(mode, "probe-mmap") == 0 && argc == 3) {
        const std::size_t mb = static_cast<std::size_t>(std::strtoull(argv[2], nullptr, 10));
        errno = 0;
        void* p = ::mmap(nullptr, mb * 1024ULL * 1024ULL, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p != MAP_FAILED) {
            ::munmap(p, mb * 1024ULL * 1024ULL);
            std::puts("MMAP_OK");
            return 0;
        }
        std::printf("ERR=%d\n", errno);
        return 1;
    }
    if (std::strcmp(mode, "probe-open-many") == 0 && argc == 3) {
        const int target = std::atoi(argv[2]);
        int opened = 0;
        int last_err = 0;
        int fds[300];
        for (int i = 0; i < target && i < 300; ++i) {
            errno = 0;
            const int fd = ::open(argv[0], O_RDONLY | O_CLOEXEC);
            if (fd < 0) {
                last_err = errno;
                break;
            }
            fds[opened++] = fd;
        }
        for (int i = 0; i < opened; ++i) ::close(fds[i]);
        std::printf("opened=%d err=%d\n", opened, last_err);
        return last_err == 0 ? 0 : 1;
    }
    return 2;
}
