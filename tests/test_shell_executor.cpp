#include "config.hpp"
#include "database_types.hpp"
#include "read_capability.hpp"
#include "shell_executor.hpp"
#include "shell_types.hpp"
#include "test_access.hpp"
#include "test_check.hpp"
#include "tool_authorizer.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

std::string base;
std::string helper_src;

int count_open_fds() {
    DIR* dir = ::opendir("/proc/self/fd");
    if (!dir) return -1;
    int count = 0;
    while (::readdir(dir) != nullptr) ++count;
    ::closedir(dir);
    return count;
}

void copy_executable(const std::string& src, const std::string& dst) {
    fs::copy_file(src, dst, fs::copy_options::overwrite_existing);
    REQUIRE(::chmod(dst.c_str(), 0700) == 0);
}

aegis::Policy policy_for_exec(const std::string& exe,
                              const std::vector<std::string>& allowed_args,
                              std::size_t max_args = 0,
                              bool allow_stdin = false) {
    struct stat st {};
    REQUIRE(::lstat(exe.c_str(), &st) == 0);
    aegis::Policy policy;
    policy.shell_commands = std::vector<aegis::AllowedShellCommand>{
        {exe, st.st_dev, st.st_ino,
         max_args ? max_args : (allowed_args.empty() ? 0 : std::size_t{4}),
         allowed_args, allow_stdin}
    };
    return policy;
}

aegis::AuthorizationResult authorize_shell(
    const aegis::Policy& policy,
    const aegis::DatabaseAuditContext& ctx,
    const nlohmann::json& args) {
    aegis::ToolRequest req;
    req.tool = "shell.run";
    req.arguments = args;
    return aegis::authorize_tool(req, policy, aegis::TestAccess::key(ctx));
}

aegis::ShellResult run_helper(
    const std::string& helper,
    const aegis::DatabaseAuditContext& ctx,
    const std::vector<std::string>& args,
    const std::string& stdin_data = "",
    std::chrono::milliseconds timeout = aegis::SHELL_TIMEOUT,
    const aegis::Limits& limits = aegis::Limits{}) {
    const aegis::Policy policy = policy_for_exec(
        helper, args, args.size(), !stdin_data.empty());
    nlohmann::json jargs = {{"command", helper}};
    if (!args.empty()) jargs["args"] = args;
    if (!stdin_data.empty()) jargs["stdin"] = stdin_data;
    const auto auth = authorize_shell(policy, ctx, jargs);
    REQUIRE(auth.decision() == aegis::Decision::Allow);
    REQUIRE(auth.shell_grant() != nullptr);
    const auto ticket = aegis::TestAccess::ticket("r-helper", "shell.run");
    return aegis::isolated_shell_run_for_test(
        *auth.shell_grant(), limits, ticket, std::chrono::steady_clock::now() + timeout, false);
}

void test_echo_and_tickets_and_namespaces() {
    const std::string echo_path = base + "/echo";
    copy_executable("/usr/bin/echo", echo_path);
    std::string err;
    auto ctx = aegis::DatabaseAuditContext::create(err);
    REQUIRE(ctx.has_value());

    const aegis::Policy policy = policy_for_exec(echo_path, {"hello", "world"}, 2, false);
    const int fds_before = count_open_fds();

    const auto auth = authorize_shell(
        policy, *ctx, {{"command", echo_path}, {"args", {"hello", "world"}}});
    REQUIRE(auth.decision() == aegis::Decision::Allow);
    REQUIRE(auth.shell_grant() != nullptr);

    // Wrong tool ticket fails closed with TicketInvalid.
    {
        const auto wrong = aegis::TestAccess::ticket("r-wrong", "filesystem.read");
        const auto r = aegis::isolated_shell_run_for_test(
            *auth.shell_grant(), aegis::Limits{}, wrong,
            std::chrono::steady_clock::now() + aegis::SHELL_TIMEOUT, false);
        CHECK(!r.ok && r.failure_kind == aegis::ShellFailureKind::TicketInvalid);
    }

    const auto ticket = aegis::TestAccess::ticket("r-echo", "shell.run");
    const auto res = aegis::isolated_shell_run_for_test(
        *auth.shell_grant(), aegis::Limits{}, ticket,
        std::chrono::steady_clock::now() + aegis::SHELL_TIMEOUT, false);
    CHECK_MSG(res.ok, "echo failed: kind=" + std::to_string(static_cast<int>(res.failure_kind)) +
                      " err=" + std::to_string(res.error) + " msg=" + res.error_message);
    CHECK(res.exit_code == 0);
    CHECK(res.stdout_data == "hello world\n");
    CHECK(res.stderr_data.empty());

    // Reusing consumed ticket fails closed.
    const auto reuse = aegis::isolated_shell_run_for_test(
        *auth.shell_grant(), aegis::Limits{}, ticket,
        std::chrono::steady_clock::now() + aegis::SHELL_TIMEOUT, false);
    CHECK(!reuse.ok && reuse.failure_kind == aegis::ShellFailureKind::TicketInvalid);

    // Already-expired deadline fails immediately with Timeout.
    const auto exp_ticket = aegis::TestAccess::ticket("r-exp", "shell.run");
    const auto expired = aegis::isolated_shell_run_for_test(
        *auth.shell_grant(), aegis::Limits{}, exp_ticket,
        std::chrono::steady_clock::now() - std::chrono::milliseconds(1), false);
    CHECK(!expired.ok && expired.failure_kind == aegis::ShellFailureKind::Timeout &&
          expired.error == ETIMEDOUT);

    // Production require_namespaces=true must either run the actual executing
    // worker as PID 1 inside a new PID namespace (on namespace-capable hosts)
    // or fail closed via the unambiguous status pipe (SetupFailed) when user
    // namespaces are unavailable.
    {
        const std::string helper = base + "/helper-ns";
        copy_executable(helper_src, helper);
        const aegis::Policy hp = policy_for_exec(helper, {"pid"}, 1, false);
        const auto hauth = authorize_shell(hp, *ctx, {{"command", helper}, {"args", {"pid"}}});
        REQUIRE(hauth.shell_grant() != nullptr);
        const auto prod_ticket = aegis::TestAccess::ticket("r-prod-pid", "shell.run");
        const auto prod = aegis::isolated_shell_run(
            *hauth.shell_grant(), aegis::Limits{}, prod_ticket,
            std::chrono::steady_clock::now() + aegis::SHELL_TIMEOUT);
        if (prod.ok) {
            CHECK(prod.exit_code == 0);
            CHECK_MSG(prod.stdout_data == "1\n",
                      "production shell worker must run as PID 1 in new PID ns, got: " +
                          prod.stdout_data);
        } else {
            std::printf("INFO: UNVERIFIED (namespaces unavailable): require_namespaces=true failed closed via status pipe (kind=%d err=%d)\n",
                        static_cast<int>(prod.failure_kind), prod.error);
            CHECK(prod.failure_kind == aegis::ShellFailureKind::SetupFailed);
            CHECK(prod.stdout_data.empty() && prod.stderr_data.empty());
        }
    }

    const int fds_after = count_open_fds();
    // +1 grant fd from echo auth (helper-ns auth is scoped inside its block).
    CHECK(fds_before > 0 && (fds_after == fds_before + 1 || fds_after == fds_before));
}

void test_exit_codes_and_signals_and_fds() {
    const std::string helper = base + "/helper";
    copy_executable(helper_src, helper);
    std::string err;
    auto ctx = aegis::DatabaseAuditContext::create(err);
    REQUIRE(ctx.has_value());

    // Silent exits 0, 42, 120..127, 255 must ALL be reported as ok=true with exact exit_code!
    for (int code : {0, 1, 42, 120, 121, 122, 123, 124, 125, 126, 127, 255}) {
        const auto res = run_helper(helper, *ctx, {"exit", std::to_string(code)});
        CHECK_MSG(res.ok && res.exit_code == code &&
                      res.failure_kind == aegis::ShellFailureKind::None &&
                      res.stdout_data.empty() && res.stderr_data.empty(),
                  "silent exit code " + std::to_string(code) + " misclassified");
    }

    // Empty environment verified without invoking blocked /usr/bin/env.
    REQUIRE(::setenv("AEGIS_SECRET_ENV_TEST", "MUST_NOT_LEAK", 1) == 0);
    {
        const auto res = run_helper(helper, *ctx, {"env"});
        CHECK(res.ok && res.exit_code == 0 && res.stdout_data == "0\n");
    }

    // Zero extra descriptors inherited across execveat (both hi_exec and hi_status closed!).
    {
        const auto res = run_helper(helper, *ctx, {"fds"});
        CHECK_MSG(res.ok && res.exit_code == 0 && res.stdout_data == "extra=0\n",
                  "unexpected inherited fds: " + res.stdout_data);
    }

    // Stdin forwarding.
    {
        const auto res = run_helper(helper, *ctx, {"stdin-echo"}, "hello-stdin\n");
        CHECK(res.ok && res.exit_code == 0 && res.stdout_data == "hello-stdin\n");
    }

    // Signal termination is distinguishable from normal exit and setup failure.
    // Using SIGSEGV avoids weakening seccomp to permit tgkill/kill.
    {
        const auto res = run_helper(helper, *ctx, {"sigsegv"});
        CHECK_MSG(!res.ok && res.failure_kind == aegis::ShellFailureKind::Signaled &&
                      res.term_signal == SIGSEGV &&
                      res.stdout_data.empty() && res.stderr_data.empty(),
                  "sigsegv misclassified: kind=" +
                      std::to_string(static_cast<int>(res.failure_kind)) +
                      " sig=" + std::to_string(res.term_signal) +
                      " exit=" + std::to_string(res.exit_code));
    }

    // Kernel exec failure past begin_new_exec() fails closed as Signaled
    // (NOT ok=true and NOT exit code 127), with no stdout/stderr.
    {
        const std::string bad_elf = base + "/bad-kernel-elf";
        const int fd = ::open(bad_elf.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700);
        REQUIRE(fd >= 0);
        unsigned char eh[64 + 56] = {};
        eh[0] = 0x7f; eh[1] = 'E'; eh[2] = 'L'; eh[3] = 'F';
        eh[4] = 2; eh[5] = 1; eh[6] = 1;
        eh[16] = 2; eh[18] = 62; eh[20] = 1;
        eh[32] = 64; eh[52] = 64; eh[54] = 56; eh[56] = 1;
        eh[64 + 0] = 1;          // PT_LOAD
        eh[64 + 4] = 5;          // PF_R | PF_X
        eh[64 + 8] = 0x80;       // p_offset beyond EOF
        eh[64 + 17] = 0x40;      // p_vaddr = 0x4000
        eh[64 + 32] = 64;        // p_filesz = 64
        eh[64 + 40] = 64;        // p_memsz = 64
        eh[64 + 49] = 0x10;      // p_align = 0x1000
        REQUIRE(::write(fd, eh, sizeof(eh)) == static_cast<ssize_t>(sizeof(eh)));
        ::close(fd);
        const auto res = run_helper(bad_elf, *ctx, {});
        CHECK_MSG(!res.ok && res.failure_kind == aegis::ShellFailureKind::Signaled &&
                      res.stdout_data.empty() && res.stderr_data.empty(),
                  "bad kernel ELF misclassified: kind=" +
                      std::to_string(static_cast<int>(res.failure_kind)) +
                      " err=" + std::to_string(res.error));
    }

    // Untrusted PT_INTERP and DT_RUNPATH ELF64 binaries must be denied before fork.
    {
        const std::string bad_interp = base + "/bad-interp-elf";
        const int fd = ::open(bad_interp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700);
        REQUIRE(fd >= 0);
        unsigned char eh[64 + 56 + 16] = {};
        eh[0] = 0x7f; eh[1] = 'E'; eh[2] = 'L'; eh[3] = 'F';
        eh[4] = 2; eh[5] = 1; eh[6] = 1;
        eh[16] = 2; eh[18] = 62; eh[20] = 1;
        eh[32] = 64; eh[52] = 64; eh[54] = 56; eh[56] = 1;
        eh[64 + 0] = 3;          // PT_INTERP
        eh[64 + 8] = 120;        // p_offset = 120
        eh[64 + 32] = 16; eh[64 + 40] = 16;
        std::memcpy(eh + 120, "/tmp/fake-ld.so", 15);
        REQUIRE(::write(fd, eh, sizeof(eh)) == static_cast<ssize_t>(sizeof(eh)));
        ::close(fd);
        const aegis::Policy p = policy_for_exec(bad_interp, {}, 0, false);
        CHECK(authorize_shell(p, *ctx, {{"command", bad_interp}}).decision() ==
              aegis::Decision::Deny);
    }
    {
        const std::string runpath_elf = base + "/runpath-elf";
        const int fd = ::open(runpath_elf.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700);
        REQUIRE(fd >= 0);
        unsigned char eh[64 + 56 + 32] = {};
        eh[0] = 0x7f; eh[1] = 'E'; eh[2] = 'L'; eh[3] = 'F';
        eh[4] = 2; eh[5] = 1; eh[6] = 1;
        eh[16] = 2; eh[18] = 62; eh[20] = 1;
        eh[32] = 64; eh[52] = 64; eh[54] = 56; eh[56] = 1;
        eh[64 + 0] = 2;          // PT_DYNAMIC
        eh[64 + 8] = 120;        // p_offset = 120
        eh[64 + 32] = 32; eh[64 + 40] = 32;
        eh[120 + 0] = 29;        // DT_RUNPATH
        REQUIRE(::write(fd, eh, sizeof(eh)) == static_cast<ssize_t>(sizeof(eh)));
        ::close(fd);
        const aegis::Policy p = policy_for_exec(runpath_elf, {}, 0, false);
        CHECK(authorize_shell(p, *ctx, {{"command", runpath_elf}}).decision() ==
              aegis::Decision::Deny);
    }

    // Stdout and stderr overflows fail completely with OutputOverflow and no partial data.
    {
        const auto res = run_helper(helper, *ctx, {"stdout-flood"});
        CHECK(!res.ok && res.failure_kind == aegis::ShellFailureKind::OutputOverflow &&
              res.error == EFBIG && res.stdout_data.empty() && res.stderr_data.empty());
    }
    {
        const auto res = run_helper(helper, *ctx, {"stderr-flood"});
        CHECK(!res.ok && res.failure_kind == aegis::ShellFailureKind::OutputOverflow &&
              res.error == EFBIG && res.stdout_data.empty() && res.stderr_data.empty());
    }

    // Timeout enforcement is distinguishable as Timeout.
    {
        const auto t0 = std::chrono::steady_clock::now();
        const auto res = run_helper(helper, *ctx, {"sleep5"}, "", std::chrono::milliseconds(150));
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        CHECK(!res.ok && res.failure_kind == aegis::ShellFailureKind::Timeout &&
              res.error == ETIMEDOUT && res.stdout_data.empty() && res.stderr_data.empty() &&
              ms < 2000);
    }
}

void test_per_file_landlock_and_seccomp() {
    const std::string helper = base + "/helper-sec";
    copy_executable(helper_src, helper);
    const std::string secret_file = base + "/secret.txt";
    {
        std::ofstream out(secret_file);
        out << "TOP-SECRET-FILE";
    }
    REQUIRE(::chmod(secret_file.c_str(), 0600) == 0);

    std::string err;
    auto ctx = aegis::DatabaseAuditContext::create(err);
    REQUIRE(ctx.has_value());

    // Unrelated host files, sibling non-DT_NEEDED system libs, and /etc/ld.so.cache
    // must ALL fail with EACCES under per-file Landlock.
    const std::vector<std::string> blocked_reads = {
        "/etc/passwd",
        "/etc/ld.so.cache",
        "/usr/lib/os-release",
        secret_file,
        "/lib/x86_64-linux-gnu/libseccomp.so.2",
        "/lib/x86_64-linux-gnu/libz.so.1"
    };
    for (const std::string& p : blocked_reads) {
        if (!fs::exists(p)) continue;
        const auto res = run_helper(helper, *ctx, {"probe-open", p});
        CHECK_MSG(res.ok && res.exit_code == 1 &&
                      res.stdout_data == "ERR=" + std::to_string(EACCES) + "\n",
                  "expected EACCES reading " + p + ", got: " + res.stdout_data);
    }

    // Zero directory listing (READ_DIR) anywhere, even in system library directories.
    for (const char* d : {"/lib", "/lib64", "/usr/lib", "/usr/lib64",
                          "/lib/x86_64-linux-gnu", "/tmp"}) {
        const auto res = run_helper(helper, *ctx, {"probe-list", d});
        CHECK_MSG(res.ok && res.exit_code == 1 &&
                      res.stdout_data == "ERR=" + std::to_string(EACCES) + "\n",
                  std::string("expected EACCES listing ") + d + ", got: " + res.stdout_data);
    }

    // Writes blocked by seccomp openat filter (EPERM).
    {
        const auto res = run_helper(helper, *ctx, {"probe-write", base + "/pwn.txt"});
        CHECK(res.ok && res.exit_code == 1 &&
              res.stdout_data == "ERR=" + std::to_string(EPERM) + "\n");
        CHECK(!fs::exists(base + "/pwn.txt"));
    }

    // Network, fork, and execve blocked by default-deny seccomp (EPERM).
    for (const char* probe : {"probe-socket", "probe-fork", "probe-exec"}) {
        const auto res = run_helper(helper, *ctx, {probe});
        CHECK_MSG(res.ok && res.exit_code == 1 &&
                      res.stdout_data == "ERR=" + std::to_string(EPERM) + "\n",
                  std::string(probe) + " must fail with EPERM, got: " + res.stdout_data);
    }

    // Tampered executable permissions fail verification (InvalidGrant / ESTALE).
    const std::string copied = base + "/echo-tamper";
    copy_executable("/usr/bin/echo", copied);
    const aegis::Policy cp_policy = policy_for_exec(copied, {"ok"}, 1, false);
    const auto cp_auth = authorize_shell(
        cp_policy, *ctx, {{"command", copied}, {"args", {"ok"}}});
    REQUIRE(cp_auth.shell_grant() != nullptr);
    REQUIRE(::chmod(copied.c_str(), 0722) == 0);
    const auto cp_ticket = aegis::TestAccess::ticket("r-chmod", "shell.run");
    const auto cp_res = aegis::isolated_shell_run_for_test(
        *cp_auth.shell_grant(), aegis::Limits{}, cp_ticket,
        std::chrono::steady_clock::now() + aegis::SHELL_TIMEOUT, false);
    CHECK(!cp_res.ok && cp_res.failure_kind == aegis::ShellFailureKind::InvalidGrant &&
          cp_res.error == ESTALE);
}

void test_policy_limits_enforcement() {
    const std::string helper = base + "/helper-limits";
    copy_executable(helper_src, helper);
    std::string err;
    auto ctx = aegis::DatabaseAuditContext::create(err);
    REQUIRE(ctx.has_value());

    constexpr std::uint64_t MIB = 1024ULL * 1024ULL;
    const auto expect_rlimits = [&](const aegis::Limits& lim,
                                    const std::string& cpu,
                                    std::uint64_t as_mb,
                                    const std::string& nofile) {
        const auto res = run_helper(helper, *ctx, {"rlimits"}, "", aegis::SHELL_TIMEOUT, lim);
        CHECK_MSG(res.ok && res.exit_code == 0,
                  "rlimits failed: " + res.error_message + " out=" + res.stdout_data);
        const std::string as = std::to_string(as_mb * MIB);
        const std::string expected =
            "cpu=" + cpu + "/" + cpu +
            " as=" + as + "/" + as +
            " nproc=0/0" +
            " nofile=" + nofile + "/" + nofile +
            " fsize=0/0" +
            " core=0/0" +
            " stack=8388608/8388608\n";
        CHECK_MSG(res.stdout_data == expected,
                  "expected: " + expected + "got: " + res.stdout_data);
    };

    // 1. Omitted/default limits.
    expect_rlimits(aegis::Limits{}, "1", 256, "16");

    // 2. Minimum boundary values (all required where applicable).
    {
        aegis::Limits lim;
        lim.cpu_seconds = {aegis::MIN_CPU_SECONDS, true};
        lim.memory_mb = {aegis::MIN_MEMORY_MB, true};
        lim.max_processes = {aegis::MIN_MAX_PROCESSES, ::getuid() != 0};
        lim.max_file_size_kb = {aegis::MIN_MAX_FILE_SIZE_KB, true};
        lim.max_open_files = {aegis::MIN_MAX_OPEN_FILES, true};
        expect_rlimits(lim, "1", 64, "4");
    }

    // 3. Explicit custom values propagate accurately (not hardcoded 1/256/16).
    {
        aegis::Limits lim;
        lim.cpu_seconds = {3, true};
        lim.memory_mb = {128, true};
        lim.max_processes = {5, ::getuid() != 0};
        lim.max_file_size_kb = {32, true};
        lim.max_open_files = {12, true};
        expect_rlimits(lim, "3", 128, "12");

        // Memory limit actually bites at 128 MiB, not 64 or 256 MiB.
        const auto fit = run_helper(helper, *ctx, {"probe-mmap", "80"}, "", aegis::SHELL_TIMEOUT, lim);
        CHECK_MSG(fit.ok && fit.stdout_data == "MMAP_OK\n",
                  "80 MiB should fit under 128 MiB limit: " + fit.stdout_data);
        const auto over = run_helper(helper, *ctx, {"probe-mmap", "128"}, "", aegis::SHELL_TIMEOUT, lim);
        CHECK_MSG(over.ok && over.stdout_data == "ERR=" + std::to_string(ENOMEM) + "\n",
                  "128 MiB must fail under 128 MiB limit: " + over.stdout_data);
    }

    // 4. Open-file limit actually bites at max_open_files (8 => fds 0,1,2 + 5 new = 8).
    {
        aegis::Limits lim;
        lim.max_open_files = {8, true};
        const auto res = run_helper(helper, *ctx, {"probe-open-many", "10"}, "", aegis::SHELL_TIMEOUT, lim);
        CHECK_MSG(res.ok && res.stdout_data == "opened=5 err=" + std::to_string(EMFILE) + "\n",
                  "expected EMFILE at 5 new fds under max_open_files=8, got: " + res.stdout_data);
    }

    // 5. Attempts to raise any limit from inside the executed binary fail (setrlimit + prlimit64).
    {
        aegis::Limits lim;
        lim.cpu_seconds = {2, true};
        lim.memory_mb = {128, true};
        lim.max_open_files = {12, true};
        const auto res = run_helper(helper, *ctx, {"probe-raise-rlimits"}, "", aegis::SHELL_TIMEOUT, lim);
        CHECK_MSG(res.ok && res.exit_code == 0 && res.stdout_data == "raised=0\n",
                  "executed binary raised a limit: " + res.stdout_data);
    }

    // 6. CPU limit kills CPU-burning child with SIGKILL before a longer wall-clock deadline.
    {
        aegis::Limits lim;
        lim.cpu_seconds = {1, true};
        const auto res = run_helper(helper, *ctx, {"cpu-burn"}, "", std::chrono::milliseconds(5000), lim);
        CHECK_MSG(!res.ok && res.failure_kind == aegis::ShellFailureKind::Signaled &&
                      res.term_signal == SIGKILL && res.stdout_data.empty() && res.stderr_data.empty(),
                  "cpu-burn should be killed by SIGKILL under cpu_seconds=1, got kind=" +
                      std::to_string(static_cast<int>(res.failure_kind)) +
                      " sig=" + std::to_string(res.term_signal));
    }

    // 7. Invalid out-of-range limits fail closed before execution.
    for (int which = 0; which < 10; ++which) {
        aegis::Limits bad;
        switch (which) {
            case 0: bad.cpu_seconds = {0, true}; break;
            case 1: bad.cpu_seconds = {61, true}; break;
            case 2: bad.memory_mb = {63, true}; break;
            case 3: bad.memory_mb = {2049, true}; break;
            case 4: bad.max_processes = {0, true}; break;
            case 5: bad.max_processes = {257, true}; break;
            case 6: bad.max_file_size_kb = {0, true}; break;
            case 7: bad.max_file_size_kb = {102401, true}; break;
            case 8: bad.max_open_files = {3, true}; break;
            case 9: bad.max_open_files = {257, true}; break;
        }
        const auto res = run_helper(helper, *ctx, {"exit", "0"}, "", aegis::SHELL_TIMEOUT, bad);
        CHECK(!res.ok && res.failure_kind == aegis::ShellFailureKind::SetupFailed &&
              res.error == EINVAL && res.stdout_data.empty());
    }

    // 8. Lowered inherited hard limits: required=true fails closed; required=false clamps.
    const auto run_under_limit = [&](int resource, rlim_t cap, const aegis::Limits& lim,
                                     const std::string& expect_out) -> int {
        const pid_t pid = ::fork();
        REQUIRE(pid >= 0);
        if (pid == 0) {
            const struct rlimit low{cap, cap};
            if (::setrlimit(resource, &low) != 0) _exit(90);
            const auto res = run_helper(helper, *ctx, {"rlimits"}, "", aegis::SHELL_TIMEOUT, lim);
            if (!res.ok) _exit(res.error == EPERM ? 2 : 3);
            if (!expect_out.empty() && res.stdout_data.find(expect_out) == std::string::npos) _exit(4);
            _exit(0);
        }
        int st = 0;
        REQUIRE(::waitpid(pid, &st, 0) == pid);
        return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    };
    {
        aegis::Limits lim; lim.max_open_files = {32, true};
        CHECK(run_under_limit(RLIMIT_NOFILE, 24, lim, "") == 2);
        lim.max_open_files = {32, false};
        CHECK(run_under_limit(RLIMIT_NOFILE, 24, lim, "nofile=24/24") == 0);
    }
    {
        aegis::Limits lim; lim.cpu_seconds = {2, true};
        CHECK(run_under_limit(RLIMIT_CPU, 1, lim, "") == 2);
        lim.cpu_seconds = {2, false};
        CHECK(run_under_limit(RLIMIT_CPU, 1, lim, "cpu=1/1") == 0);
    }
    {
        aegis::Limits lim; lim.max_file_size_kb = {16, true};
        CHECK(run_under_limit(RLIMIT_FSIZE, 4096, lim, "") == 2);
        lim.max_file_size_kb = {16, false};
        CHECK(run_under_limit(RLIMIT_FSIZE, 4096, lim, "fsize=0/0") == 0);
    }
    {
        aegis::Limits lim; lim.memory_mb = {512, true};
        CHECK(run_under_limit(RLIMIT_AS, 256ULL * 1024ULL * 1024ULL, lim, "") == 2);
        lim.memory_mb = {512, false};
        CHECK(run_under_limit(RLIMIT_AS, 256ULL * 1024ULL * 1024ULL, lim,
                              "as=" + std::to_string(256ULL * MIB) + "/" + std::to_string(256ULL * MIB)) == 0);
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: test_shell_executor <test_shell_helper>\n");
        return 2;
    }
    helper_src = argv[1];
    ::alarm(60);
    char pattern[] = "/tmp/aegis-shell-XXXXXX";
    REQUIRE(::mkdtemp(pattern) != nullptr);
    base = pattern;

    test_echo_and_tickets_and_namespaces();
    test_exit_codes_and_signals_and_fds();
    test_per_file_landlock_and_seccomp();
    test_policy_limits_enforcement();

    // Verify blocked-signal propagation unblocks and re-raises the signal so the
    // outer parent observes WIFSIGNALED rather than a fabricated 128 + sig exit.
    {
        const pid_t p = ::fork();
        REQUIRE(p >= 0);
        if (p == 0) {
            sigset_t block;
            ::sigemptyset(&block);
            ::sigaddset(&block, SIGTERM);
            ::sigprocmask(SIG_BLOCK, &block, nullptr);
            aegis::ShellGrantAccess::propagate_signal_for_test(SIGTERM);
        }
        int status = 0;
        REQUIRE(::waitpid(p, &status, 0) == p);
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
    }

    // No zombie children left behind.
    int status = 0;
    CHECK(::waitpid(-1, &status, WNOHANG) <= 0);

    std::error_code ignored;
    fs::remove_all(base, ignored);
    return aegis_test::finish("shell_executor tests");
}
