#pragma once

#include "database_types.hpp"

#include <elf.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace aegis {

inline constexpr std::size_t MAX_SHELL_ELF_BYTES = 64ULL * 1024ULL * 1024ULL;
inline constexpr std::size_t MAX_SHELL_ELF_PHDRS = 64;
inline constexpr std::size_t MAX_SHELL_ELF_DYNS = 512;
inline constexpr std::size_t MAX_SHELL_ELF_STRTAB_BYTES = 1024ULL * 1024ULL;
inline constexpr std::size_t MAX_SHELL_ELF_NEEDED = 32;
inline constexpr std::size_t MAX_SHELL_ELF_INTERP_BYTES = 256;

struct ShellElfInfo {
    bool is_dynamic = false;
    std::string interpreter;
    std::vector<std::string> needed;
};

namespace shell_detail {

inline bool pread_exact(int fd, void* dst, std::size_t count, std::uint64_t offset) noexcept {
    if (offset > static_cast<std::uint64_t>(INT64_MAX)) return false;
    auto* out = static_cast<unsigned char*>(dst);
    std::size_t done = 0;
    while (done < count) {
        const ssize_t n = ::pread(
            fd, out + done, count - done,
            static_cast<off_t>(offset + static_cast<std::uint64_t>(done)));
        if (n > 0) {
            done += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

inline bool is_safe_soname(const std::string& name) noexcept {
    if (name.empty() || name.size() > 128) return false;
    if (name == "." || name == "..") return false;
    if (name.find('/') != std::string::npos ||
        name.find('\0') != std::string::npos ||
        has_ascii_control(name)) {
        return false;
    }
    return true;
}

inline bool is_trusted_elf_interpreter(const std::string& interp) noexcept {
    return interp == "/lib64/ld-linux-x86-64.so.2" ||
           interp == "/usr/lib64/ld-linux-x86-64.so.2" ||
           interp == "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2" ||
           interp == "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
}

inline std::string ascii_lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

inline std::string basename_of(const std::string& path) {
    const std::size_t slash = path.rfind('/');
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

inline bool starts_with_version(const std::string& name, const char* prefix) {
    const std::size_t plen = std::strlen(prefix);
    if (name.size() <= plen || name.compare(0, plen, prefix) != 0) return false;
    for (std::size_t i = plen; i < name.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(name[i]);
        if (!((c >= '0' && c <= '9') || c == '.' || c == '-')) return false;
    }
    return true;
}

}  // namespace shell_detail

// Rejects shells, scripting runtimes, command-dispatch wrappers, compilers,
// editors, and remote/file-mutation tools by canonical basename (case-insensitive,
// including common versioned suffixes such as python3.10 or gcc-11).
[[nodiscard]] inline bool is_blocked_shell_interpreter(const std::string& path) {
    const std::string base = shell_detail::ascii_lower(shell_detail::basename_of(path));
    if (base.empty()) return true;

    static constexpr const char* BLOCKED_EXACT[] = {
        // Shells and multiplexers
        "sh", "bash", "dash", "ash", "zsh", "csh", "tcsh", "ksh", "ksh93",
        "mksh", "fish", "busybox", "toybox", "rbash", "pwsh", "powershell",
        // Scripting runtimes / interpreters
        "python", "python2", "python3", "pypy", "pypy3",
        "perl", "ruby", "irb", "node", "nodejs", "deno", "bun",
        "lua", "luajit", "php", "tclsh", "wish", "awk", "gawk", "mawk", "nawk",
        "rscript", "julia", "guile", "scheme", "erl", "escript", "elixir",
        "jq", "bc", "dc", "expect", "m4",
        // Command-dispatch / sandbox-manipulation wrappers
        "env", "xargs", "find", "exec", "eval", "nohup", "stdbuf", "timeout",
        "setsid", "unshare", "nsenter", "chroot", "pivot_root", "su", "sudo",
        "doas", "pkexec", "strace", "ltrace", "gdb", "lldb", "perf", "watch",
        "script", "screen", "tmux", "at", "batch", "crontab", "flock", "ionice",
        "nice", "chrt", "taskset", "prlimit",
        // Network / transfer / archive / build / VCS / package tools
        "ssh", "scp", "sftp", "rsync", "curl", "wget", "nc", "netcat", "ncat",
        "socat", "ftp", "telnet", "tar", "zip", "unzip", "cpio",
        "sed", "ed", "ex", "vi", "vim", "nvim", "emacs", "nano", "less", "more",
        "gcc", "g++", "cc", "c++", "clang", "clang++", "ld", "as", "make",
        "cmake", "ninja", "git", "dpkg", "apt", "apt-get", "rpm", "dnf", "yum",
        "systemctl", "service", "mount", "umount", "ip", "iptables", "nft",
        "dd", "cp", "mv", "rm", "chmod", "chown", "chgrp", "ln", "tee", "install"
    };
    for (const char* b : BLOCKED_EXACT) {
        if (base == b) return true;
    }

    static constexpr const char* BLOCKED_PREFIXES[] = {
        "python", "pypy", "perl", "ruby", "lua", "php", "bash", "dash",
        "zsh", "ksh", "tclsh", "wish", "gcc-", "g++-", "clang-"
    };
    for (const char* p : BLOCKED_PREFIXES) {
        if (shell_detail::starts_with_version(base, p)) return true;
    }
    return false;
}

// Rejects well-known inline code-execution / subcommand flags inside policy
// allowed_args to prevent accidental interpreter-style policy misconfiguration.
[[nodiscard]] inline bool is_dangerous_shell_arg(const std::string& arg) noexcept {
    static constexpr const char* BLOCKED_FLAGS[] = {
        "-c", "-lc", "-ic", "-xc", "-e", "-exec",
        "--eval", "--command", "--exec", "--execute", "--rcfile", "--init-file"
    };
    for (const char* f : BLOCKED_FLAGS) {
        if (arg == f) return true;
    }
    return arg.rfind("--eval=", 0) == 0 ||
           arg.rfind("--command=", 0) == 0 ||
           arg.rfind("--exec=", 0) == 0 ||
           arg.rfind("--rcfile=", 0) == 0 ||
           arg.rfind("--init-file=", 0) == 0;
}

// Validates that an already-open regular executable descriptor is a bounded
// ELF64 little-endian executable (ET_EXEC or ET_DYN; rejects #! scripts and
// non-ELF wrappers) and extracts its PT_INTERP and DT_NEEDED dependencies.
// Rejects DT_RPATH, DT_RUNPATH, DT_AUDIT, and DT_DEPAUDIT so attacker-controlled
// library search paths or audit DSOs can never be loaded.
[[nodiscard]] inline bool parse_shell_elf64(
    int fd,
    std::uint64_t file_size,
    ShellElfInfo& out,
    std::string& error) {
    out = {};
    if (fd < 0 || file_size < sizeof(Elf64_Ehdr) || file_size > MAX_SHELL_ELF_BYTES) {
        error = "shell executable is not a valid bounded ELF64 binary";
        return false;
    }

    Elf64_Ehdr eh{};
    if (!shell_detail::pread_exact(fd, &eh, sizeof(eh), 0)) {
        error = "shell executable header could not be read";
        return false;
    }
    if (std::memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_ident[EI_DATA] != ELFDATA2LSB ||
        (eh.e_type != ET_EXEC && eh.e_type != ET_DYN) ||
        eh.e_machine != EM_X86_64 ||
        eh.e_phentsize != sizeof(Elf64_Phdr) ||
        eh.e_phnum == 0 ||
        eh.e_phnum > MAX_SHELL_ELF_PHDRS) {
        error = "shell executable must be a native x86-64 ELF64 executable (scripts rejected)";
        return false;
    }

    const std::uint64_t ph_bytes =
        static_cast<std::uint64_t>(eh.e_phnum) * sizeof(Elf64_Phdr);
    if (eh.e_phoff > file_size || ph_bytes > file_size - eh.e_phoff) {
        error = "shell executable program headers are out of bounds";
        return false;
    }

    std::vector<Elf64_Phdr> phdrs(eh.e_phnum);
    if (!shell_detail::pread_exact(fd, phdrs.data(), static_cast<std::size_t>(ph_bytes), eh.e_phoff)) {
        error = "shell executable program headers could not be read";
        return false;
    }

    bool has_interp = false;
    bool has_dynamic = false;
    Elf64_Phdr dyn_ph{};
    for (const Elf64_Phdr& ph : phdrs) {
        if (ph.p_type == PT_INTERP) {
            if (has_interp || ph.p_filesz == 0 || ph.p_filesz > MAX_SHELL_ELF_INTERP_BYTES ||
                ph.p_offset > file_size || ph.p_filesz > file_size - ph.p_offset) {
                error = "shell executable PT_INTERP is invalid";
                return false;
            }
            std::string interp(static_cast<std::size_t>(ph.p_filesz), '\0');
            if (!shell_detail::pread_exact(fd, interp.data(), interp.size(), ph.p_offset) ||
                interp.back() != '\0') {
                error = "shell executable PT_INTERP is malformed";
                return false;
            }
            interp.pop_back();
            if (!shell_detail::is_trusted_elf_interpreter(interp)) {
                error = "shell executable uses an untrusted ELF interpreter";
                return false;
            }
            has_interp = true;
            out.interpreter = std::move(interp);
        } else if (ph.p_type == PT_DYNAMIC) {
            if (has_dynamic || ph.p_filesz == 0 || ph.p_filesz % sizeof(Elf64_Dyn) != 0 ||
                ph.p_filesz / sizeof(Elf64_Dyn) > MAX_SHELL_ELF_DYNS ||
                ph.p_offset > file_size || ph.p_filesz > file_size - ph.p_offset) {
                error = "shell executable PT_DYNAMIC is invalid";
                return false;
            }
            has_dynamic = true;
            dyn_ph = ph;
        }
    }

    out.is_dynamic = has_interp;
    if (!has_dynamic) {
        return true;  // static executable (no DT_NEEDED)
    }

    const std::size_t dyn_count = static_cast<std::size_t>(dyn_ph.p_filesz / sizeof(Elf64_Dyn));
    std::vector<Elf64_Dyn> dyns(dyn_count);
    if (!shell_detail::pread_exact(fd, dyns.data(), static_cast<std::size_t>(dyn_ph.p_filesz),
                                   dyn_ph.p_offset)) {
        error = "shell executable PT_DYNAMIC could not be read";
        return false;
    }

    bool has_strtab = false;
    bool has_strsz = false;
    std::uint64_t strtab_vaddr = 0;
    std::uint64_t strtab_size = 0;
    std::vector<std::uint64_t> needed_offsets;

    for (const Elf64_Dyn& d : dyns) {
        if (d.d_tag == DT_NULL) break;
        if (d.d_tag == DT_RPATH || d.d_tag == DT_RUNPATH) {
            error = "shell executable with DT_RPATH/DT_RUNPATH is rejected";
            return false;
        }
#ifdef DT_AUDIT
        if (d.d_tag == DT_AUDIT || d.d_tag == DT_DEPAUDIT) {
            error = "shell executable with DT_AUDIT/DT_DEPAUDIT is rejected";
            return false;
        }
#endif
        if (d.d_tag == DT_STRTAB) {
            has_strtab = true;
            strtab_vaddr = d.d_un.d_ptr;
        } else if (d.d_tag == DT_STRSZ) {
            has_strsz = true;
            strtab_size = d.d_un.d_val;
        } else if (d.d_tag == DT_NEEDED) {
            if (needed_offsets.size() >= MAX_SHELL_ELF_NEEDED) {
                error = "shell executable has too many DT_NEEDED libraries";
                return false;
            }
            needed_offsets.push_back(d.d_un.d_val);
        }
    }

    if (needed_offsets.empty()) return true;
    if (!has_strtab || !has_strsz || strtab_size == 0 || strtab_size > MAX_SHELL_ELF_STRTAB_BYTES) {
        error = "shell executable dynamic string table is invalid";
        return false;
    }

    // Translate DT_STRTAB virtual address to a file offset strictly via PT_LOAD.
    bool mapped = false;
    std::uint64_t strtab_off = 0;
    for (const Elf64_Phdr& ph : phdrs) {
        if (ph.p_type != PT_LOAD) continue;
        if (strtab_vaddr >= ph.p_vaddr &&
            strtab_vaddr - ph.p_vaddr <= ph.p_filesz &&
            strtab_size <= ph.p_filesz - (strtab_vaddr - ph.p_vaddr)) {
            const std::uint64_t delta = strtab_vaddr - ph.p_vaddr;
            if (ph.p_offset <= file_size &&
                delta <= file_size - ph.p_offset &&
                strtab_size <= file_size - (ph.p_offset + delta)) {
                strtab_off = ph.p_offset + delta;
                mapped = true;
                break;
            }
        }
    }
    if (!mapped) {
        error = "shell executable DT_STRTAB is not backed by PT_LOAD";
        return false;
    }

    std::string strtab(static_cast<std::size_t>(strtab_size), '\0');
    if (!shell_detail::pread_exact(fd, strtab.data(), strtab.size(), strtab_off)) {
        error = "shell executable DT_STRTAB could not be read";
        return false;
    }

    for (const std::uint64_t off : needed_offsets) {
        if (off >= strtab.size()) {
            error = "shell executable DT_NEEDED offset is out of bounds";
            return false;
        }
        const std::size_t end = strtab.find('\0', static_cast<std::size_t>(off));
        if (end == std::string::npos) {
            error = "shell executable DT_NEEDED string is unterminated";
            return false;
        }
        const std::string name = strtab.substr(
            static_cast<std::size_t>(off), end - static_cast<std::size_t>(off));
        if (!shell_detail::is_safe_soname(name)) {
            error = "shell executable DT_NEEDED soname is unsafe";
            return false;
        }
        out.needed.push_back(name);
    }
    return true;
}

}  // namespace aegis
