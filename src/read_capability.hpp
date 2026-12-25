#pragma once

#include "database_types.hpp"
#include "filesystem.hpp"
#include "tool_results.hpp"
#include "tool_access.hpp"
#include "unique_fd.hpp"

#include <sys/types.h>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace aegis {

struct ReadResult;
struct Limits;
class ReadGrant;
class ToolAuthorizerAccess;

// Production executor: reads through the authorized descriptor in an isolated worker.
// This function enforces the isolated read path, not Gateway audit ordering. Direct
// callers do not create or verify a durable Pending audit event.
[[nodiscard]] ReadResult isolated_read_bounded(const ReadGrant& grant, const Limits& limits, const ExecutionTicket& ticket);

// Permission to query exactly one already-opened, policy-approved database file.
// Only authorize_tool() can create this descriptor-backed capability.
class DatabaseGrant {
public:
    DatabaseGrant() = delete;
    DatabaseGrant(const DatabaseGrant&) = delete;
    DatabaseGrant& operator=(const DatabaseGrant&) = delete;

    DatabaseGrant(DatabaseGrant&& other) noexcept
        : file_(std::move(other.file_)),
          parent_dir_(std::move(other.parent_dir_)),
          basename_(std::move(other.basename_)),
          path_(std::move(other.path_)),
          dev_(other.dev_),
          ino_(other.ino_),
          size_(other.size_),
          sql_(std::move(other.sql_)),
          parameters_(std::move(other.parameters_)),
          allowed_tables_(std::move(other.allowed_tables_)),
          query_digest_(std::move(other.query_digest_)) {
        other.clear();
    }

    DatabaseGrant& operator=(DatabaseGrant&& other) noexcept {
        if (this != &other) {
            clear();
            file_ = std::move(other.file_);
            parent_dir_ = std::move(other.parent_dir_);
            basename_ = std::move(other.basename_);
            path_ = std::move(other.path_);
            dev_ = other.dev_;
            ino_ = other.ino_;
            size_ = other.size_;
            sql_ = std::move(other.sql_);
            parameters_ = std::move(other.parameters_);
            allowed_tables_ = std::move(other.allowed_tables_);
            query_digest_ = std::move(other.query_digest_);
            other.clear();
        }
        return *this;
    }

    ~DatabaseGrant() { clear(); }

private:
    DatabaseGrant(UniqueFd file,
                  UniqueFd parent_dir,
                  std::string basename,
                  std::string path,
                  dev_t dev,
                  ino_t ino,
                  std::uint64_t size,
                  std::string sql,
                  std::vector<DatabaseParameter> parameters,
                  std::optional<std::vector<std::string>> allowed_tables,
                  std::string query_digest) noexcept
        : file_(std::move(file)),
          parent_dir_(std::move(parent_dir)),
          basename_(std::move(basename)),
          path_(std::move(path)),
          dev_(dev),
          ino_(ino),
          size_(size),
          sql_(std::move(sql)),
          parameters_(std::move(parameters)),
          allowed_tables_(std::move(allowed_tables)),
          query_digest_(std::move(query_digest)) {}

    void clear() noexcept {
        file_.reset();
        parent_dir_.reset();
        secure_wipe_string(basename_);
        secure_zero(&dev_, sizeof(dev_));
        secure_zero(&ino_, sizeof(ino_));
        secure_zero(&size_, sizeof(size_));
        secure_wipe_string(path_);
        secure_wipe_string(sql_);
        secure_wipe_parameters(parameters_);
        if (allowed_tables_.has_value()) {
            for (std::string& t : *allowed_tables_) secure_wipe_string(t);
            allowed_tables_->clear();
            allowed_tables_.reset();
        }
        secure_wipe_string(query_digest_);
    }

    friend class ToolAuthorizerAccess;
    friend class DatabaseSnapshotAccess;
    friend class DatabaseGrantAccess;
#ifdef AEGIS_TESTING
    friend struct TestAccess;
#endif

    UniqueFd file_;
    UniqueFd parent_dir_;
    std::string basename_;
    std::string path_;
    dev_t dev_ = 0;
    ino_t ino_ = 0;
    std::uint64_t size_ = 0;
    std::string sql_;
    std::vector<DatabaseParameter> parameters_;
    std::optional<std::vector<std::string>> allowed_tables_;
    std::string query_digest_;
};

// Permission to read exactly one already-opened regular file. This capability
// enforces descriptor-based filesystem access; it is not proof of audit approval
// and does not itself require a Gateway Pending event.
//
// Only authorize_tool() can create a grant from a descriptor.
// read_bounded() performs file-content reads; isolated_read_bounded() obtains the
// descriptor to pass it into the isolated worker. Move-only: a moved-from grant
// holds no descriptor, so reading through it fails with EBADF. The descriptor
// refers to the file authorized, even if its pathname is subsequently renamed,
// unlinked or replaced.
class ReadGrant {
public:
    ReadGrant() = delete;
    ReadGrant(const ReadGrant&) = delete;
    ReadGrant& operator=(const ReadGrant&) = delete;
    ReadGrant(ReadGrant&&) noexcept = default;
    ReadGrant& operator=(ReadGrant&&) noexcept = default;
    ~ReadGrant() = default;

private:
    ReadGrant(UniqueFd file, std::string directory_path,
              std::string relative_path) noexcept
        : file_(std::move(file)),
          directory_path_(std::move(directory_path)),
          relative_path_(std::move(relative_path)) {}

    friend class ToolAuthorizerAccess;
    friend class ReadExecutorAccess;
    friend ReadResult isolated_read_bounded(const ReadGrant& grant, const Limits& limits, const ExecutionTicket& ticket);

    UniqueFd file_;                  // verified O_RDONLY | O_CLOEXEC descriptor
    std::string directory_path_;     // labels and logs only
    std::string relative_path_;      // audit information only
};

[[nodiscard]] StatResult isolated_stat(const class StatGrant& grant, const Limits& limits, const ExecutionTicket& ticket);
[[nodiscard]] ListResult isolated_list(const class ListGrant& grant, const Limits& limits, const ExecutionTicket& ticket);

// Permission to report metadata of exactly one already-resolved file or directory.
// The descriptor is O_PATH: it cannot be used to read contents.
class StatGrant {
public:
    StatGrant() = delete;
    StatGrant(const StatGrant&) = delete;
    StatGrant& operator=(const StatGrant&) = delete;
    StatGrant(StatGrant&&) noexcept = default;
    StatGrant& operator=(StatGrant&&) noexcept = default;
    ~StatGrant() = default;

private:
    explicit StatGrant(UniqueFd target) noexcept : target_(std::move(target)) {}
    friend class ToolAuthorizerAccess;
    friend StatResult isolated_stat(const StatGrant& grant, const Limits& limits, const ExecutionTicket& ticket);
    UniqueFd target_;
};

// Permission to list the names in exactly one already-opened directory.
class ListGrant {
public:
    ListGrant() = delete;
    ListGrant(const ListGrant&) = delete;
    ListGrant& operator=(const ListGrant&) = delete;
    ListGrant(ListGrant&&) noexcept = default;
    ListGrant& operator=(ListGrant&&) noexcept = default;
    ~ListGrant() = default;

private:
    explicit ListGrant(UniqueFd directory) noexcept : directory_(std::move(directory)) {}
    friend class ToolAuthorizerAccess;
    friend ListResult isolated_list(const ListGrant& grant, const Limits& limits, const ExecutionTicket& ticket);
    UniqueFd directory_;
};

// Permission to execute exactly one policy-approved, pinned executable file
// with validated arguments and optional stdin. Only authorize_tool() can create
// this capability.
class ShellGrant {
public:
    ShellGrant() = delete;
    ShellGrant(const ShellGrant&) = delete;
    ShellGrant& operator=(const ShellGrant&) = delete;

    ShellGrant(ShellGrant&& other) noexcept
        : executable_(std::move(other.executable_)),
          executable_path_(std::move(other.executable_path_)),
          dev_(other.dev_),
          ino_(other.ino_),
          size_(other.size_),
          args_(std::move(other.args_)),
          stdin_data_(std::move(other.stdin_data_)),
          command_digest_(std::move(other.command_digest_)) {
        other.clear();
    }

    ShellGrant& operator=(ShellGrant&& other) noexcept {
        if (this != &other) {
            clear();
            executable_ = std::move(other.executable_);
            executable_path_ = std::move(other.executable_path_);
            dev_ = other.dev_;
            ino_ = other.ino_;
            size_ = other.size_;
            args_ = std::move(other.args_);
            stdin_data_ = std::move(other.stdin_data_);
            command_digest_ = std::move(other.command_digest_);
            other.clear();
        }
        return *this;
    }

    ~ShellGrant() { clear(); }

private:
    ShellGrant(UniqueFd executable,
               std::string executable_path,
               dev_t dev,
               ino_t ino,
               std::uint64_t size,
               std::vector<std::string> args,
               std::string stdin_data,
               std::string command_digest) noexcept
        : executable_(std::move(executable)),
          executable_path_(std::move(executable_path)),
          dev_(dev),
          ino_(ino),
          size_(size),
          args_(std::move(args)),
          stdin_data_(std::move(stdin_data)),
          command_digest_(std::move(command_digest)) {}

    void clear() noexcept {
        executable_.reset();
        secure_wipe_string(executable_path_);
        secure_zero(&dev_, sizeof(dev_));
        secure_zero(&ino_, sizeof(ino_));
        secure_zero(&size_, sizeof(size_));
        for (std::string& a : args_) secure_wipe_string(a);
        args_.clear();
        secure_wipe_string(stdin_data_);
        secure_wipe_string(command_digest_);
    }

    friend class ToolAuthorizerAccess;
    friend class ShellGrantAccess;
#ifdef AEGIS_TESTING
    friend struct TestAccess;
#endif

    UniqueFd executable_;
    std::string executable_path_;
    dev_t dev_ = 0;
    ino_t ino_ = 0;
    std::uint64_t size_ = 0;
    std::vector<std::string> args_;
    std::string stdin_data_;
    std::string command_digest_;
};

// Opens relative ("." for directory_fd itself) with the same openat2 restrictions
// as open_regular_file(). The caller must check the type of the result.
UniqueFd open_beneath(int directory_fd, const std::string& relative, std::uint64_t flags);

// Opens dir.path refusing symlinks in every component, then confirms the opened
// directory is the one the policy recorded (device and inode).
bool open_verified_directory(const AllowedDir& dir, UniqueFd& out, int& error);

// True if relative is a clean, non-empty relative path.
bool is_clean_relative_path(const std::string& relative);

// Opens relative beneath directory_fd using openat2 restrictions and requires
// a regular file. The returned descriptor is already open for reading.
UniqueFd open_regular_file(int directory_fd, const std::string& relative,
                           int& error);

}  // namespace aegis
