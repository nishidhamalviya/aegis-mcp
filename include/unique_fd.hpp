#pragma once
#include <unistd.h>
#include <utility>

namespace aegis {

// Owns a file descriptor and closes it exactly once. Move-only, so a descriptor
// that represents a permission cannot be duplicated by accident.
class UniqueFd {
public:
    UniqueFd() noexcept = default;
    explicit UniqueFd(int fd) noexcept : fd_(fd) {}
    ~UniqueFd() { reset(); }

    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;

    UniqueFd(UniqueFd&& other) noexcept : fd_(other.release()) {}
    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) reset(other.release());
        return *this;
    }

    int get() const noexcept { return fd_; }
    bool valid() const noexcept { return fd_ >= 0; }

    int release() noexcept { return std::exchange(fd_, -1); }

    void reset(int fd = -1) noexcept {
        if (fd_ >= 0) ::close(fd_);  // Linux closes the descriptor even on EINTR
        fd_ = fd;
    }

private:
    int fd_ = -1;
};

}  // namespace aegis
