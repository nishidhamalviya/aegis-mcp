#pragma once

#include "unique_fd.hpp"

#include <string>

namespace aegis {

// Persistent record of every request_id that has been accepted, so that no id is
// ever processed twice, across restarts and across cooperating processes.
//
// Each id is one empty file in a private directory, created with O_CREAT | O_EXCL,
// which makes the claim atomic. claim() returns Claimed only after both the file
// and the directory have been synchronized.
//
// The directory must already exist, be owned by the current user and have mode
// exactly 0700. It is never created here: silently starting from an empty registry
// would silently forget every earlier id. Entries are never removed.
//
// Not thread-safe with respect to itself; Gateway serializes its calls.
class RequestRegistry {
public:
    enum class Claim { Claimed, Duplicate, Error };

    // Throws if the path is not absolute and canonical, contains a symlink, or
    // does not satisfy the requirements above.
    explicit RequestRegistry(const std::string& directory);

    RequestRegistry(const RequestRegistry&) = delete;
    RequestRegistry& operator=(const RequestRegistry&) = delete;

    // Error means the id must not be processed. It may or may not have been
    // consumed. After a failed synchronization every later claim is an Error.
    [[nodiscard]] Claim claim(const std::string& request_id) noexcept;

private:
    UniqueFd directory_;
    bool broken_ = false;
};

}  // namespace aegis
