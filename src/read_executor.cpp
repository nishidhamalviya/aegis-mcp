#include "read_executor.hpp"

#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <limits>
#include <system_error>
#include <utility>

namespace aegis {
namespace {

// One byte more than the limit is requested so that "the file is exactly the
// limit" can be told apart from "the file continues".
constexpr std::size_t PROBE_BYTES = MAX_READ_BYTES + 1;

// Every file offset and every size handed to pread() is at most PROBE_BYTES, so
// these conversions cannot overflow off_t or ssize_t.
static_assert(PROBE_BYTES > MAX_READ_BYTES, "limit + 1 must not wrap");
static_assert(PROBE_BYTES <= static_cast<std::size_t>(std::numeric_limits<off_t>::max()),
              "offsets up to the probe size must fit in off_t");
static_assert(PROBE_BYTES <= static_cast<std::size_t>(std::numeric_limits<ssize_t>::max()),
              "a single pread() length must fit in ssize_t");

ReadResult failure(int error) {
    ReadResult result;
    result.ok = false;
    result.error = error;
    result.error_message = "read failed: " + std::system_category().message(error);
    return result;
}

}  // namespace

ReadResult ReadExecutorAccess::read_bounded(const ReadGrant& grant) {
    if (!grant.file_.valid()) return failure(EBADF);

    const int fd = grant.file_.get();

    // Allocated once, bounded by PROBE_BYTES, independent of the file's size.
    std::string buffer(PROBE_BYTES, '\0');
    std::size_t total = 0;

    while (total < PROBE_BYTES) {
        const ssize_t n = ::pread(fd, buffer.data() + total, PROBE_BYTES - total,
                                  static_cast<off_t>(total));
        if (n < 0) {
            if (errno == EINTR) continue;
            return failure(errno);  // discards anything read so far
        }
        if (n == 0) break;  // end of file

        // pread() never returns more than requested; refuse to trust that blindly.
        if (static_cast<std::size_t>(n) > PROBE_BYTES - total) return failure(EIO);
        total += static_cast<std::size_t>(n);
    }

    ReadResult result;
    result.ok = true;
    if (total > MAX_READ_BYTES) {
        result.truncated = true;
        total = MAX_READ_BYTES;
    }
    buffer.resize(total);
    result.content = std::move(buffer);
    return result;
}

#ifdef AEGIS_TESTING
ReadResult read_bounded(const ReadGrant& grant) {
    return ReadExecutorAccess::read_bounded(grant);
}
#endif

}  // namespace aegis
