#pragma once

#include "read_capability.hpp"
#include "limits.hpp"
#include "tool_access.hpp"

#include <cstddef>
#include <string>

namespace aegis {

// Hard upper bound on the content returned by one read: 64 KiB. This is a
// property of the executor, not a caller option, so no request can raise it.
constexpr std::size_t MAX_READ_BYTES = 64 * 1024;

// Outcome of read_bounded().
//
// ok == true:   `content` holds the first min(file size, MAX_READ_BYTES) bytes
//               of the file, `truncated` says whether more data followed them,
//               `error` is 0 and `error_message` is empty.
// ok == false:  `content` is always empty and `truncated` is false. A failed
//               read never returns partial data. `error` is the errno value
//               (EBADF for an invalid grant descriptor) and `error_message`
//               is a printable description.
//
// `content` is raw bytes: it may contain NUL bytes and is not necessarily
// valid text in any encoding.
struct ReadResult {
    bool ok = false;
    std::string content;
    bool truncated = false;
    int error = 0;
    std::string error_message;
};

// Reads from offset zero of the file the grant authorizes, returning at most
// MAX_READ_BYTES bytes.
//
// - Uses pread() directly on the retained descriptor. It never reopens a path,
//   never duplicates the descriptor, and never calls read() or lseek(), so the
//   descriptor's shared file offset is neither used nor modified, and
//   concurrent or repeated reads through the same grant do not interfere.
// - Reads up to one byte beyond the limit to learn whether the file continues.
//   `truncated` is true only if at least one byte exists past MAX_READ_BYTES,
//   so a file of exactly MAX_READ_BYTES bytes is returned whole, untruncated.
// - Continues after short reads and EINTR. Any other error discards everything
//   read so far and returns a failure.
// - Memory use is bounded by MAX_READ_BYTES + 1, whatever the file's size.
//
// Security boundary: this standalone read function does not record or verify a
// durable Pending audit event. Audited tool execution must be dispatched through
// Gateway::handle(); possession of a ReadGrant alone does not establish that the
// Gateway's audit-before-execution sequence was followed.
//
// Snapshot caveat: an already-open descriptor pins the inode, so renaming,
// unlinking or replacing the pathname cannot redirect this read to another
// file. It does NOT freeze the file's contents. If another process writes to or
// truncates the same inode in place, this read observes those changes, and a
// single result may mix data from before and after such a modification. Callers
// that need a consistent snapshot must obtain one by other means.
// Internal bounded pread() helper; production callers must route through
// isolated_read_bounded() with a single-use ExecutionTicket from Gateway::handle().
class ReadExecutorAccess {
private:
    [[nodiscard]] static ReadResult read_bounded(const ReadGrant& grant);

    friend ReadResult isolated_read_bounded(
        const ReadGrant& grant, const Limits& limits, const ExecutionTicket& ticket);
#ifdef AEGIS_TESTING
    friend ReadResult read_bounded(const ReadGrant& grant);
#endif
};

#ifdef AEGIS_TESTING
[[nodiscard]] ReadResult read_bounded(const ReadGrant& grant);
#endif

}  // namespace aegis
