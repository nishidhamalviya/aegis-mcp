#pragma once

#include "security_event.hpp"

#include <atomic>
#include <memory>
#include <mutex>
#include <string>

namespace aegis {

// Appends one JSON object per line to a log file.
//
// Guarantees:
//  * The log is a regular file owned by the current user, mode 0600, with exactly
//    one hard link, in a directory owned by the current user and not writable by
//    anyone else. No component of the path is a symlink. Opening never blocks.
//  * record() returns only after the complete line is written and fdatasync()
//    succeeds.
//  * If a write fails after a partial append, the recorder truncates the
//    partial record and synchronizes the rollback. If truncation or rollback
//    synchronization fails, the recorder disables itself.
//  * If fdatasync() fails, the record's persistence is indeterminate: it may
//    remain in the log. The recorder disables itself and accepts no later records.
//  * Exactly one cooperating recorder may own a log at a time. The non-blocking
//    exclusive flock is held for the descriptor's lifetime. Threads sharing that
//    recorder are serialized by its mutex.
//  * A log whose last byte is not a newline is refused at open.
//
// Not guaranteed: tamper-proofing. The same user or root can edit, truncate or
// replace the file. See README.
//
// Callers must treat every exception from record() as a failure to authorize
// the associated action. An exception does not prove that no record was appended.
class EventRecorder {
public:
    explicit EventRecorder(const std::string& path);
    ~EventRecorder();

    EventRecorder(const EventRecorder&) = delete;
    EventRecorder& operator=(const EventRecorder&) = delete;

    // Moving an EventRecorder requires exclusive access; do not move it while
    // another thread is calling record() or failed().
    EventRecorder(EventRecorder&& other) noexcept;
    EventRecorder& operator=(EventRecorder&& other) noexcept;

    void record(const SecurityEvent& event);

    // Thread-safe status query.
    bool failed() const noexcept {
        return broken_.load(std::memory_order_acquire);
    }

private:
    int fd_ = -1;
    int parent_fd_ = -1;
    std::string name_;
    std::atomic<bool> broken_{false};
    std::unique_ptr<std::mutex> mutex_;
};

}  // namespace aegis
