#pragma once
#include <unistd.h>
#include <string_view>

namespace aegis {
// Unbuffered output using only write(), so it still works under the strict filter.
inline void say(std::string_view s) {
    if (write(STDOUT_FILENO, s.data(), s.size()) < 0) _exit(2);
}
}  // namespace aegis
