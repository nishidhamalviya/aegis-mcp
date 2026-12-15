#pragma once
// Test assertions that do not depend on NDEBUG.
//
// assert() compiles to nothing in Release builds (-DNDEBUG), which would turn every
// security test into a no-op that still reports success. CHECK() is always active:
// it records the failed expression and its location, keeps going so one run shows
// every failure, and finish() converts the failure count into the process exit code.
//
//   int main() {
//       CHECK(some_condition());
//       CHECK_MSG(x == y, "x=" + std::to_string(x));
//       return aegis_test::finish("my test");
//   }
//
// REQUIRE() is the fatal variant, for steps whose failure makes later checks
// meaningless (for example, a fixture that could not be created).
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <string>

namespace aegis_test {

inline std::atomic<int>& failure_count() {
    static std::atomic<int> count{0};
    return count;
}

inline void report_failure(const char* expression, const char* file, int line,
                           const std::string& note) {
    std::fprintf(stderr, "CHECK FAILED: %s\n  at %s:%d\n", expression, file, line);
    if (!note.empty()) std::fprintf(stderr, "  %s\n", note.c_str());
    std::fflush(stderr);
    ++failure_count();
}

// 0 when every CHECK held, 1 otherwise. Never returns 0 after a failure.
inline int finish(const char* name) {
    const int failed = failure_count().load();
    if (failed != 0) {
        std::fprintf(stderr, "%s: %d check(s) FAILED\n", name, failed);
        return 1;
    }
    std::printf("%s passed\n", name);
    return 0;
}

}  // namespace aegis_test

// The expression is always evaluated exactly once, in every build type.
#define CHECK(...)                                                              \
    do {                                                                        \
        if (!(__VA_ARGS__))                                                     \
            ::aegis_test::report_failure(#__VA_ARGS__, __FILE__, __LINE__, {}); \
    } while (false)

#define CHECK_MSG(condition, note)                                              \
    do {                                                                        \
        if (!(condition))                                                       \
            ::aegis_test::report_failure(#condition, __FILE__, __LINE__, (note)); \
    } while (false)

#define REQUIRE(...)                                                            \
    do {                                                                        \
        if (!(__VA_ARGS__)) {                                                   \
            ::aegis_test::report_failure(#__VA_ARGS__, __FILE__, __LINE__,      \
                                         "fatal: remaining checks skipped");    \
            std::exit(1);                                                       \
        }                                                                       \
    } while (false)
