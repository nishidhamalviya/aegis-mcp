#pragma once

#include <chrono>
#include <ctime>
#include <iomanip>
#include <locale>
#include <sstream>
#include <stdexcept>
#include <string>

namespace aegis {

// Formats a time as "YYYY-MM-DDTHH:MM:SSZ" in UTC. The stream uses the classic "C"
// locale, so the result does not depend on the process's global locale.
inline std::string format_utc_timestamp(std::time_t time) {
    std::tm utc{};
    if (gmtime_r(&time, &utc) == nullptr) {
        throw std::runtime_error("UTC timestamp conversion failed");
    }

    std::ostringstream output;
    output.imbue(std::locale::classic());
    output << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ");
    return output.str();
}

inline std::string utc_timestamp() {
    return format_utc_timestamp(
        std::chrono::system_clock::to_time_t(std::chrono::system_clock::now()));
}

}  // namespace aegis
