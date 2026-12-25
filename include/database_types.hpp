#pragma once

#include <nlohmann/json.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace aegis {

// Mandatory database.query resource bounds. All limit violations fail the
// complete query; truncation is never permitted.
inline constexpr std::size_t MAX_DATABASE_BYTES = 16ULL * 1024ULL * 1024ULL;
inline constexpr std::size_t MAX_SQL_BYTES = 16ULL * 1024ULL;
inline constexpr std::size_t MAX_SQL_PARAMETERS = 64;
inline constexpr std::size_t MAX_PARAMETER_BYTES = 64ULL * 1024ULL;
inline constexpr std::size_t MAX_TOTAL_PARAMETER_BYTES = 256ULL * 1024ULL;
inline constexpr std::size_t MAX_RESULT_ROWS = 1000;
inline constexpr std::size_t MAX_RESULT_COLUMNS = 32;
inline constexpr std::size_t MAX_CELL_BYTES = 64ULL * 1024ULL;
inline constexpr std::size_t MAX_RESULT_BYTES = 1ULL * 1024ULL * 1024ULL;
inline constexpr std::chrono::milliseconds DATABASE_TIMEOUT{500};

inline constexpr std::size_t DATABASE_AUDIT_KEY_BYTES = 32;
inline constexpr std::size_t SHA256_DIGEST_BYTES = 32;

using DatabaseAuditKey = std::array<std::uint8_t, DATABASE_AUDIT_KEY_BYTES>;
using Sha256Digest = std::array<std::uint8_t, SHA256_DIGEST_BYTES>;

// Typed SQL parameter values. BLOB parameters are intentionally disabled.
using DatabaseParameter = std::variant<
    std::monostate,  // SQL NULL
    std::int64_t,    // SQL INTEGER
    double,          // SQL REAL (finite IEEE-754 double)
    std::string      // SQL TEXT (valid UTF-8, no embedded NUL bytes)
>;

// Non-optimizable explicit zeroization for sensitive memory.
void secure_zero(void* data, std::size_t size) noexcept;
void secure_wipe_string(std::string& value) noexcept;
void secure_wipe_parameter(DatabaseParameter& value) noexcept;
void secure_wipe_parameters(std::vector<DatabaseParameter>& values) noexcept;

// True if text contains any ASCII control character (< 0x20 or DEL 0x7f).
[[nodiscard]] inline bool has_ascii_control(std::string_view text) noexcept {
    for (const char ch : text) {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 0x20u || c == 0x7fu) return true;
    }
    return false;
}

// True if text is strictly valid UTF-8 (no overlong encodings, UTF-16
// surrogates, code points above U+10FFFF, or truncated sequences).
[[nodiscard]] inline bool is_valid_utf8(std::string_view text) noexcept {
    std::size_t i = 0;
    const std::size_t n = text.size();
    while (i < n) {
        const auto b0 = static_cast<unsigned char>(text[i]);
        if (b0 <= 0x7fu) {
            ++i;
        } else if (b0 >= 0xc2u && b0 <= 0xdfu) {
            if (i + 1 >= n) return false;
            const auto b1 = static_cast<unsigned char>(text[i + 1]);
            if ((b1 & 0xc0u) != 0x80u) return false;
            i += 2;
        } else if (b0 >= 0xe0u && b0 <= 0xefu) {
            if (i + 2 >= n) return false;
            const auto b1 = static_cast<unsigned char>(text[i + 1]);
            const auto b2 = static_cast<unsigned char>(text[i + 2]);
            if ((b1 & 0xc0u) != 0x80u || (b2 & 0xc0u) != 0x80u) return false;
            if (b0 == 0xe0u && b1 < 0xa0u) return false;
            if (b0 == 0xedu && b1 >= 0xa0u) return false;
            i += 3;
        } else if (b0 >= 0xf0u && b0 <= 0xf4u) {
            if (i + 3 >= n) return false;
            const auto b1 = static_cast<unsigned char>(text[i + 1]);
            const auto b2 = static_cast<unsigned char>(text[i + 2]);
            const auto b3 = static_cast<unsigned char>(text[i + 3]);
            if ((b1 & 0xc0u) != 0x80u || (b2 & 0xc0u) != 0x80u ||
                (b3 & 0xc0u) != 0x80u) return false;
            if (b0 == 0xf0u && b1 < 0x90u) return false;
            if (b0 == 0xf4u && b1 > 0x8fu) return false;
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

// Validates and converts a JSON parameter array according to the mandatory
// limits and allowed types (null, signed 64-bit integer, finite real, UTF-8 text).
// Rejects booleans, objects, arrays, binary/BLOB values, unsigned integers
// above INT64_MAX, non-finite floats, embedded NUL bytes, invalid UTF-8, and
// all size/count limit violations without truncation.
[[nodiscard]] bool validate_database_parameters(
    const nlohmann::json& json_params,
    std::vector<DatabaseParameter>& out_params,
    std::size_t& out_total_bytes,
    std::string& error);

// Cryptographic primitives (FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256).
// Zero-length inputs with null pointers are permitted. Non-zero lengths with
// null pointers throw std::invalid_argument.
[[nodiscard]] Sha256Digest sha256(const std::uint8_t* data, std::size_t size);
[[nodiscard]] Sha256Digest hmac_sha256(const std::uint8_t* key, std::size_t key_size,
                                       const std::uint8_t* data, std::size_t data_size);

// Generates a fresh 256-bit key from the OS CSPRNG (getrandom). Retries EINTR
// and bounded transient EAGAIN errors, zeroing `out` on failure.
[[nodiscard]] bool generate_database_audit_key(DatabaseAuditKey& out) noexcept;

// Computes a domain-separated, length-prefixed HMAC-SHA256 digest over the SQL
// text and typed parameters, formatted as "hmac-sha256:<64 lowercase hex>".
//
// Floating-point parameters are serialized using their raw 64-bit IEEE-754 bit
// pattern (little-endian). Consequently, digesting is deterministic and injective
// over IEEE-754 representations: -0.0 and +0.0 intentionally produce distinct
// digests even though SQLite numeric comparison treats them as equal.
//
// Note: callers needing protected key ownership must use DatabaseAuditContext,
// which never exposes raw key material.
[[nodiscard]] std::string compute_database_query_digest(
    const DatabaseAuditKey& key,
    const std::string& sql,
    const std::vector<DatabaseParameter>& parameters);

// Protected, Gateway-owned audit key holder.
//
// The 256-bit key is stored in a dedicated anonymous mmap page marked
// MADV_WIPEONFORK and MADV_DONTDUMP, then locked read-only with
// mprotect(PROT_READ). Raw key bytes are never exposed through any accessor.
// Move-only; cleared and unmapped on destruction.
class DatabaseAuditContext {
public:
    DatabaseAuditContext() = delete;
    DatabaseAuditContext(const DatabaseAuditContext&) = delete;
    DatabaseAuditContext& operator=(const DatabaseAuditContext&) = delete;
    DatabaseAuditContext(DatabaseAuditContext&& other) noexcept;
    DatabaseAuditContext& operator=(DatabaseAuditContext&& other) noexcept;
    ~DatabaseAuditContext();

    // Allocates and initializes a protected key page. Fails closed (returns
    // std::nullopt with a printable error) if mmap, madvise, getrandom, or
    // mprotect fails.
    [[nodiscard]] static std::optional<DatabaseAuditContext> create(std::string& error) noexcept;

    [[nodiscard]] bool valid() const noexcept { return page_ != nullptr; }

    // Computes the keyed SQL/parameter digest using the protected key page.
    // Throws std::logic_error if the context is moved-from/invalid.
    [[nodiscard]] std::string digest(
        const std::string& sql,
        const std::vector<DatabaseParameter>& parameters) const;

    // Computes a keyed HMAC-SHA256 digest over an arbitrary domain-separated
    // byte message (e.g. shell.run audit digest) without exposing raw key bytes.
    [[nodiscard]] std::string digest_message(std::string_view message) const;

private:
    DatabaseAuditContext(std::uint8_t* page, std::size_t page_size) noexcept
        : page_(page), page_size_(page_size) {}

    void reset() noexcept;

    std::uint8_t* page_ = nullptr;
    std::size_t page_size_ = 0;
};

}  // namespace aegis
