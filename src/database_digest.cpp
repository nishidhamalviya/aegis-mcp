#include "database_types.hpp"

#include <sys/mman.h>
#include <sys/random.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string>

#ifndef MADV_DONTDUMP
#error "MADV_DONTDUMP is required to protect database audit key memory"
#endif
#ifndef MADV_WIPEONFORK
#error "MADV_WIPEONFORK is required to isolate database audit keys across fork"
#endif

namespace aegis {
namespace {

constexpr std::uint32_t K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

constexpr std::uint32_t rotr(std::uint32_t x, std::uint32_t n) noexcept {
    return (x >> n) | (x << (32u - n));
}

struct ScopeZeroBytes {
    void* ptr;
    std::size_t size;
    ~ScopeZeroBytes() { secure_zero(ptr, size); }
};

struct ScopeWipeDigest {
    Sha256Digest& digest;
    ~ScopeWipeDigest() { secure_zero(digest.data(), digest.size()); }
};

struct ScopeWipeBuffer {
    std::vector<std::uint8_t>& buf;
    ~ScopeWipeBuffer() {
        const std::size_t cap = buf.capacity();
        if (cap > 0) {
            try {
                buf.resize(cap, 0);
            } catch (...) {
            }
            secure_zero(buf.data(), buf.size());
        }
        buf.clear();
        try {
            buf.shrink_to_fit();
        } catch (...) {
        }
    }
};

struct Sha256State {
    std::uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    std::uint8_t block[64]{};
    std::size_t block_len = 0;
    std::uint64_t total_bits = 0;

    ~Sha256State() {
        secure_zero(h, sizeof(h));
        secure_zero(block, sizeof(block));
        secure_zero(&block_len, sizeof(block_len));
        secure_zero(&total_bits, sizeof(total_bits));
    }

    void compress(const std::uint8_t* p) noexcept {
        std::uint32_t w[64];
        ScopeZeroBytes wipe_w{w, sizeof(w)};
        for (std::size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(p[i * 4]) << 24) |
                   (static_cast<std::uint32_t>(p[i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(p[i * 4 + 2]) << 8) |
                   static_cast<std::uint32_t>(p[i * 4 + 3]);
        }
        for (std::size_t i = 16; i < 64; ++i) {
            const std::uint32_t s0 =
                rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 =
                rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        std::uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];

        for (std::size_t i = 0; i < 64; ++i) {
            const std::uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t t1 = hh + s1 + ch + K[i] + w[i];
            const std::uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t t2 = s0 + maj;

            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }

        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    void update(const std::uint8_t* data, std::size_t size) noexcept {
        while (size > 0) {
            const std::size_t copy = std::min<std::size_t>(64 - block_len, size);
            std::memcpy(block + block_len, data, copy);
            block_len += copy;
            data += copy;
            size -= copy;
            total_bits += static_cast<std::uint64_t>(copy) * 8u;
            if (block_len == 64) {
                compress(block);
                block_len = 0;
            }
        }
    }

    Sha256Digest finish() noexcept {
        const std::uint64_t bits = total_bits;
        const std::uint8_t pad = 0x80u;
        update(&pad, 1);

        const std::uint8_t zero = 0x00u;
        while (block_len != 56) {
            update(&zero, 1);
        }

        std::uint8_t len_be[8];
        for (int i = 0; i < 8; ++i) {
            len_be[i] = static_cast<std::uint8_t>((bits >> (56 - i * 8)) & 0xffu);
        }
        std::memcpy(block + 56, len_be, 8);
        compress(block);

        Sha256Digest out{};
        for (std::size_t i = 0; i < 8; ++i) {
            out[i * 4]     = static_cast<std::uint8_t>((h[i] >> 24) & 0xffu);
            out[i * 4 + 1] = static_cast<std::uint8_t>((h[i] >> 16) & 0xffu);
            out[i * 4 + 2] = static_cast<std::uint8_t>((h[i] >> 8) & 0xffu);
            out[i * 4 + 3] = static_cast<std::uint8_t>(h[i] & 0xffu);
        }
        return out;
    }
};

void append_u64_le(std::vector<std::uint8_t>& out, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<std::uint8_t>((v >> (i * 8)) & 0xffu));
    }
}

void append_bytes(std::vector<std::uint8_t>& out, const void* data, std::size_t size) {
    if (size == 0) return;
    const auto* bytes = static_cast<const std::uint8_t*>(data);
    out.insert(out.end(), bytes, bytes + size);
}

std::string to_hex(const Sha256Digest& digest) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(digest.size() * 2);
    for (const std::uint8_t byte : digest) {
        out.push_back(HEX[(byte >> 4) & 0x0fu]);
        out.push_back(HEX[byte & 0x0fu]);
    }
    return out;
}

bool checked_add(std::size_t a, std::size_t b, std::size_t& out) noexcept {
    if (b > std::numeric_limits<std::size_t>::max() - a) return false;
    out = a + b;
    return true;
}

bool checked_mul(std::size_t a, std::size_t b, std::size_t& out) noexcept {
    if (a != 0 && b > std::numeric_limits<std::size_t>::max() / a) return false;
    out = a * b;
    return true;
}

bool fill_random(std::uint8_t* buffer, std::size_t size) noexcept {
    constexpr int MAX_TRANSIENT_RETRIES = 16;
    std::size_t offset = 0;
    int eagain_retries = 0;
    while (offset < size) {
        const ssize_t n = ::getrandom(buffer + offset, size - offset, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN && eagain_retries < MAX_TRANSIENT_RETRIES) {
                ++eagain_retries;
                continue;
            }
            secure_zero(buffer, size);
            return false;
        }
        if (n == 0) {
            secure_zero(buffer, size);
            return false;
        }
        eagain_retries = 0;
        offset += static_cast<std::size_t>(n);
    }
    return true;
}

std::string compute_query_digest_raw(
    const std::uint8_t* key,
    std::size_t key_size,
    const std::string& sql,
    const std::vector<DatabaseParameter>& parameters) {
    static constexpr char DOMAIN_TAG[] = "aegis.database.query.v1";

    // Overflow-safe total message size computation.
    std::size_t message_bytes = 0;
    if (!checked_add(sizeof(DOMAIN_TAG), 16, message_bytes) ||
        !checked_add(message_bytes, sql.size(), message_bytes)) {
        throw std::length_error("database digest message size overflow");
    }
    for (const DatabaseParameter& param : parameters) {
        if (!checked_add(message_bytes, 1, message_bytes)) {
            throw std::length_error("database digest message size overflow");
        }
        if (std::holds_alternative<std::int64_t>(param) ||
            std::holds_alternative<double>(param)) {
            if (!checked_add(message_bytes, 8, message_bytes)) {
                throw std::length_error("database digest message size overflow");
            }
        } else if (const auto* s = std::get_if<std::string>(&param)) {
            std::size_t field = 0;
            if (!checked_mul(1, s->size(), field) ||
                !checked_add(field, 8, field) ||
                !checked_add(message_bytes, field, message_bytes)) {
                throw std::length_error("database digest message size overflow");
            }
        }
    }

    std::vector<std::uint8_t> message;
    ScopeWipeBuffer wipe_message{message};
    message.reserve(message_bytes);

    append_bytes(message, DOMAIN_TAG, sizeof(DOMAIN_TAG));  // includes NUL separator
    append_u64_le(message, static_cast<std::uint64_t>(sql.size()));
    append_bytes(message, sql.data(), sql.size());
    append_u64_le(message, static_cast<std::uint64_t>(parameters.size()));

    for (const DatabaseParameter& param : parameters) {
        if (std::holds_alternative<std::monostate>(param)) {
            message.push_back(0x00u);
        } else if (const auto* i = std::get_if<std::int64_t>(&param)) {
            message.push_back(0x01u);
            std::uint64_t bits = 0;
            std::memcpy(&bits, i, sizeof(bits));
            append_u64_le(message, bits);
        } else if (const auto* d = std::get_if<double>(&param)) {
            // Raw IEEE-754 bit pattern: deterministic and distinguishes -0.0 vs +0.0.
            message.push_back(0x02u);
            std::uint64_t bits = 0;
            std::memcpy(&bits, d, sizeof(bits));
            append_u64_le(message, bits);
        } else if (const auto* s = std::get_if<std::string>(&param)) {
            message.push_back(0x03u);
            append_u64_le(message, static_cast<std::uint64_t>(s->size()));
            append_bytes(message, s->data(), s->size());
        }
    }

    Sha256Digest digest =
        hmac_sha256(key, key_size, message.data(), message.size());
    ScopeWipeDigest wipe_digest{digest};
    return "hmac-sha256:" + to_hex(digest);
}

}  // namespace

void secure_zero(void* data, std::size_t size) noexcept {
    if (data == nullptr || size == 0) return;
    ::explicit_bzero(data, size);
}

void secure_wipe_string(std::string& value) noexcept {
    const std::size_t cap = value.capacity();
    if (cap > 0) {
        try {
            value.resize(cap, '\0');
        } catch (...) {
        }
        secure_zero(value.data(), value.size());
    }
    value.clear();
    try {
        value.shrink_to_fit();
    } catch (...) {
    }
}

void secure_wipe_parameter(DatabaseParameter& value) noexcept {
    if (auto* s = std::get_if<std::string>(&value)) {
        secure_wipe_string(*s);
    } else if (auto* i = std::get_if<std::int64_t>(&value)) {
        secure_zero(i, sizeof(*i));
    } else if (auto* d = std::get_if<double>(&value)) {
        secure_zero(d, sizeof(*d));
    }
    value.emplace<std::monostate>();
}

void secure_wipe_parameters(std::vector<DatabaseParameter>& values) noexcept {
    for (DatabaseParameter& param : values) {
        secure_wipe_parameter(param);
    }
    values.clear();
    try {
        values.shrink_to_fit();
    } catch (...) {
    }
}

Sha256Digest sha256(const std::uint8_t* data, std::size_t size) {
    if (size > 0 && data == nullptr) {
        throw std::invalid_argument("sha256 received null data with non-zero length");
    }
    Sha256State state;
    if (size > 0) state.update(data, size);
    return state.finish();
}

Sha256Digest hmac_sha256(const std::uint8_t* key, std::size_t key_size,
                         const std::uint8_t* data, std::size_t data_size) {
    if (key_size > 0 && key == nullptr) {
        throw std::invalid_argument("hmac_sha256 received null key with non-zero length");
    }
    if (data_size > 0 && data == nullptr) {
        throw std::invalid_argument("hmac_sha256 received null data with non-zero length");
    }

    constexpr std::size_t BLOCK_SIZE = 64;
    std::uint8_t k_block[BLOCK_SIZE]{};
    std::uint8_t ipad[BLOCK_SIZE]{};
    std::uint8_t opad[BLOCK_SIZE]{};
    ScopeZeroBytes wipe_k{k_block, sizeof(k_block)};
    ScopeZeroBytes wipe_ipad{ipad, sizeof(ipad)};
    ScopeZeroBytes wipe_opad{opad, sizeof(opad)};

    if (key_size > BLOCK_SIZE) {
        Sha256Digest hashed = sha256(key, key_size);
        ScopeWipeDigest wipe_hashed{hashed};
        std::memcpy(k_block, hashed.data(), hashed.size());
    } else if (key_size > 0) {
        std::memcpy(k_block, key, key_size);
    }

    for (std::size_t i = 0; i < BLOCK_SIZE; ++i) {
        ipad[i] = static_cast<std::uint8_t>(k_block[i] ^ 0x36u);
        opad[i] = static_cast<std::uint8_t>(k_block[i] ^ 0x5cu);
    }

    Sha256State inner;
    inner.update(ipad, BLOCK_SIZE);
    if (data_size > 0) inner.update(data, data_size);
    Sha256Digest inner_digest = inner.finish();
    ScopeWipeDigest wipe_inner{inner_digest};

    Sha256State outer;
    outer.update(opad, BLOCK_SIZE);
    outer.update(inner_digest.data(), inner_digest.size());
    return outer.finish();
}

bool generate_database_audit_key(DatabaseAuditKey& out) noexcept {
    return fill_random(out.data(), out.size());
}

bool validate_database_parameters(
    const nlohmann::json& json_params,
    std::vector<DatabaseParameter>& out_params,
    std::size_t& out_total_bytes,
    std::string& error) {
    secure_wipe_parameters(out_params);
    out_total_bytes = 0;

    if (!json_params.is_array()) {
        error = "database parameters must be an array";
        return false;
    }
    if (json_params.size() > MAX_SQL_PARAMETERS) {
        error = "database query exceeds the maximum parameter count";
        return false;
    }

    out_params.reserve(json_params.size());
    std::size_t total = 0;
    try {
        for (const nlohmann::json& value : json_params) {
            std::size_t bytes = 0;
            if (value.is_null()) {
                out_params.emplace_back(std::monostate{});
                bytes = 0;
            } else if (value.is_number_unsigned()) {
                const std::uint64_t u = value.get<std::uint64_t>();
                if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
                    secure_wipe_parameters(out_params);
                    error = "database integer parameter exceeds signed 64-bit range";
                    return false;
                }
                out_params.emplace_back(static_cast<std::int64_t>(u));
                bytes = sizeof(std::int64_t);
            } else if (value.is_number_integer()) {
                out_params.emplace_back(value.get<std::int64_t>());
                bytes = sizeof(std::int64_t);
            } else if (value.is_number_float()) {
                const double d = value.get<double>();
                if (!std::isfinite(d)) {
                    secure_wipe_parameters(out_params);
                    error = "database floating-point parameter must be finite";
                    return false;
                }
                out_params.emplace_back(d);
                bytes = sizeof(double);
            } else if (value.is_string()) {
                const std::string& s = value.get_ref<const std::string&>();
                if (s.find('\0') != std::string::npos) {
                    secure_wipe_parameters(out_params);
                    error = "database text parameter must not contain NUL bytes";
                    return false;
                }
                if (s.size() > MAX_PARAMETER_BYTES) {
                    secure_wipe_parameters(out_params);
                    error = "database parameter exceeds the maximum parameter size";
                    return false;
                }
                if (!is_valid_utf8(s)) {
                    secure_wipe_parameters(out_params);
                    error = "database text parameter must be valid UTF-8";
                    return false;
                }
                bytes = s.size();
                out_params.emplace_back(s);
            } else {
                // Rejects booleans, objects, arrays, and binary/BLOB values.
                secure_wipe_parameters(out_params);
                error = "database parameter has an unsupported type";
                return false;
            }

            if (bytes > MAX_TOTAL_PARAMETER_BYTES - total) {
                secure_wipe_parameters(out_params);
                error = "database parameters exceed the total parameter size limit";
                return false;
            }
            total += bytes;
        }
    } catch (...) {
        secure_wipe_parameters(out_params);
        error = "database parameter validation failed";
        return false;
    }

    out_total_bytes = total;
    return true;
}

std::string compute_database_query_digest(
    const DatabaseAuditKey& key,
    const std::string& sql,
    const std::vector<DatabaseParameter>& parameters) {
    return compute_query_digest_raw(key.data(), key.size(), sql, parameters);
}

DatabaseAuditContext::DatabaseAuditContext(DatabaseAuditContext&& other) noexcept
    : page_(other.page_), page_size_(other.page_size_) {
    other.page_ = nullptr;
    other.page_size_ = 0;
}

DatabaseAuditContext& DatabaseAuditContext::operator=(DatabaseAuditContext&& other) noexcept {
    if (this != &other) {
        reset();
        page_ = other.page_;
        page_size_ = other.page_size_;
        other.page_ = nullptr;
        other.page_size_ = 0;
    }
    return *this;
}

DatabaseAuditContext::~DatabaseAuditContext() {
    reset();
}

void DatabaseAuditContext::reset() noexcept {
    if (page_ != nullptr && page_size_ > 0) {
        // Restore write permission only to scrub the key page before unmapping.
        if (::mprotect(page_, page_size_, PROT_READ | PROT_WRITE) == 0) {
            secure_zero(page_, page_size_);
        }
        ::munmap(page_, page_size_);
    }
    page_ = nullptr;
    page_size_ = 0;
}

std::optional<DatabaseAuditContext> DatabaseAuditContext::create(std::string& error) noexcept {
    error.clear();
    const long raw_page_size = ::sysconf(_SC_PAGESIZE);
    if (raw_page_size <= 0 ||
        static_cast<std::size_t>(raw_page_size) < DATABASE_AUDIT_KEY_BYTES) {
        error = "invalid system page size for database audit key";
        return std::nullopt;
    }
    const auto page_size = static_cast<std::size_t>(raw_page_size);

    void* raw = ::mmap(nullptr, page_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw == MAP_FAILED) {
        error = "failed to allocate protected memory for database audit key";
        return std::nullopt;
    }

    auto* page = static_cast<std::uint8_t*>(raw);
    auto fail = [&](const char* reason) -> std::optional<DatabaseAuditContext> {
        secure_zero(page, page_size);
        ::munmap(page, page_size);
        error = reason;
        return std::nullopt;
    };

    if (::madvise(page, page_size, MADV_WIPEONFORK) != 0) {
        return fail("failed to enable MADV_WIPEONFORK on database audit key page");
    }
    if (::madvise(page, page_size, MADV_DONTDUMP) != 0) {
        return fail("failed to enable MADV_DONTDUMP on database audit key page");
    }
    if (!fill_random(page, DATABASE_AUDIT_KEY_BYTES)) {
        return fail("failed to generate database audit key from OS CSPRNG");
    }
    if (::mprotect(page, page_size, PROT_READ) != 0) {
        return fail("failed to lock database audit key page read-only");
    }

    return DatabaseAuditContext(page, page_size);
}

std::string DatabaseAuditContext::digest(
    const std::string& sql,
    const std::vector<DatabaseParameter>& parameters) const {
    if (page_ == nullptr || page_size_ < DATABASE_AUDIT_KEY_BYTES) {
        throw std::logic_error("database audit context is not initialized");
    }
    return compute_query_digest_raw(page_, DATABASE_AUDIT_KEY_BYTES, sql, parameters);
}

std::string DatabaseAuditContext::digest_message(std::string_view message) const {
    if (page_ == nullptr || page_size_ < DATABASE_AUDIT_KEY_BYTES) {
        throw std::logic_error("database audit context is not initialized");
    }
    Sha256Digest mac = hmac_sha256(
        page_, DATABASE_AUDIT_KEY_BYTES,
        message.empty() ? nullptr : reinterpret_cast<const std::uint8_t*>(message.data()),
        message.size());
    ScopeWipeDigest wipe_mac{mac};
    return "hmac-sha256:" + to_hex(mac);
}

}  // namespace aegis
