#include "database_protocol.hpp"

#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace aegis {
namespace {

constexpr std::uint64_t MAX_BUDGET_CEILING = 1'000'000ULL;

bool checked_add(std::size_t a, std::size_t b, std::size_t& out) noexcept {
    if (b > std::numeric_limits<std::size_t>::max() - a) return false;
    out = a + b;
    return true;
}

bool valid_protocol_id(std::string_view s) noexcept {
    if (s.empty() || s.size() > MAX_DB_IDENTIFIER_BYTES) return false;
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) return false;
    }
    return true;
}

void write_u8(std::vector<std::uint8_t>& out, std::uint8_t v) { out.push_back(v); }
void write_u16(std::vector<std::uint8_t>& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xffu));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xffu));
}
void write_u32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) {
        out.push_back(static_cast<std::uint8_t>((v >> (i * 8)) & 0xffu));
    }
}
void write_u64(std::vector<std::uint8_t>& out, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<std::uint8_t>((v >> (i * 8)) & 0xffu));
    }
}
void write_bytes(std::vector<std::uint8_t>& out, const char* data, std::size_t len) {
    if (len == 0) return;
    const auto* p = reinterpret_cast<const std::uint8_t*>(data);
    out.insert(out.end(), p, p + len);
}

class Reader {
public:
    Reader(const std::uint8_t* data, std::size_t size) noexcept
        : data_(data), size_(size) {}

    [[nodiscard]] std::size_t remaining() const noexcept { return size_ - pos_; }
    [[nodiscard]] bool at_end() const noexcept { return pos_ == size_; }

    bool read_u8(std::uint8_t& out) noexcept {
        if (remaining() < 1) return false;
        out = data_[pos_++];
        return true;
    }
    bool read_u16(std::uint16_t& out) noexcept {
        if (remaining() < 2) return false;
        out = static_cast<std::uint16_t>(data_[pos_] | (static_cast<unsigned>(data_[pos_ + 1]) << 8));
        pos_ += 2;
        return true;
    }
    bool read_u32(std::uint32_t& out) noexcept {
        if (remaining() < 4) return false;
        out = static_cast<std::uint32_t>(data_[pos_]) |
              (static_cast<std::uint32_t>(data_[pos_ + 1]) << 8) |
              (static_cast<std::uint32_t>(data_[pos_ + 2]) << 16) |
              (static_cast<std::uint32_t>(data_[pos_ + 3]) << 24);
        pos_ += 4;
        return true;
    }
    bool read_u64(std::uint64_t& out) noexcept {
        if (remaining() < 8) return false;
        out = 0;
        for (int i = 0; i < 8; ++i) {
            out |= static_cast<std::uint64_t>(data_[pos_ + i]) << (i * 8);
        }
        pos_ += 8;
        return true;
    }
    bool read_string(std::size_t len, std::string& out) {
        if (remaining() < len) return false;
        if (len == 0) {
            out.clear();
            return true;
        }
        out.assign(reinterpret_cast<const char*>(data_ + pos_), len);
        pos_ += len;
        return true;
    }

private:
    const std::uint8_t* data_;
    std::size_t size_;
    std::size_t pos_ = 0;
};

void wipe_bytes(std::vector<std::uint8_t>& buf) noexcept {
    const std::size_t cap = buf.capacity();
    if (cap > 0) {
        try { buf.resize(cap, 0); } catch (...) {}
        secure_zero(buf.data(), buf.size());
    }
    buf.clear();
}

bool encode_param(const DatabaseParameter& p, std::vector<std::uint8_t>& out,
                  std::size_t max_bytes, std::size_t& running_bytes,
                  std::string& error) {
    if (std::holds_alternative<std::monostate>(p)) {
        write_u8(out, 0u);
        return true;
    }
    if (const auto* iv = std::get_if<std::int64_t>(&p)) {
        std::size_t next = 0;
        if (!checked_add(running_bytes, sizeof(std::int64_t), next)) {
            error = "value byte overflow";
            return false;
        }
        running_bytes = next;
        std::uint64_t bits = 0;
        std::memcpy(&bits, iv, sizeof(bits));
        write_u8(out, 1u);
        write_u64(out, bits);
        return true;
    }
    if (const auto* dv = std::get_if<double>(&p)) {
        if (!std::isfinite(*dv)) {
            error = "non-finite floating-point value";
            return false;
        }
        std::size_t next = 0;
        if (!checked_add(running_bytes, sizeof(double), next)) {
            error = "value byte overflow";
            return false;
        }
        running_bytes = next;
        std::uint64_t bits = 0;
        std::memcpy(&bits, dv, sizeof(bits));
        write_u8(out, 2u);
        write_u64(out, bits);
        return true;
    }
    if (const auto* sv = std::get_if<std::string>(&p)) {
        if (sv->size() > max_bytes || sv->find('\0') != std::string::npos ||
            !is_valid_utf8(*sv)) {
            error = "invalid text value";
            return false;
        }
        std::size_t next = 0;
        if (!checked_add(running_bytes, sv->size(), next)) {
            error = "value byte overflow";
            return false;
        }
        running_bytes = next;
        write_u8(out, 3u);
        write_u32(out, static_cast<std::uint32_t>(sv->size()));
        write_bytes(out, sv->data(), sv->size());
        return true;
    }
    error = "unsupported value type";
    return false;
}

bool decode_param(Reader& r, std::size_t max_bytes, std::size_t& running_bytes,
                  std::size_t max_total_bytes, DatabaseParameter& out,
                  std::string& error) {
    std::uint8_t tag = 0;
    if (!r.read_u8(tag)) {
        error = "truncated value tag";
        return false;
    }
    if (tag == 0u) {
        out.emplace<std::monostate>();
        return true;
    }
    if (tag == 1u) {
        std::uint64_t bits = 0;
        if (!r.read_u64(bits)) {
            error = "truncated integer value";
            return false;
        }
        std::size_t next = 0;
        if (!checked_add(running_bytes, sizeof(std::int64_t), next) ||
            next > max_total_bytes) {
            error = "aggregate size limit exceeded";
            return false;
        }
        running_bytes = next;
        std::int64_t iv = 0;
        std::memcpy(&iv, &bits, sizeof(iv));
        out.emplace<std::int64_t>(iv);
        return true;
    }
    if (tag == 2u) {
        std::uint64_t bits = 0;
        if (!r.read_u64(bits)) {
            error = "truncated float value";
            return false;
        }
        double dv = 0.0;
        std::memcpy(&dv, &bits, sizeof(dv));
        if (!std::isfinite(dv)) {
            error = "non-finite float value";
            return false;
        }
        std::size_t next = 0;
        if (!checked_add(running_bytes, sizeof(double), next) ||
            next > max_total_bytes) {
            error = "aggregate size limit exceeded";
            return false;
        }
        running_bytes = next;
        out.emplace<double>(dv);
        return true;
    }
    if (tag == 3u) {
        std::uint32_t len = 0;
        if (!r.read_u32(len) || len > max_bytes) {
            error = "invalid text length";
            return false;
        }
        std::size_t next = 0;
        if (!checked_add(running_bytes, len, next) || next > max_total_bytes) {
            error = "aggregate size limit exceeded";
            return false;
        }
        std::string s;
        if (!r.read_string(len, s)) {
            error = "truncated text value";
            return false;
        }
        if (s.find('\0') != std::string::npos || !is_valid_utf8(s)) {
            secure_wipe_string(s);
            error = "invalid text encoding";
            return false;
        }
        running_bytes = next;
        out.emplace<std::string>(std::move(s));
        return true;
    }
    error = "unsupported value tag";
    return false;
}

}  // namespace

void DbWorkerRequest::wipe() noexcept {
    remaining_timeout_ms = 0;
    vm_instruction_budget = 0;
    limits = Limits{};
    secure_wipe_string(request_id);
    secure_wipe_string(correlation_id);
    secure_wipe_string(sql);
    secure_wipe_parameters(parameters);
    if (allowed_tables.has_value()) {
        for (std::string& t : *allowed_tables) secure_wipe_string(t);
        allowed_tables->clear();
        allowed_tables.reset();
    }
}

void DbWorkerResponse::wipe() noexcept {
    ok = false;
    error_code = 0;
    vm_instructions_used = 0;
    result_bytes = 0;
    secure_wipe_string(request_id);
    secure_wipe_string(correlation_id);
    secure_wipe_string(error_message);
    for (std::string& c : columns) secure_wipe_string(c);
    columns.clear();
    for (auto& r : rows) secure_wipe_parameters(r);
    rows.clear();
}

bool encode_db_worker_request(
    const DbWorkerRequest& req,
    std::vector<std::uint8_t>& out,
    std::string& error) {
    wipe_bytes(out);

    if (req.remaining_timeout_ms == 0 ||
        req.remaining_timeout_ms > static_cast<std::uint32_t>(DATABASE_TIMEOUT.count())) {
        error = "invalid remaining timeout";
        return false;
    }
    if (req.vm_instruction_budget == 0 || req.vm_instruction_budget > MAX_BUDGET_CEILING) {
        error = "invalid VM instruction budget";
        return false;
    }
    if (!validate_limits(req.limits, error)) {
        return false;
    }
    if (!valid_protocol_id(req.request_id) || !valid_protocol_id(req.correlation_id)) {
        error = "invalid request or correlation id";
        return false;
    }
    if (req.sql.empty() || req.sql.size() > MAX_SQL_BYTES ||
        req.sql.find('\0') != std::string::npos || !is_valid_utf8(req.sql)) {
        error = "invalid SQL payload";
        return false;
    }
    if (req.parameters.size() > MAX_SQL_PARAMETERS) {
        error = "parameter count limit exceeded";
        return false;
    }
    if (req.allowed_tables.has_value() &&
        req.allowed_tables->size() > MAX_DB_ALLOWED_TABLES) {
        error = "allowed table count limit exceeded";
        return false;
    }

    std::vector<std::uint8_t> payload;
    write_u32(payload, req.remaining_timeout_ms);
    write_u64(payload, req.vm_instruction_budget);
    write_u64(payload, req.limits.cpu_seconds.value);
    write_u64(payload, req.limits.memory_mb.value);
    write_u64(payload, req.limits.max_processes.value);
    write_u64(payload, req.limits.max_file_size_kb.value);
    write_u64(payload, req.limits.max_open_files.value);
    write_u16(payload, static_cast<std::uint16_t>(req.request_id.size()));
    write_bytes(payload, req.request_id.data(), req.request_id.size());
    write_u16(payload, static_cast<std::uint16_t>(req.correlation_id.size()));
    write_bytes(payload, req.correlation_id.data(), req.correlation_id.size());
    write_u32(payload, static_cast<std::uint32_t>(req.sql.size()));
    write_bytes(payload, req.sql.data(), req.sql.size());
    write_u32(payload, static_cast<std::uint32_t>(req.parameters.size()));

    std::size_t param_bytes = 0;
    for (const DatabaseParameter& p : req.parameters) {
        if (!encode_param(p, payload, MAX_PARAMETER_BYTES, param_bytes, error) ||
            param_bytes > MAX_TOTAL_PARAMETER_BYTES) {
            wipe_bytes(payload);
            if (error.empty()) error = "parameter total size limit exceeded";
            return false;
        }
    }

    std::uint16_t flags =
        req.allowed_tables.has_value() ? DB_PROTO_REQ_FLAG_RESTRICT_TABLES : 0u;
    if (req.limits.cpu_seconds.required) flags |= DB_PROTO_REQ_FLAG_LIMIT_CPU_REQ;
    if (req.limits.memory_mb.required) flags |= DB_PROTO_REQ_FLAG_LIMIT_MEM_REQ;
    if (req.limits.max_processes.required) flags |= DB_PROTO_REQ_FLAG_LIMIT_PROC_REQ;
    if (req.limits.max_file_size_kb.required) flags |= DB_PROTO_REQ_FLAG_LIMIT_FSIZE_REQ;
    if (req.limits.max_open_files.required) flags |= DB_PROTO_REQ_FLAG_LIMIT_NOFILE_REQ;
    const std::uint32_t table_count =
        req.allowed_tables.has_value()
            ? static_cast<std::uint32_t>(req.allowed_tables->size())
            : 0u;
    write_u32(payload, table_count);
    if (req.allowed_tables.has_value()) {
        for (const std::string& table : *req.allowed_tables) {
            if (table.empty() || table.size() > MAX_DB_IDENTIFIER_BYTES ||
                table.find('\0') != std::string::npos || !is_valid_utf8(table)) {
                wipe_bytes(payload);
                error = "invalid allowed table name";
                return false;
            }
            write_u16(payload, static_cast<std::uint16_t>(table.size()));
            write_bytes(payload, table.data(), table.size());
        }
    }

    if (DB_PROTO_HEADER_BYTES + payload.size() > MAX_DB_WORKER_REQUEST_BYTES) {
        wipe_bytes(payload);
        error = "request frame exceeds maximum size";
        return false;
    }

    out.reserve(DB_PROTO_HEADER_BYTES + payload.size());
    write_u32(out, DB_PROTO_REQUEST_MAGIC);
    write_u16(out, DB_PROTO_VERSION);
    write_u16(out, flags);
    write_u32(out, static_cast<std::uint32_t>(payload.size()));
    out.insert(out.end(), payload.begin(), payload.end());
    wipe_bytes(payload);
    return true;
}

bool decode_db_worker_request(
    const std::uint8_t* data,
    std::size_t size,
    DbWorkerRequest& out,
    std::string& error) {
    out.wipe();
    if (data == nullptr || size < DB_PROTO_HEADER_BYTES || size > MAX_DB_WORKER_REQUEST_BYTES) {
        error = "invalid request frame size";
        return false;
    }
    Reader hr(data, DB_PROTO_HEADER_BYTES);
    std::uint32_t magic = 0, payload_len = 0;
    std::uint16_t version = 0, flags = 0;
    if (!hr.read_u32(magic) || !hr.read_u16(version) || !hr.read_u16(flags) ||
        !hr.read_u32(payload_len)) {
        error = "malformed request header";
        return false;
    }
    if (magic != DB_PROTO_REQUEST_MAGIC || version != DB_PROTO_VERSION ||
        (flags & ~DB_PROTO_REQ_ALL_FLAGS) != 0u) {
        error = "unsupported request header";
        return false;
    }
    const bool restrict_tables = (flags & DB_PROTO_REQ_FLAG_RESTRICT_TABLES) != 0u;
    if (DB_PROTO_HEADER_BYTES + payload_len != size) {
        error = "request length mismatch or trailing data";
        return false;
    }

    Reader r(data + DB_PROTO_HEADER_BYTES, payload_len);
    std::uint16_t req_id_len = 0, corr_id_len = 0;
    std::uint32_t sql_len = 0, param_count = 0, table_count = 0;
    if (!r.read_u32(out.remaining_timeout_ms) ||
        !r.read_u64(out.vm_instruction_budget) ||
        out.remaining_timeout_ms == 0 ||
        out.remaining_timeout_ms > static_cast<std::uint32_t>(DATABASE_TIMEOUT.count()) ||
        out.vm_instruction_budget == 0 ||
        out.vm_instruction_budget > MAX_BUDGET_CEILING) {
        out.wipe();
        error = "invalid request execution bounds";
        return false;
    }
    if (!r.read_u64(out.limits.cpu_seconds.value) ||
        !r.read_u64(out.limits.memory_mb.value) ||
        !r.read_u64(out.limits.max_processes.value) ||
        !r.read_u64(out.limits.max_file_size_kb.value) ||
        !r.read_u64(out.limits.max_open_files.value)) {
        out.wipe();
        error = "truncated request resource limits";
        return false;
    }
    out.limits.cpu_seconds.required = (flags & DB_PROTO_REQ_FLAG_LIMIT_CPU_REQ) != 0u;
    out.limits.memory_mb.required = (flags & DB_PROTO_REQ_FLAG_LIMIT_MEM_REQ) != 0u;
    out.limits.max_processes.required = (flags & DB_PROTO_REQ_FLAG_LIMIT_PROC_REQ) != 0u;
    out.limits.max_file_size_kb.required = (flags & DB_PROTO_REQ_FLAG_LIMIT_FSIZE_REQ) != 0u;
    out.limits.max_open_files.required = (flags & DB_PROTO_REQ_FLAG_LIMIT_NOFILE_REQ) != 0u;
    if (!validate_limits(out.limits, error)) {
        out.wipe();
        return false;
    }
    if (!r.read_u16(req_id_len) || !r.read_string(req_id_len, out.request_id) ||
        !valid_protocol_id(out.request_id) ||
        !r.read_u16(corr_id_len) || !r.read_string(corr_id_len, out.correlation_id) ||
        !valid_protocol_id(out.correlation_id)) {
        out.wipe();
        error = "invalid request identity";
        return false;
    }
    if (!r.read_u32(sql_len) || sql_len == 0 || sql_len > MAX_SQL_BYTES ||
        !r.read_string(sql_len, out.sql) ||
        out.sql.find('\0') != std::string::npos || !is_valid_utf8(out.sql)) {
        out.wipe();
        error = "invalid SQL payload";
        return false;
    }
    if (!r.read_u32(param_count) || param_count > MAX_SQL_PARAMETERS) {
        out.wipe();
        error = "invalid parameter count";
        return false;
    }
    out.parameters.reserve(param_count);
    std::size_t param_bytes = 0;
    for (std::uint32_t i = 0; i < param_count; ++i) {
        DatabaseParameter p;
        if (!decode_param(r, MAX_PARAMETER_BYTES, param_bytes,
                          MAX_TOTAL_PARAMETER_BYTES, p, error)) {
            out.wipe();
            return false;
        }
        out.parameters.push_back(std::move(p));
    }
    if (!r.read_u32(table_count) || table_count > MAX_DB_ALLOWED_TABLES) {
        out.wipe();
        error = "invalid allowed table count";
        return false;
    }
    if (!restrict_tables && table_count != 0u) {
        out.wipe();
        error = "contradictory allowed table flag and count";
        return false;
    }
    if (restrict_tables) {
        out.allowed_tables.emplace();
        out.allowed_tables->reserve(table_count);
        for (std::uint32_t i = 0; i < table_count; ++i) {
            std::uint16_t tlen = 0;
            std::string table;
            if (!r.read_u16(tlen) || tlen == 0 || tlen > MAX_DB_IDENTIFIER_BYTES ||
                !r.read_string(tlen, table) ||
                table.find('\0') != std::string::npos || !is_valid_utf8(table)) {
                out.wipe();
                error = "invalid allowed table name";
                return false;
            }
            out.allowed_tables->push_back(std::move(table));
        }
    }
    if (!r.at_end()) {
        out.wipe();
        error = "unexpected trailing bytes in request";
        return false;
    }
    return true;
}

bool encode_db_worker_response(
    const DbWorkerResponse& resp,
    std::vector<std::uint8_t>& out,
    std::string& error) {
    wipe_bytes(out);

    if (!valid_protocol_id(resp.request_id) || !valid_protocol_id(resp.correlation_id)) {
        error = "invalid response identity";
        return false;
    }

    std::vector<std::uint8_t> payload;
    write_u16(payload, static_cast<std::uint16_t>(resp.request_id.size()));
    write_bytes(payload, resp.request_id.data(), resp.request_id.size());
    write_u16(payload, static_cast<std::uint16_t>(resp.correlation_id.size()));
    write_bytes(payload, resp.correlation_id.data(), resp.correlation_id.size());
    write_u32(payload, static_cast<std::uint32_t>(resp.error_code));
    write_u64(payload, resp.vm_instructions_used);

    if (!resp.ok) {
        if (resp.error_code <= 0 || !resp.columns.empty() || !resp.rows.empty()) {
            wipe_bytes(payload);
            error = "invalid failure response shape";
            return false;
        }
        if (resp.error_message.size() > MAX_DB_ERROR_BYTES ||
            has_ascii_control(resp.error_message)) {
            wipe_bytes(payload);
            error = "invalid failure error message";
            return false;
        }
        write_u16(payload, static_cast<std::uint16_t>(resp.error_message.size()));
        write_bytes(payload, resp.error_message.data(), resp.error_message.size());
    } else {
        if (resp.error_code != 0 || resp.columns.empty() ||
            resp.columns.size() > MAX_RESULT_COLUMNS ||
            resp.rows.size() > MAX_RESULT_ROWS) {
            wipe_bytes(payload);
            error = "invalid success response bounds";
            return false;
        }
        std::size_t total_bytes = 0;
        write_u16(payload, static_cast<std::uint16_t>(resp.columns.size()));
        for (const std::string& col : resp.columns) {
            if (col.size() > MAX_CELL_BYTES || col.find('\0') != std::string::npos ||
                !is_valid_utf8(col) || !checked_add(total_bytes, col.size(), total_bytes) ||
                total_bytes > MAX_RESULT_BYTES) {
                wipe_bytes(payload);
                error = "invalid response column";
                return false;
            }
            write_u32(payload, static_cast<std::uint32_t>(col.size()));
            write_bytes(payload, col.data(), col.size());
        }
        write_u32(payload, static_cast<std::uint32_t>(resp.rows.size()));
        for (const auto& row : resp.rows) {
            if (row.size() != resp.columns.size()) {
                wipe_bytes(payload);
                error = "response row width mismatch";
                return false;
            }
            for (const DatabaseParameter& cell : row) {
                if (!encode_param(cell, payload, MAX_CELL_BYTES, total_bytes, error) ||
                    total_bytes > MAX_RESULT_BYTES) {
                    wipe_bytes(payload);
                    if (error.empty()) error = "response result byte limit exceeded";
                    return false;
                }
            }
        }
    }

    if (DB_PROTO_HEADER_BYTES + payload.size() > MAX_DB_WORKER_RESPONSE_BYTES) {
        wipe_bytes(payload);
        error = "response frame exceeds maximum size";
        return false;
    }

    out.reserve(DB_PROTO_HEADER_BYTES + payload.size());
    write_u32(out, DB_PROTO_RESPONSE_MAGIC);
    write_u16(out, DB_PROTO_VERSION);
    write_u16(out, resp.ok ? 1u : 0u);
    write_u32(out, static_cast<std::uint32_t>(payload.size()));
    out.insert(out.end(), payload.begin(), payload.end());
    wipe_bytes(payload);
    return true;
}

bool decode_db_worker_response(
    const std::uint8_t* data,
    std::size_t size,
    const std::string& expected_request_id,
    const std::string& expected_correlation_id,
    DbWorkerResponse& out,
    std::string& error) {
    out.wipe();
    if (data == nullptr || size < DB_PROTO_HEADER_BYTES || size > MAX_DB_WORKER_RESPONSE_BYTES) {
        error = "invalid response frame size";
        return false;
    }
    Reader hr(data, DB_PROTO_HEADER_BYTES);
    std::uint32_t magic = 0, payload_len = 0;
    std::uint16_t version = 0, status = 0;
    if (!hr.read_u32(magic) || !hr.read_u16(version) || !hr.read_u16(status) ||
        !hr.read_u32(payload_len)) {
        error = "malformed response header";
        return false;
    }
    if (magic != DB_PROTO_RESPONSE_MAGIC || version != DB_PROTO_VERSION || status > 1u) {
        error = "unsupported response header";
        return false;
    }
    if (DB_PROTO_HEADER_BYTES + payload_len != size) {
        error = "response length mismatch or trailing data";
        return false;
    }

    Reader r(data + DB_PROTO_HEADER_BYTES, payload_len);
    std::uint16_t req_id_len = 0, corr_id_len = 0;
    std::uint32_t raw_err = 0;
    if (!r.read_u16(req_id_len) || !r.read_string(req_id_len, out.request_id) ||
        !r.read_u16(corr_id_len) || !r.read_string(corr_id_len, out.correlation_id) ||
        out.request_id != expected_request_id ||
        out.correlation_id != expected_correlation_id) {
        out.wipe();
        error = "response identity mismatch";
        return false;
    }
    if (!r.read_u32(raw_err) || !r.read_u64(out.vm_instructions_used)) {
        out.wipe();
        error = "truncated response status";
        return false;
    }
    std::int32_t err_code = 0;
    std::memcpy(&err_code, &raw_err, sizeof(err_code));
    out.error_code = err_code;

    if (status == 0u) {
        std::uint16_t msg_len = 0;
        if (err_code <= 0 || !r.read_u16(msg_len) || msg_len > MAX_DB_ERROR_BYTES ||
            !r.read_string(msg_len, out.error_message) ||
            has_ascii_control(out.error_message) || !r.at_end()) {
            out.wipe();
            error = "malformed failure response";
            return false;
        }
        out.ok = false;
        return true;
    }

    if (err_code != 0) {
        out.wipe();
        error = "success response carried non-zero error code";
        return false;
    }
    std::uint16_t col_count = 0;
    if (!r.read_u16(col_count) || col_count == 0 || col_count > MAX_RESULT_COLUMNS) {
        out.wipe();
        error = "invalid response column count";
        return false;
    }
    std::size_t total_bytes = 0;
    out.columns.reserve(col_count);
    for (std::uint16_t c = 0; c < col_count; ++c) {
        std::uint32_t len = 0;
        std::string col;
        if (!r.read_u32(len) || len > MAX_CELL_BYTES || !r.read_string(len, col) ||
            col.find('\0') != std::string::npos || !is_valid_utf8(col) ||
            !checked_add(total_bytes, len, total_bytes) || total_bytes > MAX_RESULT_BYTES) {
            out.wipe();
            error = "invalid response column";
            return false;
        }
        out.columns.push_back(std::move(col));
    }

    std::uint32_t row_count = 0;
    if (!r.read_u32(row_count) || row_count > MAX_RESULT_ROWS) {
        out.wipe();
        error = "invalid response row count";
        return false;
    }
    out.rows.reserve(row_count);
    for (std::uint32_t ri = 0; ri < row_count; ++ri) {
        std::vector<DatabaseParameter> row;
        row.reserve(col_count);
        for (std::uint16_t c = 0; c < col_count; ++c) {
            DatabaseParameter cell;
            if (!decode_param(r, MAX_CELL_BYTES, total_bytes, MAX_RESULT_BYTES, cell, error)) {
                secure_wipe_parameters(row);
                out.wipe();
                return false;
            }
            row.push_back(std::move(cell));
        }
        out.rows.push_back(std::move(row));
    }

    if (!r.at_end()) {
        out.wipe();
        error = "unexpected trailing bytes in response";
        return false;
    }
    out.result_bytes = total_bytes;
    out.ok = true;
    return true;
}

}  // namespace aegis
