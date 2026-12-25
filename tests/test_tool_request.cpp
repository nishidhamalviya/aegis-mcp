// Tool request parser tests.
//
// Every negative case starts from a fully valid request and changes exactly one thing,
// then checks both that parsing failed AND that the failure names the intended reason.
// That way a case cannot pass because of some unrelated validation error.
#include "database_types.hpp"
#include "test_check.hpp"
#include "tool_request.hpp"

#include <cstddef>
#include <string>

namespace {

struct Fields {
    std::string version = "1";
    std::string request_id = "\"req-001\"";
    std::string agent_id = "\"agent-001\"";
    std::string tool = "\"filesystem.read\"";
    std::string arguments = "{\"path\":\"report.txt\"}";
    std::string parent_context = "{\"type\":\"task\",\"id\":\"task-001\"}";
    std::string correlation_id = "\"corr-001\"";
    std::string extra;  // raw members appended to the root object, e.g. ",\"x\":1"
};

std::string build(const Fields& f) {
    return "{\"version\":" + f.version +
           ",\"request_id\":" + f.request_id +
           ",\"agent_id\":" + f.agent_id +
           ",\"tool\":" + f.tool +
           ",\"arguments\":" + f.arguments +
           ",\"parent_context\":" + f.parent_context +
           ",\"correlation_id\":" + f.correlation_id +
           f.extra + "}";
}

aegis::ToolRequest sentinel() {
    aegis::ToolRequest request;
    request.request_id = "sentinel-request";
    request.agent_id = "sentinel-agent";
    request.tool = "sentinel-tool";
    request.arguments = {{"sentinel", 1}};
    request.parent_type = "session";
    request.parent_id = "sentinel-parent";
    request.correlation_id = "sentinel-correlation";
    return request;
}

bool unchanged(const aegis::ToolRequest& r) {
    const aegis::ToolRequest s = sentinel();
    return r.request_id == s.request_id && r.agent_id == s.agent_id &&
           r.tool == s.tool && r.arguments == s.arguments &&
           r.parent_type == s.parent_type && r.parent_id == s.parent_id &&
           r.correlation_id == s.correlation_id;
}

void accepted(const std::string& input, const std::string& what) {
    aegis::ToolRequest request;
    std::string error = "stale error";
    const bool ok = aegis::parse_tool_request(input, request, error);
    CHECK_MSG(ok, "should accept " + what + " (error: " + error + ")");
    CHECK_MSG(error.empty(), "error must be cleared on success: " + what);
}

// `reason` must appear in the error, and the caller's object must be left untouched.
void rejected(const std::string& input, const std::string& reason,
              const std::string& what) {
    aegis::ToolRequest request = sentinel();
    std::string error;
    const bool ok = aegis::parse_tool_request(input, request, error);
    CHECK_MSG(!ok, "should reject " + what);
    CHECK_MSG(error.find(reason) != std::string::npos,
              what + ": expected reason \"" + reason + "\", got \"" + error + "\"");
    CHECK_MSG(unchanged(request), what + ": output was modified by a failed parse");
}

std::string nested_objects(int levels) {
    std::string text;
    for (int i = 0; i < levels; ++i) text += "{\"a\":";
    text += "1";
    for (int i = 0; i < levels; ++i) text += "}";
    return text;
}

std::string nested_arrays(int levels) {
    std::string text = "{\"a\":";
    text += std::string(static_cast<std::size_t>(levels), '[');
    text += std::string(static_cast<std::size_t>(levels), ']');
    return text + "}";
}

void test_valid_request() {
    aegis::ToolRequest request;
    std::string error;
    CHECK(aegis::parse_tool_request(build({}), request, error));
    CHECK(request.request_id == "req-001");
    CHECK(request.agent_id == "agent-001");
    CHECK(request.tool == "filesystem.read");
    CHECK(request.arguments.at("path") == "report.txt");
    CHECK(request.parent_type == "task");
    CHECK(request.parent_id == "task-001");
    CHECK(request.correlation_id == "corr-001");

    Fields session;
    session.parent_context = "{\"type\":\"session\",\"id\":\"s.1\"}";
    accepted(build(session), "parent type session");

    Fields empty_args;
    empty_args.arguments = "{}";
    accepted(build(empty_args), "empty arguments object");

    accepted(build({}) + "  \n\t ", "trailing whitespace");

    // The original pretty-printed request, with whitespace between every token.
    const std::string pretty = R"({
        "version": 1,
        "request_id": "req-001",
        "agent_id": "agent-001",
        "tool": "filesystem.read",
        "arguments": {"path": "report.txt"},
        "parent_context": {
            "type": "task",
            "id": "task-001"
        },
        "correlation_id": "corr-001"
    })";
    aegis::ToolRequest from_pretty;
    CHECK(aegis::parse_tool_request(pretty, from_pretty, error));
    CHECK(from_pretty.request_id == "req-001" && from_pretty.arguments.at("path") == "report.txt");

    // Member order must not matter.
    accepted("{\"correlation_id\":\"c\",\"parent_context\":{\"id\":\"p\",\"type\":\"task\"},"
             "\"arguments\":{},\"tool\":\"t\",\"agent_id\":\"a\",\"request_id\":\"r\","
             "\"version\":1}",
             "reordered members");
}

void test_duplicate_keys() {
    Fields root;
    root.extra = ",\"request_id\":\"req-002\"";
    rejected(build(root), "duplicate JSON key: request_id", "duplicate root key");

    Fields version;
    version.extra = ",\"version\":1";
    rejected(build(version), "duplicate JSON key: version", "duplicate version");

    Fields nested;
    nested.arguments = "{\"path\":\"a.txt\",\"path\":\"b.txt\"}";
    rejected(build(nested), "duplicate JSON key: path", "duplicate nested key");

    Fields deeper;
    deeper.arguments = "{\"o\":{\"k\":1,\"k\":2}}";
    rejected(build(deeper), "duplicate JSON key: k", "duplicate key two levels down");

    Fields escaped_nested;
    escaped_nested.arguments = "{\"path\":\"a.txt\",\"pa\\u0074h\":\"b.txt\"}";
    rejected(build(escaped_nested), "duplicate JSON key: path",
             "escaped duplicate nested key");

    Fields escaped_root;
    escaped_root.extra = ",\"request_\\u0069d\":\"req-002\"";
    rejected(build(escaped_root), "duplicate JSON key: request_id",
             "escaped duplicate root key");

    Fields parent;
    parent.parent_context = "{\"type\":\"task\",\"type\":\"session\",\"id\":\"t\"}";
    rejected(build(parent), "duplicate JSON key: type", "duplicate parent_context key");

    // The same key in sibling objects is legal and must not be flagged.
    Fields siblings;
    siblings.arguments = "{\"a\":{\"k\":1},\"b\":{\"k\":2}}";
    accepted(build(siblings), "same key in sibling objects");

    // Original coverage, kept: both inputs are also incomplete requests.
    aegis::ToolRequest request;
    std::string error;
    CHECK(!aegis::parse_tool_request("{\"version\":1,\"version\":1}", request, error));
}

void test_unknown_fields() {
    Fields root;
    root.extra = ",\"unexpected\":true";
    rejected(build(root), "unsupported field: unexpected", "unknown root field");

    Fields parent;
    parent.parent_context = "{\"type\":\"task\",\"id\":\"t\",\"extra\":1}";
    rejected(build(parent), "unsupported field: extra", "unknown parent_context field");

    // Case differences are different keys, not aliases.
    Fields cased;
    cased.extra = ",\"Tool\":\"shell.run\"";
    rejected(build(cased), "unsupported field: Tool", "case-variant key");

    aegis::ToolRequest request;
    std::string error;
    CHECK(!aegis::parse_tool_request("{\"version\":1,\"unexpected\":true}", request, error));
}

void test_nul_bytes() {
    std::string raw = build({});
    raw.replace(raw.find("req-001"), 7, std::string("re\0q", 4));
    rejected(raw, "NUL byte", "raw NUL inside an identifier");

    std::string in_arguments = build({});
    in_arguments.replace(in_arguments.find("report.txt"), 10, std::string("a\0b", 3));
    rejected(in_arguments, "NUL byte", "raw NUL inside an argument");

    std::string trailing = build({});
    trailing.push_back('\0');
    rejected(trailing, "NUL byte", "trailing NUL");

    Fields escaped;
    escaped.request_id = "\"re\\u0000q\"";
    rejected(build(escaped), "request_id contains invalid characters",
             "escaped NUL inside an identifier");

    // An escaped NUL inside `arguments` is legal JSON and reaches the caller as a real
    // NUL byte in a std::string. The authorizer test proves it is then denied.
    Fields in_path;
    in_path.arguments = "{\"path\":\"/x\\u0000/y\"}";
    aegis::ToolRequest request;
    std::string error;
    CHECK(aegis::parse_tool_request(build(in_path), request, error));
    CHECK(request.arguments.at("path").get<std::string>() == std::string("/x\0/y", 5));
}

void test_sizes() {
    const std::string frame = build([] { Fields f; f.arguments = "{\"p\":\"\"}"; return f; }());
    const std::size_t room = aegis::MAX_REQUEST_BYTES - frame.size();

    auto padded = [&](std::size_t extra) {
        Fields f;
        f.arguments = "{\"p\":\"" + std::string(room + extra, 'a') + "\"}";
        return build(f);
    };

    CHECK(padded(0).size() == aegis::MAX_REQUEST_BYTES);
    CHECK(padded(1).size() == aegis::MAX_REQUEST_BYTES + 1);
    accepted(padded(0), "exactly MAX_REQUEST_BYTES");
    rejected(padded(1), "request size is invalid", "MAX_REQUEST_BYTES + 1");
    rejected(padded(1000), "request size is invalid", "far over the limit");

    // Maximum valid database.query payload (16 KiB SQL + 4 x 64 KiB params = 256 KiB total)
    // must fit comfortably within MAX_REQUEST_BYTES.
    {
        const std::string p(aegis::MAX_PARAMETER_BYTES, 'p');
        Fields db;
        db.tool = "\"database.query\"";
        db.arguments = nlohmann::json{
            {"path", "/tmp/sample.db"},
            {"sql", std::string(aegis::MAX_SQL_BYTES, 's')},
            {"parameters", nlohmann::json::array({p, p, p, p})}
        }.dump();
        accepted(build(db), "max database.query payload");
    }

    // ASCII control characters (including DEL) in database.query path must be rejected
    // at the request boundary.
    for (const char* esc : {"\\n", "\\r", "\\t", "\\u001b", "\\u007f", "\\u0000"}) {
        Fields db;
        db.tool = "\"database.query\"";
        db.arguments = std::string("{\"path\":\"/tmp/a") + esc + "b.db\",\"sql\":\"SELECT 1\"}";
        rejected(build(db), "database path contains control characters",
                 std::string("database.query path with ") + esc);
    }

    // ASCII control characters (including DEL) in shell.run command must be rejected
    // at the request boundary.
    for (const char* esc : {"\\n", "\\r", "\\t", "\\u001b", "\\u007f", "\\u0000"}) {
        Fields sh;
        sh.tool = "\"shell.run\"";
        sh.arguments = std::string("{\"command\":\"/usr/bin/a") + esc + "b\"}";
        rejected(build(sh), "shell command path contains control characters",
                 std::string("shell.run command with ") + esc);
    }

    rejected("", "request size is invalid", "empty input");
}

void test_nesting_depth() {
    // Boundary: seven nested objects inside "arguments" are accepted, eight are not.
    for (int levels = 1; levels <= 7; ++levels) {
        Fields f;
        f.arguments = nested_objects(levels);
        accepted(build(f), "objects nested " + std::to_string(levels));
        f.arguments = nested_arrays(levels);
        accepted(build(f), "arrays nested " + std::to_string(levels));
    }
    for (int levels : {8, 9, 10, 64}) {
        Fields f;
        f.arguments = nested_objects(levels);
        rejected(build(f), "nested too deeply", "objects nested " + std::to_string(levels));
        f.arguments = nested_arrays(levels);
        rejected(build(f), "nested too deeply", "arrays nested " + std::to_string(levels));
    }

    // Mixed nesting and the original deep-object case.
    Fields mixed;
    mixed.arguments = "{\"a\":[{\"b\":[{\"c\":[{\"d\":[{\"e\":1}]}]}]}]}";
    rejected(build(mixed), "nested too deeply", "mixed deep nesting");

    Fields original;
    original.arguments =
        "{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{}}}}}}}}}}";
    rejected(build(original), "nested too deeply", "original deeply nested case");

    // Tens of thousands of brackets must be refused quickly, without exhausting the stack.
    rejected(std::string(60000, '['), "nested too deeply", "60000 opening brackets");
    rejected("{\"a\":" + std::string(30000, '[') + "1", "nested too deeply",
             "unterminated deep array");
}

void test_invalid_utf8() {
    const char* bad[] = {
        "\xff\xfe",          // not UTF-8 at all
        "\xc3",              // truncated two-byte sequence
        "\xc0\xaf",          // overlong encoding of '/'
        "\xed\xa0\x80",      // UTF-8 encoded surrogate
        "\xf4\x90\x80\x80",  // above U+10FFFF
        "\x80",              // continuation byte with no lead byte
    };

    for (const char* sequence : bad) {
        Fields in_argument;
        in_argument.arguments = std::string("{\"path\":\"/x") + sequence + "\"}";
        rejected(build(in_argument), "malformed JSON request", "invalid UTF-8 in argument");

        Fields in_identifier;
        in_identifier.request_id = std::string("\"req") + sequence + "\"";
        rejected(build(in_identifier), "malformed JSON request", "invalid UTF-8 in identifier");

        Fields in_key;
        in_key.arguments = std::string("{\"k") + sequence + "\":1}";
        rejected(build(in_key), "malformed JSON request", "invalid UTF-8 in object key");
    }

    // Escaped lone surrogates are also not text.
    Fields high;
    high.arguments = "{\"path\":\"/x\\ud800\"}";
    rejected(build(high), "malformed JSON request", "lone high surrogate escape");
    Fields low;
    low.arguments = "{\"path\":\"/x\\udc00\"}";
    rejected(build(low), "malformed JSON request", "lone low surrogate escape");

    // Well-formed multi-byte UTF-8 is fine inside arguments (it is not an identifier).
    Fields good;
    good.arguments = "{\"path\":\"/x/\xc3\xa9\xe2\x82\xac\"}";
    accepted(build(good), "valid multi-byte UTF-8 in an argument");

    Fields good_identifier;
    good_identifier.request_id = "\"req-\xc3\xa9\"";
    rejected(build(good_identifier), "request_id contains invalid characters",
             "non-ASCII identifier");
}

void test_malformed_json() {
    const std::string valid = build({});

    rejected("{\"version\": 1,", "malformed JSON request", "truncated object");
    rejected(valid.substr(0, valid.size() - 1), "malformed JSON request", "missing final brace");
    rejected(valid + " xyz", "malformed JSON request", "trailing garbage");
    rejected(valid + valid, "malformed JSON request", "two objects");
    rejected(valid + ",", "malformed JSON request", "trailing comma after object");
    rejected("/* c */" + valid, "malformed JSON request", "block comment");
    rejected("// c\n" + valid, "malformed JSON request", "line comment");

    Fields trailing_comma;
    trailing_comma.arguments = "{\"path\":\"a\",}";
    rejected(build(trailing_comma), "malformed JSON request", "trailing comma in object");

    Fields array_comma;
    array_comma.arguments = "{\"a\":[1,2,]}";
    rejected(build(array_comma), "malformed JSON request", "trailing comma in array");

    Fields single_quotes;
    single_quotes.tool = "'filesystem.read'";
    rejected(build(single_quotes), "malformed JSON request", "single-quoted string");

    Fields unquoted;
    unquoted.arguments = "{path:\"a\"}";
    rejected(build(unquoted), "malformed JSON request", "unquoted key");

    Fields nan;
    nan.arguments = "{\"x\":NaN}";
    rejected(build(nan), "malformed JSON request", "NaN");
    Fields infinity;
    infinity.arguments = "{\"x\":Infinity}";
    rejected(build(infinity), "malformed JSON request", "Infinity");
    Fields huge_exponent;
    huge_exponent.arguments = "{\"x\":1e999}";
    rejected(build(huge_exponent), "malformed JSON request", "number out of double range");
    Fields leading_zero;
    leading_zero.arguments = "{\"x\":01}";
    rejected(build(leading_zero), "malformed JSON request", "leading zero");

    Fields bad_escape;
    bad_escape.arguments = "{\"x\":\"\\q\"}";
    rejected(build(bad_escape), "malformed JSON request", "invalid escape");

    Fields raw_control;
    raw_control.arguments = "{\"x\":\"a\nb\"}";
    rejected(build(raw_control), "malformed JSON request", "raw newline inside a string");

    rejected(" \n ", "malformed JSON request", "whitespace only");
    rejected("[1]", "request field must be an object", "top-level array");
    rejected("1", "request field must be an object", "top-level number");
    rejected("\"text\"", "request field must be an object", "top-level string");
    rejected("null", "request field must be an object", "top-level null");
    rejected("true", "request field must be an object", "top-level boolean");
    rejected("{}", "request version must be 1", "empty object");

    // Original coverage, kept.
    aegis::ToolRequest request;
    std::string error;
    CHECK(!aegis::parse_tool_request("{\"version\": 1,", request, error));
}

void test_byte_order_mark() {
    rejected(std::string("\xEF\xBB\xBF") + build({}), "byte order mark", "UTF-8 BOM");
    rejected(std::string("\xEF\xBB\xBF"), "byte order mark", "BOM alone");
    rejected(std::string("\xFE\xFF") + build({}), "malformed JSON request", "UTF-16 BOM");
    rejected(std::string("\xEF\xBB") + build({}), "malformed JSON request", "partial BOM");
}

void test_identifiers() {
    const char* fields[] = {"request_id", "agent_id", "tool", "correlation_id",
                            "parent_context.id"};

    auto with = [](const std::string& field, const std::string& json_value) {
        Fields f;
        if (field == "request_id") f.request_id = json_value;
        if (field == "agent_id") f.agent_id = json_value;
        if (field == "tool") f.tool = json_value;
        if (field == "correlation_id") f.correlation_id = json_value;
        if (field == "parent_context.id")
            f.parent_context = "{\"type\":\"task\",\"id\":" + json_value + "}";
        return build(f);
    };

    for (const char* field : fields) {
        const std::string name = field;
        const std::string key = name == "parent_context.id" ? "id" : name;

        for (const char* bad : {".", "..", "...", ".hidden", "-option", "_leading"}) {
            rejected(with(name, std::string("\"") + bad + "\""),
                     key + " must start with a letter or digit",
                     name + " = " + bad);
        }
        for (const char* bad : {"a/b", "a b", "a\\\\b", "a:b", "a;b", "a*b", "a\\n", "a\\t",
                                "a\\u0001", "a\\u007f", "../x", "x/.."}) {
            rejected(with(name, std::string("\"") + bad + "\""),
                     key + " contains invalid characters", name + " = " + bad);
        }

        rejected(with(name, "\"\""), key + " has an invalid length", name + " empty");
        rejected(with(name, "\"" + std::string(129, 'a') + "\""),
                 key + " has an invalid length", name + " 129 bytes");
        accepted(with(name, "\"" + std::string(128, 'a') + "\""), name + " 128 bytes");
        accepted(with(name, "\"A.b-c_d9\""), name + " mixed allowed characters");
        accepted(with(name, "\"9\""), name + " single digit");

        for (const char* not_string : {"1", "null", "true", "[]", "{}", "[\"a\"]"}) {
            rejected(with(name, not_string), key + " must be a string",
                     name + " = " + not_string);
        }
    }

    // Missing identifiers.
    for (const char* member : {"request_id", "agent_id", "tool", "correlation_id"}) {
        std::string text = build({});
        const std::string needle = std::string(",\"") + member + "\":";
        const std::size_t at = text.find(needle);
        CHECK(at != std::string::npos);
        const std::size_t end = text.find('"', text.find('"', at + needle.size()) + 1);
        text.erase(at, end + 1 - at);
        rejected(text, std::string(member) + " must be a string",
                 std::string("missing ") + member);
    }

    // parent_context validation.
    Fields bad_type;
    bad_type.parent_context = "{\"type\":\"unknown\",\"id\":\"parent-001\"}";
    rejected(build(bad_type), "parent_context.type must be task or session",
             "unknown parent type");
    for (const char* type : {"TASK", "Task", "tasks", "task ", "session\\n"}) {
        Fields f;
        f.parent_context = std::string("{\"type\":\"") + type + "\",\"id\":\"p\"}";
        rejected(build(f), "type", std::string("parent type ") + type);
    }

    Fields missing_parent;
    std::string without_parent = build(missing_parent);
    const std::size_t parent_at = without_parent.find(",\"parent_context\":");
    without_parent.erase(parent_at, without_parent.find(",\"correlation_id\"") - parent_at);
    rejected(without_parent, "parent_context is required", "missing parent_context");

    for (const char* shape : {"[]", "\"task\"", "1", "null"}) {
        Fields f;
        f.parent_context = shape;
        rejected(build(f), "request field must be an object",
                 std::string("parent_context = ") + shape);
    }

    Fields no_parent_id;
    no_parent_id.parent_context = "{\"type\":\"task\"}";
    rejected(build(no_parent_id), "id must be a string", "parent_context without id");

    Fields no_parent_type;
    no_parent_type.parent_context = "{\"id\":\"x\"}";
    rejected(build(no_parent_type), "type must be a string", "parent_context without type");

    // Original coverage, kept (incomplete request, but must still be rejected).
    aegis::ToolRequest request;
    std::string error;
    CHECK(!aegis::parse_tool_request(
        "{\"version\":1,\"request_id\":\"req-001\",\"agent_id\":\"agent-001\","
        "\"tool\":\"filesystem.read\",\"arguments\":{},"
        "\"parent_context\":{\"type\":\"unknown\",\"id\":\"parent-001\"},"
        "\"correlation_id\":\"corr-001\"}",
        request, error));
}

void test_arguments_shape() {
    for (const char* shape : {"[]", "\"text\"", "1", "null", "true"}) {
        Fields f;
        f.arguments = shape;
        rejected(build(f), "arguments must be an object", std::string("arguments = ") + shape);
    }

    std::string missing = build({});
    const std::size_t at = missing.find(",\"arguments\":");
    missing.erase(at, missing.find(",\"parent_context\"") - at);
    rejected(missing, "arguments must be an object", "missing arguments");
}

void test_version() {
    for (const char* bad : {"0", "2", "-1", "-0", "100", "4294967297",
                            "1.0", "1.5", "1e0", "1E0", "10e-1", "0.1e1",
                            "\"1\"", "true", "false", "null", "[1]", "{\"v\":1}",
                            "9223372036854775807", "9223372036854775808",
                            "9223372036854775809", "18446744073709551615",
                            "18446744073709551616", "18446744073709551617",
                            "36893488147419103233"}) {
        Fields f;
        f.version = bad;
        rejected(build(f), "request version must be 1", std::string("version ") + bad);
    }

    for (const char* malformed : {"01", "+1", "1.", ".1", "0x1", "1_0", "--1"}) {
        Fields f;
        f.version = malformed;
        rejected(build(f), "malformed JSON request", std::string("version ") + malformed);
    }

    std::string missing = build({});
    missing.replace(missing.find("\"version\":1,"), 12, "");
    rejected(missing, "request version must be 1", "missing version");

    // Original coverage, kept.
    std::string negative = build({});
    negative.replace(negative.find("\"version\":1"), 11, "\"version\":-1");
    rejected(negative, "request version must be 1", "negative version");
    std::string invalid_identifier = build({});
    invalid_identifier.replace(invalid_identifier.find("req-001"), 7, "req/001");
    rejected(invalid_identifier, "request_id contains invalid characters",
             "identifier with a slash");
}

void test_numbers_in_arguments() {
    // Arguments are not schema-checked here (the authorizer does that per tool), but
    // the parser must neither crash nor mangle them silently into something else.
    Fields big;
    big.arguments = "{\"n\":9223372036854775807,\"u\":18446744073709551615,\"f\":1.5,\"neg\":-1}";
    aegis::ToolRequest request;
    std::string error;
    CHECK(aegis::parse_tool_request(build(big), request, error));
    CHECK(request.arguments.at("n").is_number_integer());
    CHECK(request.arguments.at("u").is_number_unsigned());
    CHECK(request.arguments.at("f").is_number_float());
    CHECK(request.arguments.at("neg").get<long long>() == -1);
}

void test_failed_parse_preserves_output_and_success_replaces_it() {
    aegis::ToolRequest request;
    std::string error;
    CHECK(aegis::parse_tool_request(build({}), request, error));
    const aegis::ToolRequest good = request;

    // Failure after a good parse must leave the good result exactly as it was.
    CHECK(!aegis::parse_tool_request("{\"version\":1,", request, error));
    CHECK(!error.empty());
    CHECK(request.request_id == good.request_id && request.agent_id == good.agent_id &&
          request.tool == good.tool && request.arguments == good.arguments &&
          request.parent_type == good.parent_type && request.parent_id == good.parent_id &&
          request.correlation_id == good.correlation_id);

    // A request that parses as JSON and fails late (bad parent type) must not leave
    // earlier fields half-assigned.
    aegis::ToolRequest partial = sentinel();
    Fields late;
    late.parent_context = "{\"type\":\"nope\",\"id\":\"x\"}";
    CHECK(!aegis::parse_tool_request(build(late), partial, error));
    CHECK(unchanged(partial));

    // Success replaces everything and clears the error.
    Fields other;
    other.request_id = "\"req-002\"";
    other.arguments = "{\"path\":\"/x\"}";
    other.parent_context = "{\"type\":\"session\",\"id\":\"s-9\"}";
    CHECK(aegis::parse_tool_request(build(other), request, error));
    CHECK(error.empty());
    CHECK(request.request_id == "req-002");
    CHECK(request.arguments == nlohmann::json({{"path", "/x"}}));
    CHECK(request.parent_type == "session" && request.parent_id == "s-9");
}

}  // namespace

int main() {
    test_valid_request();
    test_duplicate_keys();
    test_unknown_fields();
    test_nul_bytes();
    test_sizes();
    test_nesting_depth();
    test_invalid_utf8();
    test_malformed_json();
    test_byte_order_mark();
    test_identifiers();
    test_arguments_shape();
    test_version();
    test_numbers_in_arguments();
    test_failed_parse_preserves_output_and_success_replaces_it();
    return aegis_test::finish("tool_request tests");
}
