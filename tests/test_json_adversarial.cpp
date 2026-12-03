
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <doctest/doctest.h>

#include "erikslund/http/config.hpp"
#include "erikslund/http/json.hpp"
#include "erikslund/http/request.hpp"
#include "erikslund/http/response.hpp"
#include "erikslund/http/router.hpp"
#include "erikslund/http/status.hpp"
#include "support/test_client.hpp"

namespace erikslund::http {
namespace {

struct JsonProbeBody {
    std::string name{};
    int n = 0;
    std::vector<int> xs{};
};

constexpr std::string_view kCompleteDocument = R"({"name":"abc","n":12,"xs":[1,2]})";
constexpr int kExpectedNumber = 12;

constexpr int64_t kShorterBareNumber = 7;
constexpr std::string_view kShorterBareNumberText = "7";
constexpr std::string_view kLongerBareNumberText = "50";
constexpr std::string_view kDigitBeyondTheBody = "0";
constexpr int kOkStatus = 200;

constexpr std::string_view kBareNumberRoute = "/api";
constexpr std::string_view kJsonGetRoute = "/snapshot";
constexpr std::string_view kJsonGetRequest = "GET /snapshot HTTP/1.1\r\nHost: box.lan\r\n\r\n";

constexpr unsigned int kFirstNonControlByte = 0x20;

constexpr auto kControlBytesAtEveryOffset = std::to_array<char>({'\x00', '\x01', '\x1B', '\x1F'});

constexpr size_t kLongestProbedStringBytes = 96;

struct Utf8Repair {
    std::string_view malformed;
    std::string_view repaired;
};

constexpr auto kUtf8Repairs = std::to_array<Utf8Repair>({
    {"x\xFFy", "x\xEF\xBF\xBDy"},
    {"\x80", "\xEF\xBF\xBD"},
    {"\xC0\xAF", "\xEF\xBF\xBD\xEF\xBF\xBD"},
    {"\xED\xA0\x80", "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD"},
    {"\xF4\x90\x80\x80", "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD"},
    {"\xE2\x82", "\xEF\xBF\xBD\xEF\xBF\xBD"},
});

constexpr std::string_view kValidMultibyteText = "caf\xC3\xA9 \xE2\x9C\x93 \xF0\x9D\x84\x9E";

[[nodiscard]] std::string wire_declaring(std::string_view body, std::string_view beyond_the_body) {
    std::string wire = "POST /api HTTP/1.1\r\nHost: box.lan\r\nContent-Type: application/json\r\n";
    wire += "Content-Length: ";
    wire += std::to_string(body.size());
    wire += "\r\n\r\n";
    wire += body;
    wire += beyond_the_body;
    return wire;
}

template <class Value = JsonProbeBody>
[[nodiscard]] std::expected<Value, JsonError> parse_body_of(std::string_view wire) {
    auto parsed = parse_request(wire, RequestLimits{});
    REQUIRE_MESSAGE(parsed.has_value(), "the test's own request bytes must parse");
    return parse_json_body<Value>(parsed->request);
}

// Use exact-size storage so a trailing NUL cannot hide an overread.
[[nodiscard]] std::expected<JsonProbeBody, JsonError> parse_from_exact_extent(
    std::string_view body) {
    const std::string wire = wire_declaring(body, {});
    const auto exact = std::make_unique_for_overwrite<char[]>(wire.size());
    std::memcpy(exact.get(), wire.data(), wire.size());
    return parse_body_of(std::string_view(exact.get(), wire.size()));
}

[[nodiscard]] bool holds_a_raw_control_byte(std::string_view document) {
    return std::ranges::any_of(document, [](char character) {
        return static_cast<unsigned char>(character) < kFirstNonControlByte && character != '\n';
    });
}

void require_document_carries_name(std::string_view document, std::string_view expected_name) {
    REQUIRE_FALSE_MESSAGE(holds_a_raw_control_byte(document),
                          "a control byte reached the document without an escape");
    const std::string wire = wire_declaring(document, {});
    const auto reread = parse_body_of(wire);
    REQUIRE_MESSAGE(reread.has_value(), "the library's reader refused the library's own output");
    REQUIRE(reread->name == expected_name);
}

[[nodiscard]] std::string text_with_byte_at(size_t length, size_t offset, char byte) {
    std::string text(length, 'a');
    text[offset] = byte;
    return text;
}

} // namespace

TEST_SUITE("json adversarial") {

TEST_CASE("bytes_after_the_declared_body_cannot_supply_a_value_the_body_left_out") {
    const std::string wire = wire_declaring(R"({"n":)", "12345}");

    const auto result = parse_body_of(wire);

    REQUIRE_FALSE_MESSAGE(result.has_value(), "the number came from outside the declared message");
    CHECK(result.error() == JsonError::Malformed);
}

TEST_CASE("a_closing_brace_outside_the_declared_body_does_not_complete_the_document") {
    const std::string wire = wire_declaring(R"({"n":1)", "}");

    const auto result = parse_body_of(wire);

    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == JsonError::Malformed);
}

TEST_CASE("content_trailing_a_complete_document_inside_the_body_is_malformed") {
    const auto result = parse_from_exact_extent(R"({"n":1}  xxx)");

    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == JsonError::Malformed);
}

TEST_CASE("whitespace_trailing_a_complete_document_inside_the_body_is_accepted") {
    const auto result = parse_from_exact_extent("{\"n\":1} \r\n\t ");

    REQUIRE(result.has_value());
    CHECK(result->n == 1);
}

TEST_CASE("a_complete_document_that_ends_exactly_at_the_end_of_its_allocation_parses") {
    const auto result = parse_from_exact_extent(kCompleteDocument);

    REQUIRE(result.has_value());
    CHECK(result->name == "abc");
    CHECK(result->n == kExpectedNumber);
    CHECK(result->xs == std::vector<int>{1, 2});
}

TEST_CASE("every_truncation_of_a_document_is_malformed_and_stays_inside_its_allocation") {
    for (size_t length = 1; length < kCompleteDocument.size(); ++length) {
        const std::string_view truncated = kCompleteDocument.substr(0, length);
        CAPTURE(truncated);

        const auto result = parse_from_exact_extent(truncated);

        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == JsonError::Malformed);
    }
}

TEST_CASE("a_well_formed_document_of_the_wrong_shape_is_still_a_type_mismatch") {
    const auto result = parse_from_exact_extent(R"({"n":"not a number"})");

    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == JsonError::TypeMismatch);
}

TEST_CASE("digits_after_the_declared_body_do_not_extend_a_bare_top_level_number") {
    const std::string wire = wire_declaring(kShorterBareNumberText, kDigitBeyondTheBody);

    const auto result = parse_body_of<int64_t>(wire);

    REQUIRE(result.has_value());
    CHECK_MESSAGE(*result == kShorterBareNumber,
                  "a digit outside the declared body was folded into the number");
}

TEST_CASE("digits_after_the_declared_body_do_not_extend_a_number_inside_an_unfinished_object") {
    const std::string wire = wire_declaring(R"({"name":"abc","n":7)", "8}");

    const auto result = parse_body_of(wire);

    REQUIRE_FALSE_MESSAGE(result.has_value(), "the object was completed from outside the body");
    CHECK(result.error() == JsonError::Malformed);
}

TEST_CASE("a_shorter_bare_number_after_a_longer_one_on_a_keep_alive_connection_is_read_exactly") {
    Router router;
    router.post(kBareNumberRoute, [](const Request& request) -> Response {
        const auto number = parse_json_body<int64_t>(request);
        if (!number)
            return json_error_response(number.error());
        return json_response(*number);
    });
    const auto fixture = test::started_test_server(std::move(router));

    test::TestClient client;
    REQUIRE(client.connect(fixture->port()));
    for (const std::string_view number : {kLongerBareNumberText, kShorterBareNumberText}) {
        CAPTURE(number);
        REQUIRE(client.send_raw(wire_declaring(number, {})));
        const auto response = client.read_response();
        REQUIRE_MESSAGE(response.has_value(), "the reused connection went unanswered");
        CHECK(response->status_code == kOkStatus);
        CHECK_MESSAGE(response->body == number,
                      "bytes the previous request left in the buffer reached this body");
    }
}

TEST_CASE("every_control_byte_in_a_string_is_written_as_an_escape_and_reads_back_unchanged") {
    for (unsigned int code = 0; code < kFirstNonControlByte; ++code) {
        CAPTURE(code);
        std::string name = "x";
        name += static_cast<char>(code);
        name += 'y';

        require_document_carries_name(json_response(JsonProbeBody{.name = name}).body(), name);
        require_document_carries_name(json_response_pretty(JsonProbeBody{.name = name}).body(),
                                      name);
    }
}

TEST_CASE("a_control_byte_is_escaped_at_every_offset_of_a_string_long_enough_for_the_block_scans") {
    for (size_t length = 1; length <= kLongestProbedStringBytes; ++length)
        for (size_t offset = 0; offset < length; ++offset)
            for (const char byte : kControlBytesAtEveryOffset) {
                CAPTURE(length);
                CAPTURE(offset);
                CAPTURE(static_cast<int>(byte));
                const std::string name = text_with_byte_at(length, offset, byte);

                require_document_carries_name(json_response(JsonProbeBody{.name = name}).body(),
                                              name);
                require_document_carries_name(
                    json_response_pretty(JsonProbeBody{.name = name}).body(), name);
            }
}

TEST_CASE("a_control_character_a_peer_sent_as_a_valid_escape_is_written_back_as_a_valid_escape") {
    const auto received = parse_from_exact_extent(R"({"name":"x\u0001y"})");
    REQUIRE(received.has_value());

    const Response response = json_response(*received);

    require_document_carries_name(response.body(), received->name);
}

TEST_CASE("a_control_byte_in_a_map_key_is_written_as_an_escape") {
    const std::string key = "k\x01y";
    const std::map<std::string, int> written{{key, 1}};

    const Response response = json_response(written);

    REQUIRE_FALSE(holds_a_raw_control_byte(response.body()));
    const std::string wire = wire_declaring(response.body(), {});
    const auto reread = parse_body_of<std::map<std::string, int>>(wire);
    REQUIRE(reread.has_value());
    CHECK(reread->contains(key));
}

TEST_CASE("a_json_get_route_writes_control_bytes_and_invalid_utf8_as_a_valid_document") {
    Router router;
    router.json_get(kJsonGetRoute, [] { return JsonProbeBody{.name = "x\x01y\xFF"}; });

    auto parsed = parse_request(kJsonGetRequest, RequestLimits{});
    REQUIRE_MESSAGE(parsed.has_value(), "the test's own request bytes must parse");
    const Response response = router.dispatch(parsed->request);

    CHECK(response.status() == Status::Ok);
    require_document_carries_name(response.body(), "x\x01y\xEF\xBF\xBD");
}

TEST_CASE("each_byte_of_malformed_utf8_in_a_string_is_replaced_and_the_response_still_succeeds") {
    for (const Utf8Repair& repair : kUtf8Repairs) {
        CAPTURE(repair.malformed);
        const JsonProbeBody written{.name = std::string(repair.malformed)};

        const Response compact = json_response(written);
        const Response pretty = json_response_pretty(written);

        CHECK(compact.status() == Status::Ok);
        CHECK(pretty.status() == Status::Ok);
        require_document_carries_name(compact.body(), repair.repaired);
        require_document_carries_name(pretty.body(), repair.repaired);
    }
}

TEST_CASE("valid_multibyte_text_is_written_byte_for_byte") {
    const std::string name(kValidMultibyteText);

    const Response response = json_response(JsonProbeBody{.name = name});

    CHECK(response.body().contains(kValidMultibyteText));
    require_document_carries_name(response.body(), name);
}

TEST_CASE("a_dumped_json_configuration_stays_valid_whatever_its_strings_hold") {
    ServerConfig config{};
    config.server_header = "x\x01y\xFF";

    const auto dumped = dump_config(config, "json");

    REQUIRE(dumped.has_value());
    REQUIRE_FALSE(holds_a_raw_control_byte(*dumped));
    ServerConfig reread{};
    REQUIRE_FALSE_MESSAGE(glz::read_json(reread, *dumped),
                          "the dump must be a document a strict reader accepts");
    CHECK(reread.server_header == "x\x01y\xEF\xBF\xBD");
}

} // TEST_SUITE("json adversarial")

} // namespace erikslund::http
