
#include <array>
#include <cstddef>
#include <string>
#include <string_view>

#include <doctest/doctest.h>

#include "erikslund/http/text.hpp"

namespace erikslund::http {
namespace {

constexpr size_t kLongestUtf8SequenceBytes = 4;

constexpr size_t kLongestWordScannedTextBytes = 40;

constexpr char kMalformedByte = '\xFF';
constexpr std::string_view kReplacementCharacter = "\xEF\xBF\xBD";
constexpr std::string_view kThreeByteCharacter = "\xE2\x9C\x93";

constexpr auto kGrammarBoundaryBytes = std::to_array<unsigned char>(
    {'a',  0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC1, 0xC2, 0xDF,
     0xE0, 0xE1, 0xEC, 0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF3, 0xF4, 0xF5, 0xFF});

template <class Visitor>
void visit_boundary_combinations(std::string& prefix, size_t remaining_bytes, Visitor& visit) {
    visit(prefix);
    if (remaining_bytes == 0)
        return;
    for (const unsigned char byte : kGrammarBoundaryBytes) {
        prefix.push_back(static_cast<char>(byte));
        visit_boundary_combinations(prefix, remaining_bytes - 1, visit);
        prefix.pop_back();
    }
}

} // namespace

TEST_SUITE("text adversarial") {

TEST_CASE("replace_invalid_utf8_agrees_with_json_escape_on_every_grammar_boundary") {
    auto check_agreement = [](const std::string& text) {
        std::string repaired = text;
        replace_invalid_utf8(repaired);
        REQUIRE(repaired == json_escape(text));

        std::string repaired_again = repaired;
        replace_invalid_utf8(repaired_again);
        REQUIRE_MESSAGE(repaired_again == repaired, "a repaired text must already be valid");
    };

    std::string prefix;
    visit_boundary_combinations(prefix, kLongestUtf8SequenceBytes, check_agreement);
}

TEST_CASE("the_valid_text_on_both_sides_of_a_malformed_byte_survives_the_repair") {
    std::string text = "caf\xC3\xA9 \xFF \xE2\x9C\x93 tail";

    replace_invalid_utf8(text);

    CHECK(text == "caf\xC3\xA9 \xEF\xBF\xBD \xE2\x9C\x93 tail");
}

TEST_CASE("malformed_utf8_at_the_very_start_and_the_very_end_of_a_text_is_replaced") {
    std::string text = "\xFF" "middle\xE2";

    replace_invalid_utf8(text);

    CHECK(text == "\xEF\xBF\xBD" "middle\xEF\xBF\xBD");
}

TEST_CASE("a_malformed_byte_is_replaced_at_every_offset_of_the_word_scan") {
    for (size_t length = 1; length <= kLongestWordScannedTextBytes; ++length)
        for (size_t offset = 0; offset < length; ++offset) {
            CAPTURE(length);
            CAPTURE(offset);
            std::string text(length, 'a');
            text[offset] = kMalformedByte;
            std::string expected = text;
            expected.replace(offset, 1, kReplacementCharacter);

            replace_invalid_utf8(text);

            REQUIRE(text == expected);
        }
}

TEST_CASE("a_valid_multibyte_character_is_kept_at_every_offset_of_the_word_scan") {
    for (size_t length = kThreeByteCharacter.size(); length <= kLongestWordScannedTextBytes;
         ++length)
        for (size_t offset = 0; offset + kThreeByteCharacter.size() <= length; ++offset) {
            CAPTURE(length);
            CAPTURE(offset);
            std::string text(length, 'a');
            text.replace(offset, kThreeByteCharacter.size(), kThreeByteCharacter);
            const std::string original = text;

            replace_invalid_utf8(text);

            REQUIRE(text == original);
        }
}

} // TEST_SUITE("text adversarial")

} // namespace erikslund::http
