#include <cstddef>
#include <expected>
#include <string>
#include <utility>
#include <vector>

#include <netinet/in.h>

#include <doctest/doctest.h>

#include "erikslund/http/cidr.hpp"

namespace erikslund::http {
namespace {

constexpr size_t kOversizedEntryBytes = 4'096;

constexpr char kAddressFillerCharacter = '1';

constexpr size_t kLongestAddressBytes = INET6_ADDRSTRLEN - 1;
constexpr const char* kLongestIpv6Address = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";

[[nodiscard]] std::expected<CidrAllowList, CidrError> parse_one(std::string entry) {
    const std::vector<std::string> entries{std::move(entry)};
    return CidrAllowList::parse(entries);
}

} // namespace

TEST_CASE("refuses_an_allow_list_entry_far_longer_than_any_address_could_be") {
    const std::string oversized(kOversizedEntryBytes, kAddressFillerCharacter);

    const auto bare = parse_one(oversized);
    REQUIRE_FALSE(bare.has_value());
    CHECK(bare.error() == CidrError::BadAddress);

    const auto with_prefix = parse_one(oversized + "/8");
    REQUIRE_FALSE(with_prefix.has_value());
    CHECK(with_prefix.error() == CidrError::BadAddress);
}

TEST_CASE("accepts_the_longest_address_the_buffer_holds_and_refuses_one_byte_more") {
    const std::string longest(kLongestIpv6Address);
    REQUIRE(longest.size() == kLongestAddressBytes);
    CHECK(parse_one(longest).has_value());

    const auto one_more = parse_one(longest + std::string(1, kAddressFillerCharacter));
    REQUIRE_FALSE(one_more.has_value());
    CHECK(one_more.error() == CidrError::BadAddress);
}

} // namespace erikslund::http
