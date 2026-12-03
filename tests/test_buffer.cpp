#include <doctest/doctest.h>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>

#include <malloc.h>

#include "internal/buffer.hpp"

namespace erikslund::http::internal {
namespace {

constexpr size_t kLargeRequestBytes = 1'048'576;
constexpr size_t kRetainedRequestHeadBytes = 24'576;
constexpr std::string_view kPipelinedRequest = "GET /next HTTP/1.1\r\nHost: localhost\r\n\r\n";

constexpr size_t kKibibyte = 1'024;
constexpr char kBodyByte = 'x';
constexpr std::string_view kAnonymousResidentField = "RssAnon:";
constexpr size_t kReleasedShareNumerator = 9;
constexpr size_t kReleasedShareDenominator = 10;

// Read without a malloc_trim, so only memory the kernel already took back counts as released.
[[nodiscard]] size_t anonymous_resident_bytes() {
    std::ifstream status("/proc/self/status");
    for (std::string line; std::getline(status, line);) {
        if (!line.starts_with(kAnonymousResidentField))
            continue;
        const size_t first_digit = line.find_first_not_of(" \t", kAnonymousResidentField.size());
        const std::string_view digits = std::string_view(line).substr(first_digit);
        size_t kibibytes = 0;
        REQUIRE(std::from_chars(digits.data(), digits.data() + digits.size(), kibibytes).ec ==
                std::errc{});
        return kibibytes * kKibibyte;
    }
    FAIL("/proc/self/status has no RssAnon line");
    return 0;
}

// Bytes malloc has handed out and not taken back, across every arena and mapping.
[[nodiscard]] size_t heap_in_use_bytes() {
    const struct mallinfo2 usage = ::mallinfo2();
    return usage.uordblks + usage.hblkhd;
}

} // namespace

TEST_CASE("an exact reservation allocates what was named and keeps the bytes already received") {
    Buffer buffer(kInitialBufferBytes);
    buffer.append(kPipelinedRequest);

    buffer.reserve_exactly(kLargeRequestBytes);

    CHECK(buffer.capacity() == kLargeRequestBytes);
    CHECK(buffer.readable() == kPipelinedRequest);
    CHECK(buffer.writable_capacity() == kLargeRequestBytes - kPipelinedRequest.size());
}

TEST_CASE("an exact reservation discards the consumed prefix instead of paying for it") {
    Buffer buffer(kInitialBufferBytes);
    buffer.append(kPipelinedRequest);
    buffer.append(kPipelinedRequest);
    buffer.consume(kPipelinedRequest.size());

    buffer.reserve_exactly(kLargeRequestBytes);

    CHECK(buffer.readable() == kPipelinedRequest);
    CHECK(buffer.writable_capacity() == kLargeRequestBytes - kPipelinedRequest.size());
}

TEST_CASE("reclaiming an empty oversized buffer returns it to the retained ceiling") {
    Buffer buffer;
    buffer.append(std::string(kLargeRequestBytes, 'x'));
    REQUIRE(buffer.capacity() >= kLargeRequestBytes);

    buffer.consume(buffer.size());
    buffer.compact_and_reclaim(kRetainedRequestHeadBytes);

    CHECK(buffer.empty());
    CHECK(buffer.capacity() == kRetainedRequestHeadBytes);
}

TEST_CASE("reclaiming an oversized buffer preserves a pipelined request") {
    Buffer buffer;
    buffer.append(std::string(kLargeRequestBytes, 'x'));
    buffer.append(kPipelinedRequest);
    buffer.consume(kLargeRequestBytes);

    buffer.compact_and_reclaim(kRetainedRequestHeadBytes);

    CHECK(buffer.readable() == kPipelinedRequest);
    CHECK(buffer.capacity() == kRetainedRequestHeadBytes);
}

TEST_CASE("reclaiming never makes a buffer smaller than its live bytes") {
    const std::string live(kRetainedRequestHeadBytes * 2, 'x');
    Buffer buffer;
    buffer.append(live);

    buffer.compact_and_reclaim(kInitialBufferBytes);

    CHECK(buffer.readable() == live);
    CHECK(buffer.capacity() == live.size());
}

TEST_CASE("a mapped buffer keeps its bytes as it grows past the initial buffer and shrinks back") {
    Buffer buffer(kInitialBufferBytes, BufferGrowth::Mapped);
    buffer.append(kPipelinedRequest);

    buffer.reserve_exactly(kLargeRequestBytes);
    CHECK(buffer.capacity() == kLargeRequestBytes);
    CHECK(buffer.readable() == kPipelinedRequest);

    const std::string body(kLargeRequestBytes - kPipelinedRequest.size(), kBodyByte);
    buffer.append(body);
    buffer.consume(kPipelinedRequest.size());
    CHECK(buffer.readable() == body);

    buffer.consume(body.size());
    buffer.append(kPipelinedRequest);
    buffer.compact_and_reclaim(kInitialBufferBytes);
    CHECK(buffer.capacity() == kInitialBufferBytes);
    CHECK(buffer.readable() == kPipelinedRequest);
}

TEST_CASE("a mapped buffer that reclaims around live bytes past the initial buffer keeps them") {
    const std::string live(kRetainedRequestHeadBytes, kBodyByte);
    Buffer buffer(kInitialBufferBytes, BufferGrowth::Mapped);
    buffer.append(std::string(kLargeRequestBytes, kBodyByte));
    buffer.consume(kLargeRequestBytes);
    buffer.append(live);

    buffer.compact_and_reclaim(kInitialBufferBytes);

    CHECK(buffer.readable() == live);
    CHECK(buffer.capacity() == live.size());
}

TEST_CASE("a mapped buffer hands the pages of a released body back to the kernel at once" *
          doctest::test_suite("resident memory")) {
    constexpr size_t kMostlyTheBody =
        kLargeRequestBytes / kReleasedShareDenominator * kReleasedShareNumerator;

    const size_t heap_before = heap_in_use_bytes();
    Buffer buffer(kInitialBufferBytes, BufferGrowth::Mapped);
    buffer.reserve_exactly(kLargeRequestBytes);
    // Check the source BEFORE residency: MALLOC_PERTURB_ fills heap pages early, which would fail
    // the residency check for the wrong reason.
    REQUIRE_MESSAGE(heap_in_use_bytes() < heap_before + kMostlyTheBody,
                    "mapped growth took the body from malloc instead of a mapping of its own");
    const size_t before_body = anonymous_resident_bytes();
    std::ranges::fill(buffer.writable_tail(kLargeRequestBytes), kBodyByte);
    buffer.commit(kLargeRequestBytes);
    const size_t with_body = anonymous_resident_bytes();
    REQUIRE_MESSAGE(with_body >= before_body + kMostlyTheBody,
                    "writing the body did not make it resident, so this measures nothing");

    buffer.consume(buffer.size());
    buffer.compact_and_reclaim(kInitialBufferBytes);
    const size_t after_release = anonymous_resident_bytes();

    const size_t released = with_body > after_release ? with_body - after_release : 0;
    CHECK_MESSAGE(released >= kMostlyTheBody,
                  "a released body stayed resident until the allocator chose to trim");
}

} // namespace erikslund::http::internal
