#include <doctest/doctest.h>

#include <cstddef>
#include <cstdint>
#include <random>
#include <string>

#include "erikslund/http/build_config.hpp"
#include "internal/compress.hpp"
#include "internal/response_encoder.hpp"

namespace erikslund::http::internal {

#if ERIKSLUND_HTTP_ZLIB
namespace {

constexpr size_t kHighlyCompressibleBytes = 1'048'576;
constexpr char kRepeatedByte = 'x';
constexpr size_t kIncompressibleBytes = 65'536;
constexpr uint32_t kIncompressibleSeed = 20'261'123;
constexpr unsigned kByteValues = 256;

} // namespace

TEST_CASE("a compressed body keeps only its compressed size, not deflate's worst case") {
    std::string out;
    REQUIRE(gzip_compress(std::string(kHighlyCompressibleBytes, kRepeatedByte), out));
    CHECK(out.capacity() < kInitialBufferBytes);
}

TEST_CASE("a body gzip cannot shrink leaves no compression buffer behind") {
    std::minstd_rand generator(kIncompressibleSeed);
    std::string body(kIncompressibleBytes, '\0');
    for (char& byte : body)
        byte = static_cast<char>(generator() % kByteValues);

    std::string out;
    REQUIRE_FALSE(gzip_compress(body, out));
    CHECK(out.capacity() < kInitialBufferBytes);
}
#endif

TEST_CASE("completed responses retain only small reusable output buffers") {
    Buffer output(kInitialBufferBytes);
    output.append("head");
    const char* const output_storage = output.read_pointer();
    std::string compressed_body(1'024, 'x');
    const char* const compressed_storage = compressed_body.data();

    reclaim_response_buffers(output, compressed_body);

    CHECK(output.empty());
    CHECK(output.read_pointer() == output_storage);
    CHECK(compressed_body.empty());
    CHECK(compressed_body.data() == compressed_storage);
}

TEST_CASE("completed responses release oversized headers and compression capacity") {
    Buffer output;
    output.append(std::string(1'048'576, 'x'));
    std::string compressed_body(kMaximumCompressibleBodyBytes, 'x');
    compressed_body.clear();
    REQUIRE(output.capacity() > kInitialBufferBytes);
    REQUIRE(compressed_body.capacity() > kInitialBufferBytes);

    reclaim_response_buffers(output, compressed_body);

    CHECK(output.empty());
    CHECK(output.capacity() == kInitialBufferBytes);
    CHECK(compressed_body.empty());
    CHECK(compressed_body.capacity() <= kInitialBufferBytes);
}

#if ERIKSLUND_HTTP_ZLIB
TEST_CASE("a compressed HEAD response releases its high water allocation before reuse") {
    const std::string wire =
        "HEAD / HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n";
    auto parsed = parse_request(wire, RequestLimits{});
    REQUIRE(parsed.has_value());

    Buffer output;
    std::string compressed_body;
    const Response large = Response::text(std::string(kMaximumCompressibleBodyBytes, 'x'));
    const EncodedResponse encoded =
        encode_response(parsed->request, large, {}, output, compressed_body);
    REQUIRE(encoded.suppress_body);
    REQUIRE(output.readable().contains("Content-Encoding: gzip\r\n"));
    // Compression keeps only the compressed size, which still outgrows the reusable buffer.
    REQUIRE(compressed_body.capacity() > kInitialBufferBytes);

    reclaim_response_buffers(output, compressed_body);
    CHECK(compressed_body.capacity() <= kInitialBufferBytes);

    const Response small = Response::text("next response");
    const EncodedResponse next =
        encode_response(parsed->request, small, {}, output, compressed_body);
    CHECK(next.body == "next response");
    CHECK_FALSE(output.readable().contains("Content-Encoding:"));
}
#endif

} // namespace erikslund::http::internal
