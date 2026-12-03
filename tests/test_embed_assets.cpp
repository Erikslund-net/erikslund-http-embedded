
#include <cstddef>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>

#include <doctest/doctest.h>

#include "erikslund/http/assets.hpp"
#include "generated/embed_fixture_assets.hpp"

namespace erikslund::http {

namespace {

constexpr std::size_t kMaxDirectiveBytes = ERIKSLUND_HTTP_TEST_EMBED_MAX_DIRECTIVE_BYTES;
constexpr std::size_t kFixtureFileCount = 6;
constexpr std::size_t kByteValueCount = 256;
constexpr std::string_view kFixtureUrlPrefix = "/fixture/";
constexpr std::string_view kGzipEncoding = "gzip";
constexpr std::string_view kGzipSuffix = ".gz";

[[nodiscard]] std::string read_file(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    REQUIRE_MESSAGE(file.is_open(), "cannot open ", path.string());
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

[[nodiscard]] std::string read_fixture_file(std::string_view relative_path) {
    return read_file(std::filesystem::path(ERIKSLUND_HTTP_TEST_EMBED_FIXTURE_DIR) / relative_path);
}

[[nodiscard]] AssetBundle fixture_bundle() {
    return AssetBundle(generated::embed_fixture_assets());
}

[[nodiscard]] bool reads_through_embed_directive(std::string_view relative_path) {
    const std::string generated_source = read_file(ERIKSLUND_HTTP_TEST_EMBED_GENERATED_SOURCE);
    return generated_source.contains(
        std::format("#embed \"{}/{}\"", ERIKSLUND_HTTP_TEST_EMBED_FIXTURE_DIR, relative_path));
}

} // namespace

TEST_CASE("every embedded asset holds exactly the bytes of the file it came from") {
    const AssetBundle bundle = fixture_bundle();
    REQUIRE(bundle.all().size() == kFixtureFileCount);

    for (const Asset& asset : bundle.all()) {
        REQUIRE(asset.path.starts_with(kFixtureUrlPrefix));
        std::string relative_path(asset.path.substr(kFixtureUrlPrefix.size()));
        if (asset.content_encoding == kGzipEncoding)
            relative_path += kGzipSuffix;
        INFO("asset ", asset.path);
        CHECK(asset.bytes == read_fixture_file(relative_path));
        CHECK(asset.etag.size() == kWeakEtagLength);
    }
}

TEST_CASE("an asset holding every byte value keeps NUL and the high bytes in order") {
    const AssetBundle bundle = fixture_bundle();
    const Asset* const asset = bundle.find("/fixture/nested/every_byte.bin");
    REQUIRE(asset != nullptr);
    REQUIRE(asset->bytes.size() == kByteValueCount);

    for (std::size_t expected = 0; expected < kByteValueCount; ++expected)
        CHECK(static_cast<unsigned char>(asset->bytes[expected]) == expected);
}

TEST_CASE("an empty file embeds as an empty asset") {
    const AssetBundle bundle = fixture_bundle();
    const Asset* const asset = bundle.find("/fixture/empty.txt");
    REQUIRE(asset != nullptr);
    CHECK(asset->bytes.empty());
    CHECK(asset->content_type == "text/plain; charset=utf-8");
}

TEST_CASE("a gzip file with no uncompressed sibling is listed under the name without its suffix") {
    const AssetBundle bundle = fixture_bundle();
    const Asset* const asset = bundle.find("/fixture/script.js");
    REQUIRE(asset != nullptr);
    CHECK(asset->content_encoding == kGzipEncoding);
    CHECK(asset->content_type == "text/javascript; charset=utf-8");
}

TEST_CASE("the generator reads assets through a real embed directive up to the size limit") {
    // The literal fallback also preserves bytes; check that #embed was used.
    CHECK_MESSAGE(reads_through_embed_directive("hello.txt"), "the literal fallback was used");
    CHECK_MESSAGE(reads_through_embed_directive("nested/every_byte.bin"),
                  "the literal fallback was used");
    CHECK_MESSAGE(reads_through_embed_directive("at_directive_limit.bin"),
                  "the literal fallback was used at exactly the limit");

    const AssetBundle bundle = fixture_bundle();
    const Asset* const at_limit = bundle.find("/fixture/at_directive_limit.bin");
    REQUIRE(at_limit != nullptr);
    CHECK(at_limit->bytes.size() == kMaxDirectiveBytes);
}

TEST_CASE("an asset past the size limit uses escaped literals and still keeps every byte") {
    CHECK_FALSE(reads_through_embed_directive("over_directive_limit.bin"));

    const AssetBundle bundle = fixture_bundle();
    const Asset* const over_limit = bundle.find("/fixture/over_directive_limit.bin");
    REQUIRE(over_limit != nullptr);
    CHECK(over_limit->bytes.size() == kMaxDirectiveBytes + 1);
    CHECK(over_limit->bytes == read_fixture_file("over_directive_limit.bin"));
}

} // namespace erikslund::http
