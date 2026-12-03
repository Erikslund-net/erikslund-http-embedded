#include "erikslund/http/peer_address.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace erikslund::http {
namespace {

constexpr size_t kBitsPerByte = 8;
constexpr unsigned kFullByteMask = 0xFF;

} // namespace

SourceKey PeerAddress::source_key() const noexcept {
    const size_t prefix_bits = source_prefix_bits;
    SourceKey key = bytes;
    for (size_t index = 0; index < key.size(); ++index) {
        const size_t bits_before = index * kBitsPerByte;
        const size_t bits_kept =
            prefix_bits > bits_before ? std::min(prefix_bits - bits_before, kBitsPerByte) : 0;
        key[index] &= static_cast<uint8_t>(kFullByteMask << (kBitsPerByte - bits_kept));
    }
    return key;
}

} // namespace erikslund::http
