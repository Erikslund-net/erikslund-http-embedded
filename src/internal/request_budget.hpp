#pragma once

#include <cstddef>
#include <limits>
#include <string_view>

#include "internal/buffer.hpp"

namespace erikslund::http::internal {

inline constexpr std::string_view kShortestRequestLine = "GET / HTTP/1.0\r\n";
inline constexpr std::string_view kBareContentLengthPrefix = "Content-Length:";
inline constexpr std::string_view kLastFieldAndHeadTerminator = "\r\n\r\n";

inline constexpr size_t kDecimalRadix = 10;

[[nodiscard]] constexpr size_t decimal_digit_count(size_t value) noexcept {
    size_t digits = 1;
    for (; value >= kDecimalRadix; value /= kDecimalRadix)
        ++digits;
    return digits;
}

[[nodiscard]] constexpr size_t shortest_head_announcing(size_t body_bytes) noexcept {
    return kShortestRequestLine.size() + kBareContentLengthPrefix.size() +
           decimal_digit_count(body_bytes) + kLastFieldAndHeadTerminator.size();
}

[[nodiscard]] constexpr bool budget_can_ever_grant_body(
    size_t body_bytes, size_t max_buffered_request_bytes) noexcept {
    if (body_bytes == 0)
        return true;
    constexpr size_t kLargestSize = std::numeric_limits<size_t>::max();
    const size_t room = max_buffered_request_bytes > kLargestSize - kInitialBufferBytes
                            ? kLargestSize
                            : max_buffered_request_bytes + kInitialBufferBytes;
    const size_t head_bytes = shortest_head_announcing(body_bytes);
    return head_bytes <= room && body_bytes <= room - head_bytes;
}

} // namespace erikslund::http::internal
