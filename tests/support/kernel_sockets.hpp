#pragma once
// The kernel's view of the TCP sockets in this network namespace, for checks no client can make.

#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>

namespace erikslund::http::test {

// One table per address family; a dual-stack listener reports IPv4 peers in the IPv6 table.
inline constexpr std::array<const char*, 2> kKernelTcpTables{"/proc/net/tcp", "/proc/net/tcp6"};

inline constexpr int kHexBase = 16;
inline constexpr int kDecimalBase = 10;

// Columns of a /proc/net/tcp row, counted from zero.
inline constexpr size_t kLocalAddressColumn = 1;
inline constexpr size_t kQueuesColumn = 4;
inline constexpr size_t kInodeColumn = 9;

struct KernelTcpSocket {
    uint16_t local_port = 0;

    // write_seq - snd_una: bytes queued or in flight that the peer has not acknowledged.
    size_t unacknowledged_bytes = 0;

    // Zero for an orphan: a socket its process has closed but the kernel still keeps.
    unsigned long inode = 0;
};

template <class Number>
[[nodiscard]] std::optional<Number> parse_number(std::string_view text, int base) {
    Number value{};
    const std::from_chars_result parsed =
        std::from_chars(text.data(), text.data() + text.size(), value, base);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size())
        return std::nullopt;
    return value;
}

[[nodiscard]] inline std::optional<KernelTcpSocket> parse_kernel_tcp_row(const std::string& row) {
    std::istringstream columns(row);
    std::vector<std::string> fields;
    for (std::string field; columns >> field;)
        fields.push_back(field);
    if (fields.size() <= kInodeColumn)
        return std::nullopt;

    const std::string_view local = fields[kLocalAddressColumn];
    const std::string_view queues = fields[kQueuesColumn];
    const size_t port_separator = local.rfind(':');
    const size_t queue_separator = queues.find(':');
    if (port_separator == std::string_view::npos || queue_separator == std::string_view::npos)
        return std::nullopt;

    const auto port = parse_number<uint16_t>(local.substr(port_separator + 1), kHexBase);
    const auto unacknowledged = parse_number<size_t>(queues.substr(0, queue_separator), kHexBase);
    const auto inode = parse_number<unsigned long>(fields[kInodeColumn], kDecimalBase);
    if (!port.has_value() || !unacknowledged.has_value() || !inode.has_value())
        return std::nullopt;
    return KernelTcpSocket{*port, *unacknowledged, *inode};
}

[[nodiscard]] inline std::vector<KernelTcpSocket> kernel_tcp_sockets() {
    std::vector<KernelTcpSocket> sockets;
    for (const char* table : kKernelTcpTables) {
        std::ifstream rows(table);
        std::string row;
        // The first row names the columns.
        std::getline(rows, row);
        while (std::getline(rows, row))
            if (const std::optional<KernelTcpSocket> socket = parse_kernel_tcp_row(row))
                sockets.push_back(*socket);
    }
    return sockets;
}

// Sockets closed on local_port with bytes their peer never acknowledged. The kernel keeps such an
// orphan, and its queue, for as long as the peer answers probes, outside every server limit.
[[nodiscard]] inline size_t orphans_with_queued_bytes(uint16_t local_port) {
    size_t orphans = 0;
    for (const KernelTcpSocket& socket : kernel_tcp_sockets())
        if (socket.local_port == local_port && socket.inode == 0 && socket.unacknowledged_bytes > 0)
            ++orphans;
    return orphans;
}

[[nodiscard]] inline std::optional<uint16_t> port_of(const sockaddr_storage& address) {
    if (address.ss_family == AF_INET) {
        sockaddr_in ipv4{};
        std::memcpy(&ipv4, &address, sizeof(ipv4));
        return ntohs(ipv4.sin_port);
    }
    if (address.ss_family == AF_INET6) {
        sockaddr_in6 ipv6{};
        std::memcpy(&ipv6, &address, sizeof(ipv6));
        return ntohs(ipv6.sin6_port);
    }
    return std::nullopt;
}

// The server's end of a loopback connection, found among this process's own descriptors.
[[nodiscard]] inline std::optional<int> server_end_of(uint16_t server_port, uint16_t client_port) {
    std::error_code error;
    for (const auto& entry : std::filesystem::directory_iterator("/proc/self/fd", error)) {
        const auto descriptor = parse_number<int>(entry.path().filename().string(), kDecimalBase);
        struct stat status{};
        if (!descriptor.has_value() || ::fstat(*descriptor, &status) != 0 ||
            !S_ISSOCK(status.st_mode))
            continue;

        sockaddr_storage local{};
        sockaddr_storage remote{};
        socklen_t local_length = sizeof(local);
        socklen_t remote_length = sizeof(remote);
        if (::getsockname(*descriptor, reinterpret_cast<sockaddr*>(&local), &local_length) != 0 ||
            ::getpeername(*descriptor, reinterpret_cast<sockaddr*>(&remote), &remote_length) != 0)
            continue;
        if (port_of(local) == server_port && port_of(remote) == client_port)
            return descriptor;
    }
    return std::nullopt;
}

} // namespace erikslund::http::test
