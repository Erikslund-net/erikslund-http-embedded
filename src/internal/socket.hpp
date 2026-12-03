#pragma once

#include <sys/socket.h>
#include <sys/uio.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include "erikslund/http/peer_address.hpp"
#include "erikslund/http/server.hpp"
#include "internal/tls_context.hpp"
#include "internal/unique_fd.hpp"

namespace erikslund::http::internal {

struct WakeState;

inline constexpr std::chrono::milliseconds kAcceptExhaustionPause{50};

inline constexpr std::chrono::milliseconds kAcceptRecoveryQuietPeriod{1'000};

inline constexpr std::chrono::milliseconds kAcceptRefusedPause{50};

inline constexpr std::chrono::milliseconds kAcceptRefusedReportInterval{10'000};

struct UnixSocketIdentity {
    uint64_t device = 0;
    uint64_t inode = 0;
};

struct BoundUnixListener {
    UniqueFd fd;
    UnixSocketIdentity identity;
};

// Server-owned shared listener state. Everything except tls is immutable after start().
struct ListenerState {
    ListenerState() = default;
    ~ListenerState();
    ListenerState(const ListenerState&) = delete("owns listening sockets and a Unix pathname");
    ListenerState& operator=(const ListenerState&) = delete("owns listening sockets");

    Listener config;

    TlsContextSlot tls;

    // Every reactor serving this listener, so a TLS reload can wake them all.
    std::vector<std::shared_ptr<WakeState>> reactor_wakes;

    uint16_t resolved_port = 0;

    bool per_reactor_sockets = false;

    bool is_unix = false;

    // Prevents cleanup from unlinking a replacement socket.
    std::optional<UnixSocketIdentity> unix_socket_identity;

    std::vector<UniqueFd> sockets;

    // Only these end their open connections on a TLS reload; the rest keep the old context.
    [[nodiscard]] bool verifies_client_certificates() const noexcept {
        return config.tls.enabled && !config.tls.client_ca_file.empty();
    }

    void release_unix_path() noexcept;
};

enum class AcceptStatus : uint8_t {
    Accepted,
    WouldBlock,
    TransientError,
    Refused,
    OutOfDescriptors,
    OutOfMemory,
    FatalError,
};

struct AcceptResult {
    AcceptStatus status = AcceptStatus::FatalError;
    UniqueFd fd;
    PeerAddress peer;
    // Save errno before releasing the accept gate.
    int error_number = 0;
};

[[nodiscard]] AcceptResult accept_connection(int listen_fd) noexcept;

[[nodiscard]] bool set_nonblocking(int fd) noexcept;
[[nodiscard]] bool set_tcp_nodelay(int fd) noexcept;

// TCP_USER_TIMEOUT: the kernel drops a connection whose bytes stay unacknowledged this long.
// Clamped to the largest value the kernel accepts.
[[nodiscard]] bool set_tcp_user_timeout(int fd, std::chrono::milliseconds timeout) noexcept;

// SO_LINGER {1, 0}: close() then resets the connection and frees its send queue at once.
[[nodiscard]] bool reset_on_close(int fd) noexcept;

[[nodiscard]] bool reuse_port_supported() noexcept;

// Binds dual-stack for "::". Failures throw ServerError.
[[nodiscard]] UniqueFd bind_tcp_listener(std::string_view bind_address, uint16_t port, int backlog,
                                         bool reuse_port);

// Probe without SO_REUSEPORT so a running instance conflicts. Simultaneous starts can race.
void refuse_occupied_tcp_endpoint(std::string_view bind_address, uint16_t port);

// Reclaims only stale socket paths and returns their identity for safe cleanup.
[[nodiscard]] BoundUnixListener bind_unix_listener(std::string_view path, int backlog);

[[nodiscard]] uint16_t resolved_port_of(int fd);

[[nodiscard]] PeerAddress peer_address_from(const sockaddr_storage& address,
                                            socklen_t length) noexcept;

[[nodiscard]] std::optional<PeerAddress> peer_address_of(int fd) noexcept;

[[nodiscard]] bool bind_address_is_local(std::string_view bind_address) noexcept;

// Retries EINTR and otherwise preserves errno.
[[nodiscard]] ssize_t write_vectors(int fd, std::span<const iovec> vectors) noexcept;

// Unacknowledged socket bytes, including TLS framing. Empty if unavailable.
[[nodiscard]] std::optional<size_t> unacknowledged_send_bytes(int fd) noexcept;

// True once the peer has acknowledged everything, or the kernel has dropped the connection and
// its queue. False when unknown, so callers fail closed.
[[nodiscard]] bool send_queue_empty(int fd) noexcept;

[[nodiscard]] UniqueFd make_event_fd();

[[nodiscard]] UniqueFd make_spare_descriptor() noexcept;

// Thread-safe cross-thread reactor wakeup.
void signal_event_fd(int event_fd) noexcept;

void drain_event_fd(int event_fd) noexcept;

} // namespace erikslund::http::internal
