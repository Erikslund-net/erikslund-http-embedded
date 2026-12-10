#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "erikslund/http/metrics.hpp"
#include "erikslund/http/request.hpp"
#include "erikslund/http/router.hpp"
#include "erikslund/http/tls.hpp"

namespace erikslund::http {

namespace internal {
class Reactor;
struct ListenerState;
class ServerMetrics;
class ServerState;
} // namespace internal

inline constexpr const char* kDefaultBindAddress = "::1";
inline constexpr const char* kDefaultServerHeader = "erikslund-http";
inline constexpr uint16_t kDefaultPort = 7777;

inline constexpr std::string_view kLibraryName = "erikslund-http";

inline constexpr unsigned kDefaultMaxConnections = 512;
inline constexpr unsigned kDefaultMaxConnectionsPerSource = 64;
inline constexpr unsigned kDefaultMaxRequestsPerConnection = 100;
inline constexpr int kDefaultListenBacklog = 128;

inline constexpr unsigned kDefaultSourceIpv4PrefixBits = 32;
inline constexpr unsigned kDefaultSourceIpv6PrefixBits = 64;
inline constexpr unsigned kMaxSourceIpv4PrefixBits = 32;
inline constexpr unsigned kMaxSourceIpv6PrefixBits = 128;

inline constexpr unsigned kLoopbackReservedConnections = 4;

inline constexpr size_t kDefaultMaxBufferedRequestBytes = 67'108'864;

inline constexpr unsigned kMinAutoWorkerThreads = 1;
inline constexpr unsigned kMaxAutoWorkerThreads = 4;
inline constexpr unsigned kMaxWorkerThreads = 256;

inline constexpr std::chrono::milliseconds kDefaultHandshakeTimeout{5'000};

inline constexpr std::chrono::milliseconds kDefaultFirstByteTimeout{2'000};
inline constexpr std::chrono::milliseconds kDefaultHeaderTimeout{5'000};
inline constexpr std::chrono::milliseconds kDefaultBodyTimeout{5'000};
inline constexpr std::chrono::milliseconds kDefaultWriteTimeout{5'000};
inline constexpr std::chrono::milliseconds kDefaultKeepAliveIdle{15'000};
inline constexpr std::chrono::milliseconds kDefaultStreamIdleTimeout{60'000};

// End-to-end request budget, independent of per-phase timeouts.
inline constexpr std::chrono::milliseconds kDefaultRequestDeadline{3'000};

inline constexpr std::chrono::milliseconds kMaxTimeout{std::numeric_limits<uint32_t>::max()};

enum class LogLevel : uint8_t { Debug, Info, Warning, Error };

using LogSink = std::function<void(LogLevel, std::string_view)>;

[[nodiscard]] LogSink stderr_log_sink();

struct Listener {
    // Explicit "::" binds are dual-stack.
    std::string bind_address = kDefaultBindAddress;

    // Zero selects an ephemeral port.
    uint16_t port = kDefaultPort;

    // Non-empty selects AF_UNIX and ignores bind_address and port.
    std::string unix_socket_path{};

    TlsOptions tls{};
};

struct ServerOptions {
    // Empty creates one plaintext listener with default settings.
    std::vector<Listener> listeners{};

    // Zero uses hardware_concurrency clamped to the automatic range.
    unsigned worker_threads = 0;

    RequestLimits limits{};

    // Process-wide, with a reserve for loopback and Unix peers. At capacity a newcomer displaces
    // first a response or close whose peer acknowledged nothing for first_byte_timeout, then the
    // busiest source's oldest idle connection, and last a close its peer is still taking.
    //
    // Memory: about max_connections x (largest response + kernel send queue), plus about 75 KB
    // per TLS connection; /metrics holds one plain and one gzip rendering per cache window.
    unsigned max_connections = kDefaultMaxConnections;

    // TCP only. A source at capacity displaces only its own connections: a peer silent for
    // first_byte_timeout first, a close its peer is still taking last. A response still being
    // written to a peer that keeps acknowledging is never displaced.
    unsigned max_connections_per_source = kDefaultMaxConnectionsPerSource;

    unsigned source_ipv4_prefix_bits = kDefaultSourceIpv4PrefixBits;
    unsigned source_ipv6_prefix_bits = kDefaultSourceIpv6PrefixBits;

    // Read-buffer growth beyond each connection's first 4 KiB; a body reserves its whole length.
    // When full, requests lagging their deadline give way with 408, from the source holding the
    // most, if the newcomer's would still hold less. Otherwise the newcomer gets 503, body unread.
    size_t max_buffered_request_bytes = kDefaultMaxBufferedRequestBytes;

    unsigned max_requests_per_connection = kDefaultMaxRequestsPerConnection;

    std::chrono::milliseconds handshake_timeout = kDefaultHandshakeTimeout;

    // How long a peer may stay silent: a connection without a first request byte is closed, and a
    // response or close its peer leaves unacknowledged is displaced first.
    std::chrono::milliseconds first_byte_timeout = kDefaultFirstByteTimeout;
    std::chrono::milliseconds header_timeout = kDefaultHeaderTimeout;
    std::chrono::milliseconds body_timeout = kDefaultBodyTimeout;

    // Caps kernel send-queue memory at max_connections send buffers: a response gets this long to
    // be written, and a closing connection this long in its slot for its peer to take the rest.
    // Then unacknowledged response bytes are reset, never left to an orphaned socket.
    std::chrono::milliseconds write_timeout = kDefaultWriteTimeout;
    std::chrono::milliseconds keep_alive_idle = kDefaultKeepAliveIdle;
    std::chrono::milliseconds request_deadline = kDefaultRequestDeadline;

    // Time without peer ACKs. A peer hangup or write half-close ends the stream immediately.
    // TCP_USER_TIMEOUT is the longer of this and write_timeout, so the kernel never cuts earlier.
    std::chrono::milliseconds stream_idle_timeout = kDefaultStreamIdleTimeout;

    int listen_backlog = kDefaultListenBacklog;

    bool reuse_port = true;

    bool tcp_nodelay = true;

    // Warns when a routable listener has neither TLS nor a CIDR allowlist.
    bool warn_on_public_bind = true;

    // Empty allows all peers. Denied peers get no reply.
    std::vector<std::string> allow_cidrs{};

    // Empty omits the Server header.
    std::string server_header = kDefaultServerHeader;

    // Defaults to stderr. During reload, the sink must not call port() or reload_tls().
    LogSink log{};

    [[nodiscard]] static ServerOptions on_port(uint16_t port);
    [[nodiscard]] static ServerOptions on_port_tls(uint16_t port, TlsOptions tls);
};

class ServerError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class Server {
public:
    Server(Router router, ServerOptions options);
    ~Server();
    Server(const Server&) = delete("Server owns listening sockets and reactor threads");
    Server& operator=(const Server&) = delete("Server owns listening sockets and reactor threads");
    Server(Server&&) = delete("reactor threads hold a pointer to this Server");
    Server& operator=(Server&&) = delete("reactor threads hold a pointer to this Server");

    // Returns after every listener is accepting. Startup failures throw ServerError, as does TLS
    // material below the CNSA 2.0 rules in tls.hpp.
    void start();

    // Joins every worker and rethrows the first reactor failure.
    void wait();

    // Starts and waits until the token is signalled.
    void run(const std::stop_token& stop);

    // Thread-safe, idempotent and valid before start(). Workers finish the current batch; each
    // in-flight response then gets up to write_timeout to finish writing and up to write_timeout
    // more for its peer to take the rest, before a reset. Unread input may also reset the socket.
    void stop() noexcept;

    // Resolved port of the first listener.
    [[nodiscard]] uint16_t port() const noexcept;

    [[nodiscard]] uint16_t port(size_t listener_index) const;

    // Registers server and library metrics before start(). The registry must outlive the Server.
    void install_metrics(MetricsRegistry& registry);

    // Validates every TLS replacement first, CNSA 2.0 rules included; failure keeps the old ones.
    // Success invalidates tickets and ends every open connection of a listener with
    // client_ca_file; other listeners keep theirs. On such a listener:
    // - an idle keep-alive connection closes at once;
    // - a request in progress gets its whole response, then the connection closes;
    // - a stream stops taking events at once: one last pull drains an SseChannel queue, and
    //   what it took is sent before close_notify;
    // - a StreamSource with more to send is cut short there, and the client cannot tell;
    // - a connection still in its handshake is dropped.
    // No-op after wait() releases listeners.
    void reload_tls();

    [[nodiscard]] const ServerOptions& options() const noexcept { return options_; }

private:
    Router router_;
    ServerOptions options_;

    std::unique_ptr<internal::ServerMetrics> server_metrics_;

    // Never reassigned; stop() accesses it without the listener lock.
    std::unique_ptr<internal::ServerState> state_;

    // Never hold while joining: handlers can call reload_tls().
    mutable std::mutex listeners_mutex_;
    std::vector<std::unique_ptr<internal::ListenerState>> listeners_;

    // reactor[index] is owned by workers[index].
    std::vector<std::unique_ptr<internal::Reactor>> reactors_;

    bool started_ = false;

    // Must remain last so threads join before the state they reference is destroyed.
    std::vector<std::jthread> workers_;
};

} // namespace erikslund::http
