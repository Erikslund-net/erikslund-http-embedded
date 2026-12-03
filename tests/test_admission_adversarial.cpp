#include <doctest/doctest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <format>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <sys/epoll.h>
#include <sys/socket.h>

#include "erikslund/http/build_config.hpp"
#include "erikslund/http/cidr.hpp"
#include "erikslund/http/metrics.hpp"
#include "erikslund/http/peer_address.hpp"
#include "erikslund/http/request.hpp"
#include "erikslund/http/response.hpp"
#include "erikslund/http/router.hpp"
#include "erikslund/http/server.hpp"
#include "erikslund/http/status.hpp"
#include "internal/buffer.hpp"
#include "internal/connection.hpp"
#include "internal/reactor.hpp"
#include "internal/server_metrics.hpp"
#include "internal/server_state.hpp"
#include "internal/transport.hpp"
#include "internal/unique_fd.hpp"
#include "support/kernel_sockets.hpp"
#include "support/test_client.hpp"

namespace erikslund::http {
namespace {

using test::HttpResponse;
using test::loopback_options;
using test::simple_request;
using test::TestClient;
using test::TestServer;
using test::wait_until;

constexpr std::string_view kPingRoute = "/ping";
constexpr std::string_view kStreamRoute = "/stream";
constexpr std::string_view kPingBody = "pong\n";
constexpr std::string_view kPlainTextContentType = "text/plain";
constexpr int kOkStatus = 200;

constexpr const char* kFirstSource = "127.0.0.2";
constexpr const char* kSecondSource = "127.0.0.3";
constexpr const char* kThirdSource = "127.0.0.4";

constexpr unsigned kTableSize = 8;
constexpr unsigned kHalfTheTable = kTableSize / 2;
constexpr unsigned kSeveralReactors = 4;

constexpr unsigned kBusySourceConnections = 3;
constexpr unsigned kBusyAndQuietConnections = kBusySourceConnections + 1;
constexpr unsigned kOnePerSource = 1;
constexpr unsigned kSingleConnection = 1;
constexpr unsigned kTwoConnections = 2;
constexpr unsigned kTwoPerPool = 2;
constexpr unsigned kSlashTwentyFour = 24;

constexpr std::chrono::milliseconds kUnreachedTimeout{60'000};

constexpr std::chrono::milliseconds kServedBound{2'000};
constexpr std::chrono::milliseconds kClosedBound{2'000};

constexpr std::chrono::milliseconds kStillOpenWindow{100};

constexpr std::chrono::milliseconds kBriefFirstByteTimeout{100};

constexpr std::chrono::milliseconds kOutlastsFirstByteTimeout{800};

constexpr std::string_view kMetricsPrefix = "admission";
constexpr std::string_view kActiveMetricName = "connections_active";
constexpr std::string_view kRejectedMetricName = "connections_rejected";
constexpr std::string_view kMetricsHelpText = "unused because the server registers this metric";
constexpr double kOneConnection = 1.0;

constexpr std::string_view kFirstHalfOfPing = "GET /pi";
constexpr std::string_view kSecondHalfOfPing = "ng HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

constexpr std::string_view kSinkRoute = "/sink";
constexpr std::string_view kMalformedRequestLine = "@@@ NOT A REQUEST @@@\r\n\r\n";
constexpr size_t kBudgetTooSmallForAnyGrowth = 1;
constexpr size_t kBodyPastTheInitialBuffer = 2 * internal::kInitialBufferBytes;
constexpr std::string_view kSmallBody = "abc";
constexpr size_t kPeerReadChunkBytes = 4'096;

constexpr uint8_t kAnsweredSourceByte = 0x20;
constexpr uint8_t kNewcomerSourceByte = 0x21;

constexpr unsigned kOnlyReactor = 0;
constexpr size_t kFillerChunkBytes = 65'536;
constexpr char kFillerByte = 'f';

// Larger than any socket buffer, so a reader that takes nothing keeps it being written.
constexpr std::string_view kLargeRoute = "/large";
constexpr size_t kLargeBodyBytes = 16'777'216;

// Fits the server's send buffer but not a tiny receive window, so it is written and then queued.
constexpr std::string_view kQueuedRoute = "/queued";
constexpr size_t kQueuedBodyBytes = 24'576;
constexpr char kBodyByte = 'b';
constexpr std::string_view kOctetStreamContentType = "application/octet-stream";
constexpr std::string_view kCloseHeader = "Connection: close\r\n";

constexpr int kTinyReceiveBufferBytes = 2'048;

// Past the first byte timeout and two epoll waits, so the owner has judged the stall.
constexpr std::chrono::milliseconds kOutlastsStallJudgement =
    kBriefFirstByteTimeout + 2 * internal::kMaxEpollWait + kStillOpenWindow;

// A reader taking one chunk per pause acknowledges bytes well inside every stall judgement.
constexpr std::chrono::milliseconds kSlowReadSlice{50};
constexpr std::chrono::milliseconds kSlowReadPause{20};
static_assert(kSlowReadSlice + kSlowReadPause < kBriefFirstByteTimeout);

// Past an idle epoll wait, so the accept usually finds a lingering close's next check overdue.
constexpr std::chrono::milliseconds kOutlastsLingerCheck =
    internal::kMaxEpollWait + kStillOpenWindow;

// Longer than a linger check plus an idle epoll wait, so a resumed reader cannot stall again first.
constexpr std::chrono::milliseconds kResumableFirstByteTimeout = 3 * internal::kMaxEpollWait;
static_assert(kOutlastsLingerCheck + kStillOpenWindow < kResumableFirstByteTimeout);

// Past the resumable first byte timeout and two epoll waits, so the owner has judged the stall.
constexpr std::chrono::milliseconds kOutlastsResumableStallJudgement =
    kResumableFirstByteTimeout + 2 * internal::kMaxEpollWait + kStillOpenWindow;

constexpr std::string_view kHeadTerminator = "\r\n\r\n";

constexpr std::string_view kRequestsMetricName = "requests";

class QuietStream final : public StreamSource {
public:
    [[nodiscard]] std::string_view content_type() const noexcept override {
        return kPlainTextContentType;
    }
    [[nodiscard]] Pull pull(std::string&) override { return Pull::Idle; }
    void on_attached(std::shared_ptr<StreamNotifier>) override {}
    void on_detached() noexcept override {}
};

[[nodiscard]] const std::string& large_body() {
    static const std::string body(kLargeBodyBytes, kBodyByte);
    return body;
}

[[nodiscard]] const std::string& queued_body() {
    static const std::string body(kQueuedBodyBytes, kBodyByte);
    return body;
}

[[nodiscard]] Router admission_router() {
    Router router;
    router.get(kPingRoute, [](const Request&) { return Response::text(std::string(kPingBody)); });
    router.get(kStreamRoute,
               [](const Request&) { return Response::stream(std::make_shared<QuietStream>()); });
    router.get(kLargeRoute, [](const Request&) {
        return Response::borrowed(large_body(), kOctetStreamContentType);
    });
    router.get(kQueuedRoute, [](const Request&) {
        return Response::borrowed(queued_body(), kOctetStreamContentType);
    });
    return router;
}

[[nodiscard]] ServerOptions patient_options() {
    ServerOptions options = loopback_options();
    options.handshake_timeout = kUnreachedTimeout;
    options.first_byte_timeout = kUnreachedTimeout;
    options.header_timeout = kUnreachedTimeout;
    options.body_timeout = kUnreachedTimeout;
    options.keep_alive_idle = kUnreachedTimeout;
    options.request_deadline = kUnreachedTimeout;
    return options;
}

[[nodiscard]] bool table_reaches(MetricsRegistry& registry, unsigned connections) {
    const Gauge& active = registry.gauge(kActiveMetricName, std::string(kMetricsHelpText));
    return wait_until([&active, connections] {
        return active.value() >= connections - kOneConnection / 2;
    });
}

[[nodiscard]] bool answers_ping(TestClient& client) {
    const std::optional<HttpResponse> response =
        client.request(simple_request("GET", kPingRoute), kServedBound);
    return response.has_value() && response->status_code == kOkStatus;
}

[[nodiscard]] size_t closed_count(std::vector<TestClient>& clients) {
    return static_cast<size_t>(std::ranges::count_if(
        clients, [](TestClient& client) { return client.wait_for_close(kStillOpenWindow); }));
}

[[nodiscard]] PeerAddress remote_peer(uint8_t first_byte) {
    PeerAddress address;
    address.bytes.front() = first_byte;
    return address;
}

class EvictionCounter final : public internal::EvictionListener {
public:
    void connection_evicted() noexcept override { notifications_.fetch_add(1); }
    [[nodiscard]] unsigned notifications() const noexcept { return notifications_.load(); }

private:
    std::atomic<unsigned> notifications_{0};
};

void fill_send_buffer(int fd) {
    const std::string filler(kFillerChunkBytes, kFillerByte);
    while (::send(fd, filler.data(), filler.size(), MSG_NOSIGNAL) > 0)
        continue;
    REQUIRE_MESSAGE((errno == EAGAIN || errno == EWOULDBLOCK),
                    "the send buffer never filled, so a response could still be written whole");
}

[[nodiscard]] bool sends_whole(int fd, std::string_view bytes) {
    return ::send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL) ==
           static_cast<ssize_t>(bytes.size());
}

struct SocketPair {
    internal::UniqueFd server_end;
    internal::UniqueFd peer_end;
};

[[nodiscard]] SocketPair connected_pair() {
    std::array<int, 2> ends{};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, ends.data()) == 0);
    return SocketPair{internal::UniqueFd(ends[0]), internal::UniqueFd(ends[1])};
}

struct HandDrivenTable {
    explicit HandDrivenTable(size_t buffered_byte_budget, Router routes = {})
        : state(kSingleConnection, kSingleConnection, {}, {}, buffered_byte_budget),
          router(std::move(routes)),
          reactor(kOnlyReactor, router, options, allow_list, nullptr, state) {}

    HandDrivenTable(const HandDrivenTable&) = delete("the reactor points at the members beside it");
    HandDrivenTable& operator=(const HandDrivenTable&) = delete("the reactor points at them");

    MetricsRegistry registry{std::string(kMetricsPrefix)};
    internal::ServerMetrics metrics{registry};
    EvictionCounter evictions;
    internal::ServerState state;
    const Router router;
    const ServerOptions options;
    const CidrAllowList allow_list;
    const Listener listener;
    internal::Reactor reactor;
};

[[nodiscard]] std::unique_ptr<internal::Connection> admitted_connection(
    HandDrivenTable& table, internal::UniqueFd server_end) {
    std::expected<internal::ConnectionAdmission, internal::AdmissionRejection> admission =
        table.state.admit(remote_peer(kAnsweredSourceByte), &table.evictions);
    REQUIRE(admission.has_value());
    const int server_fd = server_end.get();
    return std::make_unique<internal::Connection>(
        std::move(server_end), remote_peer(kAnsweredSourceByte),
        internal::Transport{internal::PlainTransport(server_fd)}, table.reactor, table.router,
        table.options, table.listener, &table.metrics, std::move(*admission));
}

struct PeerView {
    std::string received;
    bool hung_up = false;
};

[[nodiscard]] PeerView view_from(int peer_fd) {
    PeerView view;
    std::array<char, kPeerReadChunkBytes> chunk{};
    while (true) {
        const ssize_t count = ::recv(peer_fd, chunk.data(), chunk.size(), MSG_DONTWAIT);
        if (count <= 0) {
            view.hung_up = count == 0;
            return view;
        }
        view.received.append(chunk.data(), static_cast<size_t>(count));
    }
}

} // namespace

TEST_CASE("silent connections from several addresses cannot lock a newcomer out of a full table") {
    unsigned workers = 1;
    SUBCASE("on one reactor") {}
    SUBCASE("spread across several reactors") { workers = kSeveralReactors; }

    ServerOptions options = patient_options();
    options.worker_threads = workers;
    options.max_connections = kTableSize;
    options.max_connections_per_source = kHalfTheTable;

    MetricsRegistry registry{std::string(kMetricsPrefix)};
    TestServer fixture(admission_router(), std::move(options));
    fixture.server().install_metrics(registry);
    fixture.start();

    std::vector<TestClient> holders(kTableSize);
    for (size_t index = 0; index < kTableSize; ++index)
        REQUIRE(holders[index].connect_from(index < kHalfTheTable ? kFirstSource : kSecondSource,
                                            fixture.port()));
    REQUIRE_MESSAGE(table_reaches(registry, kTableSize), "the holders never filled the table");

    TestClient newcomer;
    REQUIRE(newcomer.connect_from(kThirdSource, fixture.port()));
    CHECK_MESSAGE(answers_ping(newcomer),
                  "connections that had sent nothing kept a newcomer out of a full table");

    CHECK_MESSAGE(closed_count(holders) == 1,
                  "one newcomer must cost exactly one silent connection its slot");

    const Counter& evicted = registry.counter(kRejectedMetricName, std::string(kMetricsHelpText),
                                              {{"reason", "evicted"}});
    CHECK_MESSAGE(evicted.value() == 1, "an eviction has to be visible to the operator");
}

TEST_CASE("a busy source pays for a newcomer before a quieter source's older connection does") {
    ServerOptions options = patient_options();
    options.max_connections = kBusyAndQuietConnections;
    options.max_connections_per_source = kBusyAndQuietConnections;

    MetricsRegistry registry{std::string(kMetricsPrefix)};
    TestServer fixture(admission_router(), std::move(options));
    fixture.server().install_metrics(registry);
    fixture.start();

    TestClient older_quiet_client;
    REQUIRE(older_quiet_client.connect_from(kSecondSource, fixture.port()));
    REQUIRE(answers_ping(older_quiet_client));

    std::vector<TestClient> busy_source(kBusySourceConnections);
    for (TestClient& client : busy_source) {
        REQUIRE(client.connect_from(kFirstSource, fixture.port()));
        REQUIRE(answers_ping(client));
    }
    REQUIRE(table_reaches(registry, kBusyAndQuietConnections));

    TestClient newcomer;
    REQUIRE(newcomer.connect_from(kThirdSource, fixture.port()));
    CHECK_MESSAGE(answers_ping(newcomer), "the newcomer was refused while idle slots existed");

    CHECK_MESSAGE(busy_source.front().wait_for_close(kClosedBound),
                  "the oldest idle connection of the busiest source should have gone first");
    CHECK_MESSAGE(answers_ping(older_quiet_client),
                  "a quiet source lost its only connection while a busier source held three");
    CHECK_MESSAGE(answers_ping(busy_source.back()),
                  "only the oldest idle connection of the busiest source should have gone");
}

TEST_CASE("connections being answered keep their slots against a newcomer") {
    ServerOptions options = patient_options();
    options.max_connections = kTwoConnections;
    options.max_connections_per_source = kTwoConnections;

    MetricsRegistry registry{std::string(kMetricsPrefix)};
    TestServer fixture(admission_router(), std::move(options));
    fixture.server().install_metrics(registry);
    fixture.start();

    TestClient first_stream;
    REQUIRE(first_stream.connect_from(kFirstSource, fixture.port()));
    REQUIRE(first_stream.send_raw(simple_request("GET", kStreamRoute)));
    REQUIRE(first_stream.read_head().has_value());

    TestClient second_stream;
    REQUIRE(second_stream.connect_from(kSecondSource, fixture.port()));
    REQUIRE(second_stream.send_raw(simple_request("GET", kStreamRoute)));
    REQUIRE(second_stream.read_head().has_value());
    REQUIRE(table_reaches(registry, kTwoConnections));

    TestClient newcomer;
    REQUIRE(newcomer.connect_from(kThirdSource, fixture.port()));
    CHECK_MESSAGE(newcomer.wait_for_close(kClosedBound),
                  "with nothing evictable the newcomer has to be turned away");
    CHECK_FALSE_MESSAGE(first_stream.wait_for_close(kStillOpenWindow),
                        "a newcomer took the slot of a connection in the middle of a response");
    CHECK_FALSE_MESSAGE(second_stream.wait_for_close(kStillOpenWindow),
                        "a newcomer took the slot of a connection in the middle of a response");
}

TEST_CASE("a connection in the middle of an error response keeps its slot against a newcomer") {
    size_t budget = kDefaultMaxBufferedRequestBytes;
    std::string request;
    bool runs_out_of_time = false;
    SUBCASE("a request the parser refuses") { request = kMalformedRequestLine; }
    SUBCASE("a body the buffered byte budget cannot cover") {
        budget = kBudgetTooSmallForAnyGrowth;
        request = simple_request("POST", kSinkRoute,
                                 std::format("Content-Length: {}\r\n", kBodyPastTheInitialBuffer));
    }
    SUBCASE("a request that runs out of time") {
        request = kFirstHalfOfPing;
        runs_out_of_time = true;
    }

    EvictionCounter evictions;
    internal::ServerState state(kSingleConnection, kSingleConnection, {}, {}, budget);
    const Router router;
    const ServerOptions options;
    const CidrAllowList allow_list;
    const Listener listener;
    internal::Reactor reactor(kOnlyReactor, router, options, allow_list, nullptr, state);

    std::array<int, 2> ends{};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, ends.data()) == 0);
    internal::UniqueFd server_end(ends[0]);
    const internal::UniqueFd peer_end(ends[1]);
    fill_send_buffer(server_end.get());
    REQUIRE(sends_whole(peer_end.get(), request));

    std::expected<internal::ConnectionAdmission, internal::AdmissionRejection> admission =
        state.admit(remote_peer(kAnsweredSourceByte), &evictions);
    REQUIRE(admission.has_value());
    const int server_fd = server_end.get();
    internal::Connection connection(std::move(server_end), remote_peer(kAnsweredSourceByte),
                                    internal::Transport{internal::PlainTransport(server_fd)},
                                    reactor, router, options, listener, nullptr,
                                    std::move(*admission));

    static_cast<void>(connection.step(EPOLLIN));
    if (runs_out_of_time)
        static_cast<void>(connection.on_deadline_expired());
    REQUIRE_MESSAGE(connection.state() == internal::ConnectionState::Writing,
                    "the error response is not stuck being written, so nothing here is tested");

    const auto newcomer = state.admit(remote_peer(kNewcomerSourceByte), &evictions);
    CHECK_FALSE_MESSAGE(newcomer.has_value(),
                        "a newcomer took the slot of a connection answering with an error");
    CHECK_FALSE(connection.evicted());
    CHECK(evictions.notifications() == 0);
}

TEST_CASE("a response its reader stopped taking gives its slot to a newcomer once it has stalled") {
    unsigned table_size = kTableSize;
    const char* newcomer_source = kFirstSource;
    SUBCASE("inside a source at its limit") {}
    SUBCASE("in a full table") {
        table_size = kSingleConnection;
        newcomer_source = kSecondSource;
    }

    ServerOptions options = patient_options();
    options.max_connections = table_size;
    options.max_connections_per_source = kOnePerSource;
    options.first_byte_timeout = kBriefFirstByteTimeout;
    options.write_timeout = kUnreachedTimeout;

    MetricsRegistry registry{std::string(kMetricsPrefix)};
    TestServer fixture(admission_router(), std::move(options));
    fixture.server().install_metrics(registry);
    fixture.start();

    TestClient stalled;
    stalled.limit_receive_buffer(kTinyReceiveBufferBytes);
    REQUIRE(stalled.connect_from(kFirstSource, fixture.port()));
    REQUIRE(stalled.send_raw(simple_request("GET", kLargeRoute)));
    std::this_thread::sleep_for(kOutlastsStallJudgement);

    TestClient newcomer;
    REQUIRE(newcomer.connect_from(newcomer_source, fixture.port()));
    CHECK_MESSAGE(answers_ping(newcomer),
                  "a response its reader had stopped taking kept its slot from a newcomer");

    // Count orphans BEFORE the reader drains its socket, or a queue left behind looks like a reset.
    const Gauge& active = registry.gauge(kActiveMetricName, std::string(kMetricsHelpText));
    REQUIRE(wait_until([&active] { return active.value() < kOneConnection + kOneConnection / 2; }));
    CHECK_MESSAGE(test::orphans_with_queued_bytes(fixture.port()) == 0,
                  "the displaced response was left queued in the kernel instead of being reset");
    CHECK_MESSAGE(stalled.wait_for_close(kClosedBound),
                  "a displaced response kept writing to a reader that takes nothing");

    const Counter& evicted = registry.counter(kRejectedMetricName, std::string(kMetricsHelpText),
                                              {{"reason", "evicted"}});
    CHECK_MESSAGE(evicted.value() == 1, "a displacement has to be visible to the operator");
}

TEST_CASE("a response its reader keeps taking slowly keeps its slot against a newcomer") {
    ServerOptions options = patient_options();
    options.max_connections = kTableSize;
    options.max_connections_per_source = kOnePerSource;
    options.first_byte_timeout = kBriefFirstByteTimeout;
    options.write_timeout = kUnreachedTimeout;
    TestServer fixture(admission_router(), std::move(options));
    fixture.start();

    TestClient slow_reader;
    slow_reader.limit_receive_buffer(kTinyReceiveBufferBytes);
    REQUIRE(slow_reader.connect_from(kFirstSource, fixture.port()));
    REQUIRE(slow_reader.send_raw(simple_request("GET", kLargeRoute)));

    std::atomic<bool> cut_off{false};
    std::jthread reading([&slow_reader, &cut_off](const std::stop_token& stop) {
        try {
            while (!stop.stop_requested() && !slow_reader.saw_end_of_stream()) {
                static_cast<void>(slow_reader.read_some(kSlowReadSlice));
                std::this_thread::sleep_for(kSlowReadPause);
            }
            cut_off.store(slow_reader.saw_end_of_stream());
        } catch (const std::exception&) {
            cut_off.store(true);
        }
    });
    std::this_thread::sleep_for(kOutlastsStallJudgement);

    TestClient newcomer;
    REQUIRE(newcomer.connect_from(kFirstSource, fixture.port()));
    CHECK_FALSE_MESSAGE(answers_ping(newcomer),
                        "with its only slot answering a reader that keeps up, the source has to "
                        "be turned away");
    reading.request_stop();
    reading.join();
    CHECK_FALSE_MESSAGE(cut_off.load(),
                        "a newcomer displaced a response whose reader was still taking it");
}

TEST_CASE("a connection lingering on a reader that takes nothing gives its slot to a newcomer at "
          "once and leaves nothing queued behind") {
    ServerOptions options = patient_options();
    options.max_connections = kTableSize;
    options.max_connections_per_source = kOnePerSource;
    options.write_timeout = kUnreachedTimeout;

    MetricsRegistry registry{std::string(kMetricsPrefix)};
    TestServer fixture(admission_router(), std::move(options));
    fixture.server().install_metrics(registry);
    fixture.start();

    TestClient lingering;
    lingering.limit_receive_buffer(kTinyReceiveBufferBytes);
    REQUIRE(lingering.connect_from(kFirstSource, fixture.port()));
    REQUIRE(lingering.send_raw(simple_request("GET", kQueuedRoute, kCloseHeader)));
    const Counter& answered = registry.counter(kRequestsMetricName, std::string(kMetricsHelpText),
                                               {{"status", "2xx"}});
    REQUIRE_MESSAGE(wait_until([&answered] { return answered.value() >= 1; }),
                    "the response never finished writing, so its connection never began to close");
    std::this_thread::sleep_for(kOutlastsLingerCheck);

    TestClient newcomer;
    REQUIRE(newcomer.connect_from(kFirstSource, fixture.port()));
    CHECK_MESSAGE(answers_ping(newcomer),
                  "a connection that had finished its response kept its slot from a newcomer");

    const Gauge& active = registry.gauge(kActiveMetricName, std::string(kMetricsHelpText));
    REQUIRE(wait_until([&active] { return active.value() < kOneConnection + kOneConnection / 2; }));
    CHECK_MESSAGE(test::orphans_with_queued_bytes(fixture.port()) == 0,
                  "the closed connection left its unread response queued in the kernel");
    const Counter& evicted = registry.counter(kRejectedMetricName, std::string(kMetricsHelpText),
                                              {{"reason", "evicted"}});
    CHECK_MESSAGE(evicted.value() == 1, "a displaced lingering close has to be counted once");
}

TEST_CASE("a lingering close displaced while its next check is due is counted as evicted") {
    HandDrivenTable table(kDefaultMaxBufferedRequestBytes, admission_router());
    SocketPair ends = connected_pair();
    REQUIRE(sends_whole(ends.peer_end.get(), simple_request("GET", kQueuedRoute, kCloseHeader)));
    std::unique_ptr<internal::Connection> connection =
        admitted_connection(table, std::move(ends.server_end));

    static_cast<void>(connection->step(EPOLLIN));
    REQUIRE_MESSAGE(connection->state() == internal::ConnectionState::Closing,
                    "the unread response did not leave its connection lingering, so nothing here "
                    "is tested");
    const auto newcomer = table.state.admit(remote_peer(kNewcomerSourceByte), &table.evictions);
    REQUIRE_MESSAGE(newcomer.has_value(), "the newcomer found nobody to displace");
    REQUIRE(connection->evicted());

    // The reactor runs an overdue check in the same turn as the accept, before the eviction wakeup.
    CHECK(connection->on_deadline_expired() == internal::EpollInterest::Done);
    connection.reset();

    const Counter& evicted = table.registry.counter(
        kRejectedMetricName, std::string(kMetricsHelpText), {{"reason", "evicted"}});
    CHECK_MESSAGE(evicted.value() == 1,
                  "a lingering close that closed because it was displaced went uncounted");
}

TEST_CASE("a reader still taking its closing response keeps all of it while an idle connection of "
          "its source can be displaced instead") {
    ServerOptions options = patient_options();
    options.max_connections = kTableSize;
    options.max_connections_per_source = kTwoConnections;
    options.write_timeout = kUnreachedTimeout;

    MetricsRegistry registry{std::string(kMetricsPrefix)};
    TestServer fixture(admission_router(), std::move(options));
    fixture.server().install_metrics(registry);
    fixture.start();

    TestClient idle;
    REQUIRE(idle.connect_from(kFirstSource, fixture.port()));
    REQUIRE(answers_ping(idle));

    TestClient reader;
    reader.limit_receive_buffer(kTinyReceiveBufferBytes);
    REQUIRE(reader.connect_from(kFirstSource, fixture.port()));
    REQUIRE(reader.send_raw(simple_request("GET", kQueuedRoute, kCloseHeader)));
    const Counter& answered = registry.counter(kRequestsMetricName, std::string(kMetricsHelpText),
                                               {{"status", "2xx"}});
    REQUIRE_MESSAGE(wait_until([&answered] { return answered.value() >= kTwoConnections; }),
                    "the response never finished writing, so its connection never began to close");
    // Idle again after the close began, so age alone would pick the close.
    REQUIRE(answers_ping(idle));

    // Only this thread touches the reader until it sees the end or goes kClosedBound without data.
    std::string received;
    std::jthread reading([&reader, &received] {
        auto last_data_at = std::chrono::steady_clock::now();
        while (!reader.saw_end_of_stream() &&
               std::chrono::steady_clock::now() - last_data_at < kClosedBound) {
            const std::string chunk = reader.read_some(kSlowReadSlice);
            if (!chunk.empty())
                last_data_at = std::chrono::steady_clock::now();
            received += chunk;
            std::this_thread::sleep_for(kSlowReadPause);
        }
    });

    TestClient newcomer;
    REQUIRE(newcomer.connect_from(kFirstSource, fixture.port()));
    CHECK_MESSAGE(answers_ping(newcomer), "the newcomer found nobody to displace");
    CHECK_MESSAGE(idle.wait_for_close(kClosedBound),
                  "the idle connection, which loses nothing, was not the one displaced");
    reading.join();

    const size_t head_end = received.find(kHeadTerminator);
    REQUIRE_MESSAGE(head_end != std::string::npos, "the reader never got the response head");
    const size_t body_bytes = received.size() - head_end - kHeadTerminator.size();
    CHECK_MESSAGE(body_bytes == kQueuedBodyBytes,
                  std::format("a reader still taking its response lost the tail to a newcomer: "
                              "{} of {} body bytes arrived",
                              body_bytes, kQueuedBodyBytes));
}

TEST_CASE("a lingering close whose reader took nothing for the first byte timeout is displaced "
          "before an idle connection") {
    ServerOptions options = patient_options();
    options.max_connections = kTableSize;
    options.max_connections_per_source = kTwoConnections;
    options.first_byte_timeout = kBriefFirstByteTimeout;
    options.write_timeout = kUnreachedTimeout;

    MetricsRegistry registry{std::string(kMetricsPrefix)};
    TestServer fixture(admission_router(), std::move(options));
    fixture.server().install_metrics(registry);
    fixture.start();

    TestClient idle;
    REQUIRE(idle.connect_from(kFirstSource, fixture.port()));
    REQUIRE(answers_ping(idle));

    TestClient lingering;
    lingering.limit_receive_buffer(kTinyReceiveBufferBytes);
    REQUIRE(lingering.connect_from(kFirstSource, fixture.port()));
    REQUIRE(lingering.send_raw(simple_request("GET", kQueuedRoute, kCloseHeader)));
    const Counter& answered = registry.counter(kRequestsMetricName, std::string(kMetricsHelpText),
                                               {{"status", "2xx"}});
    REQUIRE_MESSAGE(wait_until([&answered] { return answered.value() >= kTwoConnections; }),
                    "the response never finished writing, so its connection never began to close");
    std::this_thread::sleep_for(kOutlastsStallJudgement);

    TestClient newcomer;
    REQUIRE(newcomer.connect_from(kFirstSource, fixture.port()));
    CHECK_MESSAGE(answers_ping(newcomer), "the newcomer found nobody to displace");
    CHECK_MESSAGE(answers_ping(idle),
                  "an idle connection was displaced before a close its reader had stopped taking");
    CHECK_MESSAGE(lingering.wait_for_close(kClosedBound),
                  "the close its reader had stopped taking kept its slot");
}

TEST_CASE("a lingering close whose reader resumes after a stall can still be displaced at once") {
    ServerOptions options = patient_options();
    options.max_connections = kTableSize;
    options.max_connections_per_source = kOnePerSource;
    options.first_byte_timeout = kResumableFirstByteTimeout;
    options.write_timeout = kUnreachedTimeout;

    MetricsRegistry registry{std::string(kMetricsPrefix)};
    TestServer fixture(admission_router(), std::move(options));
    fixture.server().install_metrics(registry);
    fixture.start();

    TestClient lingering;
    lingering.limit_receive_buffer(kTinyReceiveBufferBytes);
    REQUIRE(lingering.connect_from(kFirstSource, fixture.port()));
    REQUIRE(lingering.send_raw(simple_request("GET", kQueuedRoute, kCloseHeader)));
    const Counter& answered = registry.counter(kRequestsMetricName, std::string(kMetricsHelpText),
                                               {{"status", "2xx"}});
    REQUIRE_MESSAGE(wait_until([&answered] { return answered.value() >= 1; }),
                    "the response never finished writing, so its connection never began to close");
    std::this_thread::sleep_for(kOutlastsResumableStallJudgement);
    // Taking a slice shrinks the send queue, so the next linger check sees the reader resume.
    REQUIRE_FALSE(lingering.read_some(kSlowReadSlice).empty());
    std::this_thread::sleep_for(kOutlastsLingerCheck);

    TestClient newcomer;
    REQUIRE(newcomer.connect_from(kFirstSource, fixture.port()));
    CHECK_MESSAGE(answers_ping(newcomer),
                  "a close whose reader resumed was protected like a response still being written");
}

TEST_CASE("a connection displaced before it reads a complete request closes without answering") {
    std::string request;
    std::string_view rest_of_body;
    SUBCASE("a request complete in its head") { request = simple_request("GET", kPingRoute); }
    SUBCASE("a request completed by the rest of its body") {
        request = simple_request("POST", kSinkRoute,
                                 std::format("Content-Length: {}\r\n", kSmallBody.size()));
        rest_of_body = kSmallBody;
    }

    unsigned handler_calls = 0;
    const auto record_dispatch = [&handler_calls](const Request&) {
        ++handler_calls;
        return Response::text(std::string(kPingBody));
    };
    Router routes;
    routes.get(kPingRoute, record_dispatch);
    routes.post(kSinkRoute, record_dispatch);
    HandDrivenTable table(kDefaultMaxBufferedRequestBytes, std::move(routes));
    SocketPair ends = connected_pair();
    REQUIRE(sends_whole(ends.peer_end.get(), request));
    std::unique_ptr<internal::Connection> connection =
        admitted_connection(table, std::move(ends.server_end));

    if (!rest_of_body.empty()) {
        static_cast<void>(connection->step(EPOLLIN));
        REQUIRE(connection->state() == internal::ConnectionState::ReadingBody);
    }
    const auto newcomer = table.state.admit(remote_peer(kNewcomerSourceByte), &table.evictions);
    REQUIRE_MESSAGE(newcomer.has_value(), "the newcomer found nobody to displace");
    REQUIRE(connection->evicted());
    if (!rest_of_body.empty())
        REQUIRE(sends_whole(ends.peer_end.get(), rest_of_body));

    CHECK(connection->step(EPOLLIN) == internal::EpollInterest::Done);
    CHECK(connection->state() == internal::ConnectionState::Closing);
    connection.reset();
    CHECK_MESSAGE(handler_calls == 0, "a displaced connection reached its handler");

    const PeerView peer = view_from(ends.peer_end.get());
    CHECK_MESSAGE(peer.received.empty(),
                  "a displaced connection answered, although the newcomer holding its slot "
                  "already counts against the limit: ",
                  peer.received);
    CHECK(peer.hung_up);

    const Counter& evicted = table.registry.counter(
        kRejectedMetricName, std::string(kMetricsHelpText), {{"reason", "evicted"}});
    CHECK_MESSAGE(evicted.value() == 1,
                  "a connection that closed unanswered has to be counted as evicted");
    CHECK(table.evictions.notifications() == 1);
}

TEST_CASE("a connection displaced before it answers with an error still sends the error") {
    size_t budget = kDefaultMaxBufferedRequestBytes;
    std::string request;
    bool runs_out_of_time = false;
    Status expected = Status::BadRequest;
    SUBCASE("a request the parser refuses") { request = kMalformedRequestLine; }
    SUBCASE("a body the buffered byte budget cannot cover") {
        budget = kBudgetTooSmallForAnyGrowth;
        request = simple_request("POST", kSinkRoute,
                                 std::format("Content-Length: {}\r\n", kBodyPastTheInitialBuffer));
        expected = Status::ServiceUnavailable;
    }
    SUBCASE("a request that runs out of time") {
        request = kFirstHalfOfPing;
        runs_out_of_time = true;
        expected = Status::RequestTimeout;
    }

    HandDrivenTable table(budget);
    SocketPair ends = connected_pair();
    REQUIRE(sends_whole(ends.peer_end.get(), request));
    std::unique_ptr<internal::Connection> connection =
        admitted_connection(table, std::move(ends.server_end));

    if (runs_out_of_time) {
        static_cast<void>(connection->step(EPOLLIN));
        REQUIRE(connection->state() == internal::ConnectionState::ReadingHeaders);
    }
    const auto newcomer = table.state.admit(remote_peer(kNewcomerSourceByte), &table.evictions);
    REQUIRE_MESSAGE(newcomer.has_value(), "the newcomer found nobody to displace");
    REQUIRE(connection->evicted());

    if (runs_out_of_time)
        static_cast<void>(connection->on_deadline_expired());
    else
        static_cast<void>(connection->step(EPOLLIN));
    connection.reset();

    const PeerView peer = view_from(ends.peer_end.get());
    const std::string status_line = std::format("HTTP/1.1 {} ", static_cast<int>(expected));
    CHECK_MESSAGE(peer.received.starts_with(status_line),
                  "a displaced connection dropped the error it had to send, and sent: ",
                  peer.received);
    CHECK(peer.hung_up);
}

TEST_CASE("a source at its own limit pays for its newcomer and cannot push out anyone else") {
    ServerOptions options = patient_options();
    options.max_connections = kTwoConnections;
    options.max_connections_per_source = kOnePerSource;

    MetricsRegistry registry{std::string(kMetricsPrefix)};
    TestServer fixture(admission_router(), std::move(options));
    fixture.server().install_metrics(registry);
    fixture.start();

    TestClient innocent;
    REQUIRE(innocent.connect_from(kSecondSource, fixture.port()));
    REQUIRE(table_reaches(registry, kSingleConnection));
    TestClient noisy;
    REQUIRE(noisy.connect_from(kFirstSource, fixture.port()));
    REQUIRE(table_reaches(registry, kTwoConnections));

    TestClient second_from_noisy;
    REQUIRE(second_from_noisy.connect_from(kFirstSource, fixture.port()));
    CHECK_MESSAGE(answers_ping(second_from_noisy),
                  "a source was refused while it still had a waiting connection of its own");
    CHECK_MESSAGE(noisy.wait_for_close(kClosedBound),
                  "a source at its limit kept both the old connection and the new one");
    CHECK_FALSE_MESSAGE(innocent.wait_for_close(kStillOpenWindow),
                        "a source at its own limit evicted another source");
}

TEST_CASE("a source whose connections are all being answered is refused at its limit") {
    ServerOptions options = patient_options();
    options.max_connections = kTableSize;
    options.max_connections_per_source = kOnePerSource;

    MetricsRegistry registry{std::string(kMetricsPrefix)};
    TestServer fixture(admission_router(), std::move(options));
    fixture.server().install_metrics(registry);
    fixture.start();

    TestClient subscribed;
    REQUIRE(subscribed.connect_from(kFirstSource, fixture.port()));
    REQUIRE(subscribed.send_raw(simple_request("GET", kStreamRoute)));
    REQUIRE(subscribed.read_head().has_value());

    TestClient second_from_the_source;
    REQUIRE(second_from_the_source.connect_from(kFirstSource, fixture.port()));
    CHECK_MESSAGE(second_from_the_source.wait_for_close(kClosedBound),
                  "with nothing of its own waiting the source has to be turned away");
    CHECK_FALSE_MESSAGE(subscribed.wait_for_close(kStillOpenWindow),
                        "a newcomer took the slot of a connection in the middle of a response");

    const Counter& refused = registry.counter(kRejectedMetricName, std::string(kMetricsHelpText),
                                              {{"reason", "source_limit"}});
    CHECK(refused.value() == 1);
}

TEST_CASE("one host filling the allowance of a shared prefix cannot lock its neighbours out") {
    unsigned workers = 1;
    SUBCASE("on one reactor") {}
    SUBCASE("spread across several reactors") { workers = kSeveralReactors; }

    ServerOptions options = patient_options();
    options.worker_threads = workers;
    options.max_connections = kTableSize;
    options.max_connections_per_source = kTwoPerPool;
    options.source_ipv4_prefix_bits = kSlashTwentyFour;

    MetricsRegistry registry{std::string(kMetricsPrefix)};
    TestServer fixture(admission_router(), std::move(options));
    fixture.server().install_metrics(registry);
    fixture.start();

    std::vector<TestClient> silent_host(kTwoPerPool);
    for (size_t index = 0; index < silent_host.size(); ++index) {
        REQUIRE(silent_host[index].connect_from(kFirstSource, fixture.port()));
        REQUIRE(table_reaches(registry, static_cast<unsigned>(index + 1)));
    }

    TestClient neighbour;
    REQUIRE(neighbour.connect_from(kSecondSource, fixture.port()));
    CHECK_MESSAGE(answers_ping(neighbour),
                  "silent connections of one host locked out another host in the same prefix");
    CHECK_MESSAGE(silent_host.front().wait_for_close(kClosedBound),
                  "the oldest waiter of the shared prefix should have made room");
    CHECK_FALSE_MESSAGE(silent_host.back().wait_for_close(kStillOpenWindow),
                        "one newcomer must cost exactly one connection of the shared prefix");

    const Counter& evicted = registry.counter(kRejectedMetricName, std::string(kMetricsHelpText),
                                              {{"reason", "evicted"}});
    CHECK_MESSAGE(evicted.value() == 1, "a displacement has to be visible to the operator");
}

TEST_CASE("a configured IPv4 prefix pools the addresses inside it into one source") {
    ServerOptions options = patient_options();
    options.max_connections = kTableSize;
    options.max_connections_per_source = kTwoPerPool;
    options.source_ipv4_prefix_bits = kSlashTwentyFour;

    MetricsRegistry registry{std::string(kMetricsPrefix)};
    TestServer fixture(admission_router(), std::move(options));
    fixture.server().install_metrics(registry);
    fixture.start();

    TestClient first;
    REQUIRE(first.connect_from(kFirstSource, fixture.port()));
    REQUIRE(answers_ping(first));
    TestClient second;
    REQUIRE(second.connect_from(kSecondSource, fixture.port()));
    REQUIRE(answers_ping(second));

    TestClient third_in_the_same_pool;
    REQUIRE(third_in_the_same_pool.connect_from(kThirdSource, fixture.port()));
    CHECK(answers_ping(third_in_the_same_pool));
    CHECK_MESSAGE(first.wait_for_close(kClosedBound),
                  "addresses inside one configured prefix were counted as separate sources");
    CHECK_MESSAGE(answers_ping(second), "only the oldest connection of the pool should have gone");
}

TEST_CASE("a connection that never sends a byte is dropped at the first byte timeout") {
    ServerOptions options = patient_options();
    options.first_byte_timeout = kBriefFirstByteTimeout;
    TestServer fixture(admission_router(), std::move(options));
    fixture.start();

    TestClient silent;
    REQUIRE(silent.connect(fixture.port()));
    CHECK_MESSAGE(silent.wait_for_close(kClosedBound),
                  "a connection that sent nothing outlived the first byte timeout");
}

TEST_CASE("the first byte timeout stops applying once any byte has arrived") {
    ServerOptions options = patient_options();
    options.first_byte_timeout = kBriefFirstByteTimeout;
    TestServer fixture(admission_router(), std::move(options));
    fixture.start();

    TestClient slow;
    REQUIRE(slow.connect(fixture.port()));
    REQUIRE(slow.send_raw(kFirstHalfOfPing));
    std::this_thread::sleep_for(kOutlastsFirstByteTimeout);
    REQUIRE(slow.send_raw(kSecondHalfOfPing));

    const std::optional<HttpResponse> response = slow.read_response(kServedBound);
    REQUIRE_MESSAGE(response.has_value(), "a client that had started its request was cut off");
    CHECK(response->status_code == kOkStatus);
}

TEST_CASE("a keep-alive connection between requests is not held to the first byte timeout") {
    ServerOptions options = patient_options();
    options.first_byte_timeout = kBriefFirstByteTimeout;
    TestServer fixture(admission_router(), std::move(options));
    fixture.start();

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(answers_ping(client));

    std::this_thread::sleep_for(kOutlastsFirstByteTimeout);
    CHECK_MESSAGE(answers_ping(client),
                  "the keep-alive idle budget was replaced by the first byte timeout");
}

#if ERIKSLUND_HTTP_TLS
namespace {

[[nodiscard]] ServerOptions patient_tls_options() {
    ServerOptions options = patient_options();
    options.first_byte_timeout = kBriefFirstByteTimeout;
    Listener& listener = options.listeners.front();
    listener.tls.enabled = true;
    listener.tls.certificate_chain_file = ERIKSLUND_HTTP_TEST_CERTIFICATE_FILE;
    listener.tls.private_key_file = ERIKSLUND_HTTP_TEST_PRIVATE_KEY_FILE;
    return options;
}

} // namespace

TEST_CASE("a TLS handshake answers to its own timeout and not to the first byte timeout") {
    TestServer fixture(admission_router(), patient_tls_options());
    fixture.start();

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    std::this_thread::sleep_for(kOutlastsFirstByteTimeout);

    REQUIRE_MESSAGE(client.start_tls(),
                    "a client still inside handshake_timeout had its handshake cut short");
    CHECK(answers_ping(client));
}

TEST_CASE("a TLS connection that goes silent after its handshake meets the first byte timeout") {
    TestServer fixture(admission_router(), patient_tls_options());
    fixture.start();

    TestClient silent;
    REQUIRE(silent.connect_tls(fixture.port()));
    CHECK_MESSAGE(silent.wait_for_close(kClosedBound),
                  "a finished handshake bought a silent connection the whole header timeout");
}
#endif

} // namespace erikslund::http
