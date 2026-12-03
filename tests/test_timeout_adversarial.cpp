#include <doctest/doctest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <format>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

#include "erikslund/http/build_config.hpp"
#include "erikslund/http/metrics.hpp"
#include "erikslund/http/request.hpp"
#include "erikslund/http/response.hpp"
#include "erikslund/http/router.hpp"
#include "erikslund/http/server.hpp"
#include "internal/connection.hpp"
#include "internal/reactor.hpp"
#include "support/test_client.hpp"

namespace erikslund::http {
namespace {

using test::HttpResponse;
using test::loopback_options;
using test::simple_request;
using test::TestClient;
using test::TestServer;
using test::wait_until;

constexpr std::string_view kHelloRoute = "/hello";
constexpr std::string_view kHelloBody = "hello, world\n";
constexpr std::string_view kEchoRoute = "/echo";
constexpr std::string_view kLargeRoute = "/large";
constexpr std::string_view kStreamRoute = "/stream";
constexpr std::string_view kOctetStreamContentType = "application/octet-stream";
constexpr std::string_view kPlainTextContentType = "text/plain";

constexpr int kOkStatus = 200;
constexpr int kRequestTimeoutStatus = 408;
constexpr std::string_view kRequestTimeoutReason = "Request Timeout";
constexpr std::string_view kRequestTimeoutBody = "Request Timeout\n";

constexpr std::chrono::milliseconds kBriefTimeout{300};
constexpr std::chrono::milliseconds kUnreachedTimeout{60'000};

// Allow one epoll wait for an idle reactor to observe the deadline.
constexpr std::chrono::milliseconds kExpiryBound{5'000};
constexpr int kEpollWaitsToOutlast = 2;
constexpr std::chrono::milliseconds kOutlastsABriefDeadline =
    kBriefTimeout + kEpollWaitsToOutlast * internal::kMaxEpollWait;

constexpr int kEarliestExpiryDivisor = 2;
constexpr std::chrono::milliseconds kEarliestExpiry = kBriefTimeout / kEarliestExpiryDivisor;

constexpr size_t kUnabsorbableBodyBytes = 16'777'216;
constexpr char kBodyByte = 'x';
constexpr std::chrono::milliseconds kWholeBodyReadBound{60'000};

constexpr double kFewerThanOneConnection = 0.5;
constexpr std::string_view kMetricsPrefix = "timeouts";
constexpr std::string_view kActiveMetricName = "connections_active";
constexpr std::string_view kMetricsHelpText = "unused because the server registers this metric";

constexpr std::string_view kUnfinishedHead = "GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\n";
constexpr size_t kAnnouncedBodyBytes = 64;
constexpr size_t kDeliveredBodyBytes = 16;

constexpr std::string_view kTruncatedTlsRecord = "\x16\x03\x01";

// Keep frames small so a partial write does not test the write deadline instead.
constexpr size_t kFrameBytes = 64;
constexpr char kFrameByte = 'f';
constexpr size_t kOneFrame = 1;
constexpr int kQuietGapsBetweenFrames = 2;
constexpr std::chrono::milliseconds kFrameBound{5'000};
constexpr std::chrono::milliseconds kFrameReadSlice{20};

constexpr size_t kFramesPerBurst = internal::kMaxStreamPullsPerStep - 1;

constexpr std::chrono::microseconds kBurstInterval{50};
constexpr int kSmallReceiveBufferBytes = 2'048;
constexpr std::chrono::milliseconds kStallBound{10'000};

constexpr size_t kFramesPerFullTurn = internal::kMaxStreamPullsPerStep;

constexpr std::chrono::milliseconds kFullTurnBurstInterval{100};
static_assert(kFullTurnBurstInterval < kBriefTimeout / 2);

using TimeoutField = std::chrono::milliseconds ServerOptions::*;
constexpr auto kEveryTimeoutField = std::to_array<TimeoutField>({
    &ServerOptions::handshake_timeout,
    &ServerOptions::first_byte_timeout,
    &ServerOptions::header_timeout,
    &ServerOptions::body_timeout,
    &ServerOptions::write_timeout,
    &ServerOptions::keep_alive_idle,
    &ServerOptions::request_deadline,
    &ServerOptions::stream_idle_timeout,
});

[[nodiscard]] ServerOptions only_brief(TimeoutField brief_field) {
    ServerOptions options = loopback_options();
    for (const TimeoutField field : kEveryTimeoutField)
        options.*field = kUnreachedTimeout;
    options.*brief_field = kBriefTimeout;
    return options;
}

[[nodiscard]] std::chrono::milliseconds since(std::chrono::steady_clock::time_point start) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() -
                                                                 start);
}

[[nodiscard]] const std::string& unabsorbable_body() {
    static const std::string body(kUnabsorbableBodyBytes, kBodyByte);
    return body;
}

[[nodiscard]] Router timeout_router() {
    Router router;
    router.get(kHelloRoute, [](const Request&) { return Response::text(std::string(kHelloBody)); });
    router.post(kEchoRoute,
                [](const Request& request) { return Response::text(std::string(request.body())); });
    router.get(kLargeRoute, [](const Request&) {
        return Response::borrowed(unabsorbable_body(), kOctetStreamContentType);
    });
    return router;
}

class BurstStream final : public StreamSource {
public:
    explicit BurstStream(size_t frames_per_burst) : frames_per_burst_(frames_per_burst) {}

    [[nodiscard]] std::string_view content_type() const noexcept override {
        return kPlainTextContentType;
    }

    [[nodiscard]] Pull pull(std::string& out) override {
        if (frames_owed_.load() == 0)
            return Pull::Idle;
        frames_owed_.fetch_sub(1);
        out.append(kFrameBytes, kFrameByte);
        return Pull::Wrote;
    }

    void on_attached(std::shared_ptr<StreamNotifier> notifier) override {
        const std::scoped_lock guard(mutex_);
        notifier_ = std::move(notifier);
        attached_.store(true);
    }

    void on_detached() noexcept override {
        {
            const std::scoped_lock guard(mutex_);
            notifier_.reset();
        }
        detached_.store(true);
    }

    void burst() {
        const std::scoped_lock guard(mutex_);
        if (notifier_ == nullptr)
            return;
        frames_owed_.store(frames_per_burst_);
        notifier_->notify();
    }

    [[nodiscard]] bool attached() const noexcept { return attached_.load(); }
    [[nodiscard]] bool detached() const noexcept { return detached_.load(); }

private:
    size_t frames_per_burst_ = 0;
    std::mutex mutex_;
    std::shared_ptr<StreamNotifier> notifier_;
    std::atomic<size_t> frames_owed_{0};
    std::atomic<bool> attached_{false};
    std::atomic<bool> detached_{false};
};

[[nodiscard]] Router stream_router(const std::shared_ptr<BurstStream>& source) {
    Router router = timeout_router();
    router.get(kStreamRoute, [source](const Request&) { return Response::stream(source); });
    return router;
}

[[nodiscard]] bool receives_bytes(TestClient& client, size_t wanted) {
    size_t received = 0;
    return wait_until(
        [&client, &received, wanted] {
            received += client.read_some(kFrameReadSlice).size();
            return received >= wanted;
        },
        kFrameBound, std::chrono::milliseconds::zero());
}

void check_answered_408_then_closed(TestClient& client,
                                    std::chrono::steady_clock::time_point stalled_at,
                                    std::string_view phase) {
    const std::optional<HttpResponse> response = client.read_response(kExpiryBound);
    const std::chrono::milliseconds elapsed = since(stalled_at);
    REQUIRE_MESSAGE(response.has_value(),
                    std::format("a request stalled in its {} had no answer after {} ms, against a "
                                "{} ms budget",
                                phase, elapsed.count(), kBriefTimeout.count()));
    CHECK(response->complete);
    CHECK(response->status_code == kRequestTimeoutStatus);
    CHECK(response->reason == kRequestTimeoutReason);
    CHECK(response->body == kRequestTimeoutBody);
    CHECK(response->header_value("Connection") == "close");
    CHECK_MESSAGE(elapsed >= kEarliestExpiry,
                  std::format("the 408 came after {} ms, too early for a {} ms budget",
                              elapsed.count(), kBriefTimeout.count()));
    CHECK_MESSAGE(client.wait_for_close(kExpiryBound),
                  "a connection whose request timed out has to be closed after its 408");
}

#if ERIKSLUND_HTTP_TLS
void use_test_certificate(Listener& listener) {
    listener.tls.enabled = true;
    listener.tls.certificate_chain_file = ERIKSLUND_HTTP_TEST_CERTIFICATE_FILE;
    listener.tls.private_key_file = ERIKSLUND_HTTP_TEST_PRIVATE_KEY_FILE;
}
#endif

} // namespace

#if ERIKSLUND_HTTP_TLS
TEST_CASE("a TLS handshake that stops halfway is dropped at the handshake timeout") {
    ServerOptions options = only_brief(&ServerOptions::handshake_timeout);
    use_test_certificate(options.listeners.front());
    TestServer fixture(timeout_router(), std::move(options));
    fixture.start();

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(client.send_raw(kTruncatedTlsRecord));
    const auto stalled_at = std::chrono::steady_clock::now();

    CHECK_MESSAGE(client.wait_for_close(kExpiryBound),
                  std::format("a handshake stalled after its first bytes was still open after {} "
                              "ms, against a {} ms handshake budget",
                              since(stalled_at).count(), kBriefTimeout.count()));
    CHECK(since(stalled_at) >= kEarliestExpiry);
}
#endif

TEST_CASE("a request head that stops arriving is answered 408 at the header timeout") {
    TestServer fixture(timeout_router(), only_brief(&ServerOptions::header_timeout));
    fixture.start();

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(client.send_raw(kUnfinishedHead));
    check_answered_408_then_closed(client, std::chrono::steady_clock::now(), "head");
}

TEST_CASE("a request body that stops arriving is answered 408 at the body timeout") {
    TestServer fixture(timeout_router(), only_brief(&ServerOptions::body_timeout));
    fixture.start();

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(client.send_raw(
        simple_request("POST", kEchoRoute,
                       std::format("Content-Length: {}\r\n", kAnnouncedBodyBytes)) +
        std::string(kDeliveredBodyBytes, kBodyByte)));
    check_answered_408_then_closed(client, std::chrono::steady_clock::now(), "body");
}

TEST_CASE("an idle keep-alive connection is closed without a word at the keep-alive timeout") {
    TestServer fixture(timeout_router(), only_brief(&ServerOptions::keep_alive_idle));
    fixture.start();

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    const std::optional<HttpResponse> served = client.request(simple_request("GET", kHelloRoute));
    REQUIRE(served.has_value());
    REQUIRE(served->status_code == kOkStatus);
    REQUIRE(served->header_value("Connection") == "keep-alive");
    const auto idle_since = std::chrono::steady_clock::now();

    CHECK_MESSAGE(client.wait_for_close(kExpiryBound),
                  std::format("a connection idle between requests was still open after {} ms, "
                              "against a {} ms keep-alive budget",
                              since(idle_since).count(), kBriefTimeout.count()));
    CHECK(since(idle_since) >= kEarliestExpiry);
    CHECK_MESSAGE(client.buffered().empty(),
                  "a connection with no request in progress is owed no answer when it times out");
}

TEST_CASE("a response its reader stopped taking is abandoned at the write timeout") {
    MetricsRegistry registry{std::string(kMetricsPrefix)};
    TestServer fixture(timeout_router(), only_brief(&ServerOptions::write_timeout));
    fixture.server().install_metrics(registry);
    fixture.start();

    const Gauge& active = registry.gauge(kActiveMetricName, std::string(kMetricsHelpText));

    TestClient reader;
    REQUIRE(reader.connect(fixture.port()));
    REQUIRE(reader.send_raw(simple_request("GET", kLargeRoute)));
    const auto stopped_reading_at = std::chrono::steady_clock::now();
    REQUIRE_MESSAGE(
        wait_until([&active] { return active.value() > kFewerThanOneConnection; }),
        "the connection never reached the server's table, so its reclaim cannot be observed");

    CHECK_MESSAGE(
        wait_until([&active] { return active.value() < kFewerThanOneConnection; }, kExpiryBound),
        std::format("a response nobody was reading still held its connection after {} ms, "
                    "against a {} ms write budget",
                    since(stopped_reading_at).count(), kBriefTimeout.count()));
    CHECK(since(stopped_reading_at) >= kEarliestExpiry);

    const std::optional<HttpResponse> abandoned = reader.read_response(kWholeBodyReadBound);
    REQUIRE(abandoned.has_value());
    CHECK_FALSE_MESSAGE(abandoned->complete,
                        "the whole body arrived, so the server never gave up on the response");
    CHECK(reader.saw_end_of_stream());
}

TEST_CASE("the request deadline stops counting once the response starts and leaves a slow reader "
          "to the write timeout") {
    TestServer fixture(timeout_router(), only_brief(&ServerOptions::request_deadline));
    fixture.start();

    TestClient reader;
    REQUIRE(reader.connect(fixture.port()));
    REQUIRE(reader.send_raw(simple_request("GET", kLargeRoute)));
    std::this_thread::sleep_for(kOutlastsABriefDeadline);

    const std::optional<HttpResponse> response = reader.read_response(kWholeBodyReadBound);
    REQUIRE(response.has_value());
    CHECK(response->status_code == kOkStatus);
    CHECK_MESSAGE(response->complete,
                  std::format("a reader that paused for {} ms received {} of {} body bytes: the "
                              "request deadline ended a response that was already being written",
                              kOutlastsABriefDeadline.count(), response->body.size(),
                              kUnabsorbableBodyBytes));
}

TEST_CASE("a stream that rests between frames keeps a reader that is taking every frame") {
    auto source = std::make_shared<BurstStream>(kOneFrame);
    TestServer fixture(stream_router(source), only_brief(&ServerOptions::write_timeout));
    fixture.start();

    TestClient reader;
    REQUIRE(reader.connect(fixture.port()));
    REQUIRE(reader.send_raw(simple_request("GET", kStreamRoute)));
    REQUIRE(reader.read_head().has_value());
    REQUIRE(wait_until([&source] { return source->attached(); }));

    for (int gap = 0; gap < kQuietGapsBetweenFrames; ++gap) {
        CAPTURE(gap);
        source->burst();
        REQUIRE_MESSAGE(receives_bytes(reader, kFrameBytes), "a frame never reached the reader");
        std::this_thread::sleep_for(kOutlastsABriefDeadline);
        REQUIRE_FALSE_MESSAGE(source->detached(),
                              "a stream at rest after a frame its reader took was dropped on the "
                              "write budget of that frame, not on the stream idle budget");
    }

    source->burst();
    CHECK(receives_bytes(reader, kFrameBytes));
}

TEST_CASE("a stream woken from rest into a socket its reader stopped draining is dropped at the "
          "write timeout") {
    auto source = std::make_shared<BurstStream>(kFramesPerBurst);
    TestServer fixture(stream_router(source), only_brief(&ServerOptions::write_timeout));
    fixture.start();

    TestClient reader;
    reader.limit_receive_buffer(kSmallReceiveBufferBytes);
    REQUIRE(reader.connect(fixture.port()));
    REQUIRE(reader.send_raw(simple_request("GET", kStreamRoute)));
    REQUIRE(wait_until([&source] { return source->attached(); }));

    std::jthread producer([source](const std::stop_token& stop) {
        while (!stop.stop_requested()) {
            source->burst();
            std::this_thread::sleep_for(kBurstInterval);
        }
    });

    const auto started_at = std::chrono::steady_clock::now();
    const bool dropped = wait_until([&source] { return source->detached(); }, kStallBound);
    producer.request_stop();
    CHECK_MESSAGE(dropped,
                  std::format("a stream blocked on a reader that took nothing was still attached "
                              "after {} ms, against a {} ms write budget",
                              since(started_at).count(), kBriefTimeout.count()));
}

TEST_CASE("a stream whose every burst fills a turn is dropped at the stream idle timeout once its "
          "reader stops taking anything") {
    auto source = std::make_shared<BurstStream>(kFramesPerFullTurn);
    TestServer fixture(stream_router(source), only_brief(&ServerOptions::stream_idle_timeout));
    fixture.start();

    TestClient reader;
    reader.limit_receive_buffer(kSmallReceiveBufferBytes);
    REQUIRE(reader.connect(fixture.port()));
    REQUIRE(reader.send_raw(simple_request("GET", kStreamRoute)));
    REQUIRE(wait_until([&source] { return source->attached(); }));

    std::jthread producer([source](const std::stop_token& stop) {
        while (!stop.stop_requested()) {
            source->burst();
            std::this_thread::sleep_for(kFullTurnBurstInterval);
        }
    });

    const auto started_at = std::chrono::steady_clock::now();
    const bool dropped = wait_until([&source] { return source->detached(); }, kStallBound);
    producer.request_stop();
    CHECK_MESSAGE(dropped,
                  std::format("a stream whose reader took nothing was still attached after {} ms, "
                              "against a {} ms stream idle budget: coming back from each yield to "
                              "nothing renewed it",
                              since(started_at).count(), kBriefTimeout.count()));
}

} // namespace erikslund::http
