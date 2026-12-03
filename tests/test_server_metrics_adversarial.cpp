#include <doctest/doctest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "erikslund/http/build_config.hpp"
#include "erikslund/http/metrics.hpp"
#include "erikslund/http/request.hpp"
#include "erikslund/http/response.hpp"
#include "erikslund/http/router.hpp"
#include "erikslund/http/server.hpp"
#include "internal/buffer.hpp"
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
constexpr std::string_view kSinkRoute = "/sink";
constexpr std::string_view kPingBody = "pong\n";
constexpr std::string_view kPlainTextContentType = "text/plain";

constexpr int kBadRequestStatus = 400;
constexpr int kContentTooLargeStatus = 413;
constexpr int kServiceUnavailableStatus = 503;

constexpr std::string_view kMetricsPrefix = "refusals";
constexpr std::string_view kRegisteredHelpText = "unused because the server registers this metric";
constexpr std::string_view kAcceptedMetricName = "connections_accepted";
constexpr std::string_view kActiveMetricName = "connections_active";
constexpr std::string_view kRejectedMetricName = "connections_rejected";
constexpr std::string_view kReasonLabelName = "reason";
constexpr std::string_view kRequestsMetricName = "requests";
constexpr std::string_view kStatusLabelName = "status";
constexpr std::string_view kHandshakesMetricName = "tls_handshakes";
constexpr std::string_view kHandshakeFailuresMetricName = "tls_handshake_failures";

constexpr std::string_view kLimitReason = "limit";
constexpr std::string_view kSourceLimitReason = "source_limit";
constexpr std::string_view kCidrReason = "cidr";
constexpr std::string_view kParseReason = "parse";
constexpr std::string_view kTlsReason = "tls";
constexpr std::string_view kEvictedReason = "evicted";
constexpr std::string_view kMemoryReason = "memory";
constexpr auto kEveryRejectionReason = std::to_array<std::string_view>({
    kLimitReason,
    kSourceLimitReason,
    kCidrReason,
    kParseReason,
    kTlsReason,
    kEvictedReason,
    kMemoryReason,
});
constexpr std::string_view kSuccessClass = "2xx";
constexpr std::string_view kClientErrorClass = "4xx";
constexpr std::string_view kServerErrorClass = "5xx";
constexpr auto kEveryStatusClass =
    std::to_array<std::string_view>({kSuccessClass, "3xx", kClientErrorClass, kServerErrorClass});

constexpr uint64_t kOnce = 1;
constexpr uint64_t kNever = 0;
constexpr double kFewerThanOneConnection = 0.5;

constexpr std::chrono::milliseconds kUnreachedTimeout{60'000};
constexpr std::chrono::milliseconds kBriefHandshakeTimeout{300};
constexpr std::chrono::milliseconds kBriefFirstByteTimeout{300};
constexpr std::chrono::milliseconds kClosedBound{5'000};

constexpr const char* kFirstSource = "127.0.0.2";
constexpr const char* kSecondSource = "127.0.0.3";
constexpr const char* kThirdSource = "127.0.0.4";
constexpr unsigned kTwoConnections = 2;
constexpr unsigned kRoomyTable = 8;
constexpr unsigned kOnePerSource = 1;

constexpr std::string_view kAllowedRangeExcludingLoopback = "10.0.0.0/8";

constexpr size_t kSmallBodyLimitBytes = 1'024;
constexpr size_t kBodyOverTheLimitBytes = 65'536;
constexpr size_t kBudgetTooSmallForAnyGrowth = 1;
constexpr size_t kHeadPastTheInitialBuffer = 2 * internal::kInitialBufferBytes;
constexpr char kPaddingByte = 'x';

constexpr std::string_view kMalformedRequestLine = "@@@ NOT A REQUEST @@@\r\n\r\n";

constexpr std::string_view kTruncatedTlsRecord = "\x16\x03\x01";

class QuietStream final : public StreamSource {
public:
    [[nodiscard]] std::string_view content_type() const noexcept override {
        return kPlainTextContentType;
    }
    [[nodiscard]] Pull pull(std::string&) override { return Pull::Idle; }
    void on_attached(std::shared_ptr<StreamNotifier>) override {}
    void on_detached() noexcept override {}
};

[[nodiscard]] Router refusal_router() {
    Router router;
    router.get(kPingRoute, [](const Request&) { return Response::text(std::string(kPingBody)); });
    router.post(kSinkRoute, [](const Request&) { return Response::text(std::string(kPingBody)); });
    router.get(kStreamRoute,
               [](const Request&) { return Response::stream(std::make_shared<QuietStream>()); });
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

class CountedServer {
public:
    explicit CountedServer(ServerOptions options)
        : registry_(std::string(kMetricsPrefix)), fixture_(refusal_router(), std::move(options)) {
        fixture_.server().install_metrics(registry_);
        fixture_.start();
    }

    [[nodiscard]] uint16_t port() const noexcept { return fixture_.port(); }

    [[nodiscard]] const Counter& counter(std::string_view name, Labels labels = {}) {
        return registry_.counter(name, std::string(kRegisteredHelpText), std::move(labels));
    }

    [[nodiscard]] const Counter& rejected(std::string_view reason) {
        return counter(kRejectedMetricName,
                       {{std::string(kReasonLabelName), std::string(reason)}});
    }

    [[nodiscard]] const Counter& responses(std::string_view status_class) {
        return counter(kRequestsMetricName,
                       {{std::string(kStatusLabelName), std::string(status_class)}});
    }

    [[nodiscard]] bool eventually_counts(std::string_view reason) {
        const Counter& refusals = rejected(reason);
        return wait_until([&refusals] { return refusals.value() >= kOnce; });
    }

    [[nodiscard]] bool settles() {
        const Gauge& active = registry_.gauge(kActiveMetricName, std::string(kRegisteredHelpText));
        return wait_until([&active] { return active.value() < kFewerThanOneConnection; });
    }

    void check_only_rejection_is(std::string_view expected_reason) {
        for (const std::string_view reason : kEveryRejectionReason) {
            CAPTURE(reason);
            const uint64_t expected = reason == expected_reason ? kOnce : kNever;
            CHECK_MESSAGE(rejected(reason).value() == expected,
                          std::format("one refusal for {} left reason {} at {}", expected_reason,
                                      reason, rejected(reason).value()));
        }
    }

    void check_no_rejection() {
        for (const std::string_view reason : kEveryRejectionReason) {
            CAPTURE(reason);
            CHECK(rejected(reason).value() == kNever);
        }
    }

    void check_only_response_class_is(std::string_view expected_class) {
        for (const std::string_view status_class : kEveryStatusClass) {
            CAPTURE(status_class);
            CHECK(responses(status_class).value() ==
                  (status_class == expected_class ? kOnce : kNever));
        }
    }

    void check_no_response() {
        for (const std::string_view status_class : kEveryStatusClass) {
            CAPTURE(status_class);
            CHECK(responses(status_class).value() == kNever);
        }
    }

    void check_no_tls_handshake_counted() {
        CHECK_MESSAGE(counter(kHandshakesMetricName).value() == kNever,
                      "a plaintext connection has no TLS handshake to count");
        CHECK(counter(kHandshakeFailuresMetricName).value() == kNever);
    }

private:
    MetricsRegistry registry_;
    TestServer fixture_;
};

#if ERIKSLUND_HTTP_TLS
void use_test_certificate(Listener& listener) {
    listener.tls.enabled = true;
    listener.tls.certificate_chain_file = ERIKSLUND_HTTP_TEST_CERTIFICATE_FILE;
    listener.tls.private_key_file = ERIKSLUND_HTTP_TEST_PRIVATE_KEY_FILE;
}
#endif

} // namespace

TEST_CASE("a request the parser refuses is counted as a parse rejection and as a 4xx response") {
    ServerOptions options = loopback_options();
    options.limits.max_body_bytes = kSmallBodyLimitBytes;
    std::string refused_request;
    int refusal_status = 0;
    SUBCASE("a request line that is not one") {
        refused_request = std::string(kMalformedRequestLine);
        refusal_status = kBadRequestStatus;
    }
    SUBCASE("a declared body over the limit") {
        refused_request = simple_request(
            "POST", kSinkRoute, std::format("Content-Length: {}\r\n", kBodyOverTheLimitBytes));
        refusal_status = kContentTooLargeStatus;
    }

    CountedServer server(std::move(options));
    TestClient client;
    REQUIRE(client.connect(server.port()));
    const std::optional<HttpResponse> refusal = client.request(refused_request);
    REQUIRE(refusal.has_value());
    REQUIRE(refusal->status_code == refusal_status);
    REQUIRE(client.wait_for_close(kClosedBound));
    REQUIRE(server.settles());

    server.check_only_rejection_is(kParseReason);
    server.check_only_response_class_is(kClientErrorClass);
    server.check_no_tls_handshake_counted();
}

TEST_CASE("a peer outside the allowlist is counted as a cidr rejection and never as a response") {
    ServerOptions options = loopback_options();
    options.allow_cidrs = {std::string(kAllowedRangeExcludingLoopback)};
    CountedServer server(std::move(options));

    TestClient outsider;
    REQUIRE(outsider.connect(server.port()));
    static_cast<void>(outsider.send_raw(simple_request("GET", kPingRoute)));
    REQUIRE(outsider.wait_for_close(kClosedBound));
    REQUIRE(server.eventually_counts(kCidrReason));

    CHECK(server.counter(kAcceptedMetricName).value() == kOnce);
    server.check_only_rejection_is(kCidrReason);
    server.check_no_response();
    server.check_no_tls_handshake_counted();
}

TEST_CASE("a newcomer refused by a full table and one refused by its own source are counted "
          "apart") {
    ServerOptions options = patient_options();
    std::string_view expected_reason;
    const std::array<const char*, kTwoConnections> holder_sources{kFirstSource, kSecondSource};
    const char* newcomer_source = kThirdSource;
    SUBCASE("the table is full") {
        options.max_connections = kTwoConnections;
        options.max_connections_per_source = kTwoConnections;
        expected_reason = kLimitReason;
    }
    SUBCASE("only the newcomer's source is full") {
        options.max_connections = kRoomyTable;
        options.max_connections_per_source = kOnePerSource;
        newcomer_source = kFirstSource;
        expected_reason = kSourceLimitReason;
    }

    CountedServer server(std::move(options));

    std::array<TestClient, kTwoConnections> holders;
    for (size_t index = 0; index < holders.size(); ++index) {
        REQUIRE(holders[index].connect_from(holder_sources[index], server.port()));
        REQUIRE(holders[index].send_raw(simple_request("GET", kStreamRoute)));
        REQUIRE(holders[index].read_head().has_value());
    }

    TestClient newcomer;
    REQUIRE(newcomer.connect_from(newcomer_source, server.port()));
    REQUIRE(newcomer.wait_for_close(kClosedBound));
    REQUIRE(server.eventually_counts(expected_reason));

    server.check_only_rejection_is(expected_reason);
    server.check_no_tls_handshake_counted();
}

TEST_CASE("a request refused for lack of buffer memory is counted under its own reason") {
    ServerOptions options = patient_options();
    options.max_buffered_request_bytes = kBudgetTooSmallForAnyGrowth;
    options.limits.max_body_bytes = kSmallBodyLimitBytes;
    CountedServer server(std::move(options));

    TestClient client;
    REQUIRE(client.connect(server.port()));
    const std::optional<HttpResponse> refusal = client.request(simple_request(
        "GET", kPingRoute,
        std::format("X-Padding: {}\r\n", std::string(kHeadPastTheInitialBuffer, kPaddingByte))));
    REQUIRE(refusal.has_value());
    REQUIRE(refusal->status_code == kServiceUnavailableStatus);
    REQUIRE(client.wait_for_close(kClosedBound));
    REQUIRE(server.settles());

    server.check_only_rejection_is(kMemoryReason);
    server.check_only_response_class_is(kServerErrorClass);
    server.check_no_tls_handshake_counted();
}

TEST_CASE("a plaintext connection that never speaks is closed without counting a TLS handshake") {
    ServerOptions options = patient_options();
    options.first_byte_timeout = kBriefFirstByteTimeout;
    CountedServer server(std::move(options));

    TestClient silent;
    REQUIRE(silent.connect(server.port()));
    REQUIRE(silent.wait_for_close(kClosedBound));
    REQUIRE(server.settles());

    server.check_no_tls_handshake_counted();
    server.check_no_rejection();
    server.check_no_response();
}

#if ERIKSLUND_HTTP_TLS
TEST_CASE("a TLS handshake that fails or never finishes is counted once as a failure") {
    enum class Peer : uint8_t { SpeaksPlaintext, HangsUpHalfway, StallsHalfway };
    Peer peer = Peer::SpeaksPlaintext;
    ServerOptions options = patient_options();
    use_test_certificate(options.listeners.front());
    SUBCASE("a plaintext request on the TLS port") {}
    SUBCASE("a peer that hangs up halfway through its handshake") { peer = Peer::HangsUpHalfway; }
    SUBCASE("a peer that stalls halfway through its handshake") {
        peer = Peer::StallsHalfway;
        options.handshake_timeout = kBriefHandshakeTimeout;
    }

    CountedServer server(std::move(options));
    const Counter& failures = server.counter(kHandshakeFailuresMetricName);

    TestClient client;
    REQUIRE(client.connect(server.port()));
    switch (peer) {
    case Peer::SpeaksPlaintext:
        static_cast<void>(client.send_raw(simple_request("GET", kPingRoute)));
        REQUIRE(client.wait_for_close(kClosedBound));
        break;
    case Peer::HangsUpHalfway:
        REQUIRE(client.send_raw(kTruncatedTlsRecord));
        client.close();
        break;
    case Peer::StallsHalfway:
        REQUIRE(client.send_raw(kTruncatedTlsRecord));
        REQUIRE(client.wait_for_close(kClosedBound));
        break;
    }

    REQUIRE_MESSAGE(wait_until([&failures] { return failures.value() >= kOnce; }),
                    "a handshake that never completed was not counted as a failure");
    REQUIRE(server.settles());
    CHECK(failures.value() == kOnce);
    CHECK(server.counter(kHandshakesMetricName).value() == kNever);
    server.check_no_rejection();
}
#endif

} // namespace erikslund::http
