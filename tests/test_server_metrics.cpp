
#include <doctest/doctest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "erikslund/http/build_config.hpp"
#include "erikslund/http/metrics.hpp"
#include "erikslund/http/request.hpp"
#include "erikslund/http/response.hpp"
#include "erikslund/http/router.hpp"
#include "erikslund/http/server.hpp"
#include "erikslund/http/sse.hpp"
#include "support/test_client.hpp"

using namespace erikslund::http;

namespace {

using test::HttpResponse;
using test::loopback_options;
using test::simple_request;
using test::TestClient;
using test::TestServer;
using test::wait_until;

constexpr std::string_view kServedPrefix = "served";
constexpr std::string_view kRegisteredHelpText = "unused because the server registers this metric";
constexpr std::string_view kRequestsMetricName = "requests";
constexpr std::string_view kStatusLabelName = "status";
constexpr std::string_view kBytesSentMetricName = "bytes_sent";
constexpr std::string_view kDurationSumMetricName = "request_duration_seconds_sum";
constexpr std::string_view kDurationCountMetricName = "request_duration_seconds_count";
constexpr std::string_view kActiveMetricName = "connections_active";
constexpr std::string_view kHandshakesMetricName = "tls_handshakes";
constexpr std::string_view kHandshakeFailuresMetricName = "tls_handshake_failures";

constexpr std::string_view kOkRoute = "/ok";
constexpr std::string_view kMovedRoute = "/moved";
constexpr std::string_view kMissingRoute = "/missing";
constexpr std::string_view kFailingRoute = "/fails";
constexpr std::string_view kOkBody = "ok\n";

constexpr std::string_view kStreamRoute = "/events";
constexpr std::string_view kStreamedEventName = "tick";
constexpr std::string_view kStreamedPayload = "counted";
constexpr size_t kStreamedEvents = 16;

constexpr int kOkStatus = 200;
constexpr int kFoundStatus = 302;
constexpr int kNotFoundStatus = 404;
constexpr int kInternalServerErrorStatus = 500;

constexpr uint64_t kOnce = 1;
constexpr uint64_t kNever = 0;
constexpr double kFewerThanOneConnection = 0.5;

struct StatusClassProbe {
    std::string_view route;
    int status = 0;
    std::string_view status_class;
};

constexpr auto kOneRequestPerStatusClass = std::to_array<StatusClassProbe>({
    {kOkRoute, kOkStatus, "2xx"},
    {kMovedRoute, kFoundStatus, "3xx"},
    {kMissingRoute, kNotFoundStatus, "4xx"},
    {kFailingRoute, kInternalServerErrorStatus, "5xx"},
});

[[nodiscard]] Router counted_router() {
    Router router;
    router.get(kOkRoute, [](const Request&) { return Response::text(std::string(kOkBody)); });
    router.get(kMovedRoute, [](const Request&) { return Response::redirect(std::string(kOkRoute)); });
    router.get(kFailingRoute, [](const Request&) -> Response {
        throw std::runtime_error("a handler failing on purpose");
    });
    return router;
}

#if ERIKSLUND_HTTP_TLS
void use_test_certificate(Listener& listener) {
    listener.tls.enabled = true;
    listener.tls.certificate_chain_file = ERIKSLUND_HTTP_TEST_CERTIFICATE_FILE;
    listener.tls.private_key_file = ERIKSLUND_HTTP_TEST_PRIVATE_KEY_FILE;
}
#endif

constexpr std::string_view kServicePrefix = "my_service";
constexpr std::string_view kServiceVersion = "1.4.2";

constexpr std::string_view kBuildInfoSeriesName = "my_service_build_info";
constexpr std::string_view kLibraryBuildInfoSeriesName = "my_service_library_build_info";

constexpr std::string_view kLibraryLabelName = "library";
constexpr std::string_view kVersionLabelName = "version";
constexpr std::string_view kLibraryLabelValue = "erikslund-http";

constexpr std::string_view kOtherLibraryName = "erikslund-solo-pool";
constexpr std::string_view kOtherLibraryVersion = "2.0.0";

constexpr std::string_view kInfoValueText = "1";

constexpr std::string_view kHelpLinePrefix = "# HELP ";
constexpr std::string_view kTypeLinePrefix = "# TYPE ";
constexpr std::string_view kGaugeTypeName = "gauge";

constexpr size_t kNoSeries = 0;
constexpr size_t kOneSeries = 1;
constexpr size_t kOneMetadataPair = 1;
constexpr size_t kTwoSeries = 2;

[[nodiscard]] std::vector<std::string> split_lines(std::string_view text) {
    std::vector<std::string> lines;
    while (!text.empty()) {
        const size_t break_position = text.find('\n');
        lines.emplace_back(text.substr(0, break_position));
        if (break_position == std::string_view::npos)
            break;
        text.remove_prefix(break_position + 1);
    }
    return lines;
}

[[nodiscard]] bool has_line(std::string_view exposition, std::string_view wanted) {
    for (const std::string& line : split_lines(exposition))
        if (line == wanted)
            return true;
    return false;
}

[[nodiscard]] size_t series_count(std::string_view exposition, std::string_view series_name) {
    size_t found = 0;
    for (const std::string& line : split_lines(exposition)) {
        if (!std::string_view(line).starts_with(series_name))
            continue;
        const char after = line[series_name.size()];
        if (after == '{' || after == ' ')
            ++found;
    }
    return found;
}

[[nodiscard]] size_t metadata_line_count(std::string_view exposition, std::string_view line_prefix,
                                         std::string_view series_name) {
    const std::string wanted = std::format("{}{} ", line_prefix, series_name);
    size_t found = 0;
    for (const std::string& line : split_lines(exposition))
        if (std::string_view(line).starts_with(wanted))
            ++found;
    return found;
}

[[nodiscard]] std::string info_line(std::string_view series_name, std::string_view labels) {
    return std::format("{}{{{}}} {}", series_name, labels, kInfoValueText);
}

[[nodiscard]] std::string library_labels(std::string_view library, std::string_view version) {
    return std::format("{}=\"{}\",{}=\"{}\"", kLibraryLabelName, library, kVersionLabelName,
                       version);
}

} // namespace

TEST_CASE("install_metrics_leaves_build_info_to_the_service_that_owns_the_registry") {
    REQUIRE_MESSAGE(kVersion != kServiceVersion,
                    "the library and the service must carry different versions for this case to "
                    "be able to tell them apart");

    MetricsRegistry registry{std::string(kServicePrefix)};
    Server server(Router{}, ServerOptions{});
    server.install_metrics(registry);

    const std::string exposition = registry.prometheus();
    CHECK_MESSAGE(series_count(exposition, kBuildInfoSeriesName) == kNoSeries,
                  std::format("build_info belongs to the service, whose version the library cannot "
                              "know:\n{}",
                              exposition));
    CHECK(metadata_line_count(exposition, kHelpLinePrefix, kBuildInfoSeriesName) == kNoSeries);
    CHECK(metadata_line_count(exposition, kTypeLinePrefix, kBuildInfoSeriesName) == kNoSeries);
}

TEST_CASE("the_service_version_is_the_only_build_info_a_scrape_carries_after_install_metrics") {
    MetricsRegistry registry{std::string(kServicePrefix)};
    registry.build_info(std::string(kServiceVersion));
    Server server(Router{}, ServerOptions{});
    server.install_metrics(registry);

    const std::string exposition = registry.prometheus();
    CHECK_MESSAGE(series_count(exposition, kBuildInfoSeriesName) == kOneSeries,
                  std::format("two versions under one metric name is a dashboard that shows "
                              "whichever series it happened to pick:\n{}",
                              exposition));
    CHECK(has_line(exposition, info_line(kBuildInfoSeriesName,
                                         std::format("{}=\"{}\"", kVersionLabelName,
                                                     kServiceVersion))));
}

TEST_CASE("install_metrics_publishes_the_library_version_under_a_name_of_its_own") {
    MetricsRegistry registry{std::string(kServicePrefix)};
    Server server(Router{}, ServerOptions{});
    server.install_metrics(registry);

    const std::string exposition = registry.prometheus();
    CHECK_MESSAGE(has_line(exposition, info_line(kLibraryBuildInfoSeriesName,
                                                 library_labels(kLibraryLabelValue, kVersion))),
                  std::format("the version of the library serving the surface has to stay "
                              "discoverable in a scrape:\n{}",
                              exposition));
    CHECK(has_line(exposition, std::format("{}{} {}", kTypeLinePrefix,
                                           kLibraryBuildInfoSeriesName, kGaugeTypeName)));
}

TEST_CASE("a_second_library_publishing_its_version_is_a_second_series_not_a_second_metric") {
    MetricsRegistry registry{std::string(kServicePrefix)};
    Server server(Router{}, ServerOptions{});
    server.install_metrics(registry);
    registry.library_build_info(std::string(kOtherLibraryName), std::string(kOtherLibraryVersion));

    const std::string exposition = registry.prometheus();
    CHECK(series_count(exposition, kLibraryBuildInfoSeriesName) == kTwoSeries);
    CHECK(has_line(exposition, info_line(kLibraryBuildInfoSeriesName,
                                         library_labels(kOtherLibraryName, kOtherLibraryVersion))));
    CHECK_MESSAGE(metadata_line_count(exposition, kHelpLinePrefix, kLibraryBuildInfoSeriesName) ==
                      kOneMetadataPair,
                  "repeating the metadata per series is what makes a strict parser reject the "
                  "whole document");
    CHECK(metadata_line_count(exposition, kTypeLinePrefix, kLibraryBuildInfoSeriesName) ==
          kOneMetadataPair);
}

TEST_CASE("each response is counted once under its status class with its bytes and service time") {
    MetricsRegistry registry{std::string(kServedPrefix)};
    TestServer fixture(counted_router());
    fixture.server().install_metrics(registry);
    fixture.start();

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    size_t bytes_received = 0;
    const auto exchange_began = std::chrono::steady_clock::now();
    for (const StatusClassProbe& probe : kOneRequestPerStatusClass) {
        CAPTURE(probe.route);
        const std::optional<HttpResponse> response =
            client.request(simple_request("GET", probe.route));
        REQUIRE(response.has_value());
        REQUIRE(response->complete);
        REQUIRE(response->status_code == probe.status);
        bytes_received += response->raw_head.size() + response->body.size();
    }
    const std::chrono::duration<double> exchange_time =
        std::chrono::steady_clock::now() - exchange_began;

    const Counter& timed =
        registry.counter(kDurationCountMetricName, std::string(kRegisteredHelpText));
    REQUIRE_MESSAGE(
        wait_until([&timed] { return timed.value() == kOneRequestPerStatusClass.size(); }),
        std::format("{} of {} responses were timed", timed.value(),
                    kOneRequestPerStatusClass.size()));

    for (const StatusClassProbe& probe : kOneRequestPerStatusClass) {
        CAPTURE(probe.status_class);
        const Counter& requests =
            registry.counter(kRequestsMetricName, std::string(kRegisteredHelpText),
                             {{std::string(kStatusLabelName), std::string(probe.status_class)}});
        CHECK_MESSAGE(requests.value() == kOnce,
                      std::format("one {} response was counted {} times", probe.status_class,
                                  requests.value()));
    }

    const Counter& bytes_sent =
        registry.counter(kBytesSentMetricName, std::string(kRegisteredHelpText));
    CHECK_MESSAGE(bytes_sent.value() == bytes_received,
                  std::format("the server counted {} bytes sent and the client received {}",
                              bytes_sent.value(), bytes_received));

    const Gauge& service_seconds =
        registry.gauge(kDurationSumMetricName, std::string(kRegisteredHelpText));
    CHECK_MESSAGE(service_seconds.value() > 0.0, "the service time of every response was dropped");
    CHECK_MESSAGE(service_seconds.value() <= exchange_time.count(),
                  std::format("{} s of service time were counted for an exchange that took {} s",
                              service_seconds.value(), exchange_time.count()));

    const std::string help(kRegisteredHelpText);
    CHECK_MESSAGE(registry.counter(kHandshakesMetricName, help).value() == kNever,
                  "a plaintext connection has no TLS handshake to count");
    CHECK(registry.counter(kHandshakeFailuresMetricName, help).value() == kNever);
}

TEST_CASE("every byte of a stream is counted as sent exactly as its client receives it") {
    MetricsRegistry registry{std::string(kServedPrefix)};
    SseChannel channel(SseOptions{.heartbeat_interval = std::chrono::seconds::zero(),
                                  .retry_hint = std::chrono::seconds::zero()});
    Router router;
    router.get(kStreamRoute, channel.handler());
    TestServer fixture(std::move(router));
    fixture.server().install_metrics(registry);
    fixture.start();

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(client.send_raw(simple_request("GET", kStreamRoute)));
    const std::optional<HttpResponse> head = client.read_head();
    REQUIRE(head.has_value());
    REQUIRE(head->status_code == kOkStatus);
    REQUIRE(channel.subscriber_count() == 1);

    for (size_t event = 0; event < kStreamedEvents; ++event)
        channel.publish(kStreamedEventName, kStreamedPayload);
    channel.close_all();
    const std::string streamed = client.read_until_closed();
    REQUIRE(client.saw_end_of_stream());

    const Gauge& active = registry.gauge(kActiveMetricName, std::string(kRegisteredHelpText));
    REQUIRE(wait_until([&active] { return active.value() < kFewerThanOneConnection; }));

    const size_t bytes_received = head->raw_head.size() + streamed.size();
    const Counter& bytes_sent =
        registry.counter(kBytesSentMetricName, std::string(kRegisteredHelpText));
    CHECK_MESSAGE(bytes_sent.value() == bytes_received,
                  std::format("the server counted {} bytes sent and the client received {}, of "
                              "which {} were the stream",
                              bytes_sent.value(), bytes_received, streamed.size()));
    CHECK(streamed.contains(kStreamedPayload));
}

#if ERIKSLUND_HTTP_TLS
TEST_CASE("a completed TLS handshake is counted once and never as a failure") {
    MetricsRegistry registry{std::string(kServedPrefix)};
    ServerOptions options = loopback_options();
    use_test_certificate(options.listeners.front());
    TestServer fixture(counted_router(), std::move(options));
    fixture.server().install_metrics(registry);
    fixture.start();

    TestClient client;
    REQUIRE(client.connect_tls(fixture.port()));
    const std::optional<HttpResponse> response = client.request(simple_request("GET", kOkRoute));
    REQUIRE(response.has_value());
    REQUIRE(response->status_code == kOkStatus);

    client.close();
    const Gauge& active = registry.gauge(kActiveMetricName, std::string(kRegisteredHelpText));
    REQUIRE(wait_until([&active] { return active.value() < kFewerThanOneConnection; }));

    const std::string help(kRegisteredHelpText);
    CHECK(registry.counter(kHandshakesMetricName, help).value() == kOnce);
    CHECK(registry.counter(kHandshakeFailuresMetricName, help).value() == kNever);
}
#endif
