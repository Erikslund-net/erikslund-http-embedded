#include <cstddef>
#include <cstdint>
#include <format>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>

#include <doctest/doctest.h>

#include "erikslund/http/request.hpp"
#include "erikslund/http/response.hpp"
#include "erikslund/http/router.hpp"
#include "erikslund/http/server.hpp"
#include "internal/buffer.hpp"
#include "support/http_client.hpp"
#include "support/test_server.hpp"

namespace erikslund::http {
namespace {

using test::HttpResponse;
using test::kLoopbackIpv4;
using test::loopback_options;
using test::simple_request;
using test::started_test_server;
using test::TestClient;
using test::TestServer;
using test::wait_until;

constexpr std::string_view kWildcardIpv4 = "0.0.0.0";
constexpr std::string_view kAddressInUseText = "Address already in use";
constexpr std::string_view kDottedQuadHint = "dotted-quad";
constexpr std::string_view kMappedRuleWithShortPrefix = "::ffff:10.0.0.1/32";

constexpr std::string_view kProbeRoute = "/startup-probe";
constexpr std::string_view kProbeBody = "served\n";
constexpr std::string_view kCloseConnectionField = "Connection: close\r\n";
constexpr int kOkStatus = 200;

constexpr unsigned kMoreThanOneReactor = 2;

constexpr size_t kSmallBufferedRequestBudget = 65'536;

constexpr const char* kKernelTcpTable = "/proc/net/tcp";
constexpr std::string_view kKernelTimeWaitState = "06";

[[nodiscard]] Router probe_router() {
    Router router;
    router.get(kProbeRoute, [](const Request&) { return Response::text(std::string(kProbeBody)); });
    return router;
}

[[nodiscard]] ServerOptions options_on(std::string_view bind_address, uint16_t port) {
    ServerOptions options = loopback_options();
    options.listeners.front().bind_address = std::string(bind_address);
    options.listeners.front().port = port;
    return options;
}

[[nodiscard]] std::string start_refusal(ServerOptions options) {
    TestServer fixture(probe_router(), std::move(options));
    try {
        fixture.start();
    } catch (const ServerError& refusal) {
        return refusal.what();
    }
    return {};
}

void check_serves_probe(uint16_t port) {
    TestClient client;
    REQUIRE(client.connect(port));
    const std::optional<HttpResponse> response = client.request(simple_request("GET", kProbeRoute));
    REQUIRE(response.has_value());
    CHECK(response->status_code == kOkStatus);
    CHECK(response->body == kProbeBody);
}

[[nodiscard]] bool time_wait_socket_holds(uint16_t port) {
    std::ifstream table(kKernelTcpTable);
    const std::string local_port_suffix = std::format(":{:04X}", port);
    for (std::string line; std::getline(table, line);) {
        std::istringstream fields(line);
        std::string slot;
        std::string local_address;
        std::string remote_address;
        std::string state;
        fields >> slot >> local_address >> remote_address >> state;
        if (local_address.ends_with(local_port_suffix) && state == kKernelTimeWaitState)
            return true;
    }
    return false;
}

} // namespace

TEST_CASE("a second server cannot start on a port another server is already serving") {
    REQUIRE_MESSAGE(ServerOptions{}.reuse_port,
                    "the collision has to be detected with the default accept model");

    const auto first = started_test_server(probe_router());
    const uint16_t port = first->port();

    const std::string refusal = start_refusal(options_on(kLoopbackIpv4, port));
    CHECK_MESSAGE(refusal.contains(kAddressInUseText), refusal);
    CHECK_MESSAGE(refusal.contains(std::format("{}:{}", kLoopbackIpv4, port)), refusal);

    check_serves_probe(port);
}

TEST_CASE("a wildcard server cannot start on a port one address is already serving") {
    const auto first = started_test_server(probe_router());

    const std::string refusal = start_refusal(options_on(kWildcardIpv4, first->port()));
    CHECK_MESSAGE(refusal.contains(kAddressInUseText), refusal);
}

TEST_CASE("a server with reuse_port disabled cannot start on a port already being served") {
    const auto first = started_test_server(probe_router());

    ServerOptions second = options_on(kLoopbackIpv4, first->port());
    second.reuse_port = false;
    const std::string refusal = start_refusal(std::move(second));
    CHECK_MESSAGE(refusal.contains(kAddressInUseText), refusal);
}

TEST_CASE("a restart takes its port back while old connections still sit in time wait") {
    uint16_t port = 0;
    {
        const auto previous = started_test_server(probe_router());
        port = previous->port();

        TestClient client;
        REQUIRE(client.connect(port));
        const std::optional<HttpResponse> response =
            client.request(simple_request("GET", kProbeRoute, kCloseConnectionField));
        REQUIRE(response.has_value());
        // The server has to close first for the TIME_WAIT to land on its own port.
        REQUIRE(client.wait_for_close());
        client.close();
    }
    REQUIRE_MESSAGE(wait_until([port] { return time_wait_socket_holds(port); }),
                    "the restart is only meaningful with a TIME_WAIT socket on the port");

    ServerOptions restarted = options_on(kLoopbackIpv4, port);
    restarted.worker_threads = kMoreThanOneReactor;
    const auto fixture = started_test_server(probe_router(), std::move(restarted));
    CHECK(fixture->port() == port);
    check_serves_probe(port);
}

TEST_CASE("two servers asking for ephemeral ports both start on ports of their own") {
    const auto first = started_test_server(probe_router());
    const auto second = started_test_server(probe_router());

    CHECK(first->port() != second->port());
    check_serves_probe(first->port());
    check_serves_probe(second->port());
}

TEST_CASE("start explains why a mapped allow list rule with a short prefix is refused") {
    ServerOptions options = loopback_options();
    options.allow_cidrs = {std::string(kMappedRuleWithShortPrefix)};
    const std::string refusal = start_refusal(std::move(options));
    CHECK_MESSAGE(refusal.contains(kDottedQuadHint), refusal);
}

TEST_CASE("start refuses a body limit that no request could ever be granted the budget for") {
    ServerOptions options = loopback_options();
    options.max_buffered_request_bytes = kSmallBufferedRequestBudget;
    options.limits.max_body_bytes = kSmallBufferedRequestBudget + internal::kInitialBufferBytes;
    const std::string refusal = start_refusal(std::move(options));
    CHECK_MESSAGE(refusal.contains("max_body_bytes"), refusal);
    CHECK_MESSAGE(refusal.contains("max_buffered_request_bytes"), refusal);
}

} // namespace erikslund::http
