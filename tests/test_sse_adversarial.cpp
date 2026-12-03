#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <unistd.h>

#include <doctest/doctest.h>

#include "erikslund/http/build_config.hpp"
#include "erikslund/http/observability.hpp"
#include "erikslund/http/peer_address.hpp"
#include "erikslund/http/request.hpp"
#include "erikslund/http/response.hpp"
#include "erikslund/http/router.hpp"
#include "erikslund/http/server.hpp"
#include "erikslund/http/sse.hpp"
#include "erikslund/http/status.hpp"
#include "erikslund/http/tls.hpp"
#include "support/test_server.hpp"

namespace erikslund::http {
namespace {

using test::loopback_options;
using test::simple_request;
using test::started_test_server;
using test::TestClient;
using test::wait_until;

constexpr std::string_view kEventsRoute = "/events";
constexpr std::string_view kHealthzRoute = "/healthz";

constexpr int kOkStatus = 200;

constexpr size_t kIpv4MappedMarkerOffset = 10;
constexpr size_t kIpv4AddressOffset = 12;
constexpr uint8_t kIpv4MappedMarker = 0xFF;
constexpr uint8_t kUniqueLocalFirstByte = 0xFD;
constexpr unsigned kIpv4Slash24 = kIpv4MappedPrefixBits + 24;
constexpr unsigned kIpv6Slash64 = 64;

constexpr const char* kGreedyHost = "127.0.0.2";
constexpr const char* kNeighbourHost = "127.0.0.3";
constexpr const char* kHostInSubnetA = "127.0.5.2";
constexpr const char* kOtherHostInSubnetA = "127.0.5.3";
constexpr const char* kHostInSubnetB = "127.0.6.2";

constexpr int kTinyReceiveBufferBytes = 2'048;

constexpr size_t kWindowFillingEvents = 16;
constexpr size_t kWindowFillingEventBytes = 512;

constexpr std::string_view kTickEvent = "tick";
constexpr std::string_view kTickPayload = "1";

constexpr std::chrono::seconds kFastestHeartbeat{1};
constexpr std::chrono::seconds kDistinctiveRetryHint{7};

constexpr std::chrono::milliseconds kHeartbeatedStreamIdleTimeout{2'500};

constexpr std::chrono::milliseconds kBriefStreamIdleTimeout{400};
constexpr std::chrono::milliseconds kStreamPublishInterval{100};

constexpr std::chrono::milliseconds kClientReadPoll{5};
constexpr int kStreamReclaimIdleBudgets = 4;
constexpr int kStreamSurvivalIdleBudgets = 5;

constexpr std::string_view kNeverReadingHostPrefix = "127.0.1.";
constexpr const char* kFurtherHost = "127.0.2.1";
constexpr size_t kHostsThatFillTheChannel =
    kDefaultMaxSubscribers / kDefaultMaxSubscribersPerSource;
constexpr size_t kTwiceTheHostsThatFillTheChannel = 2 * kHostsThatFillTheChannel;

constexpr size_t kReconnectRounds = kDefaultMaxSubscribersPerSource + 2;

constexpr std::chrono::milliseconds kDisplacementSettle{500};

constexpr std::chrono::milliseconds kHangUpNoticedBound{3'000};
static_assert(kHangUpNoticedBound < kDefaultHeartbeatInterval / 2);
static_assert(kHangUpNoticedBound < kDefaultStreamIdleTimeout / 2);

constexpr unsigned kSingleConnectionTable = 1;
constexpr std::string_view kHealthzBody = "ok\n";

enum class SubscriberTransport : uint8_t { Plaintext, Tls, UnixDomain };

[[nodiscard]] SseOptions quiet_options() {
    return SseOptions{.heartbeat_interval = std::chrono::seconds::zero(),
                      .retry_hint = std::chrono::seconds::zero()};
}

[[nodiscard]] bool still_subscribed(const Response& response) {
    REQUIRE(response.is_stream());
    std::string drained;
    StreamSource::Pull outcome = StreamSource::Pull::Wrote;
    while (outcome == StreamSource::Pull::Wrote)
        outcome = response.stream_source()->pull(drained);
    return outcome != StreamSource::Pull::Finished;
}

[[nodiscard]] PeerAddress ipv4_peer(uint8_t third_octet, uint8_t last_octet) {
    constexpr uint8_t kFirstOctet = 10;
    constexpr uint8_t kSecondOctet = 0;
    PeerAddress peer;
    peer.is_v4 = true;
    peer.bytes[kIpv4MappedMarkerOffset] = kIpv4MappedMarker;
    peer.bytes[kIpv4MappedMarkerOffset + 1] = kIpv4MappedMarker;
    peer.bytes[kIpv4AddressOffset] = kFirstOctet;
    peer.bytes[kIpv4AddressOffset + 1] = kSecondOctet;
    peer.bytes[kIpv4AddressOffset + 2] = third_octet;
    peer.bytes[kIpv4AddressOffset + 3] = last_octet;
    return peer;
}

[[nodiscard]] PeerAddress ipv6_peer(uint8_t network_byte, uint8_t host_byte) {
    constexpr size_t kLastNetworkByte = 7;
    constexpr size_t kLastHostByte = 15;
    PeerAddress peer;
    peer.bytes[0] = kUniqueLocalFirstByte;
    peer.bytes[kLastNetworkByte] = network_byte;
    peer.bytes[kLastHostByte] = host_byte;
    return peer;
}

[[nodiscard]] Response subscribe_from(const Handler& handler, const PeerAddress& peer) {
    const std::string wire =
        std::format("GET {} HTTP/1.1\r\nHost: box.lan\r\n\r\n", kEventsRoute);
    auto parsed = parse_request(wire, RequestLimits{});
    REQUIRE_MESSAGE(parsed.has_value(), "the test's own request bytes must parse");
    parsed->request.set_peer(peer);
    return handler(parsed->request);
}

void fill_the_window_of_a_peer_that_reads_nothing(SseChannel& channel) {
    const std::string payload(kWindowFillingEventBytes, 'x');
    for (size_t event = 0; event < kWindowFillingEvents; ++event)
        channel.publish(kTickEvent, payload);
}

[[nodiscard]] std::optional<int> subscribe_over_tcp(TestClient& client, const char* source_host,
                                                    uint16_t port,
                                                    std::string_view route = kEventsRoute) {
    if (!client.connect_from(source_host, port) ||
        !client.send_raw(simple_request("GET", route)))
        return std::nullopt;
    const std::optional<test::HttpResponse> head = client.read_head();
    if (!head.has_value())
        return std::nullopt;
    return head->status_code;
}

TEST_CASE("one source cannot take every subscriber slot however many it asks for") {
    SseChannel channel(quiet_options());
    const Handler handler = channel.handler();
    const PeerAddress greedy = ipv4_peer(0, 1);

    std::vector<Response> asked;
    for (size_t attempt = 0; attempt < kDefaultMaxSubscribers; ++attempt)
        asked.push_back(subscribe_from(handler, greedy));

    CHECK(channel.subscriber_count() == kDefaultMaxSubscribersPerSource);
    for (size_t index = 0; index < asked.size(); ++index) {
        CAPTURE(index);
        REQUIRE_MESSAGE(asked[index].is_stream(),
                        "a source refused at its limit can be locked out by its own stale "
                        "subscriptions");
        const bool among_the_newest = index >= asked.size() - kDefaultMaxSubscribersPerSource;
        CHECK_MESSAGE(still_subscribed(asked[index]) == among_the_newest,
                      "a source at its limit keeps its newest subscriptions and pays with its "
                      "oldest");
    }

    const Response neighbour = subscribe_from(handler, ipv4_peer(0, 2));
    CHECK_MESSAGE(neighbour.is_stream(),
                  "a host at its own limit must leave the rest of the channel to everyone else");
    CHECK(channel.subscriber_count() == kDefaultMaxSubscribersPerSource + 1);
}

TEST_CASE("a source at its limit displaces its own oldest subscriber and nobody else's") {
    constexpr size_t kTwoPerSource = 2;
    SseOptions options = quiet_options();
    options.max_subscribers_per_source = kTwoPerSource;
    SseChannel channel(options);
    const Handler handler = channel.handler();
    const PeerAddress crowded = ipv4_peer(0, 2);

    const Response bystander = subscribe_from(handler, ipv4_peer(0, 1));
    const Response oldest = subscribe_from(handler, crowded);
    const Response newer = subscribe_from(handler, crowded);
    REQUIRE(bystander.is_stream());
    REQUIRE(oldest.is_stream());
    REQUIRE(newer.is_stream());

    const Response newcomer = subscribe_from(handler, crowded);
    CHECK_MESSAGE(newcomer.is_stream(),
                  "a source refused at its limit can be locked out by its own stale subscriptions");
    CHECK_FALSE_MESSAGE(still_subscribed(oldest), "the source at its limit kept its oldest");
    CHECK(still_subscribed(newer));
    CHECK_MESSAGE(still_subscribed(bystander),
                  "a source at its own limit pushed out another source's subscriber, although it "
                  "is the oldest in the channel");
    CHECK(channel.subscriber_count() == kTwoPerSource + 1);
}

TEST_CASE("a newcomer to a full channel displaces the oldest subscriber of the busiest source") {
    constexpr size_t kCeiling = 4;
    constexpr size_t kBusySubscriptions = 3;
    SseOptions options = quiet_options();
    options.max_subscribers = kCeiling;
    SseChannel channel(options);
    const Handler handler = channel.handler();

    const Response lone = subscribe_from(handler, ipv4_peer(0, 1));
    std::vector<Response> busy;
    for (size_t subscription = 0; subscription < kBusySubscriptions; ++subscription)
        busy.push_back(subscribe_from(handler, ipv4_peer(0, 2)));
    REQUIRE(channel.subscriber_count() == kCeiling);

    const Response first_newcomer = subscribe_from(handler, ipv4_peer(0, 3));
    CHECK_MESSAGE(first_newcomer.is_stream(),
                  "a full channel turned away a source holding nothing while another held three");
    CHECK_FALSE(still_subscribed(busy[0]));
    CHECK(still_subscribed(busy[1]));

    const Response second_newcomer = subscribe_from(handler, ipv4_peer(0, 4));
    CHECK(second_newcomer.is_stream());
    CHECK_FALSE(still_subscribed(busy[1]));
    CHECK(still_subscribed(busy[2]));

    CHECK_MESSAGE(still_subscribed(lone),
                  "a source holding one subscriber was displaced while another held more, only "
                  "because its subscriber was the oldest");
    CHECK(channel.subscriber_count() == kCeiling);
}

TEST_CASE("a newcomer to a full channel whose source holds as many as any other is told to come "
          "back later") {
    constexpr size_t kCeiling = 2;
    SseOptions options = quiet_options();
    options.max_subscribers = kCeiling;
    options.retry_hint = kDistinctiveRetryHint;
    SseChannel channel(options);
    const Handler handler = channel.handler();
    const PeerAddress peer = ipv4_peer(0, 1);

    const Response held = subscribe_from(handler, peer);
    const Response other = subscribe_from(handler, ipv4_peer(0, 2));
    REQUIRE(held.is_stream());
    REQUIRE(other.is_stream());

    const Response refused = subscribe_from(handler, peer);
    CHECK_FALSE(refused.is_stream());
    CHECK(refused.status() == Status::ServiceUnavailable);
    REQUIRE(refused.headers().contains("Retry-After"));
    CHECK(refused.headers().at("Retry-After") == std::to_string(kDistinctiveRetryHint.count()));
    CHECK_MESSAGE(still_subscribed(held),
                  "a source no smaller than any other displaced someone to get in");
    CHECK(still_subscribed(other));
}

TEST_CASE("a subscriber that leaves gives its slot back to its source") {
    constexpr size_t kCeiling = 2;
    SseOptions options = quiet_options();
    options.max_subscribers = kCeiling;
    SseChannel channel(options);
    const Handler handler = channel.handler();
    const PeerAddress peer = ipv4_peer(0, 1);

    const Response first = subscribe_from(handler, peer);
    const Response other = subscribe_from(handler, ipv4_peer(0, 2));
    REQUIRE(first.is_stream());
    REQUIRE(other.is_stream());
    REQUIRE_FALSE(subscribe_from(handler, peer).is_stream());

    first.stream_source()->on_detached();

    CHECK(subscribe_from(handler, peer).is_stream());
    CHECK(still_subscribed(other));
}

TEST_CASE("a displaced subscriber is still sent what was queued for it and then finishes") {
    SseOptions options = quiet_options();
    options.max_subscribers_per_source = 1;
    SseChannel channel(options);
    const Handler handler = channel.handler();
    const PeerAddress peer = ipv4_peer(0, 1);

    const Response displaced = subscribe_from(handler, peer);
    REQUIRE(displaced.is_stream());
    channel.publish("", "last");

    const Response successor = subscribe_from(handler, peer);
    REQUIRE(successor.is_stream());

    std::string out;
    CHECK(displaced.stream_source()->pull(out) == StreamSource::Pull::Wrote);
    CHECK_MESSAGE(out == "data: last\n\n",
                  "a displaced subscriber must end the way close_all() ends one, with its queue "
                  "delivered");
    CHECK(displaced.stream_source()->pull(out) == StreamSource::Pull::Finished);
    CHECK(still_subscribed(successor));
}

TEST_CASE("every address inside a configured ipv4 prefix is one source") {
    SseOptions options = quiet_options();
    options.max_subscribers_per_source = 1;
    SseChannel channel(options);
    const Handler handler = channel.handler();

    PeerAddress host = ipv4_peer(5, 1);
    host.source_prefix_bits = kIpv4Slash24;
    PeerAddress same_subnet = ipv4_peer(5, 2);
    same_subnet.source_prefix_bits = kIpv4Slash24;
    PeerAddress other_subnet = ipv4_peer(6, 1);
    other_subnet.source_prefix_bits = kIpv4Slash24;

    const Response held = subscribe_from(handler, host);
    REQUIRE(held.is_stream());
    const Response neighbour = subscribe_from(handler, same_subnet);
    REQUIRE(neighbour.is_stream());
    CHECK_MESSAGE(!still_subscribed(held),
                  "two hosts in one /24 are one source, so the second pays with the first's slot");
    const Response elsewhere = subscribe_from(handler, other_subnet);
    REQUIRE(elsewhere.is_stream());
    CHECK(still_subscribed(neighbour));
    CHECK(channel.subscriber_count() == 2);
}

TEST_CASE("every address inside a configured ipv6 prefix is one source") {
    SseOptions options = quiet_options();
    options.max_subscribers_per_source = 1;
    SseChannel channel(options);
    const Handler handler = channel.handler();

    PeerAddress host = ipv6_peer(1, 1);
    host.source_prefix_bits = kIpv6Slash64;
    PeerAddress same_network = ipv6_peer(1, 2);
    same_network.source_prefix_bits = kIpv6Slash64;
    PeerAddress other_network = ipv6_peer(2, 1);
    other_network.source_prefix_bits = kIpv6Slash64;

    const Response held = subscribe_from(handler, host);
    REQUIRE(held.is_stream());
    const Response neighbour = subscribe_from(handler, same_network);
    REQUIRE(neighbour.is_stream());
    CHECK_MESSAGE(!still_subscribed(held),
                  "two hosts in one /64 are one source, so the second pays with the first's slot");
    const Response elsewhere = subscribe_from(handler, other_network);
    REQUIRE(elsewhere.is_stream());
    CHECK(still_subscribed(neighbour));
    CHECK(channel.subscriber_count() == 2);
}

TEST_CASE("an address accepted without a configured prefix is a source of its own") {
    SseOptions options = quiet_options();
    options.max_subscribers_per_source = 1;
    SseChannel channel(options);
    const Handler handler = channel.handler();

    const Response first = subscribe_from(handler, ipv4_peer(0, 1));
    const Response second = subscribe_from(handler, ipv4_peer(0, 2));
    REQUIRE(first.is_stream());
    REQUIRE(second.is_stream());
    CHECK_MESSAGE(still_subscribed(first),
                  "two addresses with no prefix configured are two sources, so neither pays for "
                  "the other");
}

TEST_CASE("unix domain peers have no source to count against") {
    SseChannel channel(quiet_options());
    const Handler handler = channel.handler();
    PeerAddress local;
    local.is_unix = true;

    std::vector<Response> held;
    for (size_t attempt = 0; attempt < kDefaultMaxSubscribersPerSource + 1; ++attempt) {
        Response response = subscribe_from(handler, local);
        REQUIRE(response.is_stream());
        held.push_back(std::move(response));
    }
    CHECK(channel.subscriber_count() == kDefaultMaxSubscribersPerSource + 1);
    for (const Response& response : held)
        CHECK(still_subscribed(response));
}

TEST_CASE("unix domain subscribers are never displaced and take room only from tcp sources") {
    constexpr size_t kCeiling = 2;
    SseOptions options = quiet_options();
    options.max_subscribers = kCeiling;
    SseChannel channel(options);
    const Handler handler = channel.handler();
    PeerAddress local;
    local.is_unix = true;

    const Response first_local = subscribe_from(handler, local);
    const Response remote = subscribe_from(handler, ipv4_peer(0, 1));
    REQUIRE(first_local.is_stream());
    REQUIRE(remote.is_stream());

    const Response remote_newcomer = subscribe_from(handler, ipv4_peer(0, 2));
    CHECK(remote_newcomer.is_stream());
    CHECK_FALSE(still_subscribed(remote));
    CHECK_MESSAGE(still_subscribed(first_local),
                  "a unix domain subscriber has no source to be charged to, so it is never the one "
                  "displaced");

    const Response second_local = subscribe_from(handler, local);
    CHECK_MESSAGE(second_local.is_stream(),
                  "a unix domain newcomer to a full channel takes the room of a tcp subscriber");
    CHECK_FALSE(still_subscribed(remote_newcomer));
    CHECK(still_subscribed(first_local));

    const Response third_local = subscribe_from(handler, local);
    CHECK_FALSE_MESSAGE(third_local.is_stream(),
                        "a channel of unix domain subscribers has nobody to displace");
    CHECK(third_local.status() == Status::ServiceUnavailable);
    CHECK_FALSE(subscribe_from(handler, ipv4_peer(0, 3)).is_stream());
    CHECK(still_subscribed(first_local));
    CHECK(still_subscribed(second_local));
}

TEST_CASE("a per source limit of zero answers every tcp subscriber 503 and still admits a unix "
          "domain one") {
    constexpr size_t kRefuseEveryTcpPeer = 0;
    SseOptions options = quiet_options();
    options.max_subscribers_per_source = kRefuseEveryTcpPeer;
    SseChannel channel(options);
    const Handler handler = channel.handler();
    PeerAddress local;
    local.is_unix = true;

    const std::array remote_peers{ipv4_peer(0, 1), ipv4_peer(0, 2), ipv6_peer(1, 1)};
    for (const PeerAddress& remote : remote_peers) {
        const Response refused = subscribe_from(handler, remote);
        CHECK_FALSE_MESSAGE(refused.is_stream(), "a per source limit of zero admitted a tcp peer");
        CHECK(refused.status() == Status::ServiceUnavailable);
    }
    CHECK(channel.subscriber_count() == 0);

    const Response local_subscriber = subscribe_from(handler, local);
    CHECK_MESSAGE(local_subscriber.is_stream(),
                  "a unix domain peer has no source, so no per source limit can refuse it");
    CHECK(still_subscribed(local_subscriber));

    const Response beside_a_subscriber = subscribe_from(handler, ipv4_peer(0, 3));
    CHECK_FALSE_MESSAGE(beside_a_subscriber.is_stream(),
                        "a tcp peer was admitted once the channel held someone it could displace");
    CHECK(beside_a_subscriber.status() == Status::ServiceUnavailable);
    CHECK(still_subscribed(local_subscriber));
    CHECK(channel.subscriber_count() == 1);
}

TEST_CASE("the channel ceiling still binds when every subscriber is from a different source") {
    constexpr size_t kCeiling = 3;
    SseOptions options = quiet_options();
    options.max_subscribers = kCeiling;
    SseChannel channel(options);
    const Handler handler = channel.handler();

    std::vector<Response> held;
    for (uint8_t host = 1; host <= kCeiling; ++host) {
        Response response = subscribe_from(handler, ipv4_peer(0, host));
        REQUIRE(response.is_stream());
        held.push_back(std::move(response));
    }

    const Response newcomer = subscribe_from(handler, ipv4_peer(0, kCeiling + 1));
    CHECK(newcomer.is_stream());
    CHECK_MESSAGE(channel.subscriber_count() == kCeiling,
                  "admitting a newcomer to a full channel has to cost someone their subscription");
    CHECK_FALSE_MESSAGE(subscribe_from(handler, ipv4_peer(0, 2)).is_stream(),
                        "a source holding as many as any other has no claim on another's slot");
    CHECK(channel.subscriber_count() == kCeiling);
}

TEST_CASE("one host cannot lock another out of a channel behind a real listener") {
    SseChannel channel(quiet_options());
    Router router;
    router.get(std::string(kEventsRoute), channel.handler());
    const auto fixture = started_test_server(std::move(router));

    std::vector<TestClient> holders(kDefaultMaxSubscribers);
    for (TestClient& holder : holders)
        REQUIRE(subscribe_over_tcp(holder, kGreedyHost, fixture->port()) == kOkStatus);
    CHECK(channel.subscriber_count() == kDefaultMaxSubscribersPerSource);
    CHECK_MESSAGE(holders.front().wait_for_close(),
                  "a displaced subscriber's connection has to end, or its browser never "
                  "reconnects");
    CHECK_FALSE(holders.back().wait_for_close(kDisplacementSettle));

    TestClient neighbour;
    const std::optional<int> status =
        subscribe_over_tcp(neighbour, kNeighbourHost, fixture->port());
    REQUIRE(status.has_value());
    CHECK_MESSAGE(*status == kOkStatus,
                  "every other client of the channel was locked out by one host's idle sockets");
}

TEST_CASE("hosts that never read cannot keep a further host out of a channel behind a real "
          "listener") {
    size_t holding_hosts = 0;
    SUBCASE("as many hosts as it takes to fill the channel") {
        holding_hosts = kHostsThatFillTheChannel;
    }
    SUBCASE("twice as many hosts as it takes to fill the channel") {
        holding_hosts = kTwiceTheHostsThatFillTheChannel;
    }
    CAPTURE(holding_hosts);

    SseChannel channel;
    Router router;
    router.get(std::string(kEventsRoute), channel.handler());
    const auto fixture = started_test_server(std::move(router));

    std::vector<std::string> hosts;
    for (size_t host = 1; host <= holding_hosts; ++host)
        hosts.push_back(std::format("{}{}", kNeverReadingHostPrefix, host));

    // Small heartbeats can still be ACKed after the application stops reading.
    std::vector<TestClient> holders;
    holders.reserve(holding_hosts * (kDefaultMaxSubscribersPerSource + kReconnectRounds));
    for (const std::string& host : hosts)
        for (size_t attempt = 0; attempt < kDefaultMaxSubscribersPerSource; ++attempt)
            REQUIRE(subscribe_over_tcp(holders.emplace_back(), host.c_str(), fixture->port())
                        .has_value());
    REQUIRE(channel.subscriber_count() == kDefaultMaxSubscribers);

    TestClient further;
    const std::optional<int> status = subscribe_over_tcp(further, kFurtherHost, fixture->port());
    REQUIRE(status.has_value());
    REQUIRE_MESSAGE(*status == kOkStatus,
                    std::format("{} hosts that never read held every subscriber slot",
                                holding_hosts));

    size_t readmitted = 0;
    for (size_t round = 0; round < kReconnectRounds; ++round)
        for (const std::string& host : hosts)
            readmitted +=
                subscribe_over_tcp(holders.emplace_back(), host.c_str(), fixture->port()) ==
                        kOkStatus
                    ? 1
                    : 0;
    REQUIRE_MESSAGE(readmitted > 0,
                    "no holder got back in, so nobody was displaced and the check below proves "
                    "nothing");
    CHECK(channel.subscriber_count() == kDefaultMaxSubscribers);
    CHECK_FALSE_MESSAGE(further.wait_for_close(kDisplacementSettle),
                        "a host holding one subscriber was displaced while others held more");
}

TEST_CASE("the channel counts sources with the prefixes the server was configured with") {
    constexpr unsigned kSlash24InIpv4Bits = 24;

    SseOptions sse_options = quiet_options();
    sse_options.max_subscribers_per_source = 1;
    SseChannel channel(sse_options);
    Router router;
    router.get(std::string(kEventsRoute), channel.handler());

    ServerOptions options = loopback_options();
    options.source_ipv4_prefix_bits = kSlash24InIpv4Bits;
    const auto fixture = started_test_server(std::move(router), std::move(options));

    TestClient first;
    TestClient same_subnet;
    TestClient other_subnet;
    REQUIRE(subscribe_over_tcp(first, kHostInSubnetA, fixture->port()) == kOkStatus);
    REQUIRE(subscribe_over_tcp(same_subnet, kOtherHostInSubnetA, fixture->port()) == kOkStatus);
    CHECK_MESSAGE(channel.subscriber_count() == 1,
                  "the server's /24 makes both hosts one source, so the second pays with the "
                  "first's subscription");
    CHECK(first.wait_for_close());
    REQUIRE(subscribe_over_tcp(other_subnet, kHostInSubnetB, fixture->port()) == kOkStatus);
    CHECK(channel.subscriber_count() == 2);
}

TEST_CASE("the status page event route limits a host the same way") {
    SseChannel channel(quiet_options());
    Router router;
    ObservabilityOptions observability;
    observability.service_name = "status";
    observability.version = "1";
    observability.live = &channel;
    mount_observability(router, std::move(observability));
    const auto fixture = started_test_server(std::move(router));

    std::vector<TestClient> holders(kDefaultMaxSubscribersPerSource);
    for (TestClient& holder : holders)
        REQUIRE(subscribe_over_tcp(holder, kGreedyHost, fixture->port()) == kOkStatus);

    TestClient over_the_limit;
    CHECK(subscribe_over_tcp(over_the_limit, kGreedyHost, fixture->port()) == kOkStatus);
    CHECK_MESSAGE(channel.subscriber_count() == kDefaultMaxSubscribersPerSource,
                  "a host past its limit has to pay with its own oldest subscription");

    TestClient neighbour;
    CHECK_MESSAGE(subscribe_over_tcp(neighbour, kNeighbourHost, fixture->port()) == kOkStatus,
                  "live updates on the status page depend on the same subscriber slots");

    TestClient probe;
    CHECK_MESSAGE(subscribe_over_tcp(probe, kGreedyHost, fixture->port(), kHealthzRoute) ==
                      kOkStatus,
                  "a host at its subscriber limit must keep every other route");
}

TEST_CASE("a subscriber whose window has closed is dropped although heartbeats keep leaving") {
    SseChannel channel(SseOptions{.heartbeat_interval = kFastestHeartbeat,
                                  .retry_hint = std::chrono::seconds::zero()});
    Router router;
    router.get(std::string(kEventsRoute), channel.handler());

    ServerOptions options = loopback_options();
    options.stream_idle_timeout = kHeartbeatedStreamIdleTimeout;
    const auto fixture = started_test_server(std::move(router), std::move(options));

    TestClient client;
    client.limit_receive_buffer(kTinyReceiveBufferBytes);
    REQUIRE(client.connect(fixture->port()));
    REQUIRE(client.send_raw(simple_request("GET", kEventsRoute)));
    REQUIRE(client.read_head().has_value());
    REQUIRE(channel.subscriber_count() == 1);

    fill_the_window_of_a_peer_that_reads_nothing(channel);

    const bool dropped = wait_until([&channel] { return channel.subscriber_count() == 0; },
                                    kHeartbeatedStreamIdleTimeout * kStreamReclaimIdleBudgets);
    CHECK_MESSAGE(dropped,
                  "a heartbeat accepted by the kernel renewed the liveness deadline of a peer "
                  "that had stopped taking any bytes, so its subscriber slot is held for ever");
}

TEST_CASE("a subscriber that pauses while its window is open counts as making progress") {
    SseChannel channel(quiet_options());
    Router router;
    router.get(std::string(kEventsRoute), channel.handler());

    ServerOptions options = loopback_options();
    options.stream_idle_timeout = kBriefStreamIdleTimeout;
    const auto fixture = started_test_server(std::move(router), std::move(options));

    TestClient client;
    REQUIRE(client.connect(fixture->port()));
    REQUIRE(client.send_raw(simple_request("GET", kEventsRoute)));
    REQUIRE(client.read_head().has_value());
    REQUIRE(channel.subscriber_count() == 1);

    const auto until = std::chrono::steady_clock::now() +
                       kBriefStreamIdleTimeout * kStreamSurvivalIdleBudgets;
    while (std::chrono::steady_clock::now() < until) {
        channel.publish(kTickEvent, kTickPayload);
        std::this_thread::sleep_for(kStreamPublishInterval);
    }

    CHECK_MESSAGE(channel.subscriber_count() == 1,
                  "the peer's kernel acknowledged every byte, so nothing says this client is gone");
}

TEST_CASE("a slow reader with bytes always queued for it counts as making progress") {
    constexpr size_t kBacklogEvents = 48;
    constexpr size_t kBacklogEventBytes = 1'024;
    constexpr std::chrono::milliseconds kReadInterval{50};

    SseChannel channel(quiet_options());
    Router router;
    router.get(std::string(kEventsRoute), channel.handler());

    ServerOptions options = loopback_options();
    options.stream_idle_timeout = kBriefStreamIdleTimeout;
    const auto fixture = started_test_server(std::move(router), std::move(options));

    TestClient client;
    client.limit_receive_buffer(kTinyReceiveBufferBytes);
    REQUIRE(client.connect(fixture->port()));
    REQUIRE(client.send_raw(simple_request("GET", kEventsRoute)));
    REQUIRE(client.read_head().has_value());
    REQUIRE(channel.subscriber_count() == 1);

    const std::string backlog_event(kBacklogEventBytes, 'x');
    for (size_t event = 0; event < kBacklogEvents; ++event)
        channel.publish(kTickEvent, backlog_event);

    const auto until = std::chrono::steady_clock::now() +
                       kBriefStreamIdleTimeout * kStreamSurvivalIdleBudgets;
    while (std::chrono::steady_clock::now() < until) {
        channel.publish(kTickEvent, kTickPayload);
        std::this_thread::sleep_for(kReadInterval);
        static_cast<void>(client.read_some(kClientReadPoll));
    }

    CHECK_MESSAGE(channel.subscriber_count() == 1,
                  "the send queue never emptied but kept shrinking, which is a slow reader and "
                  "not a stalled one");
}

#if ERIKSLUND_HTTP_TLS

[[nodiscard]] ServerOptions tls_loopback_options() {
    ServerOptions options = loopback_options();
    options.listeners.front().tls.enabled = true;
    options.listeners.front().tls.certificate_chain_file = ERIKSLUND_HTTP_TEST_CERTIFICATE_FILE;
    options.listeners.front().tls.private_key_file = ERIKSLUND_HTTP_TEST_PRIVATE_KEY_FILE;
    return options;
}

TEST_CASE("a tls subscriber whose window has closed is dropped the same way") {
    SseChannel channel(quiet_options());
    Router router;
    router.get(std::string(kEventsRoute), channel.handler());

    ServerOptions options = tls_loopback_options();
    options.stream_idle_timeout = kBriefStreamIdleTimeout;
    const auto fixture = started_test_server(std::move(router), std::move(options));

    TestClient client;
    client.limit_receive_buffer(kTinyReceiveBufferBytes);
    REQUIRE(client.connect_tls(fixture->port()));
    REQUIRE(client.send_raw(simple_request("GET", kEventsRoute)));
    REQUIRE(client.read_head().has_value());
    REQUIRE(channel.subscriber_count() == 1);

    fill_the_window_of_a_peer_that_reads_nothing(channel);

    std::jthread publisher([&channel](const std::stop_token& stop) {
        while (!stop.stop_requested()) {
            channel.publish(kTickEvent, kTickPayload);
            std::this_thread::sleep_for(kStreamPublishInterval);
        }
    });

    const bool dropped = wait_until([&channel] { return channel.subscriber_count() == 0; },
                                    kBriefStreamIdleTimeout * kStreamSurvivalIdleBudgets * 2);
    publisher.request_stop();
    publisher.join();

    CHECK_MESSAGE(dropped,
                  "the kernel queue holds ciphertext, so a stall has to be seen through TLS too");
}

TEST_CASE("a tls subscriber that keeps reading outlives the budget that reclaims a stalled one") {
    SseChannel channel(quiet_options());
    Router router;
    router.get(std::string(kEventsRoute), channel.handler());

    ServerOptions options = tls_loopback_options();
    options.stream_idle_timeout = kBriefStreamIdleTimeout;
    const auto fixture = started_test_server(std::move(router), std::move(options));

    TestClient client;
    REQUIRE(client.connect_tls(fixture->port()));
    REQUIRE(client.send_raw(simple_request("GET", kEventsRoute)));
    REQUIRE(client.read_head().has_value());
    REQUIRE(channel.subscriber_count() == 1);

    const auto until = std::chrono::steady_clock::now() +
                       kBriefStreamIdleTimeout * kStreamSurvivalIdleBudgets;
    while (std::chrono::steady_clock::now() < until) {
        channel.publish(kTickEvent, kTickPayload);
        std::this_thread::sleep_for(kStreamPublishInterval);
        static_cast<void>(client.read_some(kClientReadPoll));
    }

    CHECK_MESSAGE(channel.subscriber_count() == 1,
                  "a tls peer taking every event was treated as stalled");
}

#endif // ERIKSLUND_HTTP_TLS

constexpr auto kEverySubscriberTransport = std::to_array<SubscriberTransport>({
    SubscriberTransport::Plaintext,
#if ERIKSLUND_HTTP_TLS
    SubscriberTransport::Tls,
#endif
    SubscriberTransport::UnixDomain,
});

[[nodiscard]] std::string_view transport_name(SubscriberTransport transport) {
    switch (transport) {
    case SubscriberTransport::Plaintext:
        return "plaintext tcp";
    case SubscriberTransport::Tls:
        return "tls";
    case SubscriberTransport::UnixDomain:
        return "unix domain socket";
    }
    return "unknown";
}

class UnixSocketPath {
public:
    UnixSocketPath()
        : path_(std::filesystem::temp_directory_path() /
                std::format("erikslund-http-sse-{}-{}.sock", ::getpid(),
                            std::chrono::steady_clock::now().time_since_epoch().count())) {}

    ~UnixSocketPath() {
        std::error_code ignored;
        std::filesystem::remove(path_, ignored);
    }

    UnixSocketPath(const UnixSocketPath&) = delete("owns a path on disk");
    UnixSocketPath& operator=(const UnixSocketPath&) = delete("owns a path on disk");

    [[nodiscard]] std::string string() const { return path_.string(); }

private:
    std::filesystem::path path_;
};

[[nodiscard]] ServerOptions single_connection_options(SubscriberTransport transport,
                                                      const UnixSocketPath& unix_socket) {
    ServerOptions options = loopback_options();
    switch (transport) {
    case SubscriberTransport::Plaintext:
        break;
    case SubscriberTransport::Tls:
#if ERIKSLUND_HTTP_TLS
        options = tls_loopback_options();
#endif
        break;
    case SubscriberTransport::UnixDomain: {
        Listener listener;
        listener.unix_socket_path = unix_socket.string();
        options.listeners = {std::move(listener)};
        break;
    }
    }
    options.max_connections = kSingleConnectionTable;
    return options;
}

[[nodiscard]] bool connect_over(SubscriberTransport transport, TestClient& client,
                                const test::TestServer& fixture,
                                const UnixSocketPath& unix_socket) {
    switch (transport) {
    case SubscriberTransport::Plaintext:
        return client.connect(fixture.port());
    case SubscriberTransport::Tls:
#if ERIKSLUND_HTTP_TLS
        return client.connect_tls(fixture.port());
#else
        return false;
#endif
    case SubscriberTransport::UnixDomain:
        return client.connect_unix(unix_socket.string());
    }
    return false;
}

[[nodiscard]] bool answers_a_probe(SubscriberTransport transport, const test::TestServer& fixture,
                                   const UnixSocketPath& unix_socket) {
    TestClient probe;
    if (!connect_over(transport, probe, fixture, unix_socket))
        return false;
    const std::optional<test::HttpResponse> response =
        probe.request(simple_request("GET", kHealthzRoute));
    return response.has_value() && response->status_code == kOkStatus &&
           response->body == kHealthzBody;
}

enum class Departure : uint8_t { HangsUp, ShutsItsSendingSide };

void check_a_departure_is_noticed_at_once(SubscriberTransport transport,
                                          std::chrono::seconds heartbeat_interval,
                                          Departure departure) {
    const UnixSocketPath unix_socket;
    SseChannel channel(SseOptions{.heartbeat_interval = heartbeat_interval,
                                  .retry_hint = std::chrono::seconds::zero()});
    Router router;
    router.get(std::string(kEventsRoute), channel.handler());
    router.get(std::string(kHealthzRoute),
               [](const Request&) { return Response::text(std::string(kHealthzBody)); });
    const auto fixture = started_test_server(std::move(router),
                                             single_connection_options(transport, unix_socket));

    TestClient subscriber;
    REQUIRE(connect_over(transport, subscriber, *fixture, unix_socket));
    REQUIRE(subscriber.send_raw(simple_request("GET", kEventsRoute)));
    REQUIRE(subscriber.read_head().has_value());
    REQUIRE(channel.subscriber_count() == 1);
    REQUIRE_FALSE_MESSAGE(answers_a_probe(transport, *fixture, unix_socket),
                          "the subscriber does not hold the only connection slot, so whether it "
                          "gives that slot back cannot be seen");

    if (departure == Departure::HangsUp) {
        subscriber.close();
    } else {
        REQUIRE(subscriber.half_close());
        CHECK_MESSAGE(subscriber.wait_for_close(kHangUpNoticedBound),
                      "nothing a subscriber sends after its request is read, so a stream whose "
                      "peer has shut its sending side has nothing left to wait for");
    }

    CHECK_MESSAGE(wait_until([&channel] { return channel.subscriber_count() == 0; },
                             kHangUpNoticedBound),
                  "a subscriber that left still holds its channel slot");
    CHECK_MESSAGE(wait_until([&] { return answers_a_probe(transport, *fixture, unix_socket); },
                             kHangUpNoticedBound),
                  "a subscriber that left still holds its connection slot");
}

TEST_CASE("a subscriber that hangs up gives back its channel slot and its connection at once") {
    for (const std::chrono::seconds heartbeat_interval :
         {kDefaultHeartbeatInterval, std::chrono::seconds::zero()}) {
        for (const SubscriberTransport transport : kEverySubscriberTransport) {
            CAPTURE(heartbeat_interval.count());
            CAPTURE(transport_name(transport));
            check_a_departure_is_noticed_at_once(transport, heartbeat_interval,
                                                 Departure::HangsUp);
        }
    }
}

TEST_CASE("a subscriber that shuts down its sending side is let go at once") {
    for (const std::chrono::seconds heartbeat_interval :
         {kDefaultHeartbeatInterval, std::chrono::seconds::zero()}) {
        for (const SubscriberTransport transport : kEverySubscriberTransport) {
            CAPTURE(heartbeat_interval.count());
            CAPTURE(transport_name(transport));
            check_a_departure_is_noticed_at_once(transport, heartbeat_interval,
                                                 Departure::ShutsItsSendingSide);
        }
    }
}

} // namespace
} // namespace erikslund::http
