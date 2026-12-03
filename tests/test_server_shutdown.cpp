#include <doctest/doctest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <format>
#include <latch>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

#include <unistd.h>

#include "erikslund/http/sse.hpp"
#include "support/test_server.hpp"

namespace erikslund::http {
namespace {

constexpr std::chrono::milliseconds kShutdownBound{3'000};

constexpr unsigned kStopRaceRounds = 32;

constexpr std::string_view kLargePath = "/large";
constexpr std::string_view kLatePath = "/late";
constexpr std::string_view kIdlePath = "/idle";
constexpr std::string_view kEventsPath = "/events";
constexpr std::string_view kOctetStreamContentType = "application/octet-stream";

constexpr std::string_view kStartOfARequest = "GET /id";

constexpr std::string_view kStartOfABody = "part";
constexpr size_t kPromisedBodyBytes = 64;
static_assert(kStartOfABody.size() < kPromisedBodyBytes);

constexpr size_t kLargerThanSocketBuffersBytes = 16'777'216;
constexpr char kLargeBodyByte = 'x';

constexpr std::chrono::milliseconds kRelaxedWriteTimeout{30'000};
constexpr std::chrono::milliseconds kBodyReadBudget{30'000};

constexpr std::chrono::milliseconds kStalledWriteTimeout{1'000};

constexpr std::chrono::milliseconds kStalledDrainBound{5'000};

constexpr unsigned kMultipleWorkers = 4;

constexpr std::chrono::milliseconds kLateConnectBound{2'000};

constexpr std::chrono::milliseconds kLateConnectPollInterval{100};

constexpr std::chrono::milliseconds kUnreachedTimeout{60'000};

constexpr std::chrono::milliseconds kDrainCloseBound{2'000};

template <class Release>
[[nodiscard]] bool wait_returns_within(Server& server, std::chrono::milliseconds bound,
                                       Release release) {
    std::atomic<bool> returned{false};
    std::exception_ptr failure;
    std::jthread waiter([&server, &returned, &failure] {
        try {
            server.wait();
        } catch (...) {
            failure = std::current_exception();
        }
        returned.store(true);
    });
    const bool in_time = test::wait_until([&returned] { return returned.load(); }, bound);
    release();
    waiter.join();
    if (failure != nullptr)
        std::rethrow_exception(failure);
    return in_time;
}

[[nodiscard]] Router large_body_router(const std::string& body) {
    Router router;
    router.get(kLargePath, [&body](const Request&) {
        return Response::borrowed(body, kOctetStreamContentType);
    });
    return router;
}

[[nodiscard]] bool listener_refuses(uint16_t port) {
    test::TestClient late;
    return test::wait_until([&late, port] { return !late.connect(port); }, kLateConnectBound,
                            kLateConnectPollInterval);
}

} // namespace

TEST_CASE("concurrent stop calls remain safe while wait destroys the reactors") {
    bool use_run = false;
    SUBCASE("explicit stop and wait") { use_run = false; }
    SUBCASE("run with an external stop token") { use_run = true; }

    for (unsigned round = 0; round < 64; ++round) {
        ServerOptions options = test::loopback_options();
        options.worker_threads = 4;
        test::TestServer fixture(Router{}, std::move(options));
        fixture.start();
        Server& server = fixture.server();

        std::stop_source cancellation;
        std::latch ready(2);
        std::latch begin(1);
        std::array<std::jthread, 2> callers;
        for (std::jthread& caller : callers) {
            caller = std::jthread([&](const std::stop_token& done) {
                ready.count_down();
                begin.wait();
                cancellation.request_stop();
                do {
                    server.stop();
                    std::this_thread::yield();
                } while (!done.stop_requested());
            });
        }

        ready.wait();
        begin.count_down();
        if (use_run)
            CHECK_NOTHROW(server.run(cancellation.get_token()));
        else
            CHECK_NOTHROW(server.wait());

        for (std::jthread& caller : callers)
            caller.request_stop();
        for (std::jthread& caller : callers)
            caller.join();
        CHECK_NOTHROW(server.wait());
    }
}

TEST_CASE("a stop requested before start makes wait return instead of blocking forever") {
    test::TestServer fixture(Router{});
    Server& server = fixture.server();

    server.stop();
    fixture.start();

    CHECK_MESSAGE(wait_returns_within(server, kShutdownBound, [&server] { server.stop(); }),
                  "a stop that arrived before start() has to be remembered");
}

TEST_CASE("a stop racing start is never lost") {
    for (unsigned round = 0; round < kStopRaceRounds; ++round) {
        test::TestServer fixture(Router{});
        Server& server = fixture.server();

        // Spins, not latches: a futex wake is slower than the start() it has to race.
        std::atomic<bool> stopper_running{false};
        std::atomic<bool> begin{false};
        std::jthread stopper([&server, &stopper_running, &begin] {
            stopper_running.store(true);
            while (!begin.load())
                std::this_thread::yield();
            server.stop();
        });

        while (!stopper_running.load())
            std::this_thread::yield();
        begin.store(true);
        fixture.start();

        CHECK_MESSAGE(wait_returns_within(server, kShutdownBound, [&server] { server.stop(); }),
                      std::format("round {} lost the only stop request", round));
    }
}

TEST_CASE("stop lets a response larger than the socket buffers reach its peer in full") {
    const std::string body(kLargerThanSocketBuffersBytes, kLargeBodyByte);

    ServerOptions options = test::loopback_options();
    options.write_timeout = kRelaxedWriteTimeout;
    test::TestServer fixture(large_body_router(body), std::move(options));
    fixture.start();

    test::TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(client.send_raw(test::simple_request("GET", kLargePath)));
    REQUIRE(client.read_head().has_value());

    fixture.server().stop();
    const std::string received = client.read_until_closed(kBodyReadBudget);
    fixture.server().wait();

    CHECK_MESSAGE(received.size() == body.size(),
                  std::format("stop() cut the response short: {} of {} body bytes arrived",
                              received.size(), body.size()));
}

TEST_CASE("a connect made while a response drains is refused and the drain still completes") {
    const std::string body(kLargerThanSocketBuffersBytes, kLargeBodyByte);

    ServerOptions options = test::loopback_options();
    options.worker_threads = kMultipleWorkers;
    options.write_timeout = kRelaxedWriteTimeout;

    std::string unix_socket_path;
    SUBCASE("one TCP socket per reactor") { options.reuse_port = true; }
    SUBCASE("one TCP socket shared by every reactor") { options.reuse_port = false; }
    SUBCASE("one Unix socket shared by every reactor") {
        unix_socket_path = (std::filesystem::temp_directory_path() /
                            std::format("erikslund-http-drain-{}.sock", ::getpid()))
                               .string();
        Listener listener;
        listener.unix_socket_path = unix_socket_path;
        options.listeners.assign(1, std::move(listener));
    }

    test::TestServer fixture(large_body_router(body), std::move(options));
    fixture.start();
    const auto connect = [&fixture, &unix_socket_path](test::TestClient& client) {
        return unix_socket_path.empty() ? client.connect(fixture.port())
                                        : client.connect_unix(unix_socket_path);
    };

    test::TestClient draining;
    REQUIRE(connect(draining));
    REQUIRE(draining.send_raw(test::simple_request("GET", kLargePath)));
    REQUIRE(draining.read_head().has_value());

    fixture.server().stop();

    test::TestClient late;
    CHECK_MESSAGE(test::wait_until([&connect, &late] { return !connect(late); }, kLateConnectBound,
                                   kLateConnectPollInterval),
                  "a listener has to refuse connections once the server is stopping");

    const std::string received = draining.read_until_closed(kBodyReadBudget);
    CHECK_NOTHROW(fixture.server().wait());
    CHECK_MESSAGE(received.size() == body.size(),
                  std::format("closing the listener cut the drain short: {} of {} body bytes",
                              received.size(), body.size()));
}

TEST_CASE("workers sharing a listener all stop cleanly when one of them stops listening first") {
    for (unsigned round = 0; round < kStopRaceRounds; ++round) {
        ServerOptions options = test::loopback_options();
        options.worker_threads = kMultipleWorkers;
        options.reuse_port = false;
        test::TestServer fixture(Router{}, std::move(options));
        fixture.start();

        fixture.server().stop();

        CHECK_NOTHROW(fixture.server().wait());
    }
}

TEST_CASE("a connection draining after stop answers nothing it had not already started") {
    const std::string body(kLargerThanSocketBuffersBytes, kLargeBodyByte);
    std::atomic<unsigned> late_requests{0};

    Router router = large_body_router(body);
    router.get(kLatePath, [&late_requests](const Request&) {
        late_requests.fetch_add(1);
        return Response::empty(Status::NoContent);
    });

    ServerOptions options = test::loopback_options();
    options.write_timeout = kRelaxedWriteTimeout;
    test::TestServer fixture(std::move(router), std::move(options));
    fixture.start();

    test::TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(client.send_raw(test::simple_request("GET", kLargePath) +
                            test::simple_request("GET", kLatePath)));
    REQUIRE(client.read_head().has_value());

    // Wait for drain before reading, or the last reactor turn could serve another request.
    fixture.server().stop();
    REQUIRE_MESSAGE(listener_refuses(fixture.port()), "the worker never began its drain");
    const std::string received = client.read_until_closed(kBodyReadBudget);
    fixture.server().wait();

    CHECK_MESSAGE(received.size() == body.size(),
                  std::format("expected exactly the first response body, got {} of {} bytes",
                              received.size(), body.size()));
    CHECK_MESSAGE(late_requests.load() == 0,
                  "a request queued behind the drained response must not reach its handler");
}

TEST_CASE("the drain after stop closes at once every connection that is not writing a response") {
    const std::string body(kLargerThanSocketBuffersBytes, kLargeBodyByte);
    Router router = large_body_router(body);
    router.get(kIdlePath, [](const Request&) { return Response::empty(Status::NoContent); });

    ServerOptions options = test::loopback_options();
    options.write_timeout = kRelaxedWriteTimeout;
    options.first_byte_timeout = kUnreachedTimeout;
    options.header_timeout = kUnreachedTimeout;
    options.keep_alive_idle = kUnreachedTimeout;
    options.body_timeout = kUnreachedTimeout;
    options.request_deadline = kUnreachedTimeout;
    test::TestServer fixture(std::move(router), std::move(options));
    fixture.start();

    test::TestClient idle;
    REQUIRE(idle.connect(fixture.port()));
    REQUIRE(idle.request(test::simple_request("GET", kIdlePath)).has_value());
    test::TestClient silent;
    REQUIRE(silent.connect(fixture.port()));
    test::TestClient mid_request;
    REQUIRE(mid_request.connect(fixture.port()));
    REQUIRE(mid_request.send_raw(kStartOfARequest));
    test::TestClient mid_body;
    REQUIRE(mid_body.connect(fixture.port()));
    REQUIRE(mid_body.send_raw(
        test::simple_request("POST", kIdlePath,
                             std::format("Content-Length: {}\r\n", kPromisedBodyBytes)) +
        std::string(kStartOfABody)));

    test::TestClient draining;
    REQUIRE(draining.connect(fixture.port()));
    REQUIRE(draining.send_raw(test::simple_request("GET", kLargePath)));
    REQUIRE(draining.read_head().has_value());

    fixture.server().stop();

    CHECK_MESSAGE(idle.wait_for_close(kDrainCloseBound),
                  "a connection idle in keep-alive stayed open while another response drained");
    CHECK_MESSAGE(silent.wait_for_close(kDrainCloseBound),
                  "a connection that had sent nothing stayed open while another response drained");
    CHECK_MESSAGE(mid_request.wait_for_close(kDrainCloseBound),
                  "a connection partway through a request stayed open while a response drained");
    CHECK_MESSAGE(mid_body.wait_for_close(kDrainCloseBound),
                  "a connection partway through a request body stayed open while a response "
                  "drained");

    const std::string received = draining.read_until_closed(kBodyReadBudget);
    CHECK_NOTHROW(fixture.server().wait());
    CHECK_MESSAGE(received.size() == body.size(),
                  std::format("closing the other connections cut the drain short: {} of {} body "
                              "bytes",
                              received.size(), body.size()));
}

TEST_CASE("stop gives up on a peer that never reads once the write timeout expires") {
    const std::string body(kLargerThanSocketBuffersBytes, kLargeBodyByte);

    ServerOptions options = test::loopback_options();
    options.write_timeout = kStalledWriteTimeout;
    test::TestServer fixture(large_body_router(body), std::move(options));
    fixture.start();

    test::TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(client.send_raw(test::simple_request("GET", kLargePath)));
    REQUIRE(client.read_head().has_value());

    Server& server = fixture.server();
    server.stop();

    CHECK_MESSAGE(wait_returns_within(server, kStalledDrainBound, [&client] { client.close(); }),
                  "a peer that never reads must not hold shutdown past write_timeout");
}

TEST_CASE("stop does not wait for an open event stream") {
    SseChannel channel;

    Router router;
    router.get(kEventsPath, channel.handler());
    test::TestServer fixture(std::move(router));
    fixture.start();

    test::TestClient subscriber;
    REQUIRE(subscriber.connect(fixture.port()));
    REQUIRE(subscriber.send_raw(test::simple_request("GET", kEventsPath)));
    REQUIRE(subscriber.read_head().has_value());
    REQUIRE(test::wait_until([&channel] { return channel.subscriber_count() == 1; }));

    Server& server = fixture.server();
    server.stop();

    const auto release_stream = [&subscriber] { subscriber.close(); };
    CHECK_MESSAGE(wait_returns_within(server, kShutdownBound, release_stream),
                  "an event stream has no end to wait for, so it must not hold shutdown");
}

} // namespace erikslund::http
