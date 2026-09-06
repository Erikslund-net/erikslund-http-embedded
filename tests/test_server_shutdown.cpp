#include <doctest/doctest.h>

#include <array>
#include <latch>
#include <stop_token>
#include <thread>
#include <utility>

#include "support/test_server.hpp"

namespace erikslund::http {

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

} // namespace erikslund::http
