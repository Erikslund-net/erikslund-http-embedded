#include <doctest/doctest.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <latch>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "internal/render_cache.hpp"
#include "support/http_client.hpp"

using erikslund::http::internal::RenderCache;
using erikslund::http::test::wait_until;

namespace {

constexpr std::chrono::milliseconds kNeverExpires = std::chrono::hours{1};
constexpr std::chrono::milliseconds kExpiresAtOnce{1};
constexpr std::chrono::milliseconds kLongerThanExpiry{5};
constexpr std::chrono::milliseconds kDisabled = std::chrono::milliseconds::zero();

constexpr std::chrono::milliseconds kTimeToPileUpBehindARender{50};
constexpr std::chrono::milliseconds kRefreshAnswerBudget{1'000};

constexpr size_t kCallers = 8;

constexpr std::string_view kOldBody = "old";
constexpr std::string_view kNewBody = "new";
constexpr std::string_view kSecondRendererBody = "rendered by a second caller";

constexpr std::string_view kRenderFailure = "the render failed";

constexpr size_t kRenderedBytes = 1'024;
constexpr size_t kGrownCapacityBytes = 64 * kRenderedBytes;
constexpr char kRenderedByte = 'x';

[[nodiscard]] auto rendering(std::string_view body) {
    return [body] { return std::string(body); };
}

// A render built by appends ends with spare capacity, up to its own size again.
[[nodiscard]] auto rendering_with_slack() {
    return [] {
        std::string body;
        body.reserve(kGrownCapacityBytes);
        body.assign(kRenderedBytes, kRenderedByte);
        return body;
    };
}

} // namespace

TEST_CASE("a body younger than the time to live is served without rendering again") {
    RenderCache cache(kNeverExpires);
    size_t renders = 0;
    const auto render = [&renders] {
        ++renders;
        return std::string(kOldBody);
    };

    CHECK(*cache.get(render) == kOldBody);
    CHECK(*cache.get(render) == kOldBody);
    CHECK(renders == 1);
}

TEST_CASE("a body older than the time to live is rendered again") {
    RenderCache cache(kExpiresAtOnce);

    CHECK(*cache.get(rendering(kOldBody)) == kOldBody);
    std::this_thread::sleep_for(kLongerThanExpiry);
    CHECK(*cache.get(rendering(kNewBody)) == kNewBody);
}

TEST_CASE("a time to live of zero renders for every caller") {
    RenderCache cache(kDisabled);
    size_t renders = 0;
    const auto render = [&renders] {
        ++renders;
        return std::string(kOldBody);
    };

    static_cast<void>(cache.get(render));
    static_cast<void>(cache.get(render));
    CHECK(renders == 2);
}

TEST_CASE("a shared body holds its own bytes and none of the spare capacity its render grew") {
    for (const std::chrono::milliseconds time_to_live : {kDisabled, kNeverExpires}) {
        CAPTURE(time_to_live.count());
        RenderCache cache(time_to_live);

        const std::shared_ptr<const std::string> body = cache.get(rendering_with_slack());

        REQUIRE(body != nullptr);
        REQUIRE(body->size() == kRenderedBytes);
        CHECK_MESSAGE(body->capacity() == body->size(),
                      "every response holding the body pins its spare capacity too");
    }
}

TEST_CASE("concurrent callers on an empty cache share one render") {
    RenderCache cache(kNeverExpires);
    std::atomic<size_t> renders{0};
    std::latch render_started(1);
    std::latch finish_render(1);
    const auto render = [&renders, &render_started, &finish_render] {
        if (renders.fetch_add(1) == 0)
            render_started.count_down();
        finish_render.wait();
        return std::string(kOldBody);
    };

    std::atomic<size_t> served{0};
    {
        std::vector<std::jthread> callers;
        for (size_t index = 0; index < kCallers; ++index)
            callers.emplace_back([&cache, &render, &served] {
                if (*cache.get(render) == kOldBody)
                    served.fetch_add(1);
            });
        render_started.wait();
        std::this_thread::sleep_for(kTimeToPileUpBehindARender);
        finish_render.count_down();
    }

    CHECK_MESSAGE(renders.load() == 1,
                  "every extra render is reactor time a peer got for the price of a connection");
    CHECK(served.load() == kCallers);
}

TEST_CASE("a caller arriving during a refresh gets the previous body rather than waiting") {
    RenderCache cache(kExpiresAtOnce);
    static_cast<void>(cache.get(rendering(kOldBody)));
    std::this_thread::sleep_for(kLongerThanExpiry);

    std::atomic<bool> render_started{false};
    std::latch finish_render(1);
    std::shared_ptr<const std::string> refreshed;
    std::jthread refresher([&cache, &render_started, &finish_render, &refreshed] {
        refreshed = cache.get([&render_started, &finish_render] {
            render_started.store(true);
            finish_render.wait();
            return std::string(kNewBody);
        });
    });
    REQUIRE_MESSAGE(wait_until([&render_started] { return render_started.load(); }),
                    "an expired body never started a refresh");

    std::atomic<bool> answered{false};
    std::shared_ptr<const std::string> during;
    std::jthread latecomer([&cache, &answered, &during] {
        during = cache.get(rendering(kSecondRendererBody));
        answered.store(true);
    });
    const bool answered_while_rendering =
        wait_until([&answered] { return answered.load(); }, kRefreshAnswerBudget);
    finish_render.count_down();
    latecomer.join();
    refresher.join();

    CHECK_MESSAGE(answered_while_rendering, "a refresh must never park a second reactor");
    REQUIRE(during != nullptr);
    CHECK(*during == kOldBody);
    REQUIRE(refreshed != nullptr);
    CHECK(*refreshed == kNewBody);
}

TEST_CASE("a render that throws reaches its own caller and keeps the previous body") {
    RenderCache cache(kExpiresAtOnce);
    static_cast<void>(cache.get(rendering(kOldBody)));
    std::this_thread::sleep_for(kLongerThanExpiry);

    CHECK_THROWS_WITH_AS(
        static_cast<void>(cache.get([]() -> std::string {
            throw std::runtime_error(std::string(kRenderFailure));
        })),
        doctest::Contains(std::string(kRenderFailure).c_str()), std::runtime_error);

    CHECK_MESSAGE(*cache.get(rendering(kNewBody)) == kNewBody,
                  "the failed render must not leave the cache believing one is still in flight");
}

TEST_CASE("when a first render throws a caller waiting behind it takes the job over") {
    RenderCache cache(kNeverExpires);
    std::latch render_started(1);
    std::latch fail_render(1);

    std::atomic<bool> first_threw{false};
    std::jthread first([&cache, &render_started, &fail_render, &first_threw] {
        try {
            static_cast<void>(cache.get([&render_started, &fail_render]() -> std::string {
                render_started.count_down();
                fail_render.wait();
                throw std::runtime_error(std::string(kRenderFailure));
            }));
        } catch (const std::runtime_error&) {
            first_threw.store(true);
        }
    });
    render_started.wait();

    std::shared_ptr<const std::string> taken_over;
    std::jthread second([&cache, &taken_over] { taken_over = cache.get(rendering(kNewBody)); });
    std::this_thread::sleep_for(kTimeToPileUpBehindARender);
    fail_render.count_down();
    first.join();
    second.join();

    CHECK(first_threw.load());
    REQUIRE(taken_over != nullptr);
    CHECK(*taken_over == kNewBody);
}
