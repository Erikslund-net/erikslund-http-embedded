#pragma once

#include <chrono>
#include <cstddef>
#include <memory>
#include <string_view>

#include "erikslund/http/router.hpp"

namespace erikslund::http {

inline constexpr size_t kDefaultMaxSubscribers = 32;

inline constexpr size_t kDefaultMaxSubscribersPerSource = 8;
static_assert(kDefaultMaxSubscribersPerSource < kDefaultMaxSubscribers);

// Over-budget subscribers are disconnected.
inline constexpr size_t kDefaultSubscriberQueueBytes = 65'536;
inline constexpr size_t kDefaultMaxSseEventBytes = 16'384;

// Zero disables heartbeats.
inline constexpr std::chrono::seconds kDefaultHeartbeatInterval{15};

inline constexpr std::chrono::seconds kDefaultRetryHint{5};

struct SseOptions {
    // At capacity, a newcomer may replace the busiest TCP source's oldest subscriber only if
    // that source holds more. Unix subscribers are never evicted.
    size_t max_subscribers = kDefaultMaxSubscribers;

    // Sources at their limit replace their own oldest subscriber. Zero refuses all TCP peers.
    // Uses the server's source prefixes; Unix peers are exempt.
    size_t max_subscribers_per_source = kDefaultMaxSubscribersPerSource;

    size_t max_queued_bytes_per_subscriber = kDefaultSubscriberQueueBytes;
    size_t max_event_bytes = kDefaultMaxSseEventBytes;
    std::chrono::seconds heartbeat_interval = kDefaultHeartbeatInterval;
    std::chrono::seconds retry_hint = kDefaultRetryHint;
};

// All public operations are thread-safe. Publishing wakes each subscriber's owning reactor; only
// that reactor touches the connection or socket. Use separate channels for separate audiences.
class SseChannel {
public:
    explicit SseChannel(SseOptions options = {});
    ~SseChannel();
    SseChannel(const SseChannel&) = delete("a channel owns live subscriber connections");
    SseChannel& operator=(const SseChannel&) = delete("a channel owns live subscriber connections");

    // Returns 503 with Retry-After if full. Evicted subscribers drain queued events.
    [[nodiscard]] Handler handler();

    // Empty event names are allowed; multiline payloads emit one data field per line.
    void publish(std::string_view event, std::string_view data);

    void publish_json(std::string_view event, std::string_view json_body);

    [[nodiscard]] size_t subscriber_count() const noexcept;

    void close_all() noexcept;

private:
    class State;
    std::shared_ptr<State> state_;
};

} // namespace erikslund::http
