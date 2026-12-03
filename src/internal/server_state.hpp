#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <limits>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <stop_token>

#include "erikslund/http/contracts.hpp"
#include "erikslund/http/peer_address.hpp"
#include "erikslund/http/server.hpp"
#include "internal/logger.hpp"

namespace erikslund::http::internal {

enum class AdmissionRejection : uint8_t { GlobalLimit, SourceLimit };

class ServerState;

// Tells the owner that its connection lost its slot or its budget; may run on another reactor.
class EvictionListener {
public:
    virtual void connection_evicted() noexcept = 0;

protected:
    ~EvictionListener() = default;
};

struct SourceGrouping {
    unsigned ipv4_prefix_bits = kDefaultSourceIpv4PrefixBits;
    unsigned ipv6_prefix_bits = kDefaultSourceIpv6PrefixBits;
};

using SourceCounts = std::map<SourceKey, unsigned>;

// The owner moves its slot through the first four phases; any reactor may evict a displaceable one.
// Released marks a slot whose connection is gone, so eviction can never pick it, even if its
// removal fails.
enum class SlotPhase : uint8_t {
    Waiting,  // Between requests: displaceable.
    Serving,  // Answering a request: protected.
    Stalled,  // Writing or closing to a peer silent for first_byte_timeout: displaced first.
    Closing,  // Done, while its peer takes the rest of the send queue: displaced last.
    Evicted,
    Released,
};

// Marks a reservation that is no longer its connection's to give back; no charge can reach either.
inline constexpr size_t kReclaimedReservation = std::numeric_limits<size_t>::max();
inline constexpr size_t kReleasedReservation = kReclaimedReservation - 1;

struct AdmissionSlot {
    std::atomic<SlotPhase> phase{SlotPhase::Waiting};

    // When the slot last became displaceable; the oldest goes first.
    std::atomic<std::chrono::steady_clock::rep> waiting_since{0};

    // The budget this connection holds, until a reclaim or the release swaps in its marker.
    std::atomic<size_t> reserved_bytes{0};

    // Written by the owner alone, so a reclaim can tell a stalled reservation from a moving one.
    std::atomic<size_t> received_bytes{0};
    std::atomic<std::chrono::steady_clock::rep> reserved_since{0};
    std::atomic<std::chrono::steady_clock::rep> reservation_due{0};

    EvictionListener* listener = nullptr;

    // Only dereference before eviction; the iterator can dangle once the counts are handed over.
    SourceCounts::iterator source{};

    bool loopback = false;
};

using AdmissionSlots = std::list<AdmissionSlot>;

class ConnectionAdmission {
public:
    ConnectionAdmission() = default;
    ~ConnectionAdmission();
    ConnectionAdmission(const ConnectionAdmission&) = delete("one connection owns one slot");
    ConnectionAdmission& operator=(const ConnectionAdmission&) = delete("slots are not shared");
    ConnectionAdmission(ConnectionAdmission&& other) noexcept;
    ConnectionAdmission& operator=(ConnectionAdmission&& other) noexcept;

    // Also takes a Stalled slot back once its peer makes progress again.
    void mark_serving() noexcept;

    void mark_idle() noexcept;

    // Applies to a Serving or Closing slot; the owner takes it back with mark_serving or
    // mark_closing once its peer acknowledges again.
    void mark_stalled() noexcept;

    void mark_closing() noexcept;

    [[nodiscard]] bool evicted() const noexcept;

    // A full budget first reclaims stalled reservations, as ServerState::reclaim_for describes.
    // due is when the request must be complete, which sets the pace this reservation must keep.
    [[nodiscard]] bool charge_buffered_bytes(
        size_t bytes, std::chrono::steady_clock::time_point due = {}) noexcept;

    void refund_buffered_bytes(size_t bytes) noexcept ERIKSLUND_HTTP_PRE(bytes <= buffered_bytes_);

    void note_received_bytes(size_t bytes) noexcept;

    // Once true, another request owns this budget: the connection answers 408 and closes.
    [[nodiscard]] bool reservation_reclaimed() const noexcept;

private:
    friend class ServerState;

    ConnectionAdmission(ServerState& state, AdmissionSlots::iterator slot, bool has_slot) noexcept;
    [[nodiscard]] bool add_to_reservation(size_t bytes,
                                          std::chrono::steady_clock::time_point due) noexcept;
    void release() noexcept;

    ServerState* state_ = nullptr;
    AdmissionSlots::iterator slot_{};
    bool has_slot_ = false;
    size_t buffered_bytes_ = 0;
};

class ServerState {
public:
    ServerState(unsigned max_connections, unsigned max_connections_per_source, LogSink log,
                SourceGrouping grouping = {},
                size_t max_buffered_request_bytes = kDefaultMaxBufferedRequestBytes)
        : max_connections_(max_connections),
          max_connections_per_source_(max_connections_per_source), grouping_(grouping),
          max_buffered_request_bytes_(max_buffered_request_bytes), logger_(std::move(log)) {}

    [[nodiscard]] std::expected<ConnectionAdmission, AdmissionRejection> admit(
        const PeerAddress& peer, EvictionListener* listener = nullptr);

    void fail(std::exception_ptr failure) noexcept;
    [[nodiscard]] std::exception_ptr failure() const noexcept;

    void request_stop() noexcept { stop_source_.request_stop(); }
    [[nodiscard]] std::stop_token stop_token() const noexcept { return stop_source_.get_token(); }

    [[nodiscard]] Logger& logger() noexcept { return logger_; }

    [[nodiscard]] unsigned source_prefix_bits_for(const PeerAddress& peer) const noexcept;

private:
    friend class ConnectionAdmission;

    [[nodiscard]] SourceKey source_of(PeerAddress peer) const noexcept;
    [[nodiscard]] unsigned capacity_for(const PeerAddress& peer) const noexcept;
    [[nodiscard]] AdmissionSlots::iterator choose_victim(
        bool newcomer_is_loopback, std::optional<SourceCounts::iterator> confined_to) noexcept;
    [[nodiscard]] bool evict_one(
        bool newcomer_is_loopback,
        std::optional<SourceCounts::iterator> confined_to = std::nullopt) noexcept;
    void give_back_counts(AdmissionSlots::iterator slot) noexcept;
    void release(AdmissionSlots::iterator slot, bool has_slot, size_t buffered_bytes) noexcept;

    [[nodiscard]] bool take_from_budget(size_t bytes) noexcept;

    // Charges bytes for a newcomer by ending requests that hold budget but are not sending it.
    // Victims come from the source holding the most, fewest bytes received first, then oldest.
    // A reservation keeping the pace its deadline needs is never a victim.
    //
    // Fails, ending nobody, unless the newcomer's source still holds less than every source it
    // takes from, so no source can take back what it lost and two sources cannot cycle each other.
    [[nodiscard]] bool reclaim_for(const ConnectionAdmission& newcomer, size_t bytes) noexcept;

    // Returns the bytes taken, or 0 when the owner finished, released or began serving first.
    [[nodiscard]] size_t take_reservation(AdmissionSlot& slot) noexcept;
    [[nodiscard]] bool charge_in_place_of(size_t taken, size_t bytes) noexcept;
    void return_reservation(AdmissionSlot& slot, size_t bytes) noexcept;

    const unsigned max_connections_;
    const unsigned max_connections_per_source_;
    const SourceGrouping grouping_;
    const size_t max_buffered_request_bytes_;

    std::atomic<size_t> buffered_request_bytes_{0};

    std::mutex admission_mutex_;
    unsigned active_connections_ = 0;
    SourceCounts source_connections_;

    // A node stays put for as long as the Connection holding its iterator exists.
    AdmissionSlots slots_;

    std::stop_source stop_source_;

    mutable std::mutex failure_mutex_;
    std::exception_ptr failure_;

    Logger logger_;
};

} // namespace erikslund::http::internal
