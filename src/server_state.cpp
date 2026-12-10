#include "internal/server_state.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <map>
#include <optional>
#include <utility>
#include <vector>

namespace erikslund::http::internal {
namespace {

constexpr unsigned kMaxLoopbackReserveDivisor = 4;

constexpr unsigned kEvictionAttempts = 8;

[[nodiscard]] std::chrono::steady_clock::rep steady_now() noexcept {
    return std::chrono::steady_clock::now().time_since_epoch().count();
}

// A peer that stopped acknowledging is worth less than a waiter, so its slot goes first.
[[nodiscard]] constexpr bool displaced_first(SlotPhase phase) noexcept {
    return phase == SlotPhase::Stalled;
}

// A close its peer is still taking would lose a served response's tail, so it goes last.
[[nodiscard]] constexpr bool displaced_last(SlotPhase phase) noexcept {
    return phase == SlotPhase::Closing;
}

[[nodiscard]] constexpr bool displaceable(SlotPhase phase) noexcept {
    return phase == SlotPhase::Waiting || displaced_first(phase) || displaced_last(phase);
}

// Moves the slot to next while it is in an eligible phase; an eviction wins any race.
void move_phase(std::atomic<SlotPhase>& phase, std::initializer_list<SlotPhase> eligible,
                SlotPhase next) noexcept {
    SlotPhase current = phase.load(std::memory_order_acquire);
    while (std::ranges::contains(eligible, current))
        if (phase.compare_exchange_weak(current, next, std::memory_order_seq_cst,
                                        std::memory_order_acquire))
            return;
}

[[nodiscard]] constexpr size_t saturating_add(size_t left, size_t right) noexcept {
    return right > std::numeric_limits<size_t>::max() - left ? std::numeric_limits<size_t>::max()
                                                              : left + right;
}

// On pace while the share of bytes received is at least the share of the time to due spent.
[[nodiscard]] bool keeps_pace(const AdmissionSlot& slot, size_t reserved,
                              std::chrono::steady_clock::rep now) noexcept {
    const auto since = slot.reserved_since.load(std::memory_order_relaxed);
    const auto due = slot.reservation_due.load(std::memory_order_relaxed);
    if (now >= due || due <= since)
        return false;
    const auto received = static_cast<double>(slot.received_bytes.load(std::memory_order_relaxed));
    return received / static_cast<double>(reserved) >=
           static_cast<double>(now - since) / static_cast<double>(due - since);
}

using SourceShares = std::map<const SourceKey*, size_t>;

struct ReclaimCandidate {
    AdmissionSlots::iterator slot;
    size_t* source_share = nullptr;
    size_t reserved = 0;
    size_t received = 0;
    std::chrono::steady_clock::rep since = 0;
    bool chosen = false;
};

struct ReclaimNewcomer {
    std::optional<AdmissionSlots::iterator> slot;
    bool is_local = false;
};

// Sums every live reservation into its source's share; returns those a newcomer may end.
[[nodiscard]] std::vector<ReclaimCandidate> collect_reclaim_candidates(
    AdmissionSlots& slots, const ReclaimNewcomer& newcomer, SourceShares& shares) {
    const auto now = steady_now();
    std::vector<ReclaimCandidate> candidates;
    for (auto slot = slots.begin(); slot != slots.end(); ++slot) {
        // An evicted slot's source entry may already be gone.
        const SlotPhase phase = slot->phase.load(std::memory_order_acquire);
        if (phase == SlotPhase::Evicted || phase == SlotPhase::Released)
            continue;
        const size_t reserved = slot->reserved_bytes.load(std::memory_order_acquire);
        if (reserved == 0 || reserved >= kReleasedReservation)
            continue;
        size_t& share = shares[&slot->source->first];
        share += reserved;

        // Only a request still arriving can be ended; loopback is safe from remote peers here too.
        if (slot == newcomer.slot || phase != SlotPhase::Waiting || slot->listener == nullptr ||
            (slot->loopback && !newcomer.is_local) || keeps_pace(*slot, reserved, now))
            continue;
        candidates.push_back({.slot = slot,
                              .source_share = &share,
                              .reserved = reserved,
                              .received = slot->received_bytes.load(std::memory_order_relaxed),
                              .since = slot->reserved_since.load(std::memory_order_relaxed)});
    }
    return candidates;
}

// The source holding the most goes first, then the fewest bytes received, then the oldest.
[[nodiscard]] bool reclaimed_before(const ReclaimCandidate& candidate,
                                    const ReclaimCandidate& incumbent) noexcept {
    if (*candidate.source_share != *incumbent.source_share)
        return *candidate.source_share > *incumbent.source_share;
    if (candidate.received != incumbent.received)
        return candidate.received < incumbent.received;
    return candidate.since < incumbent.since;
}

// Marks victims until room covers bytes; returns how many, or nothing when fairness forbids it.
[[nodiscard]] std::optional<size_t> choose_reclaim_victims(
    std::vector<ReclaimCandidate>& candidates, size_t newcomer_share, size_t room,
    size_t bytes) noexcept {
    size_t chosen = 0;
    for (; room < bytes; ++chosen) {
        ReclaimCandidate* victim = nullptr;
        for (ReclaimCandidate& candidate : candidates)
            if (!candidate.chosen && (victim == nullptr || reclaimed_before(candidate, *victim)))
                victim = &candidate;
        if (victim == nullptr)
            return std::nullopt;

        // The newcomer's source must end below the victim's, or the victim could take it back.
        const size_t share_after = *victim->source_share - victim->reserved;
        if (newcomer_share >= share_after || bytes >= share_after - newcomer_share)
            return std::nullopt;
        *victim->source_share = share_after;
        room = saturating_add(room, victim->reserved);
        victim->chosen = true;
    }
    return chosen;
}

} // namespace

ConnectionAdmission::ConnectionAdmission(ServerState& state, AdmissionSlots::iterator slot,
                                         bool has_slot) noexcept
    : state_(&state), slot_(slot), has_slot_(has_slot) {}

ConnectionAdmission::~ConnectionAdmission() {
    release();
}

ConnectionAdmission::ConnectionAdmission(ConnectionAdmission&& other) noexcept
    : state_(std::exchange(other.state_, nullptr)), slot_(other.slot_),
      has_slot_(std::exchange(other.has_slot_, false)),
      buffered_bytes_(std::exchange(other.buffered_bytes_, 0)) {}

ConnectionAdmission& ConnectionAdmission::operator=(ConnectionAdmission&& other) noexcept {
    if (this == &other)
        return *this;
    release();
    state_ = std::exchange(other.state_, nullptr);
    slot_ = other.slot_;
    has_slot_ = std::exchange(other.has_slot_, false);
    buffered_bytes_ = std::exchange(other.buffered_bytes_, 0);
    return *this;
}

void ConnectionAdmission::mark_serving() noexcept {
    if (!has_slot_)
        return;
    move_phase(slot_->phase, {SlotPhase::Waiting, SlotPhase::Stalled}, SlotPhase::Serving);
}

void ConnectionAdmission::mark_idle() noexcept {
    if (!has_slot_)
        return;
    slot_->waiting_since.store(steady_now(), std::memory_order_relaxed);
    move_phase(slot_->phase, {SlotPhase::Serving, SlotPhase::Stalled}, SlotPhase::Waiting);
}

void ConnectionAdmission::mark_stalled() noexcept {
    if (!has_slot_)
        return;
    // Only the change of phase restarts the clock; a slot judged stalled again keeps its place.
    const SlotPhase phase = slot_->phase.load(std::memory_order_acquire);
    if (phase != SlotPhase::Serving && phase != SlotPhase::Closing)
        return;
    slot_->waiting_since.store(steady_now(), std::memory_order_relaxed);
    move_phase(slot_->phase, {SlotPhase::Serving, SlotPhase::Closing}, SlotPhase::Stalled);
}

void ConnectionAdmission::mark_closing() noexcept {
    if (!has_slot_)
        return;
    slot_->waiting_since.store(steady_now(), std::memory_order_relaxed);
    move_phase(slot_->phase, {SlotPhase::Waiting, SlotPhase::Serving, SlotPhase::Stalled},
               SlotPhase::Closing);
}

bool ConnectionAdmission::evicted() const noexcept {
    return has_slot_ && slot_->phase.load(std::memory_order_acquire) == SlotPhase::Evicted;
}

bool ConnectionAdmission::charge_buffered_bytes(
    size_t bytes, std::chrono::steady_clock::time_point due) noexcept {
    if (state_ == nullptr || reservation_reclaimed())
        return false;
    if (!state_->take_from_budget(bytes) && !state_->reclaim_for(*this, bytes))
        return false;

    // A reclaim may have taken this reservation since; its charge then goes back unused.
    if (has_slot_ && !add_to_reservation(bytes, due)) {
        state_->buffered_request_bytes_.fetch_sub(bytes, std::memory_order_relaxed);
        return false;
    }
    buffered_bytes_ += bytes;
    return true;
}

bool ConnectionAdmission::add_to_reservation(size_t bytes,
                                             std::chrono::steady_clock::time_point due) noexcept {
    AdmissionSlot& slot = *slot_;
    size_t current = slot.reserved_bytes.load(std::memory_order_acquire);
    // Only the owner moves an empty reservation, so its progress restarts before a reclaim sees it.
    if (current == 0) {
        slot.received_bytes.store(0, std::memory_order_relaxed);
        slot.reserved_since.store(steady_now(), std::memory_order_relaxed);
    }
    slot.reservation_due.store(due.time_since_epoch().count(), std::memory_order_relaxed);
    do {
        if (current >= kReleasedReservation || bytes >= kReleasedReservation - current)
            return false;
    } while (!slot.reserved_bytes.compare_exchange_weak(current, current + bytes,
                                                        std::memory_order_acq_rel));
    return true;
}

void ConnectionAdmission::refund_buffered_bytes(size_t bytes) noexcept {
    if (state_ == nullptr || bytes == 0)
        return;
    buffered_bytes_ -= bytes;
    if (!has_slot_) {
        state_->buffered_request_bytes_.fetch_sub(bytes, std::memory_order_relaxed);
        return;
    }

    // A reclaimed reservation already belongs to another request, so nothing goes back for it.
    size_t current = slot_->reserved_bytes.load(std::memory_order_acquire);
    size_t remaining = 0;
    do {
        if (current >= kReleasedReservation)
            return;
        remaining = current > bytes ? current - bytes : 0;
    } while (!slot_->reserved_bytes.compare_exchange_weak(current, remaining,
                                                          std::memory_order_acq_rel));
    state_->buffered_request_bytes_.fetch_sub(current - remaining, std::memory_order_relaxed);
}

void ConnectionAdmission::note_received_bytes(size_t bytes) noexcept {
    if (has_slot_)
        slot_->received_bytes.fetch_add(bytes, std::memory_order_relaxed);
}

bool ConnectionAdmission::reservation_reclaimed() const noexcept {
    if (!has_slot_)
        return false;
    // seq_cst, like move_phase() and take_reservation(): a request just marked serving sees the
    // reclaim, or the reclaim sees it serving and hands the reservation back. NEVER use a fence
    // here instead: ThreadSanitizer cannot model one, and GCC warns under -fsanitize=thread.
    return slot_->reserved_bytes.load(std::memory_order_seq_cst) == kReclaimedReservation;
}

void ConnectionAdmission::release() noexcept {
    if (state_ == nullptr)
        return;
    state_->release(slot_, has_slot_, buffered_bytes_);
    state_ = nullptr;
    has_slot_ = false;
    buffered_bytes_ = 0;
}

unsigned ServerState::source_prefix_bits_for(const PeerAddress& peer) const noexcept {
    return peer.is_v4 ? static_cast<unsigned>(kIpv4MappedPrefixBits) + grouping_.ipv4_prefix_bits
                      : grouping_.ipv6_prefix_bits;
}

SourceKey ServerState::source_of(PeerAddress peer) const noexcept {
    peer.source_prefix_bits = source_prefix_bits_for(peer);
    return peer.source_key();
}

unsigned ServerState::capacity_for(const PeerAddress& peer) const noexcept {
    if (peer.is_loopback())
        return max_connections_;
    return max_connections_ -
           std::min(kLoopbackReservedConnections, max_connections_ / kMaxLoopbackReserveDivisor);
}

AdmissionSlots::iterator ServerState::choose_victim(
    bool newcomer_is_loopback, std::optional<SourceCounts::iterator> confined_to) noexcept {
    // Stalled slots first and Closing slots last, then the busiest source, then the oldest.
    const auto goes_before = [](const AdmissionSlot& candidate, SlotPhase candidate_phase,
                                const AdmissionSlot& incumbent, SlotPhase incumbent_phase) {
        if (displaced_first(candidate_phase) != displaced_first(incumbent_phase))
            return displaced_first(candidate_phase);
        if (displaced_last(candidate_phase) != displaced_last(incumbent_phase))
            return displaced_last(incumbent_phase);
        if (candidate.source->second != incumbent.source->second)
            return candidate.source->second > incumbent.source->second;
        return candidate.waiting_since.load(std::memory_order_relaxed) <
               incumbent.waiting_since.load(std::memory_order_relaxed);
    };

    auto victim = slots_.end();
    SlotPhase victim_phase = SlotPhase::Waiting;
    for (auto candidate = slots_.begin(); candidate != slots_.end(); ++candidate) {
        const SlotPhase phase = candidate->phase.load(std::memory_order_acquire);
        if (candidate->listener == nullptr || (candidate->loopback && !newcomer_is_loopback) ||
            !displaceable(phase))
            continue;
        if (confined_to.has_value() && candidate->source != *confined_to)
            continue;
        if (victim == slots_.end() || goes_before(*candidate, phase, *victim, victim_phase)) {
            victim = candidate;
            victim_phase = phase;
        }
    }
    return victim;
}

bool ServerState::evict_one(bool newcomer_is_loopback,
                            std::optional<SourceCounts::iterator> confined_to) noexcept {
    for (unsigned attempt = 0; attempt < kEvictionAttempts; ++attempt) {
        const auto victim = choose_victim(newcomer_is_loopback, confined_to);
        if (victim == slots_.end())
            return false;

        // The owner may have moved the slot since it was chosen; evict only what is still eligible.
        SlotPhase expected = victim->phase.load(std::memory_order_acquire);
        if (!displaceable(expected) ||
            !victim->phase.compare_exchange_strong(expected, SlotPhase::Evicted,
                                                   std::memory_order_acq_rel))
            continue;

        give_back_counts(victim);
        victim->listener->connection_evicted();
        return true;
    }
    return false;
}

void ServerState::give_back_counts(AdmissionSlots::iterator slot) noexcept {
    if (active_connections_ > 0)
        --active_connections_;
    if (slot->source->second <= 1)
        source_connections_.erase(slot->source);
    else
        --slot->source->second;
}

std::expected<ConnectionAdmission, AdmissionRejection> ServerState::admit(
    const PeerAddress& peer, EvictionListener* listener) {
    const bool has_slot = !peer.is_unix;
    const bool is_loopback = peer.is_loopback();
    const SourceKey source = source_of(peer);

    // Built before the lock, so a failed allocation leaves every count as it was.
    AdmissionSlots new_slot;
    if (has_slot) {
        AdmissionSlot& slot = new_slot.emplace_back();
        slot.listener = listener;
        slot.loopback = is_loopback;
        slot.waiting_since.store(steady_now(), std::memory_order_relaxed);
    }

    const std::scoped_lock guard(admission_mutex_);

    const auto held_by_source =
        has_slot ? source_connections_.find(source) : source_connections_.end();
    if (held_by_source != source_connections_.end() &&
        held_by_source->second >= max_connections_per_source_) {
        if (!evict_one(is_loopback, held_by_source))
            return std::unexpected(AdmissionRejection::SourceLimit);
    } else if (active_connections_ >= capacity_for(peer) && !evict_one(is_loopback)) {
        return std::unexpected(AdmissionRejection::GlobalLimit);
    }

    if (!has_slot) {
        ++active_connections_;
        return ConnectionAdmission(*this, AdmissionSlots::iterator{}, false);
    }

    const auto entry = source_connections_.try_emplace(source, 0U).first;
    ++entry->second;
    new_slot.front().source = entry;
    ++active_connections_;

    const auto slot = new_slot.begin();
    slots_.splice(slots_.end(), new_slot);
    return ConnectionAdmission(*this, slot, true);
}

void ServerState::release(AdmissionSlots::iterator slot, bool has_slot,
                          size_t buffered_bytes) noexcept {
    // Lock-free, so a release that cannot take the lock still leaves nothing for eviction to use.
    const SlotPhase previous =
        has_slot ? slot->phase.exchange(SlotPhase::Released, std::memory_order_acq_rel)
                 : SlotPhase::Released;

    // A reclaimed reservation already counts for the request that took it.
    const size_t held =
        has_slot ? slot->reserved_bytes.exchange(kReleasedReservation, std::memory_order_acq_rel)
                 : buffered_bytes;
    if (held < kReleasedReservation)
        buffered_request_bytes_.fetch_sub(held, std::memory_order_relaxed);

    try {
        const std::scoped_lock guard(admission_mutex_);
        if (!has_slot) {
            if (active_connections_ > 0)
                --active_connections_;
            return;
        }

        // An evicted connection's counts already went to the newcomer that displaced it.
        if (previous != SlotPhase::Evicted)
            give_back_counts(slot);
        slots_.erase(slot);
    } catch (...) {
        logger_.write(LogLevel::Error, "connection admission accounting failed during release");
    }
}

bool ServerState::take_from_budget(size_t bytes) noexcept {
    size_t current = buffered_request_bytes_.load(std::memory_order_relaxed);
    do {
        if (current > max_buffered_request_bytes_ || bytes > max_buffered_request_bytes_ - current)
            return false;
    } while (!buffered_request_bytes_.compare_exchange_weak(current, current + bytes,
                                                            std::memory_order_relaxed));
    return true;
}

bool ServerState::reclaim_for(const ConnectionAdmission& newcomer, size_t bytes) noexcept {
    if (bytes > max_buffered_request_bytes_)
        return false;
    try {
        const std::scoped_lock guard(admission_mutex_);
        ReclaimNewcomer view{.slot = std::nullopt, .is_local = true};
        if (newcomer.has_slot_) {
            // An evicted newcomer's source entry may already be gone.
            const SlotPhase phase = newcomer.slot_->phase.load(std::memory_order_acquire);
            if (phase == SlotPhase::Evicted || phase == SlotPhase::Released)
                return false;
            view = {.slot = newcomer.slot_, .is_local = newcomer.slot_->loopback};
        }

        SourceShares shares;
        std::vector<ReclaimCandidate> candidates = collect_reclaim_candidates(slots_, view, shares);
        const size_t newcomer_share = newcomer.has_slot_ ? shares[&newcomer.slot_->source->first]
                                                         : newcomer.buffered_bytes_;
        const size_t held = buffered_request_bytes_.load(std::memory_order_relaxed);
        const size_t room =
            held < max_buffered_request_bytes_ ? max_buffered_request_bytes_ - held : 0;
        const std::optional<size_t> chosen =
            choose_reclaim_victims(candidates, newcomer_share, room, bytes);
        if (!chosen.has_value())
            return false;

        // Allocate BEFORE any reservation is taken: a throw past that point would strand its bytes.
        size_t taken = 0;
        std::vector<std::pair<AdmissionSlot*, size_t>> reclaimed;
        reclaimed.reserve(*chosen);
        for (const ReclaimCandidate& candidate : candidates) {
            if (!candidate.chosen)
                continue;
            const size_t reserved = take_reservation(*candidate.slot);
            if (reserved == 0)
                continue;
            taken += reserved;
            reclaimed.emplace_back(&*candidate.slot, reserved);
        }

        // Room that slipped away meanwhile ends nobody: each victim gets its reservation back.
        const bool charged = charge_in_place_of(taken, bytes);
        for (const auto& [slot, reserved] : reclaimed) {
            if (charged)
                slot->listener->connection_evicted();
            else
                return_reservation(*slot, reserved);
        }
        return charged;
    } catch (...) {
        return false;
    }
}

size_t ServerState::take_reservation(AdmissionSlot& slot) noexcept {
    size_t reserved = slot.reserved_bytes.load(std::memory_order_acquire);
    do {
        if (reserved == 0 || reserved >= kReleasedReservation)
            return 0;
    } while (!slot.reserved_bytes.compare_exchange_weak(reserved, kReclaimedReservation,
                                                        std::memory_order_seq_cst));

    // seq_cst, like move_phase() and reservation_reclaimed(): a request its owner began serving
    // meanwhile keeps its bytes.
    if (slot.phase.load(std::memory_order_seq_cst) == SlotPhase::Waiting)
        return reserved;
    return_reservation(slot, reserved);
    return 0;
}

bool ServerState::charge_in_place_of(size_t taken, size_t bytes) noexcept {
    // Taken bytes are still counted, so the newcomer's charge replaces them in one step.
    size_t current = buffered_request_bytes_.load(std::memory_order_relaxed);
    do {
        const size_t others = current - taken;
        if (others > max_buffered_request_bytes_ || bytes > max_buffered_request_bytes_ - others)
            return false;
    } while (!buffered_request_bytes_.compare_exchange_weak(current, current - taken + bytes,
                                                            std::memory_order_relaxed));
    return true;
}

void ServerState::return_reservation(AdmissionSlot& slot, size_t bytes) noexcept {
    // Back to the reservation, or to the budget when a release ran meanwhile and skipped them.
    size_t expected = kReclaimedReservation;
    if (!slot.reserved_bytes.compare_exchange_strong(expected, bytes, std::memory_order_acq_rel))
        buffered_request_bytes_.fetch_sub(bytes, std::memory_order_relaxed);
}

void ServerState::fail(std::exception_ptr failure) noexcept {
    try {
        const std::scoped_lock guard(failure_mutex_);
        if (failure_ == nullptr)
            failure_ = std::move(failure);
    } catch (...) {
        logger_.write(LogLevel::Error, "could not retain the reactor failure");
    }
    request_stop();
}

std::exception_ptr ServerState::failure() const noexcept {
    try {
        const std::scoped_lock guard(failure_mutex_);
        return failure_;
    } catch (...) {
        return nullptr;
    }
}

} // namespace erikslund::http::internal
