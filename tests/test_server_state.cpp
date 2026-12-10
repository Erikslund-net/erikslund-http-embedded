#include <doctest/doctest.h>

#include <array>
#include <atomic>
#include <barrier>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <expected>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "erikslund/http/peer_address.hpp"
#include "erikslund/http/server.hpp"
#include "internal/logger.hpp"
#include "internal/server_state.hpp"

namespace erikslund::http::internal {
namespace {

constexpr size_t kIpv4MappedMarkerOffset = 10;
constexpr size_t kIpv4MappedAddressOffset = 12;
constexpr uint8_t kIpv4MappedMarker = 0xFF;
constexpr size_t kIpv6HostByteOffset = 15;
constexpr size_t kIpv6SecondNetworkByteOffset = 7;

constexpr uint8_t kDocumentationFirstByte = 0x20;
constexpr uint8_t kPrivateIpv4FirstByte = 10;
constexpr uint8_t kLoopbackIpv4FirstByte = 127;

constexpr unsigned kTinyTable = 2;
constexpr unsigned kThreeConnections = 3;
constexpr unsigned kFourConnections = 4;
constexpr unsigned kEightConnections = 8;
constexpr unsigned kReserveOfAnEightSlotTable = 2;
constexpr unsigned kRemoteSlotsOfAnEightSlotTable = kEightConnections - kReserveOfAnEightSlotTable;

constexpr size_t kThousandByteBudget = 1'000;
constexpr size_t kSixHundredBytes = 600;
constexpr size_t kFourHundredBytes = 400;
constexpr size_t kOneByte = 1;

// Three of these leave a thousand-byte budget too little for a fourth.
constexpr size_t kReservationBytes = 300;
constexpr size_t kReservationsPerHolder = 3;
constexpr size_t kOneReservation = 1;
constexpr size_t kTenthOfAReservation = 30;
constexpr unsigned kRoomyTable = 64;

// Far enough away that any bytes received at all keep a reservation on pace.
constexpr std::chrono::hours kDistantDeadline{1};

// Ten reservations fit. Three threads charge for one busy source and one for two quiet sources, so
// the busy source holds the three more a fair reclaim needs, whatever the schedule.
constexpr size_t kRaceBudget = 3'000;
constexpr unsigned kReclaimRoundsPerThread = 2'000;
constexpr size_t kReclaimHeldPerThread = 4;
constexpr unsigned kEveryFewRounds = 3;
constexpr unsigned kBusySourceThreads = 3;
constexpr uint8_t kBusySource = 1;
constexpr unsigned kQuietSources = 2;

constexpr unsigned kSlashOne = 1;
constexpr unsigned kSlashSeventeen = 17;
constexpr unsigned kSlashTwentyFour = 24;
constexpr unsigned kSlashFortyEight = 48;
constexpr unsigned kWholeIpv6Address = 128;

constexpr unsigned kCompetingThreads = 4;
constexpr unsigned kRoundsPerThread = 2'000;
constexpr unsigned kCompetingSources = 3;

// One thread alone fills the remote slots, so evictions happen however the threads interleave.
constexpr size_t kHeldPerThread = kRemoteSlotsOfAnEightSlotTable;

constexpr uint8_t kLastByteBelowTheSplit = 0x7F;
constexpr uint8_t kFirstByteAboveTheSplit = 0x80;

[[nodiscard]] PeerAddress peer(uint8_t first_byte) {
    PeerAddress address;
    address.bytes.front() = first_byte;
    return address;
}

[[nodiscard]] PeerAddress ipv6_peer(uint8_t network_byte, uint8_t host_byte) {
    PeerAddress address;
    address.bytes.front() = kDocumentationFirstByte;
    address.bytes[kIpv6SecondNetworkByteOffset] = network_byte;
    address.bytes[kIpv6HostByteOffset] = host_byte;
    return address;
}

[[nodiscard]] PeerAddress mapped_ipv4(uint8_t first_octet, uint8_t second_octet,
                                      uint8_t third_octet, uint8_t last_octet) {
    PeerAddress address;
    address.is_v4 = true;
    address.bytes[kIpv4MappedMarkerOffset] = kIpv4MappedMarker;
    address.bytes[kIpv4MappedMarkerOffset + 1] = kIpv4MappedMarker;
    address.bytes[kIpv4MappedAddressOffset] = first_octet;
    address.bytes[kIpv4MappedAddressOffset + 1] = second_octet;
    address.bytes[kIpv4MappedAddressOffset + 2] = third_octet;
    address.bytes[kIpv4MappedAddressOffset + 3] = last_octet;
    return address;
}

[[nodiscard]] PeerAddress ipv4_peer(uint8_t second_octet, uint8_t third_octet, uint8_t last_octet) {
    return mapped_ipv4(kPrivateIpv4FirstByte, second_octet, third_octet, last_octet);
}

[[nodiscard]] PeerAddress loopback_peer(uint8_t last_octet) {
    return mapped_ipv4(kLoopbackIpv4FirstByte, 0, 0, last_octet);
}

[[nodiscard]] PeerAddress unix_domain_peer() {
    PeerAddress address;
    address.is_unix = true;
    return address;
}

class RecordingEvictionListener final : public EvictionListener {
public:
    void connection_evicted() noexcept override { ++notifications_; }
    [[nodiscard]] unsigned notifications() const noexcept { return notifications_; }

private:
    std::atomic<unsigned> notifications_{0};
};

using Admission = std::expected<ConnectionAdmission, AdmissionRejection>;

// A due date already passed puts every reservation behind its pace.
[[nodiscard]] std::vector<Admission> hold_reservations(
    ServerState& state, const PeerAddress& source, EvictionListener& listener,
    size_t reservations = kReservationsPerHolder, std::chrono::steady_clock::time_point due = {}) {
    std::vector<Admission> held;
    for (size_t index = 0; index < reservations; ++index) {
        held.push_back(state.admit(source, &listener));
        REQUIRE(held.back().has_value());
        REQUIRE(held.back()->charge_buffered_bytes(kReservationBytes, due));
    }
    return held;
}

[[nodiscard]] size_t count_reclaimed(const std::vector<Admission>& held) {
    size_t reclaimed = 0;
    for (const Admission& admission : held)
        if (admission->reservation_reclaimed())
            ++reclaimed;
    return reclaimed;
}

} // namespace

TEST_CASE("the process-wide admission limit is shared by every source") {
    ServerState state(2, 2, {});
    const auto first = state.admit(peer(1));
    const auto second = state.admit(peer(2));
    const auto refused = state.admit(peer(3));

    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error() == AdmissionRejection::GlobalLimit);
}

TEST_CASE("one source cannot consume more than its configured connection share") {
    ServerState state(4, 1, {});
    const PeerAddress noisy_source = peer(1);
    const auto first = state.admit(noisy_source);
    const auto refused = state.admit(noisy_source);
    const auto other_source = state.admit(peer(2));

    REQUIRE(first.has_value());
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error() == AdmissionRejection::SourceLimit);
    CHECK(other_source.has_value());
}

TEST_CASE("destroying a connection admission returns both of its slots") {
    ServerState state(1, 1, {});
    {
        const auto admitted = state.admit(peer(1));
        REQUIRE(admitted.has_value());
    }

    CHECK(state.admit(peer(1)).has_value());
}

TEST_CASE("IPv6 addresses inside one /64 count as a single source by default") {
    ServerState state(kEightConnections, kTinyTable, {});
    const auto first = state.admit(ipv6_peer(1, 1));
    const auto second = state.admit(ipv6_peer(1, 2));
    const auto third_in_the_same_slash_64 = state.admit(ipv6_peer(1, 3));
    const auto other_slash_64 = state.admit(ipv6_peer(2, 1));

    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    REQUIRE_FALSE(third_in_the_same_slash_64.has_value());
    CHECK(third_in_the_same_slash_64.error() == AdmissionRejection::SourceLimit);
    CHECK(other_slash_64.has_value());
}

TEST_CASE("IPv4 addresses count individually by default so LAN hosts in a /24 do not share") {
    ServerState state(kEightConnections, 1, {});
    const auto first = state.admit(ipv4_peer(0, 0, 1));
    const auto same_address_again = state.admit(ipv4_peer(0, 0, 1));
    const auto neighbour = state.admit(ipv4_peer(0, 0, 2));

    REQUIRE(first.has_value());
    REQUIRE_FALSE(same_address_again.has_value());
    CHECK(same_address_again.error() == AdmissionRejection::SourceLimit);
    CHECK(neighbour.has_value());
}

TEST_CASE("a configured prefix decides which IPv4 addresses are one source") {
    ServerState state(kEightConnections, 1, {},
                      SourceGrouping{.ipv4_prefix_bits = kSlashTwentyFour,
                                     .ipv6_prefix_bits = kDefaultSourceIpv6PrefixBits});
    const auto first = state.admit(ipv4_peer(0, 0, 1));
    const auto same_slash_24 = state.admit(ipv4_peer(0, 0, 200));
    const auto next_slash_24 = state.admit(ipv4_peer(0, 1, 1));

    REQUIRE(first.has_value());
    CHECK_FALSE(same_slash_24.has_value());
    CHECK(next_slash_24.has_value());
}

TEST_CASE("a prefix that ends inside a byte keeps only the bits it names") {
    ServerState state(kEightConnections, 1, {},
                      SourceGrouping{.ipv4_prefix_bits = kSlashSeventeen,
                                     .ipv6_prefix_bits = kDefaultSourceIpv6PrefixBits});
    const auto first = state.admit(ipv4_peer(0, 0, 1));
    const auto below_the_split = state.admit(ipv4_peer(0, kLastByteBelowTheSplit, 1));
    const auto above_the_split = state.admit(ipv4_peer(0, kFirstByteAboveTheSplit, 1));

    REQUIRE(first.has_value());
    CHECK_FALSE(below_the_split.has_value());
    CHECK(above_the_split.has_value());
}

TEST_CASE("a configured prefix decides which IPv6 addresses are one source") {
    SUBCASE("a shorter prefix pools neighbouring networks") {
        ServerState state(kEightConnections, 1, {},
                          SourceGrouping{.ipv4_prefix_bits = kDefaultSourceIpv4PrefixBits,
                                         .ipv6_prefix_bits = kSlashFortyEight});
        const auto first = state.admit(ipv6_peer(1, 1));
        const auto neighbouring_slash_64 = state.admit(ipv6_peer(2, 1));
        REQUIRE(first.has_value());
        CHECK_FALSE(neighbouring_slash_64.has_value());
    }
    SUBCASE("the whole address keeps every host apart") {
        ServerState state(kEightConnections, 1, {},
                          SourceGrouping{.ipv4_prefix_bits = kDefaultSourceIpv4PrefixBits,
                                         .ipv6_prefix_bits = kWholeIpv6Address});
        const auto first = state.admit(ipv6_peer(1, 1));
        const auto neighbour = state.admit(ipv6_peer(1, 2));
        REQUIRE(first.has_value());
        CHECK(neighbour.has_value());
    }
}

TEST_CASE("a newcomer to a full table displaces the oldest waiter of the busiest source") {
    RecordingEvictionListener listener;
    ServerState state(kThreeConnections, kThreeConnections, {});
    const auto quiet_but_oldest = state.admit(peer(1), &listener);
    const auto busy_older = state.admit(peer(2), &listener);
    const auto busy_newer = state.admit(peer(2), &listener);
    REQUIRE(quiet_but_oldest.has_value());
    REQUIRE(busy_older.has_value());
    REQUIRE(busy_newer.has_value());

    const auto newcomer = state.admit(peer(3), &listener);

    REQUIRE_MESSAGE(newcomer.has_value(), "a full table of waiting connections refused a newcomer");
    CHECK(busy_older->evicted());
    CHECK_FALSE(busy_newer->evicted());
    CHECK_FALSE(quiet_but_oldest->evicted());
    CHECK(listener.notifications() == 1);
}

TEST_CASE("a table full of connections being served refuses the newcomer") {
    RecordingEvictionListener listener;
    ServerState state(1, 1, {});
    auto serving = state.admit(peer(1), &listener);
    REQUIRE(serving.has_value());
    serving->mark_serving();

    const auto newcomer = state.admit(peer(2), &listener);

    REQUIRE_FALSE(newcomer.has_value());
    CHECK(newcomer.error() == AdmissionRejection::GlobalLimit);
    CHECK_FALSE(serving->evicted());
    CHECK(listener.notifications() == 0);
}

TEST_CASE("a connection back in keep-alive competes again but waits behind older ones") {
    RecordingEvictionListener listener;
    ServerState state(kTinyTable, kTinyTable, {});
    auto served_then_idle = state.admit(peer(1), &listener);
    const auto silent_since_accept = state.admit(peer(2), &listener);
    REQUIRE(served_then_idle.has_value());
    REQUIRE(silent_since_accept.has_value());

    served_then_idle->mark_serving();
    served_then_idle->mark_idle();
    const auto newcomer = state.admit(peer(3), &listener);

    REQUIRE(newcomer.has_value());
    CHECK(silent_since_accept->evicted());
    CHECK_FALSE(served_then_idle->evicted());
}

TEST_CASE("a connection evicted while it finishes a request cannot rejoin the table") {
    RecordingEvictionListener listener;
    ServerState state(1, 1, {});
    auto victim = state.admit(peer(1), &listener);
    REQUIRE(victim.has_value());
    const auto newcomer = state.admit(peer(2), &listener);
    REQUIRE(newcomer.has_value());

    victim->mark_serving();
    victim->mark_idle();

    CHECK(victim->evicted());
}

TEST_CASE("an evicted connection hands its slot to the newcomer only once") {
    RecordingEvictionListener listener;
    ServerState state(1, 1, {});
    std::optional victim = state.admit(peer(1), &listener);
    auto newcomer = state.admit(peer(2), &listener);
    REQUIRE(newcomer.has_value());
    newcomer->mark_serving();

    victim.reset();

    const auto third = state.admit(peer(3), &listener);
    REQUIRE_FALSE_MESSAGE(third.has_value(),
                          "the eviction and the close each gave back the same slot");
    CHECK(third.error() == AdmissionRejection::GlobalLimit);
}

TEST_CASE("a stalled response is displaced before the waiters of a busier source") {
    RecordingEvictionListener listener;
    ServerState state(kThreeConnections, kThreeConnections, {});
    const auto busy_older = state.admit(peer(2), &listener);
    const auto busy_newer = state.admit(peer(2), &listener);
    auto stalled = state.admit(peer(1), &listener);
    REQUIRE(busy_older.has_value());
    REQUIRE(busy_newer.has_value());
    REQUIRE(stalled.has_value());
    stalled->mark_serving();
    stalled->mark_stalled();

    const auto newcomer = state.admit(peer(3), &listener);

    REQUIRE_MESSAGE(newcomer.has_value(), "a stalled response kept a newcomer out");
    CHECK(stalled->evicted());
    CHECK_FALSE(busy_older->evicted());
    CHECK_FALSE(busy_newer->evicted());
}

TEST_CASE("a stalled response whose peer makes progress again is protected again") {
    RecordingEvictionListener listener;
    ServerState state(1, 1, {});
    auto recovered = state.admit(peer(1), &listener);
    REQUIRE(recovered.has_value());
    recovered->mark_serving();
    recovered->mark_stalled();
    recovered->mark_serving();

    const auto newcomer = state.admit(peer(2), &listener);

    REQUIRE_FALSE_MESSAGE(newcomer.has_value(), "a response making progress again was displaced");
    CHECK(newcomer.error() == AdmissionRejection::GlobalLimit);
    CHECK_FALSE(recovered->evicted());
    CHECK(listener.notifications() == 0);
}

TEST_CASE("a waiter is displaced before an older connection whose peer is still taking its "
          "closing response") {
    RecordingEvictionListener listener;
    ServerState state(kTinyTable, kTinyTable, {});
    auto older_closing = state.admit(peer(1), &listener);
    REQUIRE(older_closing.has_value());
    older_closing->mark_serving();
    older_closing->mark_closing();
    // Admitted after the close began, so age alone would pick the close.
    const auto newer_waiter = state.admit(peer(2), &listener);
    REQUIRE(newer_waiter.has_value());

    const auto newcomer = state.admit(peer(3), &listener);

    REQUIRE(newcomer.has_value());
    CHECK_MESSAGE(newer_waiter->evicted(), "a waiter loses nothing, so it has to go first");
    CHECK_FALSE_MESSAGE(older_closing->evicted(),
                        "a close still being delivered lost its tail ahead of a waiter");
}

TEST_CASE("a connection closing behind its finished response can be displaced at once") {
    RecordingEvictionListener listener;
    ServerState state(1, 1, {});
    auto closing = state.admit(peer(1), &listener);
    REQUIRE(closing.has_value());
    closing->mark_serving();
    closing->mark_closing();

    const auto newcomer = state.admit(peer(2), &listener);

    REQUIRE_MESSAGE(newcomer.has_value(), "a connection that had finished kept a newcomer out");
    CHECK(closing->evicted());
}

TEST_CASE("a closing connection whose peer stopped acknowledging is displaced before a waiter") {
    RecordingEvictionListener listener;
    ServerState state(kTinyTable, kTinyTable, {});
    const auto older_waiter = state.admit(peer(1), &listener);
    auto stalled_close = state.admit(peer(2), &listener);
    REQUIRE(older_waiter.has_value());
    REQUIRE(stalled_close.has_value());
    stalled_close->mark_serving();
    stalled_close->mark_closing();
    stalled_close->mark_stalled();

    const auto newcomer = state.admit(peer(3), &listener);

    REQUIRE(newcomer.has_value());
    CHECK(stalled_close->evicted());
    CHECK_FALSE(older_waiter->evicted());
}

TEST_CASE("a stalled close whose peer acknowledges again waits behind the waiters again") {
    RecordingEvictionListener listener;
    ServerState state(kTinyTable, kTinyTable, {});
    auto recovered_close = state.admit(peer(1), &listener);
    REQUIRE(recovered_close.has_value());
    recovered_close->mark_serving();
    recovered_close->mark_closing();
    recovered_close->mark_stalled();
    recovered_close->mark_closing();
    // Admitted after the close recovered, so age alone would pick the close.
    const auto newer_waiter = state.admit(peer(2), &listener);
    REQUIRE(newer_waiter.has_value());

    const auto newcomer = state.admit(peer(3), &listener);

    REQUIRE(newcomer.has_value());
    CHECK(newer_waiter->evicted());
    CHECK_FALSE(recovered_close->evicted());
}

TEST_CASE("a stalled response that finishes waits behind older connections again") {
    RecordingEvictionListener listener;
    ServerState state(kTinyTable, kTinyTable, {});
    auto finished = state.admit(peer(1), &listener);
    const auto silent_since_accept = state.admit(peer(2), &listener);
    REQUIRE(finished.has_value());
    REQUIRE(silent_since_accept.has_value());
    finished->mark_serving();
    finished->mark_stalled();
    finished->mark_idle();

    const auto newcomer = state.admit(peer(3), &listener);

    REQUIRE(newcomer.has_value());
    CHECK(silent_since_accept->evicted());
    CHECK_FALSE_MESSAGE(finished->evicted(),
                        "a response that finished stayed ranked as stalled once it went idle");
}

TEST_CASE("a source at its limit displaces its own oldest waiter and nobody else's") {
    RecordingEvictionListener listener;
    ServerState state(kEightConnections, kTinyTable, {});
    const auto oldest_of_another_source = state.admit(peer(2), &listener);
    const auto newer_of_another_source = state.admit(peer(2), &listener);
    const auto own_older = state.admit(peer(1), &listener);
    const auto own_newer = state.admit(peer(1), &listener);
    REQUIRE(oldest_of_another_source.has_value());
    REQUIRE(newer_of_another_source.has_value());
    REQUIRE(own_older.has_value());
    REQUIRE(own_newer.has_value());

    const auto newcomer = state.admit(peer(1), &listener);

    REQUIRE_MESSAGE(newcomer.has_value(), "a source with a waiting connection locked itself out");
    CHECK(own_older->evicted());
    CHECK_FALSE(own_newer->evicted());
    CHECK_FALSE(oldest_of_another_source->evicted());
    CHECK_FALSE(newer_of_another_source->evicted());
    CHECK(listener.notifications() == 1);
}

TEST_CASE("every address inside a shared prefix can displace its neighbours' oldest waiter") {
    RecordingEvictionListener listener;
    ServerState state(kEightConnections, kTinyTable, {});
    const auto first_of_the_attacker = state.admit(ipv6_peer(1, 1), &listener);
    const auto second_of_the_attacker = state.admit(ipv6_peer(1, 1), &listener);
    REQUIRE(first_of_the_attacker.has_value());
    REQUIRE(second_of_the_attacker.has_value());

    const auto probe_from_a_neighbour = state.admit(ipv6_peer(1, 2), &listener);

    REQUIRE_MESSAGE(probe_from_a_neighbour.has_value(),
                    "one host filling the allowance of a /64 locked out the rest of that /64");
    CHECK(first_of_the_attacker->evicted());
    CHECK_FALSE(second_of_the_attacker->evicted());
}

TEST_CASE("a source at its limit with nothing of its own waiting is refused and displaces nobody") {
    RecordingEvictionListener listener;
    ServerState state(kTinyTable, 1, {});
    auto noisy = state.admit(peer(1), &listener);
    const auto other = state.admit(peer(2), &listener);
    REQUIRE(noisy.has_value());
    REQUIRE(other.has_value());
    noisy->mark_serving();

    const auto again = state.admit(peer(1), &listener);

    REQUIRE_FALSE(again.has_value());
    CHECK(again.error() == AdmissionRejection::SourceLimit);
    CHECK_FALSE(noisy->evicted());
    CHECK_FALSE(other->evicted());
    CHECK(listener.notifications() == 0);
}

TEST_CASE("a displacement inside a source costs nobody else a slot while the reserve is in use") {
    RecordingEvictionListener listener;
    ServerState state(kEightConnections, 1, {});
    std::vector<std::expected<ConnectionAdmission, AdmissionRejection>> held;
    for (unsigned index = 0; index < kRemoteSlotsOfAnEightSlotTable; ++index) {
        held.push_back(state.admit(peer(static_cast<uint8_t>(index + 1)), &listener));
        REQUIRE(held.back().has_value());
    }
    for (unsigned index = 0; index < kReserveOfAnEightSlotTable; ++index) {
        held.push_back(state.admit(loopback_peer(static_cast<uint8_t>(index + 1)), &listener));
        REQUIRE(held.back().has_value());
    }

    const auto newcomer = state.admit(peer(1), &listener);

    REQUIRE(newcomer.has_value());
    CHECK(held.front()->evicted());
    CHECK_MESSAGE(listener.notifications() == 1,
                  "taking over its own slot made the newcomer pay for a second one");
}

TEST_CASE("a displacement inside a source hands over exactly one slot") {
    RecordingEvictionListener listener;
    ServerState state(kTinyTable, 1, {});
    std::optional displaced = state.admit(peer(1), &listener);
    auto replacement = state.admit(peer(1), &listener);
    auto other = state.admit(peer(2), &listener);
    REQUIRE(replacement.has_value());
    REQUIRE(other.has_value());
    replacement->mark_serving();
    other->mark_serving();

    displaced.reset();

    const auto stranger = state.admit(peer(3), &listener);
    REQUIRE_FALSE_MESSAGE(stranger.has_value(),
                          "the displacement and the close each gave back the same table slot");
    CHECK(stranger.error() == AdmissionRejection::GlobalLimit);

    const auto same_source = state.admit(peer(1), &listener);
    REQUIRE_FALSE_MESSAGE(same_source.has_value(),
                          "the displacement and the close each gave back the same source slot");
    CHECK(same_source.error() == AdmissionRejection::SourceLimit);
}

TEST_CASE("a remote newcomer cannot take a loopback slot even inside its own source") {
    RecordingEvictionListener listener;
    ServerState state(kFourConnections, 1, {},
                      SourceGrouping{.ipv4_prefix_bits = kSlashOne,
                                     .ipv6_prefix_bits = kDefaultSourceIpv6PrefixBits});
    const auto probe = state.admit(loopback_peer(1), &listener);
    REQUIRE(probe.has_value());

    const auto remote_in_the_same_prefix = state.admit(ipv4_peer(0, 0, 1), &listener);

    REQUIRE_FALSE(remote_in_the_same_prefix.has_value());
    CHECK(remote_in_the_same_prefix.error() == AdmissionRejection::SourceLimit);
    CHECK_FALSE(probe->evicted());
}

TEST_CASE("the last slots of a table are held back for loopback peers") {
    ServerState state(kEightConnections, kEightConnections, {});
    std::vector<std::expected<ConnectionAdmission, AdmissionRejection>> remote;
    for (unsigned index = 0; index < kRemoteSlotsOfAnEightSlotTable; ++index) {
        remote.push_back(state.admit(peer(static_cast<uint8_t>(index + 1))));
        REQUIRE(remote.back().has_value());
    }

    const auto one_too_many = state.admit(peer(kEightConnections));
    REQUIRE_FALSE(one_too_many.has_value());
    CHECK(one_too_many.error() == AdmissionRejection::GlobalLimit);

    const auto first_probe = state.admit(loopback_peer(1));
    const auto second_probe = state.admit(loopback_peer(2));
    CHECK(first_probe.has_value());
    CHECK(second_probe.has_value());
    CHECK_FALSE(state.admit(loopback_peer(3)).has_value());
}

TEST_CASE("a Unix-domain peer may use the slots held back for loopback peers") {
    ServerState state(kFourConnections, kFourConnections, {});
    std::vector<std::expected<ConnectionAdmission, AdmissionRejection>> remote;
    for (unsigned index = 0; index < kThreeConnections; ++index)
        remote.push_back(state.admit(peer(static_cast<uint8_t>(index + 1))));

    PeerAddress unix_peer;
    unix_peer.is_unix = true;
    CHECK(state.admit(unix_peer).has_value());
}

TEST_CASE("Unix-domain peers have no per-source limit however many of them connect") {
    RecordingEvictionListener listener;
    ServerState state(kEightConnections, 1, {});
    std::vector<std::expected<ConnectionAdmission, AdmissionRejection>> local;
    for (unsigned index = 0; index < kThreeConnections; ++index) {
        local.push_back(state.admit(unix_domain_peer(), &listener));
        REQUIRE_MESSAGE(local.back().has_value(), "Unix-domain peers were held to a source limit");
    }

    for (const auto& admitted : local)
        CHECK_FALSE_MESSAGE(admitted->evicted(),
                            "a Unix-domain peer was displaced as if it shared a source");
    CHECK(listener.notifications() == 0);
}

TEST_CASE("a waiting Unix-domain peer is never displaced, not even by a loopback newcomer") {
    RecordingEvictionListener listener;
    ServerState state(kTinyTable, kTinyTable, {});
    const auto waiting_unix = state.admit(unix_domain_peer(), &listener);
    auto served_probe = state.admit(loopback_peer(1), &listener);
    REQUIRE(waiting_unix.has_value());
    REQUIRE(served_probe.has_value());
    served_probe->mark_serving();

    const auto newcomer = state.admit(loopback_peer(2), &listener);

    REQUIRE_FALSE_MESSAGE(newcomer.has_value(), "a newcomer took the slot of a Unix-domain peer");
    CHECK(newcomer.error() == AdmissionRejection::GlobalLimit);
    CHECK_FALSE(waiting_unix->evicted());
    CHECK(listener.notifications() == 0);
}

TEST_CASE("a table too small to spare a reserve gives every slot to any peer") {
    ServerState state(kThreeConnections, kThreeConnections, {});
    const auto first = state.admit(peer(1));
    const auto second = state.admit(peer(2));
    const auto third = state.admit(peer(3));

    CHECK(first.has_value());
    CHECK(second.has_value());
    CHECK(third.has_value());
}

TEST_CASE("a remote newcomer cannot take the slot of a waiting loopback peer") {
    RecordingEvictionListener listener;
    ServerState state(kFourConnections, kFourConnections, {});
    const auto probe = state.admit(loopback_peer(1), &listener);
    auto first_remote = state.admit(peer(1), &listener);
    auto second_remote = state.admit(peer(2), &listener);
    REQUIRE(first_remote.has_value());
    REQUIRE(second_remote.has_value());
    first_remote->mark_serving();
    second_remote->mark_serving();

    const auto newcomer = state.admit(peer(3), &listener);

    REQUIRE_FALSE(newcomer.has_value());
    REQUIRE(probe.has_value());
    CHECK_FALSE(probe->evicted());
}

TEST_CASE("a loopback newcomer displaces a waiting remote peer when even the reserve is full") {
    RecordingEvictionListener listener;
    ServerState state(kFourConnections, kFourConnections, {});
    const auto waiting_remote = state.admit(peer(1), &listener);
    auto second_remote = state.admit(peer(2), &listener);
    auto third_remote = state.admit(peer(3), &listener);
    auto first_probe = state.admit(loopback_peer(1), &listener);
    REQUIRE(second_remote.has_value());
    REQUIRE(third_remote.has_value());
    REQUIRE(first_probe.has_value());
    second_remote->mark_serving();
    third_remote->mark_serving();
    first_probe->mark_serving();

    const auto second_probe = state.admit(loopback_peer(2), &listener);

    CHECK(second_probe.has_value());
    REQUIRE(waiting_remote.has_value());
    CHECK(waiting_remote->evicted());
}

TEST_CASE("admissions and evictions racing on several threads leave every count exact") {
    unsigned per_source = kEightConnections;
    SUBCASE("when the table is what fills up") {}
    SUBCASE("when each source reaches its own limit") { per_source = kTinyTable; }

    RecordingEvictionListener listener;
    ServerState state(kEightConnections, per_source, {});
    // Every thread admits before any thread pops, so the table fills on any CPU count.
    std::barrier round_admitted(kCompetingThreads);
    std::atomic<bool> competitor_failed{false};

    {
        std::vector<std::jthread> competitors;
        for (unsigned thread = 0; thread < kCompetingThreads; ++thread)
            competitors.emplace_back([&state, &listener, &round_admitted, &competitor_failed] {
                try {
                    std::deque<std::expected<ConnectionAdmission, AdmissionRejection>> held;
                    for (unsigned round = 0; round < kRoundsPerThread; ++round) {
                        const auto source = static_cast<uint8_t>(round % kCompetingSources + 1);
                        auto admission = state.admit(peer(source), &listener);
                        if (admission.has_value()) {
                            admission->mark_serving();
                            admission->mark_idle();
                            held.push_back(std::move(admission));
                        }
                        round_admitted.arrive_and_wait();
                        if (held.size() > kHeldPerThread)
                            held.pop_front();
                    }
                } catch (const std::exception&) {
                    competitor_failed.store(true);
                    // Leave the barrier, or the other threads wait for this one forever.
                    round_admitted.arrive_and_drop();
                }
            });
    }

    REQUIRE_FALSE_MESSAGE(competitor_failed.load(), "a competing thread threw");
    REQUIRE_MESSAGE(listener.notifications() > 0,
                    "no eviction ever happened, so this exercised nothing it claims to");

    std::vector<std::expected<ConnectionAdmission, AdmissionRejection>> held;
    for (unsigned index = 0; index < kEightConnections; ++index) {
        held.push_back(state.admit(loopback_peer(static_cast<uint8_t>(index + 1)), &listener));
        REQUIRE_MESSAGE(held.back().has_value(), "the races leaked a slot");
        held.back()->mark_serving();
    }
    CHECK_FALSE_MESSAGE(state.admit(loopback_peer(kEightConnections + 1), &listener).has_value(),
                        "the races gave back more slots than they took");
}

TEST_CASE("the buffered byte budget is shared by connections and returned as they give it back") {
    ServerState state(kFourConnections, kFourConnections, {}, {}, kThousandByteBudget);
    std::optional first = state.admit(peer(1));
    auto second = state.admit(peer(2));
    REQUIRE(first->has_value());
    REQUIRE(second.has_value());

    CHECK((*first)->charge_buffered_bytes(kSixHundredBytes));
    CHECK_FALSE_MESSAGE(second->charge_buffered_bytes(kFourHundredBytes + kOneByte),
                        "a charge past the budget was granted");
    CHECK(second->charge_buffered_bytes(kFourHundredBytes));

    (*first)->refund_buffered_bytes(kOneByte);
    CHECK(second->charge_buffered_bytes(kOneByte));
    CHECK_FALSE(second->charge_buffered_bytes(kOneByte));

    first.reset();
    CHECK_MESSAGE(second->charge_buffered_bytes(kSixHundredBytes - kOneByte),
                  "a connection that closed kept the budget it had charged");
}

TEST_CASE("a full budget gives a newcomer the stalest reservation of the source holding the most") {
    RecordingEvictionListener listener;
    ServerState state(kRoomyTable, kRoomyTable, {}, {}, kThousandByteBudget);
    std::vector<Admission> holders = hold_reservations(state, peer(1), listener);
    holders.front()->note_received_bytes(kTenthOfAReservation);
    auto newcomer = state.admit(peer(2), &listener);
    REQUIRE(newcomer.has_value());

    CHECK_MESSAGE(newcomer->charge_buffered_bytes(kReservationBytes),
                  "reservations that stopped receiving kept a newcomer out of the budget");
    CHECK_FALSE_MESSAGE(holders[0]->reservation_reclaimed(),
                        "a reservation that had received bytes went before one that had none");
    CHECK(holders[1]->reservation_reclaimed());
    CHECK_FALSE_MESSAGE(holders[2]->reservation_reclaimed(),
                        "a newer reservation went before an older one");
    CHECK(listener.notifications() == 1);
}

TEST_CASE("the bytes of a reclaimed reservation count once, for the request that took them") {
    RecordingEvictionListener listener;
    ServerState state(kRoomyTable, kRoomyTable, {}, {}, kThousandByteBudget);
    std::vector<Admission> holders = hold_reservations(state, peer(1), listener);
    std::optional newcomer = state.admit(peer(2), &listener);
    REQUIRE((*newcomer)->charge_buffered_bytes(kReservationBytes));
    REQUIRE(holders.front()->reservation_reclaimed());

    holders.front()->refund_buffered_bytes(kReservationBytes);
    holders.erase(holders.begin());

    // The probe shares the holders' source, which holds the most, so it can only use free room.
    auto probe = state.admit(peer(1));
    CHECK(probe->charge_buffered_bytes(kThousandByteBudget -
                                       kReservationsPerHolder * kReservationBytes));
    CHECK_FALSE_MESSAGE(probe->charge_buffered_bytes(kOneByte),
                        "the reclaimed connection gave back budget that was no longer its own");

    newcomer.reset();
    CHECK_MESSAGE(probe->charge_buffered_bytes(kReservationBytes),
                  "the request that took a reservation kept it after it closed");
}

TEST_CASE("a newcomer whose source would end up holding more reclaims nothing") {
    RecordingEvictionListener listener;
    ServerState state(kRoomyTable, kRoomyTable, {}, {}, kThousandByteBudget);
    std::vector<Admission> holders;
    std::vector<Admission> neighbours;
    PeerAddress newcomer_source = peer(1);
    SUBCASE("when it already holds the most") {
        holders = hold_reservations(state, peer(1), listener);
    }
    SUBCASE("when it holds less now but would hold more after") {
        holders = hold_reservations(state, peer(1), listener, kReservationsPerHolder - 1);
        neighbours = hold_reservations(state, peer(2), listener, kOneReservation);
        newcomer_source = peer(2);
    }
    SUBCASE("when it holds nothing but the holder would be left with no more than it") {
        holders = hold_reservations(state, peer(1), listener, kReservationsPerHolder - 1);
        neighbours = hold_reservations(state, peer(2), listener, kOneReservation);
        newcomer_source = peer(3);
    }

    auto newcomer = state.admit(newcomer_source, &listener);
    REQUIRE(newcomer.has_value());
    CHECK_FALSE(newcomer->charge_buffered_bytes(kReservationBytes));
    CHECK(count_reclaimed(holders) + count_reclaimed(neighbours) == 0);
    CHECK(listener.notifications() == 0);
}

TEST_CASE("a reservation keeping the pace its deadline needs is never reclaimed") {
    RecordingEvictionListener listener;
    ServerState state(kRoomyTable, kRoomyTable, {}, {}, kThousandByteBudget);
    std::vector<Admission> holders =
        hold_reservations(state, peer(1), listener, kReservationsPerHolder,
                          std::chrono::steady_clock::now() + kDistantDeadline);
    bool expect_reclaim = true;
    SUBCASE("unless it has received nothing") {}
    SUBCASE("once it has received a little") {
        for (Admission& holder : holders)
            holder->note_received_bytes(kTenthOfAReservation);
        expect_reclaim = false;
    }

    auto newcomer = state.admit(peer(2), &listener);
    REQUIRE(newcomer.has_value());
    CHECK(newcomer->charge_buffered_bytes(kReservationBytes) == expect_reclaim);
    CHECK(count_reclaimed(holders) == (expect_reclaim ? 1U : 0U));
}

TEST_CASE("a request its owner is already serving keeps its reservation") {
    RecordingEvictionListener listener;
    ServerState state(kRoomyTable, kRoomyTable, {}, {}, kThousandByteBudget);
    std::vector<Admission> holders = hold_reservations(state, peer(1), listener);
    for (Admission& holder : holders)
        holder->mark_serving();

    auto newcomer = state.admit(peer(2), &listener);
    REQUIRE(newcomer.has_value());
    CHECK_FALSE(newcomer->charge_buffered_bytes(kReservationBytes));
    CHECK(count_reclaimed(holders) == 0);
}

TEST_CASE("a remote newcomer never reclaims a loopback reservation") {
    RecordingEvictionListener listener;
    ServerState state(kRoomyTable, kRoomyTable, {}, {}, kThousandByteBudget);
    std::vector<Admission> holders = hold_reservations(state, loopback_peer(1), listener);

    PeerAddress newcomer_source = peer(2);
    bool expect_reclaim = false;
    SUBCASE("from a remote source") {}
    SUBCASE("unless the newcomer is loopback too") {
        newcomer_source = loopback_peer(2);
        expect_reclaim = true;
    }
    SUBCASE("unless the newcomer is a Unix-domain peer") {
        newcomer_source = unix_domain_peer();
        expect_reclaim = true;
    }

    auto newcomer = state.admit(newcomer_source, &listener);
    REQUIRE(newcomer.has_value());
    CHECK(newcomer->charge_buffered_bytes(kReservationBytes) == expect_reclaim);
    CHECK(count_reclaimed(holders) == (expect_reclaim ? 1U : 0U));
}

TEST_CASE("reclaims racing with charges, refunds and closes leave the budget exact") {
    RecordingEvictionListener listener;
    ServerState state(kRoomyTable, kRoomyTable, {}, {}, kRaceBudget);
    // Every thread charges before any thread closes, so the budget fills on any CPU count.
    std::barrier round_charged(kCompetingThreads);
    std::atomic<bool> competitor_failed{false};

    {
        std::vector<std::jthread> competitors;
        for (unsigned thread = 0; thread < kCompetingThreads; ++thread)
            competitors.emplace_back([&state, &listener, &round_charged, &competitor_failed,
                                      thread] {
                try {
                    std::deque<Admission> held;
                    for (unsigned round = 0; round < kReclaimRoundsPerThread; ++round) {
                        const auto source =
                            thread < kBusySourceThreads
                                ? kBusySource
                                : static_cast<uint8_t>(kBusySource + 1 + round % kQuietSources);
                        Admission admission = state.admit(peer(source), &listener);
                        if (admission.has_value() &&
                            admission->charge_buffered_bytes(kReservationBytes)) {
                            if (round % kEveryFewRounds == 0)
                                admission->refund_buffered_bytes(kTenthOfAReservation);
                            else if (round % kEveryFewRounds == 1)
                                admission->mark_serving();
                        }
                        if (admission.has_value())
                            held.push_back(std::move(admission));
                        round_charged.arrive_and_wait();
                        if (held.size() > kReclaimHeldPerThread)
                            held.pop_front();
                    }
                } catch (const std::exception&) {
                    competitor_failed.store(true);
                    // Leave the barrier, or the other threads wait for this one forever.
                    round_charged.arrive_and_drop();
                }
            });
    }

    REQUIRE_FALSE_MESSAGE(competitor_failed.load(), "a competing thread threw");
    REQUIRE_MESSAGE(listener.notifications() > 0,
                    "no reservation was ever reclaimed, so this exercised nothing it claims to");
    auto probe = state.admit(peer(kCompetingSources + 1));
    REQUIRE(probe.has_value());
    CHECK_MESSAGE(probe->charge_buffered_bytes(kRaceBudget), "the races leaked budget");
    CHECK_FALSE_MESSAGE(probe->charge_buffered_bytes(kOneByte),
                        "the races gave back more budget than they took");
}

TEST_CASE("a reactor failure stops the server and remains reportable") {
    ServerState state(1, 1, {});
    state.fail(std::make_exception_ptr(std::runtime_error("reactor failed")));

    CHECK(state.stop_token().stop_requested());
    REQUIRE(state.failure() != nullptr);
    CHECK_THROWS_WITH_AS(std::rethrow_exception(state.failure()), "reactor failed",
                         std::runtime_error);
}

TEST_CASE("a throwing application log sink cannot escape the logger") {
    Logger logger([](LogLevel, std::string_view) { throw std::runtime_error("sink failed"); });
    CHECK_NOTHROW(logger.write(LogLevel::Info, "message"));
    CHECK_NOTHROW(logger.write_peer(LogLevel::Error, "peer message"));
}

TEST_CASE("peer-triggered diagnostics are bounded within one logging window") {
    std::vector<std::string> messages;
    Logger logger([&messages](LogLevel, std::string_view message) {
        messages.emplace_back(message);
    });

    for (unsigned index = 0; index < kPeerLogBurst * 2; ++index)
        logger.write_peer(LogLevel::Error, "peer failure");

    REQUIRE(messages.size() == kPeerLogBurst + 1);
    CHECK(messages.back().find("suppressed") != std::string::npos);
}

} // namespace erikslund::http::internal
