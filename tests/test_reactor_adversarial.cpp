#include <doctest/doctest.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "erikslund/http/build_config.hpp"
#include "erikslund/http/metrics.hpp"
#include "erikslund/http/request.hpp"
#include "erikslund/http/response.hpp"
#include "erikslund/http/router.hpp"
#include "erikslund/http/server.hpp"
#include "internal/connection.hpp"
#include "internal/reactor.hpp"
#include "internal/unique_fd.hpp"
#include "support/test_client.hpp"

#if ERIKSLUND_HTTP_TLS
#include <dlfcn.h>
#include <openssl/ssl.h>
#endif

namespace {

std::atomic<std::thread::id> allocation_fault_thread{};
std::atomic<int> allocations_before_fault{0};
std::atomic<int> allocation_faults_delivered{0};

std::atomic<std::thread::id> mapping_fault_thread{};
std::atomic<int> mapping_faults_left{0};
std::atomic<int> mapping_faults_delivered{0};

std::atomic<int> injected_accept_errno{0};
std::atomic<int> injected_accept_failures{0};
std::atomic<int> observed_accept_calls{0};

std::atomic<uint16_t> injected_accept_port{0};

using SteadyTicks = std::chrono::steady_clock::rep;
constexpr SteadyTicks kNotYetSeen = std::numeric_limits<SteadyTicks>::min();
std::atomic<uint16_t> timed_refusal_port{0};
std::atomic<int> timed_refusals_left{0};
std::atomic<SteadyTicks> timed_refusal_at{kNotYetSeen};
std::atomic<SteadyTicks> retried_after_timed_refusal_at{kNotYetSeen};

std::atomic<int> injected_spare_failures{0};
std::atomic<int> observed_eventfd_calls{0};

constexpr std::chrono::milliseconds kAcceptHold{200};

std::atomic<bool> hold_next_accept_after_exhaustion{false};
std::atomic<bool> accept_held_after_exhaustion{false};
thread_local bool last_accept_ran_out_of_descriptors = false;

[[nodiscard]] bool this_allocation_faults() noexcept {
    if (allocations_before_fault.load(std::memory_order_relaxed) <= 0 ||
        allocation_fault_thread.load(std::memory_order_relaxed) != std::this_thread::get_id())
        return false;
    if (allocations_before_fault.fetch_sub(1, std::memory_order_relaxed) != 1)
        return false;
    allocation_faults_delivered.fetch_add(1, std::memory_order_relaxed);
    return true;
}

[[nodiscard]] bool listens_on(int listen_fd, uint16_t port) noexcept {
    sockaddr_in bound{};
    socklen_t length = sizeof(bound);
    return ::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&bound), &length) == 0 &&
           bound.sin_family == AF_INET && ntohs(bound.sin_port) == port;
}

[[nodiscard]] bool accept_failures_reach(int listen_fd) noexcept {
    const uint16_t port = injected_accept_port.load(std::memory_order_relaxed);
    return port == 0 || listens_on(listen_fd, port);
}

[[nodiscard]] bool timed_refusal_applies(int listen_fd) noexcept {
    const uint16_t port = timed_refusal_port.load();
    if (port == 0 || !listens_on(listen_fd, port))
        return false;

    const SteadyTicks moment = std::chrono::steady_clock::now().time_since_epoch().count();
    int remaining = timed_refusals_left.load();
    while (remaining > 0) {
        if (timed_refusals_left.compare_exchange_weak(remaining, remaining - 1)) {
            retried_after_timed_refusal_at.store(kNotYetSeen);
            timed_refusal_at.store(moment);
            return true;
        }
    }

    SteadyTicks unseen = kNotYetSeen;
    if (timed_refusal_at.load() != kNotYetSeen)
        static_cast<void>(retried_after_timed_refusal_at.compare_exchange_strong(unseen, moment));
    return false;
}

} // namespace

void* operator new(std::size_t size) {
    if (this_allocation_faults())
        throw std::bad_alloc();
    if (void* memory = std::malloc(std::max<std::size_t>(size, 1)); memory != nullptr)
        return memory;
    throw std::bad_alloc();
}

// Without this a sanitizer's own nothrow new would be paired with the delete below.
void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
    return std::malloc(std::max<std::size_t>(size, 1));
}

void operator delete(void* memory) noexcept {
    std::free(memory);
}

void operator delete(void* memory, std::size_t) noexcept {
    std::free(memory);
}

void operator delete(void* memory, const std::nothrow_t&) noexcept {
    ::operator delete(memory);
}

// ASan's array allocator does not forward to the scalar replacement.
void* operator new[](std::size_t size) {
    return ::operator new(size);
}

void* operator new[](std::size_t size, const std::nothrow_t& tag) noexcept {
    return ::operator new(size, tag);
}

void operator delete[](void* memory) noexcept {
    ::operator delete(memory);
}

void operator delete[](void* memory, std::size_t size) noexcept {
    ::operator delete(memory, size);
}

void operator delete[](void* memory, const std::nothrow_t& tag) noexcept {
    ::operator delete(memory, tag);
}

extern "C" int accept4(int listen_fd, sockaddr* address, socklen_t* address_length, int flags) {
    observed_accept_calls.fetch_add(1, std::memory_order_relaxed);
    int remaining = injected_accept_failures.load(std::memory_order_relaxed);
    while (remaining > 0 && accept_failures_reach(listen_fd)) {
        if (injected_accept_failures.compare_exchange_weak(remaining, remaining - 1,
                                                           std::memory_order_relaxed)) {
            errno = injected_accept_errno.load(std::memory_order_relaxed);
            return -1;
        }
    }

    if (timed_refusal_applies(listen_fd)) {
        errno = EPERM;
        return -1;
    }

    if (last_accept_ran_out_of_descriptors &&
        hold_next_accept_after_exhaustion.exchange(false, std::memory_order_relaxed)) {
        accept_held_after_exhaustion.store(true, std::memory_order_relaxed);
        std::this_thread::sleep_for(kAcceptHold);
    }

    const int accepted =
        static_cast<int>(::syscall(SYS_accept4, listen_fd, address, address_length, flags));
    last_accept_ran_out_of_descriptors = accepted < 0 && errno == EMFILE;
    return accepted;
}

extern "C" int eventfd(unsigned int initial_value, int flags) noexcept {
    int remaining = injected_spare_failures.load(std::memory_order_relaxed);
    while (remaining > 0) {
        if (injected_spare_failures.compare_exchange_weak(remaining, remaining - 1,
                                                          std::memory_order_relaxed)) {
            errno = EMFILE;
            return -1;
        }
    }
    observed_eventfd_calls.fetch_add(1, std::memory_order_relaxed);
    return static_cast<int>(::syscall(SYS_eventfd2, initial_value, flags));
}

// Fails anonymous mappings on one thread the way the kernel reports running out of memory.
extern "C" void* mmap(void* address, size_t length, int protection, int flags, int fd,
                      off_t offset) noexcept {
    if ((flags & MAP_ANONYMOUS) != 0 &&
        mapping_fault_thread.load(std::memory_order_relaxed) == std::this_thread::get_id()) {
        int remaining = mapping_faults_left.load(std::memory_order_relaxed);
        while (remaining > 0) {
            if (mapping_faults_left.compare_exchange_weak(remaining, remaining - 1,
                                                          std::memory_order_relaxed)) {
                mapping_faults_delivered.fetch_add(1, std::memory_order_relaxed);
                errno = ENOMEM;
                return MAP_FAILED;
            }
        }
    }
    return reinterpret_cast<void*>(
        ::syscall(SYS_mmap, address, length, protection, flags, fd, offset));
}

#if ERIKSLUND_HTTP_TLS
namespace {

std::atomic<bool> fail_next_session{false};
std::atomic<std::thread::id> session_fault_spared_thread{};
std::atomic<int> session_faults_delivered{0};

} // namespace

extern "C" SSL* SSL_new(SSL_CTX* context) {
    using SessionFactory = SSL* (*)(SSL_CTX*);
    static const auto real_ssl_new =
        reinterpret_cast<SessionFactory>(::dlsym(RTLD_NEXT, "SSL_new"));
    if (std::this_thread::get_id() != session_fault_spared_thread.load(std::memory_order_relaxed) &&
        fail_next_session.exchange(false, std::memory_order_relaxed)) {
        session_faults_delivered.fetch_add(1, std::memory_order_relaxed);
        return nullptr;
    }
    return real_ssl_new != nullptr ? real_ssl_new(context) : nullptr;
}
#endif

namespace erikslund::http {
namespace {

using test::CapturedLog;
using test::HttpResponse;
using test::loopback_options;
using test::simple_request;
using test::TestClient;
using test::TestServer;
using test::wait_until;

constexpr std::string_view kPingRoute = "/ping";
constexpr std::string_view kStreamRoute = "/stream";
constexpr std::string_view kSinkRoute = "/sink";
constexpr std::string_view kPingBody = "pong\n";

// Past the initial buffer, so the server maps storage for it; the budget covers exactly one.
constexpr size_t kMappedBodyBytes = 65'536;
constexpr std::string_view kPlainTextContentType = "text/plain";

constexpr int kOkStatus = 200;

constexpr std::string_view kReactorStoppedLog = "stopped:";
constexpr std::string_view kStoppedAcceptingLog = "stopped accepting connections";
constexpr std::string_view kResumedAcceptingLog = "accepting connections again";
constexpr std::string_view kDescriptorLimitLog = "RLIMIT_NOFILE";
constexpr std::string_view kAcceptFailureLogFragment = "accept";
constexpr std::string_view kAcceptRefusedLog = "paused accepting on";

constexpr std::chrono::milliseconds kServedBound{2'000};

constexpr std::chrono::milliseconds kBriefPhaseTimeout{100};

constexpr std::chrono::milliseconds kReactorSettle{20};

constexpr int kAllocationsProbedPerPath = 12;
constexpr size_t kOneBystander = 1;
constexpr unsigned kSlotForTheNewcomer = 1;

constexpr size_t kBystandersFillingTheFirstTable = 16;

constexpr size_t kOversizedChunkBytes = 65'536;
constexpr char kChunkByte = 'z';

constexpr std::chrono::microseconds kPullCost{30};
constexpr size_t kPullBytes = 256;
constexpr int kPullsProvingTheStreamRuns = 32;
constexpr std::chrono::milliseconds kDrainPollInterval{20};
constexpr std::chrono::milliseconds kStopBound{1'000};

constexpr size_t kPullsAcrossManyTurns = 1'000;
constexpr size_t kRecordWidth = 16;

constexpr rlim_t kHoardSoftLimit = 256;
constexpr rlim_t kCommonDescriptorLimit = 1'024;
constexpr unsigned kMoreConnectionsThanDescriptors = 4'096;

constexpr unsigned kRoundTripsUnderExhaustion = 20;
constexpr std::chrono::milliseconds kRoundTripsBound{500};

constexpr std::chrono::milliseconds kRefusalBound{2'000};
constexpr std::chrono::milliseconds kLongerThanAcceptPause{120};
constexpr unsigned kFurtherRefusedClients = 3;
constexpr unsigned kRefusedClientsTotal = kFurtherRefusedClients + 1;

constexpr unsigned kSeveralReactors = 4;
constexpr size_t kClientsPerBurst = 32;
constexpr size_t kBurstsAtAFullTable = 3;

constexpr int kSpareAttemptsAroundOnePause = 2;

constexpr std::chrono::milliseconds kStallWriteTimeout{300};
constexpr std::chrono::milliseconds kStallBound{5'000};
constexpr std::chrono::milliseconds kUnreachedStreamIdleTimeout{30'000};
constexpr std::chrono::milliseconds kBriefStreamIdleTimeout{300};
constexpr size_t kFloodChunkBytes = 4'096;

constexpr int kWriteDeadlinesToOutlast = 3;
constexpr std::chrono::milliseconds kOutlastsAWriteDeadline =
    internal::kMaxEpollWait + kWriteDeadlinesToOutlast * kBriefPhaseTimeout;
constexpr std::string_view kResumedMarker = "resumed";

constexpr std::chrono::milliseconds kRecoveryBound{4'000};

constexpr int kPersistentAcceptFailures = std::numeric_limits<int>::max() / 2;
constexpr std::chrono::milliseconds kPauseObservationWindow{300};

constexpr unsigned kExhaustionFlaps = 4;

constexpr int kMostAcceptCallsInWindow = 40;

constexpr unsigned kFreshClientsBesideARefusal = 40;
constexpr std::chrono::milliseconds kFreshClientsBound{500};

constexpr std::chrono::milliseconds kHalfAnAcceptPause = internal::kAcceptRefusedPause / 2;
constexpr int kSingleRefusal = 1;

constexpr std::string_view kMetricsPrefix = "reactor_faults";
constexpr std::string_view kRejectedMetricName = "connections_rejected";
constexpr std::string_view kAcceptedMetricName = "connections_accepted";
constexpr std::string_view kMetricsHelpText = "unused because the server registers this metric";

#if ERIKSLUND_HTTP_TLS
class SessionCreationFault {
public:
    SessionCreationFault() : delivered_before_(session_faults_delivered.load()) {
        session_fault_spared_thread.store(std::this_thread::get_id());
        fail_next_session.store(true);
    }

    ~SessionCreationFault() {
        fail_next_session.store(false);
        session_fault_spared_thread.store(std::thread::id{});
    }

    SessionCreationFault(const SessionCreationFault&) =
        delete("one case arms the process-wide fault once");
    SessionCreationFault& operator=(const SessionCreationFault&) =
        delete("the fault is process-wide");

    [[nodiscard]] bool delivered() const noexcept {
        return session_faults_delivered.load() > delivered_before_;
    }

private:
    int delivered_before_ = 0;
};
#endif

class AllocationFault {
public:
    AllocationFault(std::thread::id target, int allocation_number)
        : delivered_before_(allocation_faults_delivered.load()) {
        allocation_fault_thread.store(target);
        allocations_before_fault.store(allocation_number);
    }

    ~AllocationFault() { allocations_before_fault.store(0); }

    AllocationFault(const AllocationFault&) = delete("one case arms the process-wide fault once");
    AllocationFault& operator=(const AllocationFault&) = delete("the fault is process-wide");

    [[nodiscard]] bool delivered() const noexcept {
        return allocation_faults_delivered.load() > delivered_before_;
    }

private:
    int delivered_before_ = 0;
};

class AcceptFailures {
public:
    AcceptFailures(int error_number, int count, uint16_t only_on_port = 0)
        : calls_before_(observed_accept_calls.load()) {
        injected_accept_port.store(only_on_port);
        injected_accept_errno.store(error_number);
        injected_accept_failures.store(count);
    }

    ~AcceptFailures() {
        clear();
        injected_accept_port.store(0);
    }

    AcceptFailures(const AcceptFailures&) = delete("one case arms the process-wide fault once");
    AcceptFailures& operator=(const AcceptFailures&) = delete("the fault is process-wide");

    void clear() noexcept { injected_accept_failures.store(0); }

    [[nodiscard]] int remaining() const noexcept { return injected_accept_failures.load(); }

    [[nodiscard]] int calls() const noexcept {
        return observed_accept_calls.load() - calls_before_;
    }

private:
    int calls_before_ = 0;
};

class TimedRefusals {
public:
    TimedRefusals(uint16_t port, int count) {
        timed_refusal_at.store(kNotYetSeen);
        retried_after_timed_refusal_at.store(kNotYetSeen);
        timed_refusals_left.store(count);
        timed_refusal_port.store(port);
    }

    ~TimedRefusals() {
        timed_refusals_left.store(0);
        timed_refusal_port.store(0);
    }

    TimedRefusals(const TimedRefusals&) = delete("one case arms the process-wide fault once");
    TimedRefusals& operator=(const TimedRefusals&) = delete("the fault is process-wide");

    [[nodiscard]] std::optional<std::chrono::steady_clock::duration> out_of_epoll_for() const {
        const SteadyTicks refused = timed_refusal_at.load();
        const SteadyTicks retried = retried_after_timed_refusal_at.load();
        if (refused == kNotYetSeen || retried == kNotYetSeen)
            return std::nullopt;
        return std::chrono::steady_clock::duration(retried - refused);
    }
};

class AcceptHold {
public:
    AcceptHold() {
        accept_held_after_exhaustion.store(false);
        hold_next_accept_after_exhaustion.store(true);
    }

    ~AcceptHold() { hold_next_accept_after_exhaustion.store(false); }

    AcceptHold(const AcceptHold&) = delete("one case arms the process-wide hold once");
    AcceptHold& operator=(const AcceptHold&) = delete("the hold is process-wide");

    [[nodiscard]] bool holding_a_reactor() const noexcept {
        return accept_held_after_exhaustion.load();
    }
};

class SpareCreationFailures {
public:
    explicit SpareCreationFailures(int count) : calls_before_(observed_eventfd_calls.load()) {
        injected_spare_failures.store(count);
    }

    ~SpareCreationFailures() { injected_spare_failures.store(0); }

    SpareCreationFailures(const SpareCreationFailures&) =
        delete("one case arms the process-wide fault once");
    SpareCreationFailures& operator=(const SpareCreationFailures&) =
        delete("the fault is process-wide");

    [[nodiscard]] int spares_created() const noexcept {
        return observed_eventfd_calls.load() - calls_before_;
    }

private:
    int calls_before_ = 0;
};

// Open sockets first so connect() can run with the descriptor table full.
class PreparedClient {
public:
    PreparedClient() : socket_(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)) {
        REQUIRE(socket_.get() >= 0);
    }

    [[nodiscard]] bool connect(uint16_t port) const noexcept {
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        if (::inet_pton(AF_INET, test::kLoopbackIpv4, &address.sin_addr) != 1)
            return false;
        return ::connect(socket_.get(), reinterpret_cast<const sockaddr*>(&address),
                         sizeof(address)) == 0;
    }

    [[nodiscard]] bool closed_by(std::chrono::steady_clock::time_point deadline) const noexcept {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        pollfd waiter{};
        waiter.fd = socket_.get();
        waiter.events = POLLIN;
        if (::poll(&waiter, 1, std::max(0, static_cast<int>(remaining.count()))) != 1)
            return false;
        char byte = 0;
        return ::recv(socket_.get(), &byte, sizeof(byte), 0) <= 0;
    }

private:
    internal::UniqueFd socket_;
};

class SoftDescriptorLimit {
public:
    explicit SoftDescriptorLimit(rlim_t wanted) {
        REQUIRE(::getrlimit(RLIMIT_NOFILE, &original_) == 0);
        rlimit adjusted = original_;
        adjusted.rlim_cur = std::min(original_.rlim_max, wanted);
        REQUIRE(::setrlimit(RLIMIT_NOFILE, &adjusted) == 0);
    }

    ~SoftDescriptorLimit() { static_cast<void>(::setrlimit(RLIMIT_NOFILE, &original_)); }

    SoftDescriptorLimit(const SoftDescriptorLimit&) = delete("restores the limit exactly once");
    SoftDescriptorLimit& operator=(const SoftDescriptorLimit&) = delete("restores the limit once");

private:
    rlimit original_{};
};

class DescriptorHoard {
public:
    DescriptorHoard() : limit_(kHoardSoftLimit) {
        held_.reserve(kHoardSoftLimit);
        while (true) {
            internal::UniqueFd descriptor(::eventfd(0, EFD_CLOEXEC));
            if (!descriptor)
                break;
            held_.push_back(std::move(descriptor));
        }
        REQUIRE_MESSAGE(errno == EMFILE, "the descriptor table never filled");
    }

    void make_room_for_one() {
        REQUIRE_FALSE(held_.empty());
        held_.pop_back();
    }

    void release_all() noexcept { held_.clear(); }

private:
    SoftDescriptorLimit limit_;
    std::vector<internal::UniqueFd> held_;
};

[[nodiscard]] Router ping_router() {
    Router router;
    router.get(kPingRoute, [](const Request&) { return Response::text(std::string(kPingBody)); });
    return router;
}

[[nodiscard]] Router recording_router(std::atomic<std::thread::id>& reactor_thread) {
    Router router;
    router.get(kPingRoute, [&reactor_thread](const Request&) {
        reactor_thread.store(std::this_thread::get_id());
        return Response::text(std::string(kPingBody));
    });
    return router;
}

template <class Source>
[[nodiscard]] Router stream_router(const std::shared_ptr<Source>& source) {
    Router router;
    router.get(kPingRoute, [](const Request&) { return Response::text(std::string(kPingBody)); });
    router.get(kStreamRoute, [source](const Request&) { return Response::stream(source); });
    return router;
}

[[nodiscard]] bool answers_ping(TestClient& client,
                                std::chrono::milliseconds bound = kServedBound) {
    const std::optional<HttpResponse> response =
        client.request(simple_request("GET", kPingRoute), bound);
    return response.has_value() && response->status_code == kOkStatus;
}

[[nodiscard]] bool serves_a_fresh_client(uint16_t port,
                                         std::chrono::milliseconds bound = kServedBound) {
    TestClient client;
    return client.connect(port) && answers_ping(client, bound);
}

[[nodiscard]] size_t lines_containing(const CapturedLog& log, std::string_view needle) {
    const std::vector<std::string> lines = log.lines();
    return static_cast<size_t>(std::ranges::count_if(lines, [needle](const std::string& line) {
        return line.find(needle) != std::string::npos;
    }));
}

void check_the_server_survived_the_fault(TestServer& fixture) {
    CHECK_MESSAGE(serves_a_fresh_client(fixture.port()),
                  "one failed allocation stopped the server from taking new connections");
    CHECK_FALSE_MESSAGE(fixture.log().contains(kReactorStoppedLog),
                        "one failed allocation stopped a whole reactor");
    fixture.server().stop();
    CHECK_NOTHROW(fixture.server().wait());
}

void check_only_the_faulted_connection_was_lost(TestServer& fixture,
                                                std::span<TestClient> bystanders) {
    for (TestClient& bystander : bystanders)
        CHECK_MESSAGE(answers_ping(bystander),
                      "a connection that had nothing to do with the failed allocation went down");
    check_the_server_survived_the_fault(fixture);
}

void check_only_the_faulted_connection_was_lost(TestServer& fixture, TestClient& bystander) {
    check_only_the_faulted_connection_was_lost(fixture, std::span(&bystander, 1));
}

template <class Release>
[[nodiscard]] bool wait_returns_within(Server& server, std::chrono::milliseconds bound,
                                       Release release) {
    std::atomic<bool> returned{false};
    std::jthread waiter([&server, &returned] {
        server.wait();
        returned.store(true);
    });
    const bool in_time = wait_until([&returned] { return returned.load(); }, bound);
    release();
    return in_time;
}

class StreamHeadSource : public StreamSource {
public:
    [[nodiscard]] std::string_view content_type() const noexcept override {
        return kPlainTextContentType;
    }
    void on_detached() noexcept override {}
};

class AlwaysReadyStream final : public StreamHeadSource {
public:
    [[nodiscard]] Pull pull(std::string& out) override {
        std::this_thread::sleep_for(kPullCost);
        out.append(kPullBytes, kChunkByte);
        pulls_.fetch_add(1);
        return Pull::Wrote;
    }

    void on_attached(std::shared_ptr<StreamNotifier>) override {}

    [[nodiscard]] int pulls() const noexcept { return pulls_.load(); }

private:
    std::atomic<int> pulls_{0};
};

class CountingStream final : public StreamHeadSource {
public:
    explicit CountingStream(size_t total) : total_(total) {}

    [[nodiscard]] Pull pull(std::string& out) override {
        if (next_ == total_)
            return Pull::Finished;
        out += record(next_++);
        return Pull::Wrote;
    }

    void on_attached(std::shared_ptr<StreamNotifier>) override {}

    [[nodiscard]] static std::string record(size_t index) {
        return std::format("{:0{}}", index, kRecordWidth);
    }

private:
    size_t total_ = 0;
    size_t next_ = 0;
};

// Fail the write-buffer allocation after pull() returns, not the pull itself.
class FaultingStream final : public StreamHeadSource {
public:
    [[nodiscard]] Pull pull(std::string& out) override {
        if (!fault_pending_.exchange(false)) {
            parked_.store(true);
            return Pull::Idle;
        }
        out.append(kOversizedChunkBytes, kChunkByte);
        allocation_fault_thread.store(std::this_thread::get_id());
        allocations_before_fault.store(1);
        return Pull::Wrote;
    }

    void on_attached(std::shared_ptr<StreamNotifier> notifier) override {
        const std::scoped_lock guard(mutex_);
        notifier_ = std::move(notifier);
    }

    void on_detached() noexcept override {
        const std::scoped_lock guard(mutex_);
        notifier_.reset();
    }

    [[nodiscard]] bool parked() const noexcept { return parked_.load(); }

    void wake_with_fault() {
        const std::scoped_lock guard(mutex_);
        REQUIRE(notifier_ != nullptr);
        fault_pending_.store(true);
        notifier_->notify();
    }

private:
    std::mutex mutex_;
    std::shared_ptr<StreamNotifier> notifier_;
    std::atomic<bool> fault_pending_{false};
    std::atomic<bool> parked_{false};
};

class FloodingStream final : public StreamHeadSource {
public:
    [[nodiscard]] Pull pull(std::string& out) override {
        out.append(kFloodChunkBytes, kChunkByte);
        return Pull::Wrote;
    }

    void on_attached(std::shared_ptr<StreamNotifier>) override {}

    void on_detached() noexcept override { detached_.store(true); }

    [[nodiscard]] bool detached() const noexcept { return detached_.load(); }

private:
    std::atomic<bool> detached_{false};
};

class OneTurnThenQuietStream final : public StreamHeadSource {
public:
    explicit OneTurnThenQuietStream(Pull quiet_answer) : quiet_answer_(quiet_answer) {}

    [[nodiscard]] Pull pull(std::string& out) override {
        if (pulls_ < internal::kMaxStreamPullsPerStep) {
            ++pulls_;
            out.append(kPullBytes, kChunkByte);
            return Pull::Wrote;
        }
        if (!resume_pending_.exchange(false))
            return quiet_answer_;
        out += kResumedMarker;
        return Pull::Wrote;
    }

    void on_attached(std::shared_ptr<StreamNotifier> notifier) override {
        const std::scoped_lock guard(mutex_);
        notifier_ = std::move(notifier);
    }

    void on_detached() noexcept override {
        detached_.store(true);
        const std::scoped_lock guard(mutex_);
        notifier_.reset();
    }

    void resume() {
        const std::scoped_lock guard(mutex_);
        REQUIRE(notifier_ != nullptr);
        resume_pending_.store(true);
        notifier_->notify();
    }

    void notify_with_nothing_new() {
        const std::scoped_lock guard(mutex_);
        if (notifier_ != nullptr)
            notifier_->notify();
    }

    [[nodiscard]] bool detached() const noexcept { return detached_.load(); }

private:
    Pull quiet_answer_ = Pull::Idle;
    unsigned pulls_ = 0;
    std::mutex mutex_;
    std::shared_ptr<StreamNotifier> notifier_;
    std::atomic<bool> resume_pending_{false};
    std::atomic<bool> detached_{false};
};

class StreamDrain {
public:
    explicit StreamDrain(uint16_t port) {
        REQUIRE(client_.connect(port));
        begin();
    }

#if ERIKSLUND_HTTP_TLS
    struct OverTls {};

    StreamDrain(uint16_t port, OverTls) {
        REQUIRE(client_.connect_tls(port));
        begin();
    }
#endif

    ~StreamDrain() { end(); }

    StreamDrain(const StreamDrain&) = delete("a reader thread points at this object");
    StreamDrain& operator=(const StreamDrain&) = delete("a reader thread points at this object");

    void end() {
        if (reader_.joinable()) {
            reader_.request_stop();
            reader_.join();
        }
        client_.close();
    }

private:
    void begin() {
        REQUIRE(client_.send_raw(simple_request("GET", kStreamRoute)));
        REQUIRE(client_.read_head().has_value());
        reader_ = std::jthread([this](const std::stop_token& stop) {
            while (!stop.stop_requested() && !client_.saw_end_of_stream())
                static_cast<void>(client_.read_some(kDrainPollInterval));
        });
    }

    TestClient client_;
    std::jthread reader_;
};

#if ERIKSLUND_HTTP_TLS
void use_test_certificate(Listener& listener) {
    listener.tls.enabled = true;
    listener.tls.certificate_chain_file = ERIKSLUND_HTTP_TEST_CERTIFICATE_FILE;
    listener.tls.private_key_file = ERIKSLUND_HTTP_TEST_PRIVATE_KEY_FILE;
}
#endif

[[nodiscard]] std::filesystem::path unique_socket_path() {
    static std::atomic<unsigned> sequence{0};
    return std::filesystem::temp_directory_path() /
           std::format("erikslund-http-reactor-{}-{}", ::getpid(), sequence.fetch_add(1));
}

} // namespace

TEST_CASE("a failed allocation while admitting a connection costs only that connection") {
    size_t bystander_count = kOneBystander;
    SUBCASE("with room in the connection table") {}
    SUBCASE("with the connection table full") {
        bystander_count = kBystandersFillingTheFirstTable;
    }

    int delivered_faults = 0;
    for (int allocation = 1; allocation <= kAllocationsProbedPerPath; ++allocation) {
        CAPTURE(allocation);

        std::atomic<std::thread::id> reactor_thread{};
        ServerOptions options = loopback_options();
        options.max_connections = static_cast<unsigned>(bystander_count) + kSlotForTheNewcomer;
        TestServer fixture(recording_router(reactor_thread), std::move(options));
        fixture.start();

        std::vector<TestClient> bystanders(bystander_count);
        for (TestClient& bystander : bystanders) {
            REQUIRE(bystander.connect(fixture.port()));
            REQUIRE(answers_ping(bystander));
        }

        {
            const AllocationFault fault(reactor_thread.load(), allocation);
            TestClient newcomer;
            REQUIRE(newcomer.connect(fixture.port()));
            static_cast<void>(newcomer.send_raw(simple_request("GET", kPingRoute)));
            static_cast<void>(newcomer.read_response(kServedBound));
            delivered_faults += fault.delivered() ? 1 : 0;
        }

        check_only_the_faulted_connection_was_lost(fixture, bystanders);
    }
    CHECK_MESSAGE(delivered_faults > 0, "no fault ever landed, so nothing above was exercised");
}

TEST_CASE("a failed allocation while a deadline expires costs only that connection") {
    int delivered_faults = 0;
    for (int allocation = 1; allocation <= kAllocationsProbedPerPath; ++allocation) {
        CAPTURE(allocation);

        std::atomic<std::thread::id> reactor_thread{};
        ServerOptions options = loopback_options();
        options.header_timeout = kBriefPhaseTimeout;
        TestServer fixture(recording_router(reactor_thread), std::move(options));
        fixture.start();

        TestClient bystander;
        REQUIRE(bystander.connect(fixture.port()));
        REQUIRE(answers_ping(bystander));

        TestClient stalled;
        REQUIRE(stalled.connect(fixture.port()));
        REQUIRE(stalled.send_raw("GET /pi"));
        std::this_thread::sleep_for(kReactorSettle);

        {
            const AllocationFault fault(reactor_thread.load(), allocation);
            CHECK_MESSAGE(stalled.wait_for_close(kServedBound),
                          "the stalled connection outlived its deadline");
            delivered_faults += fault.delivered() ? 1 : 0;
        }

        check_only_the_faulted_connection_was_lost(fixture, bystander);
    }
    CHECK_MESSAGE(delivered_faults > 0, "no fault ever landed, so nothing above was exercised");
}

TEST_CASE("a failed allocation during a stream wakeup costs only that stream") {
    auto source = std::make_shared<FaultingStream>();
    TestServer fixture(stream_router(source));
    fixture.start();

    TestClient bystander;
    REQUIRE(bystander.connect(fixture.port()));
    REQUIRE(answers_ping(bystander));

    TestClient stream;
    REQUIRE(stream.connect(fixture.port()));
    REQUIRE(stream.send_raw(simple_request("GET", kStreamRoute)));
    REQUIRE(stream.read_head().has_value());
    REQUIRE(wait_until([&source] { return source->parked(); }));

    const int delivered_before = allocation_faults_delivered.load();
    source->wake_with_fault();

    CHECK_MESSAGE(stream.wait_for_close(kServedBound), "the faulted stream was left open");
    allocations_before_fault.store(0);
    CHECK_MESSAGE(allocation_faults_delivered.load() > delivered_before,
                  "the fault never landed, so nothing here was exercised");

    check_only_the_faulted_connection_was_lost(fixture, bystander);
}

TEST_CASE("a failed mapping for a request body costs only that connection and not the budget") {
    std::atomic<std::thread::id> reactor_thread{};
    Router router = recording_router(reactor_thread);
    router.post(kSinkRoute, [](const Request&) { return Response::text(std::string(kPingBody)); });
    ServerOptions options = loopback_options();
    options.limits.max_body_bytes = kMappedBodyBytes;
    options.max_buffered_request_bytes = kMappedBodyBytes;
    TestServer fixture(std::move(router), std::move(options));
    fixture.start();

    TestClient bystander;
    REQUIRE(bystander.connect(fixture.port()));
    REQUIRE(answers_ping(bystander));

    const std::string upload =
        simple_request("POST", kSinkRoute, {}, std::string(kMappedBodyBytes, kChunkByte));
    const int delivered_before = mapping_faults_delivered.load();
    {
        mapping_fault_thread.store(reactor_thread.load());
        mapping_faults_left.store(1);
        TestClient faulted;
        REQUIRE(faulted.connect(fixture.port()));
        static_cast<void>(faulted.send_raw(upload));
        CHECK_MESSAGE(faulted.wait_for_close(kServedBound),
                      "the connection whose body could not be mapped was left open");
        mapping_faults_left.store(0);
        mapping_fault_thread.store(std::thread::id{});
    }
    REQUIRE_MESSAGE(mapping_faults_delivered.load() > delivered_before,
                    "the fault never landed, so nothing here was exercised");

    TestClient uploader;
    REQUIRE(uploader.connect(fixture.port()));
    const std::optional<HttpResponse> uploaded = uploader.request(upload, kServedBound);
    CHECK_MESSAGE((uploaded.has_value() && uploaded->status_code == kOkStatus),
                  "the budget charged for the body that could not be mapped never came back");

    check_only_the_faulted_connection_was_lost(fixture, bystander);
}

TEST_CASE("a failed allocation while the stream table grows costs only the new stream") {
    const size_t first_turn_bytes = internal::kMaxStreamPullsPerStep * kPullBytes;
    const auto receive_until = [](TestClient& client, auto done) {
        std::string delivered;
        return wait_until(
            [&client, &done, &delivered] {
                delivered += client.read_some(kDrainPollInterval);
                return done(delivered);
            },
            kServedBound);
    };

    int delivered_faults = 0;
    for (int allocation = 1; allocation <= kAllocationsProbedPerPath; ++allocation) {
        CAPTURE(allocation);

        std::mutex sources_mutex;
        std::vector<std::shared_ptr<OneTurnThenQuietStream>> sources;
        std::atomic<int> fault_for_next_stream{0};

        Router router = ping_router();
        router.get(kStreamRoute, [&sources_mutex, &sources, &fault_for_next_stream](
                                     const Request&) {
            auto source = std::make_shared<OneTurnThenQuietStream>(StreamSource::Pull::Idle);
            {
                const std::scoped_lock guard(sources_mutex);
                sources.push_back(source);
            }
            if (const int armed = fault_for_next_stream.exchange(0); armed > 0) {
                allocation_fault_thread.store(std::this_thread::get_id());
                allocations_before_fault.store(armed);
            }
            return Response::stream(source);
        });
        TestServer fixture(std::move(router));
        fixture.start();

        std::vector<TestClient> subscribers(kBystandersFillingTheFirstTable);
        for (TestClient& subscriber : subscribers) {
            REQUIRE(subscriber.connect(fixture.port()));
            REQUIRE(subscriber.send_raw(simple_request("GET", kStreamRoute)));
            REQUIRE(subscriber.read_head().has_value());
            REQUIRE(receive_until(subscriber, [first_turn_bytes](const std::string& delivered) {
                return delivered.size() >= first_turn_bytes;
            }));
        }

        const int delivered_before = allocation_faults_delivered.load();
        fault_for_next_stream.store(allocation);
        {
            TestClient newcomer;
            REQUIRE(newcomer.connect(fixture.port()));
            static_cast<void>(newcomer.send_raw(simple_request("GET", kStreamRoute)));
            static_cast<void>(newcomer.read_head(kServedBound));
        }
        allocations_before_fault.store(0);
        delivered_faults += allocation_faults_delivered.load() > delivered_before ? 1 : 0;

        for (size_t index = 0; index < subscribers.size(); ++index) {
            CAPTURE(index);
            std::shared_ptr<OneTurnThenQuietStream> source;
            {
                const std::scoped_lock guard(sources_mutex);
                source = sources[index];
            }
            source->resume();
            CHECK_MESSAGE(receive_until(subscribers[index],
                                        [](const std::string& delivered) {
                                            return delivered.contains(kResumedMarker);
                                        }),
                          "a stream that had nothing to do with the failed allocation no longer "
                          "hears its notifications");
        }
        check_the_server_survived_the_fault(fixture);
    }
    CHECK_MESSAGE(delivered_faults > 0, "no fault ever landed, so nothing above was exercised");
}

TEST_CASE("an always ready stream leaves its reactor free to accept, serve and expire others") {
    auto source = std::make_shared<AlwaysReadyStream>();
    ServerOptions options = loopback_options();
    options.first_byte_timeout = kBriefPhaseTimeout;
    TestServer fixture(stream_router(source), std::move(options));
    fixture.start();

    StreamDrain drain(fixture.port());
    REQUIRE(wait_until([&source] { return source->pulls() >= kPullsProvingTheStreamRuns; }));

    CHECK_MESSAGE(serves_a_fresh_client(fixture.port()),
                  "one stream that always has data kept its reactor from serving anyone else");

    TestClient silent;
    REQUIRE(silent.connect(fixture.port()));
    CHECK_MESSAGE(silent.wait_for_close(kServedBound),
                  "the stream kept its reactor from ever scanning connection deadlines");

    drain.end();
}

TEST_CASE("stop returns promptly while an always ready stream is still running") {
    auto source = std::make_shared<AlwaysReadyStream>();
    TestServer fixture(stream_router(source));
    fixture.start();

    StreamDrain drain(fixture.port());
    REQUIRE(wait_until([&source] { return source->pulls() >= kPullsProvingTheStreamRuns; }));

    fixture.server().stop();
    CHECK_MESSAGE(wait_returns_within(fixture.server(), kStopBound, [&drain] { drain.end(); }),
                  "stop could not reach a reactor held by a stream that always has data");
}

#if ERIKSLUND_HTTP_TLS
TEST_CASE("an always ready stream over TLS cannot hold its reactor either") {
    auto source = std::make_shared<AlwaysReadyStream>();
    ServerOptions options = loopback_options();
    use_test_certificate(options.listeners.front());
    TestServer fixture(stream_router(source), std::move(options));
    fixture.start();

    StreamDrain drain(fixture.port(), StreamDrain::OverTls{});
    REQUIRE(wait_until([&source] { return source->pulls() >= kPullsProvingTheStreamRuns; }));

    TestClient other;
    CHECK_MESSAGE((other.connect_tls(fixture.port()) && answers_ping(other)),
                  "one TLS stream that always has data kept its reactor from serving anyone else");

    fixture.server().stop();
    CHECK_MESSAGE(wait_returns_within(fixture.server(), kStopBound, [&drain] { drain.end(); }),
                  "stop could not reach a reactor held by a TLS stream that always has data");
}
#endif

TEST_CASE("a stream that outlasts one turn resumes unprompted and delivers every byte in order") {
    auto source = std::make_shared<CountingStream>(kPullsAcrossManyTurns);
    TestServer fixture(stream_router(source));
    fixture.start();

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(client.send_raw(simple_request("GET", kStreamRoute)));
    REQUIRE(client.read_head().has_value());
    const std::string delivered = client.read_until_closed();

    std::string expected;
    expected.reserve(kPullsAcrossManyTurns * kRecordWidth);
    for (size_t index = 0; index < kPullsAcrossManyTurns; ++index)
        expected += CountingStream::record(index);

    CHECK_MESSAGE(delivered == expected,
                  std::format("received {} of {} stream bytes, or received them out of order",
                              delivered.size(), expected.size()));
}

TEST_CASE("a client that stops reading an always ready stream is dropped at the write timeout") {
    enum class Transport : uint8_t { Tcp, Unix, Tls };
    Transport transport = Transport::Tcp;

    auto source = std::make_shared<FloodingStream>();
    const std::filesystem::path unix_path = unique_socket_path();
    ServerOptions options = loopback_options();
    options.write_timeout = kStallWriteTimeout;
    options.stream_idle_timeout = kUnreachedStreamIdleTimeout;

    SUBCASE("over TCP") {}
    SUBCASE("over a Unix socket") {
        transport = Transport::Unix;
        options.listeners.front() = Listener{};
        options.listeners.front().unix_socket_path = unix_path.string();
        options.warn_on_public_bind = false;
    }
#if ERIKSLUND_HTTP_TLS
    SUBCASE("over TLS") {
        transport = Transport::Tls;
        use_test_certificate(options.listeners.front());
    }
#endif

    TestServer fixture(stream_router(source), std::move(options));
    fixture.start();

    TestClient client;
    switch (transport) {
    case Transport::Tcp:
        REQUIRE(client.connect(fixture.port()));
        break;
    case Transport::Unix:
        REQUIRE(client.connect_unix(unix_path.string()));
        break;
    case Transport::Tls:
#if ERIKSLUND_HTTP_TLS
        REQUIRE(client.connect_tls(fixture.port()));
#endif
        break;
    }
    REQUIRE(client.send_raw(simple_request("GET", kStreamRoute)));
    REQUIRE(client.read_head().has_value());

    CHECK_MESSAGE(wait_until([&source] { return source->detached(); }, kStallBound),
                  "a reader that stopped kept its connection slot until the stream idle timeout");
}

TEST_CASE("a stream with nothing to send right after yielding keeps its idle deadline") {
    StreamSource::Pull quiet_answer = StreamSource::Pull::Idle;
    SUBCASE("the source reports idle") {}
    SUBCASE("the source claims a write of nothing") { quiet_answer = StreamSource::Pull::Wrote; }

    auto source = std::make_shared<OneTurnThenQuietStream>(quiet_answer);
    ServerOptions options = loopback_options();
    options.write_timeout = kBriefPhaseTimeout;
    TestServer fixture(stream_router(source), std::move(options));
    fixture.start();

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(client.send_raw(simple_request("GET", kStreamRoute)));
    REQUIRE(client.read_head().has_value());

    const size_t first_turn_bytes = internal::kMaxStreamPullsPerStep * kPullBytes;
    std::string delivered;
    REQUIRE(wait_until([&] {
        delivered += client.read_some(kDrainPollInterval);
        return delivered.size() >= first_turn_bytes;
    }));

    std::this_thread::sleep_for(kOutlastsAWriteDeadline);
    REQUIRE_FALSE_MESSAGE(source->detached(),
                          "a stream with nothing to send was dropped as if its reader had stalled");

    source->resume();
    delivered.clear();
    CHECK_MESSAGE(wait_until([&] {
                      delivered += client.read_some(kDrainPollInterval);
                      return delivered.contains(kResumedMarker);
                  }),
                  "the stream did not survive being quiet");
}

TEST_CASE("notifications that find nothing to send cannot keep a quiet stream alive") {
    auto source = std::make_shared<OneTurnThenQuietStream>(StreamSource::Pull::Idle);
    ServerOptions options = loopback_options();
    options.stream_idle_timeout = kBriefStreamIdleTimeout;
    TestServer fixture(stream_router(source), std::move(options));
    fixture.start();

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(client.send_raw(simple_request("GET", kStreamRoute)));
    REQUIRE(client.read_head().has_value());

    const bool dropped = wait_until(
        [&source] {
            source->notify_with_nothing_new();
            return source->detached();
        },
        kStallBound, kDrainPollInterval);
    CHECK_MESSAGE(dropped, "empty notifications kept renewing the idle deadline of a dead stream");
}

#if ERIKSLUND_HTTP_TLS
TEST_CASE("a TLS session that cannot be created turns its connection away as a tls rejection") {
    MetricsRegistry registry{std::string(kMetricsPrefix)};
    ServerOptions options = loopback_options();
    use_test_certificate(options.listeners.front());
    TestServer fixture(ping_router(), std::move(options));
    fixture.server().install_metrics(registry);
    fixture.start();

    const Counter& rejected = registry.counter(kRejectedMetricName, std::string(kMetricsHelpText),
                                               {{"reason", "tls"}});
    const Counter& accepted = registry.counter(kAcceptedMetricName, std::string(kMetricsHelpText));

    {
        const SessionCreationFault fault;
        TestClient refused;
        REQUIRE(refused.connect(fixture.port()));
        CHECK_MESSAGE(refused.wait_for_close(kRefusalBound),
                      "a connection the server could not give a TLS session was left open");
        CHECK_MESSAGE(fault.delivered(), "the fault never landed, so nothing here was exercised");
    }

    CHECK_MESSAGE(wait_until([&rejected] { return rejected.value() == 1; }),
                  "a connection turned away for want of a TLS session is invisible to the operator");
    CHECK(accepted.value() == 1);

    TestClient next;
    CHECK_MESSAGE((next.connect_tls(fixture.port()) && answers_ping(next)),
                  "one session that could not be created stopped the listener serving TLS");
    CHECK(rejected.value() == 1);
}
#endif

TEST_SUITE_BEGIN("descriptor pressure");

TEST_CASE("a server out of descriptors turns new clients away and keeps serving established ones") {
    MetricsRegistry registry{std::string(kMetricsPrefix)};
    TestServer fixture(ping_router());
    fixture.server().install_metrics(registry);
    fixture.start();
    const uint16_t port = fixture.port();

    const Counter& rejected = registry.counter(kRejectedMetricName, std::string(kMetricsHelpText),
                                               {{"reason", "limit"}});

    TestClient established;
    REQUIRE(established.connect(port));
    REQUIRE(answers_ping(established));

    DescriptorHoard hoard;

    std::vector<TestClient> refused;
    refused.reserve(kRefusedClientsTotal);

    hoard.make_room_for_one();
    REQUIRE(refused.emplace_back().connect(port));

    const auto started = std::chrono::steady_clock::now();
    for (unsigned round = 0; round < kRoundTripsUnderExhaustion; ++round)
        REQUIRE(answers_ping(established));
    const auto elapsed = std::chrono::steady_clock::now() - started;
    CHECK_MESSAGE(elapsed < kRoundTripsBound,
                  "established connections are paying for the accept failure");
    CHECK_MESSAGE(refused.back().wait_for_close(kRefusalBound),
                  "a new client was left hanging instead of being turned away");

    for (unsigned attempt = 0; attempt < kFurtherRefusedClients; ++attempt) {
        CAPTURE(attempt);
        std::this_thread::sleep_for(kLongerThanAcceptPause);
        hoard.make_room_for_one();
        REQUIRE(refused.emplace_back().connect(port));
        CHECK_MESSAGE(refused.back().wait_for_close(kRefusalBound),
                      "a client arriving later in the exhaustion was left hanging");
    }

    CHECK_MESSAGE(lines_containing(fixture.log(), kStoppedAcceptingLog) == 1,
                  "one episode of exhaustion must be reported exactly once");
    CHECK_MESSAGE(rejected.value() >= kRefusedClientsTotal,
                  "clients turned away for lack of descriptors do not appear in the metrics");

    hoard.release_all();
    const bool recovered = wait_until(
        [&] {
            return serves_a_fresh_client(port) &&
                   lines_containing(fixture.log(), kResumedAcceptingLog) > 0;
        },
        kRecoveryBound);
    CHECK_MESSAGE(recovered, "the server did not resume accepting once descriptors were free");
    CHECK_MESSAGE(lines_containing(fixture.log(), kResumedAcceptingLog) == 1,
                  "one recovery must be reported exactly once");
    CHECK_MESSAGE(lines_containing(fixture.log(), kStoppedAcceptingLog) == 1,
                  "a recovered server reported a second exhaustion");
}

TEST_CASE("a reactor spending its spare keeps the freed slot away from the other reactors") {
    ServerOptions options = loopback_options();
    options.worker_threads = kSeveralReactors;
    options.reuse_port = false;
    TestServer fixture(ping_router(), std::move(options));
    fixture.start();
    const uint16_t port = fixture.port();

    DescriptorHoard hoard;
    const AcceptHold hold;

    TestClient first;
    hoard.make_room_for_one();
    REQUIRE(first.connect(port));
    REQUIRE(wait_until([&hold] { return hold.holding_a_reactor(); }, kRefusalBound));

    TestClient second;
    hoard.make_room_for_one();
    REQUIRE(second.connect(port));

    CHECK_MESSAGE(first.wait_for_close(kRefusalBound),
                  "another reactor kept the client admitted through the spare's slot");
    CHECK_MESSAGE(second.wait_for_close(kRefusalBound),
                  "another reactor kept the client admitted through the spare's slot");
}

TEST_CASE("every reactor keeps turning clients away while the descriptor table stays full") {
    ServerOptions options = loopback_options();
    options.worker_threads = kSeveralReactors;
    SUBCASE("one TCP socket per reactor") { options.reuse_port = true; }
    SUBCASE("one TCP socket shared by every reactor") { options.reuse_port = false; }
    TestServer fixture(ping_router(), std::move(options));
    fixture.start();

    std::vector<PreparedClient> clients(kBurstsAtAFullTable * kClientsPerBurst);
    const DescriptorHoard hoard;

    for (size_t burst = 0; burst < kBurstsAtAFullTable; ++burst) {
        CAPTURE(burst);
        const auto arrivals =
            std::span(clients).subspan(burst * kClientsPerBurst, kClientsPerBurst);
        for (const PreparedClient& client : arrivals)
            REQUIRE(client.connect(fixture.port()));

        const auto deadline = std::chrono::steady_clock::now() + kRefusalBound;
        const auto hung = std::ranges::count_if(arrivals, [deadline](const PreparedClient& client) {
            return !client.closed_by(deadline);
        });
        CHECK_MESSAGE(hung == 0, std::format("{} of {} clients were left hanging", hung,
                                             kClientsPerBurst));
        std::this_thread::sleep_for(kLongerThanAcceptPause);
    }
}

TEST_CASE("a reactor that could not replace its spare gets one back on an ordinary turn") {
    TestServer fixture(ping_router());
    fixture.start();

    {
        const SpareCreationFailures failures(kSpareAttemptsAroundOnePause);
        const AcceptFailures exhaustion(EMFILE, 1);
        TestClient shed;
        REQUIRE(shed.connect(fixture.port()));
        REQUIRE(shed.wait_for_close(kRefusalBound));
        REQUIRE_MESSAGE(wait_until([&failures] { return failures.spares_created() > 0; },
                                   kRefusalBound),
                        "the reactor stopped trying for a spare once its pause had ended");
    }

    DescriptorHoard hoard;
    TestClient refused;
    hoard.make_room_for_one();
    REQUIRE(refused.connect(fixture.port()));
    CHECK_MESSAGE(refused.wait_for_close(kRefusalBound),
                  "the reactor stayed without a spare after descriptors became available again");
}

TEST_SUITE_END();

TEST_CASE("the system file table running out also turns the waiting client away") {
    TestServer fixture(ping_router());
    fixture.start();

    TestClient established;
    REQUIRE(established.connect(fixture.port()));
    REQUIRE(answers_ping(established));

    const AcceptFailures failures(ENFILE, 1);
    TestClient waiting;
    REQUIRE(waiting.connect(fixture.port()));

    CHECK_MESSAGE(waiting.wait_for_close(kRefusalBound),
                  "ENFILE left the waiting client queued instead of closing it");
    CHECK(failures.remaining() == 0);
    CHECK(answers_ping(established));
}

TEST_CASE("running out of kernel memory in accept pauses the listener and not the reactor") {
    int error_number = 0;
    SUBCASE("ENOMEM") { error_number = ENOMEM; }
    SUBCASE("ENOBUFS") { error_number = ENOBUFS; }

    TestServer fixture(ping_router());
    fixture.start();

    TestClient established;
    REQUIRE(established.connect(fixture.port()));
    REQUIRE(answers_ping(established));

    AcceptFailures failures(error_number, kPersistentAcceptFailures);
    TestClient queued;
    REQUIRE(queued.connect(fixture.port()));

    const auto started = std::chrono::steady_clock::now();
    for (unsigned round = 0; round < kRoundTripsUnderExhaustion; ++round)
        REQUIRE(answers_ping(established));
    const auto elapsed = std::chrono::steady_clock::now() - started;
    CHECK_MESSAGE(elapsed < kRoundTripsBound,
                  "established connections are paying for the accept failure");

    std::this_thread::sleep_for(kPauseObservationWindow);
    CHECK_MESSAGE(failures.calls() <= kMostAcceptCallsInWindow,
                  std::format("{} accept calls in {} ms: the listener was not taken out of epoll",
                              failures.calls(), kPauseObservationWindow.count()));
    CHECK_MESSAGE(lines_containing(fixture.log(), kStoppedAcceptingLog) == 1,
                  "persistent exhaustion must be reported exactly once");

    failures.clear();
    CHECK_MESSAGE(answers_ping(queued, kRecoveryBound),
                  "the listener never came back after the failure cleared");
}

TEST_CASE("accepts that keep alternating with exhaustion are reported as one episode") {
    TestServer fixture(ping_router());
    fixture.start();

    for (unsigned flap = 0; flap < kExhaustionFlaps; ++flap) {
        CAPTURE(flap);
        const AcceptFailures failures(ENOBUFS, 1);
        TestClient client;
        REQUIRE(client.connect(fixture.port()));
        CHECK(answers_ping(client));
        CHECK(failures.remaining() == 0);
    }

    CHECK_MESSAGE(lines_containing(fixture.log(), kStoppedAcceptingLog) == 1,
                  "a peer hovering at the limit can turn each flap into new log lines");
    CHECK_MESSAGE(lines_containing(fixture.log(), kResumedAcceptingLog) == 0,
                  "a recovery was reported before accepting had stayed healthy for a while");
}

TEST_CASE("an accept failure that concerns one connection is retried without any pause") {
    int error_number = 0;
    SUBCASE("a signal interrupted the call") { error_number = EINTR; }
    SUBCASE("the peer gave up while queued") { error_number = ECONNABORTED; }
    SUBCASE("the network went down under the new socket") { error_number = ENETDOWN; }
    SUBCASE("the new socket hit a protocol error") { error_number = EPROTO; }
    SUBCASE("the new socket lacked a protocol option") { error_number = ENOPROTOOPT; }
    SUBCASE("the peer host went down") { error_number = EHOSTDOWN; }
    SUBCASE("the machine dropped off the network") { error_number = ENONET; }
    SUBCASE("the peer host became unreachable") { error_number = EHOSTUNREACH; }
    SUBCASE("the new socket met an unsupported operation") { error_number = EOPNOTSUPP; }
    SUBCASE("the peer network became unreachable") { error_number = ENETUNREACH; }

    TestServer fixture(ping_router());
    fixture.start();

    const AcceptFailures failures(error_number, 1);
    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    CHECK_MESSAGE(answers_ping(client), "a failure that belongs to one connection stopped serving");

    CHECK(failures.remaining() == 0);
    CHECK_FALSE_MESSAGE(fixture.log().contains(kReactorStoppedLog),
                        "a failure that belongs to one connection stopped a whole reactor");
    CHECK_FALSE_MESSAGE(fixture.log().contains(LogLevel::Warning, kAcceptFailureLogFragment),
                        "a failure that belongs to one connection was treated as exhaustion");
}

TEST_CASE("an accept refused by a firewall rule or security module pauses its listener and warns") {
    int refusal = EPERM;
    std::string_view refusal_name = "EPERM";
    SUBCASE("a firewall rule refuses with EPERM") {}
    SUBCASE("a security module such as SELinux or AppArmor refuses with EACCES") {
        refusal = EACCES;
        refusal_name = "EACCES";
    }

    TestServer fixture(ping_router());
    fixture.start();

    TestClient established;
    REQUIRE(established.connect(fixture.port()));
    REQUIRE(answers_ping(established));

    AcceptFailures failures(refusal, kPersistentAcceptFailures);
    TestClient queued;
    REQUIRE(queued.connect(fixture.port()));

    const auto started = std::chrono::steady_clock::now();
    for (unsigned round = 0; round < kRoundTripsUnderExhaustion; ++round)
        REQUIRE(answers_ping(established));
    const auto elapsed = std::chrono::steady_clock::now() - started;
    CHECK_MESSAGE(elapsed < kRoundTripsBound,
                  "established connections are paying for the refused accept");

    std::this_thread::sleep_for(kPauseObservationWindow);
    CHECK_MESSAGE(failures.calls() <= kMostAcceptCallsInWindow,
                  std::format("{} accept calls in {} ms: the refused listener was retried at once",
                              failures.calls(), kPauseObservationWindow.count()));
    CHECK_MESSAGE(lines_containing(fixture.log(), kAcceptRefusedLog) == 1,
                  "a refusal that lasts through many pauses must be reported once, not per pause");
    CHECK_MESSAGE(fixture.log().contains(std::format("accept failed with {},", refusal_name)),
                  "the warning does not name the error the refusal came with");
    CHECK_FALSE(fixture.log().contains(kReactorStoppedLog));

    failures.clear();
    CHECK_MESSAGE(answers_ping(queued, kRecoveryBound),
                  "the refused connection was never accepted once the refusal ended");
}

TEST_CASE("a refused accept pauses only its own listener and not the others on its reactor") {
    ServerOptions options = loopback_options();
    Listener unaffected;
    unaffected.bind_address = test::kLoopbackIpv4;
    unaffected.port = 0;
    options.listeners.push_back(std::move(unaffected));
    TestServer fixture(ping_router(), std::move(options));
    fixture.start();
    const uint16_t refused_port = fixture.port(0);
    const uint16_t open_port = fixture.port(1);

    const AcceptFailures failures(EPERM, kPersistentAcceptFailures, refused_port);
    TestClient queued;
    REQUIRE(queued.connect(refused_port));
    REQUIRE_MESSAGE(wait_until([&fixture] { return fixture.log().contains(kAcceptRefusedLog); }),
                    "the refused accept was never reported");

    const auto started = std::chrono::steady_clock::now();
    for (unsigned arrival = 0; arrival < kFreshClientsBesideARefusal; ++arrival)
        REQUIRE(serves_a_fresh_client(open_port));
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() -
                                                              started);
    CHECK_MESSAGE(elapsed < kFreshClientsBound,
                  std::format("{} clients of another listener took {} ms while one listener was "
                              "refused: the refusal paused them as well",
                              kFreshClientsBesideARefusal, elapsed.count()));
}

TEST_CASE("a listener refused after another stays out of epoll until its own pause has ended") {
    ServerOptions options = loopback_options();
    Listener later;
    later.bind_address = test::kLoopbackIpv4;
    later.port = 0;
    options.listeners.push_back(std::move(later));
    TestServer fixture(ping_router(), std::move(options));
    fixture.start();
    const uint16_t earlier_port = fixture.port(0);
    const uint16_t later_port = fixture.port(1);

    AcceptFailures earlier_refusals(EPERM, kPersistentAcceptFailures, earlier_port);
    TestClient queued_on_earlier;
    REQUIRE(queued_on_earlier.connect(earlier_port));
    REQUIRE_MESSAGE(wait_until([&fixture] { return fixture.log().contains(kAcceptRefusedLog); }),
                    "the refusal on the earlier listener was never reported");
    std::this_thread::sleep_for(kHalfAnAcceptPause);

    const TimedRefusals later_refusal(later_port, kSingleRefusal);
    TestClient queued_on_later;
    REQUIRE(queued_on_later.connect(later_port));
    CHECK_MESSAGE(answers_ping(queued_on_later, kRecoveryBound),
                  "the later listener never came back after its pause");

    const std::optional<std::chrono::steady_clock::duration> out_of_epoll =
        later_refusal.out_of_epoll_for();
    REQUIRE_MESSAGE(out_of_epoll.has_value(),
                    "the later listener was never refused and then accepted from");
    const auto out_of_epoll_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(*out_of_epoll);
    CHECK_MESSAGE(*out_of_epoll >= internal::kAcceptRefusedPause,
                  std::format("the later listener was back {} ms after its refusal, before its own "
                              "pause of {} ms had ended: it came back with the earlier one",
                              out_of_epoll_ms.count(), internal::kAcceptRefusedPause.count()));

    earlier_refusals.clear();
    CHECK_MESSAGE(answers_ping(queued_on_earlier, kRecoveryBound),
                  "the earlier listener never came back once its refusals ended");
}

TEST_CASE("start warns without failing when max_connections cannot fit the descriptor limit") {
    const SoftDescriptorLimit lowered(kHoardSoftLimit);

    ServerOptions options = loopback_options();
    options.max_connections = kMoreConnectionsThanDescriptors;
    TestServer fixture(ping_router(), std::move(options));

    REQUIRE_NOTHROW(fixture.start());
    CHECK_MESSAGE(fixture.log().contains(LogLevel::Warning, kDescriptorLimitLog),
                  "peers can reach the descriptor limit first and nothing said so at start");
    CHECK(serves_a_fresh_client(fixture.port()));
}

TEST_CASE("start stays quiet about descriptors for the default cap under the common limit") {
    const SoftDescriptorLimit lowered(kCommonDescriptorLimit);

    Listener listener;
    listener.bind_address = test::kLoopbackIpv4;
    listener.port = 0;
    ServerOptions options;
    options.listeners.push_back(std::move(listener));
    TestServer fixture(ping_router(), std::move(options));

    fixture.start();
    CHECK_FALSE_MESSAGE(fixture.log().contains(kDescriptorLimitLog),
                        "stock settings fit comfortably and should not warn anyone");
}

TEST_CASE("a turn with few ready connections still holds each to the per-step pipeline maximum") {
    constexpr size_t kPipeliningConnections = 2;
    constexpr size_t kTurnsOfPipeline = 3;
    constexpr size_t kPipelinedRequests =
        kTurnsOfPipeline * internal::kMaxPipelinedRequestsPerStep;
    constexpr std::string_view kHoldRoute = "/hold";
    constexpr std::string_view kNoteRoute = "/note";
    constexpr std::string_view kConnectionParameter = "connection";

    std::atomic<bool> reactor_held{false};
    std::atomic<bool> release_reactor{false};
    std::mutex order_mutex;
    std::vector<std::string> handled_order;

    Router router = ping_router();
    router.get(kHoldRoute, [&reactor_held, &release_reactor](const Request&) {
        reactor_held.store(true);
        while (!release_reactor.load())
            std::this_thread::sleep_for(kReactorSettle);
        return Response::text(std::string(kPingBody));
    });
    router.get(kNoteRoute, [&order_mutex, &handled_order,
                            kConnectionParameter](const Request& request) {
        const std::scoped_lock guard(order_mutex);
        handled_order.emplace_back(request.query_param(kConnectionParameter).value_or(""));
        return Response::text(std::string(kPingBody));
    });

    TestServer fixture(std::move(router));
    fixture.start();
    const uint16_t port = fixture.port();

    // Declare after the server so unwinding releases the worker before joining.
    struct ReleaseOnExit {
        std::atomic<bool>& flag;
        ~ReleaseOnExit() { flag.store(true); }
    } release_on_exit{release_reactor};

    std::vector<TestClient> clients(kPipeliningConnections);
    for (TestClient& client : clients) {
        REQUIRE(client.connect(port));
        REQUIRE(client.request(simple_request("GET", kPingRoute)).has_value());
    }

    TestClient holder;
    REQUIRE(holder.connect(port));
    REQUIRE(holder.send_raw(simple_request("GET", kHoldRoute)));
    REQUIRE_MESSAGE(wait_until([&reactor_held] { return reactor_held.load(); }),
                    "the reactor never reached the handler that holds it");

    for (size_t index = 0; index < clients.size(); ++index) {
        const std::string one_request = simple_request(
            "GET", std::format("{}?{}={}", kNoteRoute, kConnectionParameter, index));
        std::string pipeline;
        for (size_t request = 0; request < kPipelinedRequests; ++request)
            pipeline += one_request;
        REQUIRE(clients[index].send_raw(pipeline));
    }
    release_reactor.store(true);

    for (TestClient& client : clients)
        for (size_t request = 0; request < kPipelinedRequests; ++request)
            REQUIRE_MESSAGE(client.read_response().has_value(),
                            "a pipelined request was left unanswered");

    size_t longest_run = 0;
    size_t current_run = 0;
    std::string previous;
    const std::scoped_lock guard(order_mutex);
    REQUIRE(handled_order.size() == kPipeliningConnections * kPipelinedRequests);
    for (const std::string& connection : handled_order) {
        current_run = connection == previous ? current_run + 1 : 1;
        previous = connection;
        longest_run = std::max(longest_run, current_run);
    }
    CHECK_MESSAGE(longest_run <= internal::kMaxPipelinedRequestsPerStep,
                  "a connection ran more of its pipeline in one turn than any connection may, "
                  "because few others were ready; the longest run was ",
                  longest_run);
}

TEST_CASE("a turn with many ready connections gives each a smaller share of its pipeline") {
    constexpr size_t kPipeliningConnections = 32;
    constexpr size_t kPipelinedRequests = 8;
    constexpr size_t kFairRunWhenThisManyAreReady = 2;
    constexpr std::string_view kHoldRoute = "/hold";
    constexpr std::string_view kNoteRoute = "/note";
    constexpr std::string_view kConnectionParameter = "connection";

    std::atomic<bool> reactor_held{false};
    std::atomic<bool> release_reactor{false};
    std::mutex order_mutex;
    std::vector<std::string> handled_order;

    Router router = ping_router();
    router.get(kHoldRoute, [&reactor_held, &release_reactor](const Request&) {
        reactor_held.store(true);
        while (!release_reactor.load())
            std::this_thread::sleep_for(kReactorSettle);
        return Response::text(std::string(kPingBody));
    });
    router.get(kNoteRoute, [&order_mutex, &handled_order,
                            kConnectionParameter](const Request& request) {
        const std::scoped_lock guard(order_mutex);
        handled_order.emplace_back(request.query_param(kConnectionParameter).value_or(""));
        return Response::text(std::string(kPingBody));
    });

    TestServer fixture(std::move(router));
    fixture.start();
    const uint16_t port = fixture.port();

    // Release the worker before the server joins it during unwinding.
    struct ReleaseOnExit {
        std::atomic<bool>& flag;
        ~ReleaseOnExit() { flag.store(true); }
    } release_on_exit{release_reactor};

    std::vector<TestClient> clients(kPipeliningConnections);
    for (TestClient& client : clients) {
        REQUIRE(client.connect(port));
        REQUIRE(client.request(simple_request("GET", kPingRoute)).has_value());
    }

    TestClient holder;
    REQUIRE(holder.connect(port));
    REQUIRE(holder.send_raw(simple_request("GET", kHoldRoute)));
    REQUIRE_MESSAGE(wait_until([&reactor_held] { return reactor_held.load(); }),
                    "the reactor never reached the handler that holds it");

    for (size_t index = 0; index < clients.size(); ++index) {
        const std::string one_request = simple_request(
            "GET", std::format("{}?{}={}", kNoteRoute, kConnectionParameter, index));
        std::string pipeline;
        for (size_t request = 0; request < kPipelinedRequests; ++request)
            pipeline += one_request;
        REQUIRE(clients[index].send_raw(pipeline));
    }
    release_reactor.store(true);

    for (TestClient& client : clients)
        for (size_t request = 0; request < kPipelinedRequests; ++request)
            REQUIRE_MESSAGE(client.read_response().has_value(),
                            "a pipelined request was left unanswered");

    size_t longest_run = 0;
    size_t current_run = 0;
    std::string previous;
    const std::scoped_lock guard(order_mutex);
    REQUIRE(handled_order.size() == kPipeliningConnections * kPipelinedRequests);
    for (const std::string& connection : handled_order) {
        current_run = connection == previous ? current_run + 1 : 1;
        previous = connection;
        longest_run = std::max(longest_run, current_run);
    }
    CHECK_MESSAGE(longest_run <= kFairRunWhenThisManyAreReady,
                  "with this many connections ready a turn would run hundreds of handlers before "
                  "it could accept anyone or expire a deadline; the longest run was ",
                  longest_run);
}

} // namespace erikslund::http
