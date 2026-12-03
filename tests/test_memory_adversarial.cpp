#include <doctest/doctest.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <malloc.h>
#include <unistd.h>

#include "erikslund/http/build_config.hpp"
#include "erikslund/http/metrics.hpp"
#include "erikslund/http/observability.hpp"
#include "erikslund/http/request.hpp"
#include "erikslund/http/response.hpp"
#include "erikslund/http/router.hpp"
#include "erikslund/http/server.hpp"
#include "internal/buffer.hpp"
#include "internal/compress.hpp"
#include "support/test_client.hpp"

// Trim glibc's free pages before sampling RSS so released buffers don't look retained.

namespace erikslund::http {
namespace {

using test::HttpResponse;
using test::loopback_options;
using test::simple_request;
using test::TestClient;
using test::TestServer;
using test::wait_until;

constexpr std::string_view kPingRoute = "/ping";
constexpr std::string_view kSinkRoute = "/sink";
constexpr std::string_view kLargeHeadRoute = "/large-head";
constexpr std::string_view kStreamRoute = "/stream";
constexpr std::string_view kLargeHeadStreamRoute = "/large-head-stream";
constexpr std::string_view kPaddingHeader = "X-Padding";
constexpr std::string_view kShortBody = "ok\n";
constexpr std::string_view kPlainTextContentType = "text/plain";

constexpr int kOkStatus = 200;
constexpr int kNotFoundStatus = 404;
constexpr int kServiceUnavailableStatus = 503;

constexpr size_t kMebibyte = 1'048'576;
constexpr size_t kKibibyte = 1'024;
constexpr size_t kLargeBodyBytes = kMebibyte;
constexpr size_t kLargeHeadBytes = 512 * kKibibyte;
constexpr char kPaddingByte = 'x';

constexpr size_t kHeldConnections = 100;
constexpr size_t kSlotsToSpare = 8;

constexpr size_t kMostRetainedBytesPerConnection = 128 * kKibibyte;

constexpr size_t kInFlightConnections = 32;

constexpr size_t kMostInFlightBytesPerConnection = kMebibyte + kMebibyte / 2;
constexpr size_t kReceivedShareNumerator = 9;
constexpr size_t kReceivedShareDenominator = 10;

constexpr std::chrono::milliseconds kReceivedBound{10'000};
constexpr std::chrono::milliseconds kSamplePollInterval{20};
constexpr std::chrono::milliseconds kSettle{100};
constexpr std::chrono::milliseconds kServedBound{5'000};

// Small enough that a heap allocation of it is always carved from the serving thread's arena.
constexpr size_t kArenaSizedBodyBytes = 64 * kKibibyte;
constexpr size_t kBodiesPerWave = 32;
constexpr size_t kWaveBudget = kBodiesPerWave * kArenaSizedBodyBytes;
constexpr size_t kReceivedWaveBytes =
    kWaveBudget / kReceivedShareDenominator * kReceivedShareNumerator;
constexpr size_t kKeptPerReactor = 1;
// The kernel spreads source ports unevenly, so allow this many attempts for each connection one
// reactor needs.
constexpr size_t kSteeringAttemptsPerNeededConnection = 8;
constexpr size_t kMostSteeringConnections =
    kSteeringAttemptsPerNeededConnection * (kBodiesPerWave + kKeptPerReactor);
// Past the initial buffer, so a connection waiting for the rest of this head has grown.
constexpr size_t kUnfinishedHeadPaddingBytes = 6 * kKibibyte;
constexpr std::string_view kReactorRoute = "/reactor";
constexpr std::string_view kAnonymousResidentField = "RssAnon:";

// A rendering this many times what the kernel queues per socket stalls every scrape that reads
// nothing, however the host tunes tcp_wmem.
constexpr size_t kRenderingsPerSendQueue = 2;
constexpr std::string_view kSendQueueLimitsFile = "/proc/sys/net/ipv4/tcp_wmem";
constexpr size_t kLargeRegistrySeries = 2'048;
constexpr size_t kLeastSeriesPaddingBytes = 2'048;
constexpr size_t kStalledScrapes = 16;
// One rendering per scrape, plus one spread over the connections' own state.
constexpr size_t kMostRenderingsHeldWithoutACache = kStalledScrapes + 1;
constexpr int kStalledReceiveBufferBytes = 4'096;
constexpr std::string_view kMetricsRoute = "/metrics";
constexpr std::string_view kScrapedMetricsPrefix = "stalled";
constexpr std::string_view kScrapedMetricName = "scraped";
constexpr std::string_view kScrapedMetricHelp = "Series that make the exposition large.";
constexpr std::string_view kPaddingLabelName = "padding";

// Label values gzip shrinks only to about three quarters, so a compressed scrape still stalls.
constexpr std::string_view kBase64Alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr uint32_t kIncompressiblePaddingSeed = 20'261'123;
// 1.6 send queues of that padding overflow one once compressed. That stays under the gzip ceiling
// only while tcp_wmem's maximum is about 5 MiB or less; larger hosts skip the gzip case.
constexpr double kGzipRenderingsPerSendQueue = 1.6;
constexpr std::string_view kAcceptGzipField = "Accept-Encoding: gzip\r\n";
constexpr std::string_view kContentEncodingField = "Content-Encoding";
constexpr std::string_view kGzipCoding = "gzip";

enum class LabelPadding : uint8_t { Repetitive, Incompressible };
enum class ScrapeEncoding : uint8_t { Identity, Gzip };

// One upload of kUploadBodyBytes fits this budget only if an idle connection holds none of it.
constexpr size_t kBudgetForOneUpload = 16'384;
constexpr size_t kUploadBodyBytes = 10'240;
constexpr size_t kLargeRequestHeadPaddingBytes = 12'288;
constexpr std::chrono::milliseconds kUnreachedTimeout{60'000};

constexpr std::chrono::milliseconds kStillWaitingWindow{200};
constexpr std::chrono::milliseconds kClosedBound{2'000};

constexpr size_t kReservationBytes = 256 * kKibibyte;
constexpr size_t kBudgetForOneReservationAndAHalf = kReservationBytes + kReservationBytes / 2;
constexpr size_t kReservationsTheBudgetCovers = 3;
constexpr size_t kBudgetForThreeReservations = kReservationsTheBudgetCovers * kReservationBytes;
constexpr size_t kClientsCompetingForTheBudget = 8;
constexpr unsigned kSeveralReactors = 4;

constexpr size_t kBudgetTooSmallForAnyGrowth = 1;
constexpr size_t kHeadThatOutgrowsTheInitialBuffer = 2 * internal::kInitialBufferBytes;
constexpr size_t kBodyInsideTheInitialBuffer = 64;
constexpr size_t kHeadBytesInTheFirstPacket = 10;

constexpr size_t kPaddingOfHalfTheInitialBuffer = internal::kInitialBufferBytes / 2;

constexpr size_t kBodyPastTheInitialBuffer = 2 * internal::kInitialBufferBytes;

constexpr size_t kMostRequestsAheadOfTheBody = 16;
constexpr size_t kBodyAndTheRequestBehindIt = 2;

constexpr size_t kRepeatedBodyBytes = 64 * kKibibyte;
constexpr size_t kBudgetForTwoRepeatedBodies = 2 * kRepeatedBodyBytes;
constexpr size_t kRepeatedRequests = 8;

constexpr size_t kBodyAtTheBudgetBoundary = 100'000;

constexpr int kRequestTimeoutStatus = 408;

// Three per source, so a reclaim still leaves the holding source more than the bystander gains.
constexpr size_t kHeadsPerHoldingSource = 3;
constexpr size_t kOneSource = 1;
constexpr std::array<const char*, 2> kHoldingSources = {"127.0.0.3", "127.0.0.4"};
constexpr const char* kBystanderSource = "127.0.0.2";
constexpr const char* kNewcomerSource = "127.0.0.5";

// An upload sent at several MB/s, which keeps far ahead of any deadline these tests set.
constexpr size_t kUploadChunkBytes = 64 * kKibibyte;
constexpr size_t kUploadChunks = kLargeBodyBytes / kUploadChunkBytes;
constexpr std::chrono::milliseconds kUploadChunkPause{10};
constexpr size_t kChunksBeforeTheNewcomer = 4;

[[nodiscard]] size_t resident_bytes() {
    REQUIRE(::malloc_trim(0) >= 0);
    std::ifstream statm("/proc/self/statm");
    size_t program_pages = 0;
    size_t resident_pages = 0;
    statm >> program_pages >> resident_pages;
    REQUIRE_MESSAGE(statm.good(), "/proc/self/statm could not be read");
    return resident_pages * static_cast<size_t>(::sysconf(_SC_PAGESIZE));
}

[[nodiscard]] size_t growth_since(size_t baseline) {
    const size_t now = resident_bytes();
    return now > baseline ? now - baseline : 0;
}

// MALLOC_PERTURB_ touches pages before the request body does.
class MallocPerturbationOff {
public:
    MallocPerturbationOff() { REQUIRE(::mallopt(M_PERTURB, 0) == 1); }
    ~MallocPerturbationOff() {
        if (const char* requested = std::getenv("MALLOC_PERTURB_"); requested != nullptr)
            static_cast<void>(::mallopt(M_PERTURB, std::atoi(requested)));
    }
    MallocPerturbationOff(const MallocPerturbationOff&) = delete("restores the setting once");
    MallocPerturbationOff& operator=(const MallocPerturbationOff&) =
        delete("restores the setting once");
};

class QuietStream final : public StreamSource {
public:
    [[nodiscard]] std::string_view content_type() const noexcept override {
        return kPlainTextContentType;
    }
    [[nodiscard]] Pull pull(std::string&) override { return Pull::Idle; }
    void on_attached(std::shared_ptr<StreamNotifier>) override {}
    void on_detached() noexcept override {}
};

[[nodiscard]] Router memory_router() {
    Router router;
    router.get(kPingRoute, [](const Request&) { return Response::text(std::string(kShortBody)); });
    router.post(kSinkRoute, [](const Request&) { return Response::text(std::string(kShortBody)); });
    router.get(kLargeHeadRoute, [](const Request&) {
        return Response::text(std::string(kShortBody))
            .header(std::string(kPaddingHeader), std::string(kLargeHeadBytes, kPaddingByte));
    });
    router.get(kStreamRoute,
               [](const Request&) { return Response::stream(std::make_shared<QuietStream>()); });
    router.get(kLargeHeadStreamRoute, [](const Request&) {
        return Response::stream(std::make_shared<QuietStream>())
            .header(std::string(kPaddingHeader), std::string(kLargeHeadBytes, kPaddingByte));
    });
    // Handlers run on the reactor that owns the connection, so this names that reactor.
    router.get(kReactorRoute, [](const Request&) {
        return Response::text(std::format("{}", std::this_thread::get_id()));
    });
    return router;
}

[[nodiscard]] ServerOptions patient_options() {
    ServerOptions options = loopback_options();
    options.handshake_timeout = kUnreachedTimeout;
    options.first_byte_timeout = kUnreachedTimeout;
    options.header_timeout = kUnreachedTimeout;
    options.body_timeout = kUnreachedTimeout;
    options.keep_alive_idle = kUnreachedTimeout;
    options.request_deadline = kUnreachedTimeout;
    options.max_connections = kHeldConnections + kSlotsToSpare;
    options.max_connections_per_source = options.max_connections;
    return options;
}

[[nodiscard]] std::string announced_head(std::string_view route, size_t body_bytes,
                                         std::string_view method = "POST") {
    return simple_request(method, route, std::format("Content-Length: {}\r\n", body_bytes));
}

[[nodiscard]] std::string request_with_body(std::string_view route, size_t body_bytes,
                                            std::string_view method = "POST") {
    return announced_head(route, body_bytes, method) + std::string(body_bytes, kPaddingByte);
}

[[nodiscard]] std::string shortest_head_for_body(size_t body_bytes) {
    return std::format("GET / HTTP/1.0\r\nContent-Length:{}\r\n\r\n", body_bytes);
}

void drop_client_receive_buffer(TestClient& client) {
    static_cast<void>(client.read_some(kSamplePollInterval));
}

class HeldConnections {
public:
    HeldConnections() : fixture_(memory_router(), patient_options()), clients_(kHeldConnections) {
        fixture_.start();
        for (TestClient& client : clients_) {
            REQUIRE(client.connect(fixture_.port()));
            REQUIRE(client.request(simple_request("GET", kPingRoute), kServedBound).has_value());
        }
    }

    template <class Exchange>
    [[nodiscard]] size_t retained_per_connection_after(Exchange exchange) {
        const size_t baseline = resident_bytes();
        for (TestClient& client : clients_) {
            exchange(client);
            drop_client_receive_buffer(client);
        }
        return growth_since(baseline) / kHeldConnections;
    }

private:
    TestServer fixture_;
    std::vector<TestClient> clients_;
};

void check_retained_memory(size_t retained, std::string_view exchange) {
    CHECK_MESSAGE(retained < kMostRetainedBytesPerConnection,
                  std::format("{} left {} bytes resident per connection, against a limit of {}",
                              exchange, retained, kMostRetainedBytesPerConnection));
}

[[nodiscard]] bool got_status(const std::optional<HttpResponse>& response, int status) {
    return response.has_value() && response->status_code == status;
}

void check_request_behind_a_split_body_is_answered(TestClient& client) {
    const size_t first_part_bytes = kBodyPastTheInitialBuffer / 2;
    const std::string first_part = announced_head(kSinkRoute, kBodyPastTheInitialBuffer) +
                                   std::string(first_part_bytes, kPaddingByte);
    const std::string second_part =
        std::string(kBodyPastTheInitialBuffer - first_part_bytes, kPaddingByte) +
        simple_request("GET", kPingRoute);

    REQUIRE(client.send_raw(first_part));
    std::this_thread::sleep_for(kSettle);
    REQUIRE(client.send_raw(second_part));

    CHECK_MESSAGE(got_status(client.read_response(kServedBound), kOkStatus),
                  "the request whose body arrived in two parts was not answered");
    CHECK_MESSAGE(got_status(client.read_response(kClosedBound), kOkStatus),
                  "the request pipelined behind the body was left unread");
}

// Never trims: free arena pages are what this measures, and a server cannot count on a trim.
[[nodiscard]] size_t anonymous_resident_bytes() {
    std::ifstream status("/proc/self/status");
    for (std::string line; std::getline(status, line);) {
        if (!line.starts_with(kAnonymousResidentField))
            continue;
        const size_t first_digit = line.find_first_not_of(" \t", kAnonymousResidentField.size());
        const std::string_view digits = std::string_view(line).substr(first_digit);
        size_t kibibytes = 0;
        REQUIRE(std::from_chars(digits.data(), digits.data() + digits.size(), kibibytes).ec ==
                std::errc{});
        return kibibytes * kKibibyte;
    }
    FAIL("/proc/self/status has no RssAnon line");
    return 0;
}

[[nodiscard]] size_t anonymous_growth_since(size_t baseline) {
    const size_t now = anonymous_resident_bytes();
    return now > baseline ? now - baseline : 0;
}

// Connections grouped by the reactor that serves them. The kernel picks the reactor from the
// 4-tuple, so a peer sorts its connections by source port, the way an attacker would.
using ConnectionsByReactor = std::map<std::string, std::vector<TestClient>>;

[[nodiscard]] ConnectionsByReactor connections_on_every_reactor(uint16_t port,
                                                                size_t per_reactor) {
    ConnectionsByReactor by_reactor;
    const auto every_reactor_has_enough = [&by_reactor, per_reactor] {
        return by_reactor.size() == kSeveralReactors &&
               std::ranges::all_of(by_reactor, [per_reactor](const auto& entry) {
                   return entry.second.size() >= per_reactor;
               });
    };
    for (size_t opened = 0; opened < kMostSteeringConnections && !every_reactor_has_enough();
         ++opened) {
        TestClient client;
        REQUIRE(client.connect(port));
        const std::optional<HttpResponse> answer =
            client.request(simple_request("GET", kReactorRoute), kServedBound);
        REQUIRE(got_status(answer, kOkStatus));
        by_reactor[answer->body].push_back(std::move(client));
    }
    REQUIRE_MESSAGE(every_reactor_has_enough(),
                    "the kernel never spread enough connections over every reactor");
    return by_reactor;
}

// Bytes the allocator has handed out and not taken back, across every arena and mapping.
[[nodiscard]] size_t heap_in_use_bytes() {
    const struct mallinfo2 usage = ::mallinfo2();
    return usage.uordblks + usage.hblkhd;
}

// The last tcp_wmem value caps what autotuning lets one socket queue.
[[nodiscard]] size_t send_queue_ceiling_bytes() {
    std::ifstream limits{std::string(kSendQueueLimitsFile)};
    size_t least = 0;
    size_t initial = 0;
    size_t ceiling = 0;
    limits >> least >> initial >> ceiling;
    REQUIRE_MESSAGE(!limits.fail(), "tcp_wmem could not be read");
    return ceiling;
}

[[nodiscard]] Router large_registry_router(MetricsRegistry& registry,
                                           std::chrono::milliseconds cache_ttl,
                                           LabelPadding padding_kind = LabelPadding::Repetitive) {
    const bool incompressible = padding_kind == LabelPadding::Incompressible;
    const double renderings = incompressible ? kGzipRenderingsPerSendQueue
                                             : static_cast<double>(kRenderingsPerSendQueue);
    const size_t padding_bytes = std::max(
        kLeastSeriesPaddingBytes,
        static_cast<size_t>(renderings * static_cast<double>(send_queue_ceiling_bytes())) /
            kLargeRegistrySeries);
    std::minstd_rand generator(kIncompressiblePaddingSeed);
    for (size_t series = 0; series < kLargeRegistrySeries; ++series) {
        // Lead with the series number so registration compares labels in a few bytes.
        std::string padding = std::format("{:06}", series);
        if (incompressible)
            for (size_t index = 0; index < padding_bytes; ++index)
                padding += kBase64Alphabet[generator() % kBase64Alphabet.size()];
        else
            padding.append(padding_bytes, kPaddingByte);
        static_cast<void>(registry.counter(kScrapedMetricName, std::string(kScrapedMetricHelp),
                                           Labels{{std::string(kPaddingLabelName), padding}}));
    }
    Router router;
    ObservabilityOptions observability;
    observability.metrics = &registry;
    observability.metrics_cache_ttl = cache_ttl;
    mount_observability(router, std::move(observability));
    return router;
}

struct HeldScrapes {
    size_t rendering_bytes = 0;
    size_t held_bytes = 0;
};

// Heap held while kStalledScrapes scrapes of a large registry read nothing past the head.
[[nodiscard]] HeldScrapes hold_stalled_scrapes(
    std::chrono::milliseconds cache_ttl, ScrapeEncoding encoding = ScrapeEncoding::Identity) {
    const bool gzip = encoding == ScrapeEncoding::Gzip;
    const std::string scrape =
        simple_request("GET", kMetricsRoute, gzip ? kAcceptGzipField : std::string_view{});
    MetricsRegistry registry{std::string(kScrapedMetricsPrefix)};
    ServerOptions options = patient_options();
    options.write_timeout = kUnreachedTimeout;
    TestServer fixture(large_registry_router(registry, cache_ttl,
                                             gzip ? LabelPadding::Incompressible
                                                  : LabelPadding::Repetitive),
                       std::move(options));
    fixture.start();

    TestClient primer;
    REQUIRE(primer.connect(fixture.port()));
    const std::optional<HttpResponse> primed = primer.request(scrape, kServedBound);
    REQUIRE(got_status(primed, kOkStatus));
    if (gzip)
        REQUIRE_MESSAGE(primed->header(kContentEncodingField) == kGzipCoding,
                        "the rendering was not served gzip, so this measures identity scrapes");
    const size_t rendering_bytes = primed->body.size();
    REQUIRE_MESSAGE(rendering_bytes > send_queue_ceiling_bytes(),
                    "the kernel can queue the whole rendering, so no scrape stays held");

    const size_t baseline = heap_in_use_bytes();
    std::vector<TestClient> scrapers(kStalledScrapes);
    for (TestClient& scraper : scrapers) {
        scraper.limit_receive_buffer(kStalledReceiveBufferBytes);
        REQUIRE(scraper.connect(fixture.port()));
        REQUIRE(scraper.send_raw(scrape));
        REQUIRE_MESSAGE(scraper.read_head(kServedBound).has_value(),
                        "a scrape was never answered, so it holds nothing to measure");
    }
    const size_t now = heap_in_use_bytes();
    return HeldScrapes{.rendering_bytes = rendering_bytes,
                       .held_bytes = now > baseline ? now - baseline : 0};
}

#if ERIKSLUND_HTTP_TLS
[[nodiscard]] ServerOptions patient_tls_options() {
    ServerOptions options = patient_options();
    Listener& listener = options.listeners.front();
    listener.tls.enabled = true;
    listener.tls.certificate_chain_file = ERIKSLUND_HTTP_TEST_CERTIFICATE_FILE;
    listener.tls.private_key_file = ERIKSLUND_HTTP_TEST_PRIVATE_KEY_FILE;
    return options;
}
#endif

// Each announced upload reserves a little less than its body, so the budget fits exactly this many.
[[nodiscard]] ServerOptions budget_for_uploads(size_t uploads, unsigned reactors = 1,
                                               [[maybe_unused]] bool tls = false) {
#if ERIKSLUND_HTTP_TLS
    ServerOptions options = tls ? patient_tls_options() : patient_options();
#else
    ServerOptions options = patient_options();
#endif
    options.worker_threads = reactors;
    options.limits.max_body_bytes = kLargeBodyBytes;
    options.max_buffered_request_bytes = uploads * kLargeBodyBytes;
    return options;
}

[[nodiscard]] bool connect_from_source(TestClient& client, const char* source, uint16_t port,
                                       [[maybe_unused]] bool tls = false) {
    if (!client.connect_from(source, port))
        return false;
#if ERIKSLUND_HTTP_TLS
    if (tls)
        return client.start_tls();
#endif
    return true;
}

// Every head announces an upload that never follows, from kHeadsPerHoldingSource connections each.
[[nodiscard]] std::vector<TestClient> hold_budget_with_bodiless_heads(uint16_t port, size_t sources,
                                                                      bool tls = false) {
    const std::string head = announced_head(kSinkRoute, kLargeBodyBytes);
    std::vector<TestClient> holders(sources * kHeadsPerHoldingSource);
    for (size_t index = 0; index < holders.size(); ++index) {
        REQUIRE(connect_from_source(holders[index],
                                    kHoldingSources.at(index / kHeadsPerHoldingSource), port, tls));
        REQUIRE(holders[index].send_raw(head));
    }
    std::this_thread::sleep_for(kSettle);
    return holders;
}

[[nodiscard]] size_t count_answered_with(std::vector<TestClient>& clients, int status) {
    size_t answered = 0;
    for (TestClient& client : clients)
        if (got_status(client.read_response(kStillWaitingWindow), status))
            ++answered;
    return answered;
}

// Sends each upload's body a chunk at a time, round robin, calling between_chunks after a round.
template <class BetweenChunks>
void upload_in_step(std::vector<TestClient>& uploaders, BetweenChunks between_chunks) {
    const std::string chunk(kUploadChunkBytes, kPaddingByte);
    for (size_t round = 0; round < kUploadChunks; ++round) {
        for (TestClient& uploader : uploaders)
            REQUIRE(uploader.send_raw(chunk));
        between_chunks(round + 1);
        std::this_thread::sleep_for(kUploadChunkPause);
    }
}

} // namespace

TEST_SUITE_BEGIN("resident memory");

TEST_CASE("a keep-alive connection gives back the memory of a large request body") {
    HeldConnections held;
    const std::string request = request_with_body(kSinkRoute, kLargeBodyBytes);

    const size_t retained = held.retained_per_connection_after([&request](TestClient& client) {
        REQUIRE(got_status(client.request(request, kServedBound), kOkStatus));
    });

    check_retained_memory(retained, "a large body on a keep-alive connection");
}

TEST_CASE("a keep-alive connection gives back the memory of a large response head") {
    HeldConnections held;
    const std::string request = simple_request("GET", kLargeHeadRoute);

    const size_t retained = held.retained_per_connection_after([&request](TestClient& client) {
        REQUIRE(got_status(client.request(request, kServedBound), kOkStatus));
    });

    check_retained_memory(retained, "a large response head on a keep-alive connection");
}

TEST_CASE("an attached stream gives back the memory of a large response head") {
    HeldConnections held;
    const std::string request = simple_request("GET", kLargeHeadStreamRoute);

    const size_t retained = held.retained_per_connection_after([&request](TestClient& client) {
        REQUIRE(client.send_raw(request));
        REQUIRE(client.read_head(kServedBound).has_value());
    });

    check_retained_memory(retained, "a large head on a stream");
}

TEST_CASE("an attached stream gives back the memory of a large request body") {
    HeldConnections held;
    const std::string request = request_with_body(kStreamRoute, kLargeBodyBytes, "GET");

    const size_t retained = held.retained_per_connection_after([&request](TestClient& client) {
        REQUIRE(client.send_raw(request));
        REQUIRE(client.read_head(kServedBound).has_value());
    });

    check_retained_memory(retained, "a large body in front of a stream");
}

TEST_CASE("a body one byte short of complete costs one body of memory and not two") {
    TestServer fixture(memory_router(), patient_options());
    fixture.start();

    std::string almost_whole = request_with_body(kSinkRoute, kLargeBodyBytes);
    almost_whole.pop_back();

    std::vector<TestClient> clients(kInFlightConnections);
    for (TestClient& client : clients)
        REQUIRE(client.connect(fixture.port()));

    const size_t baseline = resident_bytes();
    for (TestClient& client : clients)
        REQUIRE(client.send_raw(almost_whole));

    const size_t expected_growth = kInFlightConnections * kLargeBodyBytes /
                                   kReceivedShareDenominator * kReceivedShareNumerator;
    REQUIRE_MESSAGE(wait_until([&] { return growth_since(baseline) >= expected_growth; },
                               kReceivedBound, kSamplePollInterval),
                    "the server never received the bodies, so this measures nothing");
    std::this_thread::sleep_for(kSettle);

    const size_t per_connection = growth_since(baseline) / kInFlightConnections;
    CHECK_MESSAGE(per_connection < kMostInFlightBytesPerConnection,
                  std::format("a body of {} bytes held {} bytes resident while in flight",
                              kLargeBodyBytes, per_connection));
}

TEST_CASE("an announced body costs resident memory only as its bytes arrive") {
    const MallocPerturbationOff untouched_storage_stays_untouched;

    TestServer fixture(memory_router(), patient_options());
    fixture.start();

    const std::string head = announced_head(kSinkRoute, kLargeBodyBytes);
    std::vector<TestClient> clients(kInFlightConnections);
    for (TestClient& client : clients)
        REQUIRE(client.connect(fixture.port()));

    const size_t baseline = resident_bytes();
    for (TestClient& client : clients)
        REQUIRE(client.send_raw(head));
    std::this_thread::sleep_for(kSettle);

    const size_t per_connection = growth_since(baseline) / kInFlightConnections;
    CHECK_MESSAGE(per_connection < kMostRetainedBytesPerConnection,
                  std::format("announcing a body and sending none of it cost {} bytes resident",
                              per_connection));
}

TEST_CASE("one connection kept on every reactor leaves none of the bodies its reactor freed") {
    const MallocPerturbationOff untouched_storage_stays_untouched;
    // Start from released pages so free memory left by earlier cases cannot hide this growth.
    REQUIRE(::malloc_trim(0) >= 0);

    ServerOptions options = patient_options();
    options.worker_threads = kSeveralReactors;
    options.max_connections = static_cast<unsigned>(kMostSteeringConnections + kSlotsToSpare);
    options.max_connections_per_source = options.max_connections;
    options.max_buffered_request_bytes = kWaveBudget;
    options.limits.max_body_bytes = kArenaSizedBodyBytes;
    TestServer fixture(memory_router(), std::move(options));
    fixture.start();

    ConnectionsByReactor by_reactor =
        connections_on_every_reactor(fixture.port(), kBodiesPerWave + kKeptPerReactor);
    std::string almost_whole = request_with_body(kSinkRoute, kArenaSizedBodyBytes);
    const std::string last_byte(1, almost_whole.back());
    almost_whole.pop_back();
    // Answered at once, then the rest makes the read buffer grow before anything else runs.
    const std::string request_and_a_large_unfinished_head =
        simple_request("GET", kPingRoute) +
        std::format("GET {} HTTP/1.1\r\n{}: {}", kPingRoute, kPaddingHeader,
                    std::string(kUnfinishedHeadPaddingBytes, kPaddingByte));

    // One wave per reactor, each spending the whole budget and refunding it before the next.
    const size_t baseline = anonymous_resident_bytes();
    for (auto& [reactor, connections] : by_reactor) {
        CAPTURE(reactor);
        const std::span<TestClient> wave(connections.data(), kBodiesPerWave);
        const size_t before_wave = anonymous_resident_bytes();
        for (TestClient& client : wave)
            REQUIRE(client.send_raw(almost_whole));
        const auto wave_arrived = [before_wave] {
            return anonymous_growth_since(before_wave) >= kReceivedWaveBytes;
        };
        REQUIRE_MESSAGE(wait_until(wave_arrived, kReceivedBound, kSamplePollInterval),
                        "the reactor never received its wave, so this measures nothing");

        // The kept connection grows while every body is live, then outlives them all.
        TestClient& kept = connections[kBodiesPerWave];
        REQUIRE(got_status(kept.request(request_and_a_large_unfinished_head, kServedBound),
                           kOkStatus));
        for (TestClient& client : wave) {
            REQUIRE(got_status(client.request(last_byte, kServedBound), kOkStatus));
            client.close();
        }
    }
    std::this_thread::sleep_for(kSettle);

    const size_t retained = anonymous_growth_since(baseline);
    CHECK_MESSAGE(retained < kWaveBudget,
                  std::format("{} reactors, each keeping one connection after a wave of {} "
                              "bytes, kept {} bytes resident against a budget of {}",
                              kSeveralReactors, kWaveBudget, retained, kWaveBudget));
}

TEST_CASE("stalled scrapes of a large registry hold one rendering between them") {
    const HeldScrapes scrapes = hold_stalled_scrapes(kUnreachedTimeout);

    CHECK_MESSAGE(scrapes.held_bytes < scrapes.rendering_bytes,
                  std::format("{} stalled scrapes of a {}-byte rendering held {} bytes",
                              kStalledScrapes, scrapes.rendering_bytes, scrapes.held_bytes));
}

#if ERIKSLUND_HTTP_ZLIB
TEST_CASE("stalled gzip scrapes of a large registry hold one compressed rendering between them") {
    // Past this host's reach no rendering both stalls once compressed and stays under the ceiling.
    if (kGzipRenderingsPerSendQueue * static_cast<double>(send_queue_ceiling_bytes()) >=
        static_cast<double>(internal::kMaximumCompressibleBodyBytes)) {
        MESSAGE("skipped: tcp_wmem's maximum is too large for a gzip scrape of this registry to "
                "stall");
        return;
    }
    const HeldScrapes scrapes = hold_stalled_scrapes(kUnreachedTimeout, ScrapeEncoding::Gzip);

    CHECK_MESSAGE(scrapes.held_bytes < scrapes.rendering_bytes,
                  std::format("{} stalled gzip scrapes of a {}-byte compressed rendering held {} "
                              "bytes",
                              kStalledScrapes, scrapes.rendering_bytes, scrapes.held_bytes));
}
#endif

TEST_CASE("a stalled scrape with the metrics cache off holds its rendering and no spare room") {
    const HeldScrapes scrapes = hold_stalled_scrapes(std::chrono::milliseconds::zero());

    CHECK_MESSAGE(scrapes.held_bytes < kMostRenderingsHeldWithoutACache * scrapes.rendering_bytes,
                  std::format("{} stalled scrapes, each rendering {} bytes for itself, held {} "
                              "bytes",
                              kStalledScrapes, scrapes.rendering_bytes, scrapes.held_bytes));
}

TEST_SUITE_END();

TEST_CASE("a body that does not fit the remaining budget gets 503 before any of it is sent") {
    ServerOptions options = patient_options();
    options.max_buffered_request_bytes = kBudgetForOneReservationAndAHalf;
    options.limits.max_body_bytes = kReservationBytes;
    TestServer fixture(memory_router(), std::move(options));
    fixture.start();

    const std::string head = announced_head(kSinkRoute, kReservationBytes);
    TestClient holder;
    REQUIRE(holder.connect(fixture.port()));
    REQUIRE(holder.send_raw(head));
    REQUIRE_FALSE_MESSAGE(
        got_status(holder.read_response(kStillWaitingWindow), kServiceUnavailableStatus),
        "the first reservation fits the budget on its own");

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(client.send_raw(head));

    CHECK_MESSAGE(got_status(client.read_response(kClosedBound), kServiceUnavailableStatus),
                  "a body too large for what the budget had left was not refused from its head");
    CHECK_MESSAGE(client.wait_for_close(kClosedBound),
                  "the connection must not stay open after it was refused for memory");
}

TEST_CASE("bodiless heads from one or two sources cannot keep a bystander's upload out") {
    size_t holding_sources = 1;
    unsigned reactors = 1;
    bool tls = false;
    SUBCASE("one source on one reactor") {}
    SUBCASE("two sources on one reactor") { holding_sources = kHoldingSources.size(); }
    SUBCASE("two sources across several reactors") {
        holding_sources = kHoldingSources.size();
        reactors = kSeveralReactors;
    }
#if ERIKSLUND_HTTP_TLS
    SUBCASE("two sources over TLS") {
        holding_sources = kHoldingSources.size();
        tls = true;
    }
#endif

    TestServer fixture(memory_router(),
                       budget_for_uploads(holding_sources * kHeadsPerHoldingSource, reactors, tls));
    fixture.start();
    std::vector<TestClient> holders =
        hold_budget_with_bodiless_heads(fixture.port(), holding_sources, tls);

    TestClient bystander;
    REQUIRE(connect_from_source(bystander, kBystanderSource, fixture.port(), tls));
    CHECK_MESSAGE(got_status(bystander.request(request_with_body(kSinkRoute, kLargeBodyBytes),
                                               kServedBound),
                             kOkStatus),
                  "heads that sent no body kept a bystander's upload out of the budget");
    CHECK_MESSAGE(count_answered_with(holders, kRequestTimeoutStatus) == 1,
                  "the upload did not take its room from exactly one bodiless head, answered 408");
}

TEST_CASE("a newcomer whose source already holds the most of the budget is still refused") {
    // The holding source takes three of the four reservations, and the bystander the last.
    TestServer fixture(memory_router(), budget_for_uploads(kHeadsPerHoldingSource + 1));
    fixture.start();
    std::vector<TestClient> holders = hold_budget_with_bodiless_heads(fixture.port(), kOneSource);
    holders.emplace_back();
    REQUIRE(holders.back().connect_from(kBystanderSource, fixture.port()));
    REQUIRE(holders.back().send_raw(announced_head(kSinkRoute, kLargeBodyBytes)));
    std::this_thread::sleep_for(kSettle);

    TestClient newcomer;
    REQUIRE(newcomer.connect_from(kHoldingSources.front(), fixture.port()));
    REQUIRE(newcomer.send_raw(announced_head(kSinkRoute, kLargeBodyBytes)));
    CHECK_MESSAGE(got_status(newcomer.read_response(kClosedBound), kServiceUnavailableStatus),
                  "a source holding the most of the budget took more of it from another source");
    CHECK_MESSAGE(count_answered_with(holders, kRequestTimeoutStatus) == 0,
                  "a source holding the most of the budget cycled a reservation");
}

TEST_CASE("two honest uploads that together fit the budget are both served") {
    TestServer fixture(memory_router(), budget_for_uploads(kHoldingSources.size()));
    fixture.start();

    std::vector<TestClient> uploaders(kHoldingSources.size());
    for (size_t index = 0; index < uploaders.size(); ++index) {
        REQUIRE(uploaders[index].connect_from(kHoldingSources.at(index), fixture.port()));
        REQUIRE(uploaders[index].send_raw(announced_head(kSinkRoute, kLargeBodyBytes)));
    }
    upload_in_step(uploaders, [](size_t) {});

    for (TestClient& uploader : uploaders)
        CHECK_MESSAGE(got_status(uploader.read_response(kServedBound), kOkStatus),
                      "an upload that fit the budget beside another one was not served");
}

TEST_CASE("uploads progressing at LAN speed keep their room against a newcomer that sent nothing") {
    // One source holds all three, so the share rule allows a reclaim and only progress prevents it.
    TestServer fixture(memory_router(), budget_for_uploads(kHeadsPerHoldingSource));
    fixture.start();

    std::vector<TestClient> uploaders(kHeadsPerHoldingSource);
    for (TestClient& uploader : uploaders) {
        REQUIRE(uploader.connect_from(kHoldingSources.front(), fixture.port()));
        REQUIRE(uploader.send_raw(announced_head(kSinkRoute, kLargeBodyBytes)));
    }

    TestClient newcomer;
    upload_in_step(uploaders, [&newcomer, &fixture](size_t rounds_sent) {
        if (rounds_sent != kChunksBeforeTheNewcomer)
            return;
        REQUIRE(newcomer.connect_from(kNewcomerSource, fixture.port()));
        REQUIRE(newcomer.send_raw(announced_head(kSinkRoute, kLargeBodyBytes)));
    });

    for (TestClient& uploader : uploaders)
        CHECK_MESSAGE(got_status(uploader.read_response(kServedBound), kOkStatus),
                      "an upload making steady progress lost its room to a bodiless head");
    CHECK_MESSAGE(got_status(newcomer.read_response(kClosedBound), kServiceUnavailableStatus),
                  "a head that sent nothing was given room taken from steady uploads");
}

TEST_CASE("the largest body limit the budget accepts is served behind the shortest head") {
    const std::string head = shortest_head_for_body(kBodyAtTheBudgetBoundary);

    ServerOptions options = patient_options();
    options.limits.max_body_bytes = kBodyAtTheBudgetBoundary;
    options.max_buffered_request_bytes =
        head.size() + kBodyAtTheBudgetBoundary - internal::kInitialBufferBytes;
    TestServer fixture(memory_router(), std::move(options));
    fixture.start();

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(client.send_raw(head + std::string(kBodyAtTheBudgetBoundary, kPaddingByte)));
    CHECK_MESSAGE(got_status(client.read_response(kServedBound), kNotFoundStatus),
                  "a body at the limit the budget accepted was not read and routed");
}

TEST_CASE("the buffered byte budget is shared by every reactor and comes back on close") {
    ServerOptions options = patient_options();
    options.worker_threads = kSeveralReactors;
    options.max_buffered_request_bytes = kBudgetForThreeReservations;
    options.limits.max_body_bytes = kReservationBytes;
    TestServer fixture(memory_router(), std::move(options));
    fixture.start();

    const std::string head = announced_head(kSinkRoute, kReservationBytes);
    std::vector<TestClient> clients(kClientsCompetingForTheBudget);
    for (TestClient& client : clients) {
        REQUIRE(client.connect(fixture.port()));
        REQUIRE(client.send_raw(head));
    }

    size_t refused = 0;
    std::vector<TestClient*> waiting;
    for (TestClient& client : clients) {
        if (got_status(client.read_response(kStillWaitingWindow), kServiceUnavailableStatus))
            ++refused;
        else
            waiting.push_back(&client);
    }
    CHECK_MESSAGE(waiting.size() == kReservationsTheBudgetCovers,
                  std::format("{} reservations were granted against a budget for {}",
                              waiting.size(), kReservationsTheBudgetCovers));
    CHECK(refused == kClientsCompetingForTheBudget - waiting.size());

    REQUIRE_FALSE(waiting.empty());
    waiting.front()->close();

    const std::string whole = request_with_body(kSinkRoute, kReservationBytes);
    CHECK_MESSAGE(wait_until([&] {
                      TestClient next;
                      return next.connect(fixture.port()) &&
                             got_status(next.request(whole, kServedBound), kOkStatus);
                  }),
                  "the budget a closed connection held never came back");
}

TEST_CASE("a request head that has to grow is refused once no budget remains for it") {
    ServerOptions options = patient_options();
    options.max_buffered_request_bytes = kBudgetTooSmallForAnyGrowth;
    options.limits.max_body_bytes = kBodyInsideTheInitialBuffer;
    TestServer fixture(memory_router(), std::move(options));
    fixture.start();

    const std::string oversized_field = std::format(
        "X-Padding: {}\r\n", std::string(kHeadThatOutgrowsTheInitialBuffer, kPaddingByte));

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    CHECK_MESSAGE(got_status(client.request(simple_request("GET", kPingRoute, oversized_field),
                                            kClosedBound),
                             kServiceUnavailableStatus),
                  "the read buffer grew without the budget covering it");
}

TEST_CASE("a request that fits the initial buffer is served when the budget is spent") {
    ServerOptions options = patient_options();
    options.max_buffered_request_bytes = kBudgetTooSmallForAnyGrowth;
    options.limits.max_body_bytes = kBodyInsideTheInitialBuffer;
    TestServer fixture(memory_router(), std::move(options));
    fixture.start();

    const std::string request = request_with_body(kSinkRoute, kBodyInsideTheInitialBuffer);
    const std::string_view whole = request;

    size_t first_packet_bytes = 0;
    SUBCASE("split inside the head") { first_packet_bytes = kHeadBytesInTheFirstPacket; }
    SUBCASE("split inside the body") {
        first_packet_bytes = whole.size() - kBodyInsideTheInitialBuffer / 2;
    }

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(client.send_raw(whole.substr(0, first_packet_bytes)));
    std::this_thread::sleep_for(kSettle);
    REQUIRE(client.send_raw(whole.substr(first_packet_bytes)));
    CHECK_MESSAGE(got_status(client.read_response(kServedBound), kOkStatus),
                  "an ordinary request split across packets was refused for lack of memory");
}

TEST_CASE("a request pipelined behind an answered one reuses its room when the budget is spent") {
    ServerOptions options = patient_options();
    options.max_buffered_request_bytes = kBudgetTooSmallForAnyGrowth;
    options.limits.max_body_bytes = kBodyInsideTheInitialBuffer;
    TestServer fixture(memory_router(), std::move(options));
    fixture.start();

    const std::string padding_field = std::format(
        "{}: {}\r\n", kPaddingHeader, std::string(kPaddingOfHalfTheInitialBuffer, kPaddingByte));
    const std::string pipeline = simple_request("GET", kPingRoute, padding_field) +
                                 simple_request("GET", kPingRoute, padding_field);
    REQUIRE(pipeline.size() > internal::kInitialBufferBytes);
    const std::string_view whole = pipeline;

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    REQUIRE(client.send_raw(whole.substr(0, internal::kInitialBufferBytes)));
    std::this_thread::sleep_for(kSettle);
    REQUIRE(client.send_raw(whole.substr(internal::kInitialBufferBytes)));

    CHECK_MESSAGE(got_status(client.read_response(kServedBound), kOkStatus),
                  "the first request of the pipeline was not answered");
    CHECK_MESSAGE(got_status(client.read_response(kServedBound), kOkStatus),
                  "a request that fits the initial buffer on its own was refused for lack of "
                  "memory because the request before it still held part of the buffer");
}

TEST_CASE("a request pipelined behind a body that arrived in two parts is answered") {
    TestServer fixture(memory_router(), patient_options());
    fixture.start();

    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    check_request_behind_a_split_body_is_answered(client);
}

#if ERIKSLUND_HTTP_TLS
TEST_CASE("a request pipelined behind a body that arrived in two parts is answered over TLS") {
    TestServer fixture(memory_router(), patient_tls_options());
    fixture.start();

    TestClient client;
    REQUIRE(client.connect_tls(fixture.port()));
    check_request_behind_a_split_body_is_answered(client);
}

TEST_CASE("a TLS pipeline strands nothing behind a body that ends a reactor turn") {
    TestServer fixture(memory_router(), patient_tls_options());
    fixture.start();

    for (size_t requests_ahead = 0; requests_ahead <= kMostRequestsAheadOfTheBody;
         ++requests_ahead) {
        CAPTURE(requests_ahead);

        std::string pipeline;
        for (size_t ahead = 0; ahead < requests_ahead; ++ahead)
            pipeline += simple_request("GET", kPingRoute);
        pipeline += request_with_body(kSinkRoute, kBodyPastTheInitialBuffer);
        pipeline += simple_request("GET", kPingRoute);

        TestClient client;
        REQUIRE(client.connect_tls(fixture.port()));
        REQUIRE(client.send_raw(pipeline));
        for (size_t answer = 0; answer < requests_ahead + kBodyAndTheRequestBehindIt; ++answer) {
            CAPTURE(answer);
            REQUIRE_MESSAGE(got_status(client.read_response(kClosedBound), kOkStatus),
                            "a pipelined request was left unread");
        }
    }
}
#endif

TEST_CASE("every completed request hands its share of the budget back") {
    ServerOptions options = patient_options();
    options.max_buffered_request_bytes = kBudgetForTwoRepeatedBodies;
    options.limits.max_body_bytes = kRepeatedBodyBytes;
    TestServer fixture(memory_router(), std::move(options));
    fixture.start();

    const std::string request = request_with_body(kSinkRoute, kRepeatedBodyBytes);
    TestClient client;
    REQUIRE(client.connect(fixture.port()));
    for (size_t attempt = 0; attempt < kRepeatedRequests; ++attempt) {
        CAPTURE(attempt);
        REQUIRE_MESSAGE(got_status(client.request(request, kServedBound), kOkStatus),
                        "the budget leaked across requests on one connection");
    }
}

TEST_CASE("an attached stream hands the budget for its request back") {
    ServerOptions options = patient_options();
    options.max_buffered_request_bytes = kBudgetForOneReservationAndAHalf;
    options.limits.max_body_bytes = kReservationBytes;
    TestServer fixture(memory_router(), std::move(options));
    fixture.start();

    TestClient stream;
    REQUIRE(stream.connect(fixture.port()));
    REQUIRE(stream.send_raw(request_with_body(kStreamRoute, kReservationBytes, "GET")));
    REQUIRE(stream.read_head(kServedBound).has_value());

    const std::string whole = request_with_body(kSinkRoute, kReservationBytes);
    TestClient next;
    REQUIRE(next.connect(fixture.port()));
    CHECK_MESSAGE(got_status(next.request(whole, kServedBound), kOkStatus),
                  "a stream that no longer needs its request kept that request's budget");
}

TEST_CASE("an idle keep-alive connection that once read a large head holds none of the budget") {
    ServerOptions options = patient_options();
    options.max_buffered_request_bytes = kBudgetForOneUpload;
    options.limits.max_body_bytes = kUploadBodyBytes;
    TestServer fixture(memory_router(), std::move(options));
    fixture.start();

    const std::string padding_field =
        std::format("{}: {}\r\n", kPaddingHeader,
                    std::string(kLargeRequestHeadPaddingBytes, kPaddingByte));
    TestClient idle;
    REQUIRE(idle.connect(fixture.port()));
    REQUIRE(got_status(idle.request(simple_request("GET", kPingRoute, padding_field), kServedBound),
                       kOkStatus));

    TestClient uploader;
    REQUIRE(uploader.connect(fixture.port()));
    CHECK_MESSAGE(got_status(uploader.request(request_with_body(kSinkRoute, kUploadBodyBytes),
                                              kServedBound),
                             kOkStatus),
                  "an idle connection kept the budget its large request head was charged");
}

} // namespace erikslund::http
