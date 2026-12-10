#include "erikslund/http/build_config.hpp"

#if ERIKSLUND_HTTP_TLS

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <openssl/ssl.h>

#include <doctest/doctest.h>

#include "erikslund/http/request.hpp"
#include "erikslund/http/response.hpp"
#include "erikslund/http/router.hpp"
#include "erikslund/http/server.hpp"
#include "erikslund/http/tls.hpp"
#include "internal/logger.hpp"
#include "internal/tls_context.hpp"
#include "support/test_client.hpp"
#include "support/tls_credentials.hpp"

namespace erikslund::http {
namespace {

using test::CertificateProfile;
using test::CertificateRole;
using test::HttpResponse;
using test::issue_certificate;
using test::kHourInSeconds;
using test::options_serving;
using test::PemCredentials;
using test::PemFile;
using test::simple_request;
using test::SslSessionHandle;
using test::started_test_server;
using test::TestClient;
using test::tls_loopback_listener;
using test::TlsClientOptions;

constexpr int kOkStatus = 200;

constexpr std::string_view kHelloPath = "/hello";
constexpr std::string_view kHelloBody = "hello\n";
constexpr std::string_view kIdentityPath = "/identity";
constexpr std::string_view kCountPath = "/count";
constexpr std::string_view kNoIdentityBody = "(none)";
constexpr std::string_view kCloseConnectionField = "Connection: close\r\n";

constexpr std::string_view kHttp11Protocol = "http/1.1";

constexpr std::string_view kHybridGroupName = "X25519MLKEM768";
constexpr std::string_view kMlKem1024Group = "MLKEM1024";
constexpr std::string_view kHybridMlKem1024Group = "SecP384r1MLKEM1024";

constexpr std::array kDefaultGroups{kHybridMlKem1024Group, kMlKem1024Group, kHybridGroupName};

// Each lists X25519MLKEM768 first, the way today's clients do; '*' marks a key share.
constexpr std::array<std::string_view, 3> kClientsThatCanDoMlKem1024{
    "*X25519MLKEM768:*MLKEM1024:*SecP384r1MLKEM1024",
    "*X25519MLKEM768:SecP384r1MLKEM1024",
    "*X25519MLKEM768:MLKEM1024",
};

struct AllowedServerKey {
    std::string_view description;
    test::CertificateKey key;
};

constexpr std::array kAllowedServerKeys{
    AllowedServerKey{"an ML-DSA-87 key", test::CertificateKey::MlDsa87},
    AllowedServerKey{"an ECDSA P-384 key", test::CertificateKey::P384},
    AllowedServerKey{"an ECDSA P-521 key", test::CertificateKey::P521},
    AllowedServerKey{"a 3072-bit RSA key", test::CertificateKey::Rsa3072},
    AllowedServerKey{"a 3072-bit RSA-PSS key", test::CertificateKey::RsaPss3072},
};

constexpr uint32_t kAdvertisedEarlyDataBytes = 16'384;

constexpr std::string_view kRootCommonName = "erikslund-http-listener-root";
constexpr std::string_view kStrangerCommonName = "erikslund-http-listener-stranger";
constexpr std::string_view kIntermediateCommonName = "erikslund-http-listener-intermediate";
constexpr std::string_view kUpperIntermediateCommonName =
    "erikslund-http-listener-upper-intermediate";
constexpr std::string_view kLeafCommonName = "erikslund-http-listener-leaf";
constexpr std::string_view kClientCommonName = "erikslund-http-listener-client";
constexpr std::string_view kClientIdentity = "CN=erikslund-http-listener-client";

constexpr std::string_view kExpiredWarning = "certificate expired at";

constexpr long kExpiredAgeSeconds = 2 * kHourInSeconds;
constexpr long kExpiredCertificateIssuedSecondsAgo = 2 * kExpiredAgeSeconds;

constexpr size_t kLeafAndTwoIntermediatesCount = 3;

constexpr unsigned kRequestsSentOutsideEarlyData = 2;

constexpr long kSecondsPerDay = 86'400;
constexpr long kLifetimeDays = 400;
constexpr long kLifetimeExtraHours = 7;
constexpr long kLifetimeSeconds =
    kLifetimeDays * kSecondsPerDay + kLifetimeExtraHours * kHourInSeconds;

constexpr std::chrono::minutes kExpiryTolerance{5};

[[nodiscard]] Router make_router() {
    Router router;
    router.get(kHelloPath, [](const Request&) { return Response::text(std::string(kHelloBody)); });
    router.get(kIdentityPath, [](const Request& request) {
        const std::optional<std::string_view> identity = request.client_certificate_subject();
        return Response::text(identity.has_value() ? std::string(*identity)
                                                   : std::string(kNoIdentityBody));
    });
    return router;
}

[[nodiscard]] TlsClientOptions offering_http11() {
    TlsClientOptions tls_options;
    tls_options.alpn_protocol = std::string(kHttp11Protocol);
    return tls_options;
}

[[nodiscard]] bool is_complete_200(const std::optional<HttpResponse>& response) {
    return response.has_value() && response->complete && response->status_code == kOkStatus;
}

[[nodiscard]] bool serves_hello(TestClient& client) {
    const std::optional<HttpResponse> response =
        client.request(simple_request("GET", kHelloPath));
    return is_complete_200(response) && response->body == kHelloBody;
}

[[nodiscard]] SslSessionHandle session_after_one_request(uint16_t port,
                                                         const TlsClientOptions& tls_options) {
    TestClient client;
    if (!client.connect_tls(port, tls_options) || !serves_hello(client))
        return nullptr;
    return SslSessionHandle(client.acquire_tls_session());
}

struct TicketOffer {
    bool connected = false;
    bool served = false;
    bool resumed = false;
};

[[nodiscard]] TicketOffer offer_ticket(uint16_t port, SSL_SESSION* session) {
    TlsClientOptions tls_options = offering_http11();
    tls_options.session_to_resume = session;
    TestClient client;
    TicketOffer offer;
    offer.connected = client.connect_tls(port, tls_options);
    if (!offer.connected)
        return offer;
    offer.served = serves_hello(client);
    offer.resumed = client.tls_session_was_resumed();
    return offer;
}

[[nodiscard]] bool names_common_name(std::string_view distinguished_name,
                                     std::string_view common_name) {
    return distinguished_name.find(common_name) != std::string_view::npos;
}

void use_inline_credentials(TlsOptions& tls, const PemCredentials& credentials,
                            std::string_view chain_after_leaf = {}) {
    tls.certificate_chain_file.clear();
    tls.private_key_file.clear();
    tls.certificate_chain_pem = credentials.certificate_pem + std::string(chain_after_leaf);
    tls.private_key_pem = credentials.private_key_pem;
}

} // namespace

TEST_CASE("a_listener_given_a_group_list_negotiates_only_the_groups_it_names") {
    Listener listener = tls_loopback_listener();
    listener.tls.group_list = std::string(kMlKem1024Group);
    const auto fixture = started_test_server(make_router(), options_serving(std::move(listener)));

    TlsClientOptions outside = offering_http11();
    outside.group_list = std::string(kHybridGroupName);
    TestClient refused;
    CHECK_MESSAGE(!refused.connect_tls(fixture->port(), outside),
                  "a client offering only a group off the list completed a handshake");

    TlsClientOptions inside = offering_http11();
    inside.group_list = std::string(kMlKem1024Group);
    TestClient accepted;
    REQUIRE_MESSAGE(accepted.connect_tls(fixture->port(), inside),
                    std::format("a client offering the listed group was refused: {}",
                                accepted.tls_error()));
    CHECK(accepted.tls().negotiated_group() == kMlKem1024Group);
    CHECK(serves_hello(accepted));
}

TEST_CASE("a_listener_with_no_group_list_prefers_the_post_quantum_hybrid") {
    const auto fixture =
        started_test_server(make_router(), options_serving(tls_loopback_listener()));

    TestClient client;
    REQUIRE(client.connect_tls(fixture->port(), offering_http11()));
    CHECK_MESSAGE(client.tls().negotiated_group() == kHybridGroupName,
                  "a capable client has to get the group that resists harvest-now-decrypt-later");
}

TEST_CASE("a_listener_with_no_group_list_negotiates_each_cnsa_group_a_client_offers_alone") {
    const auto fixture =
        started_test_server(make_router(), options_serving(tls_loopback_listener()));

    for (const std::string_view group : kDefaultGroups) {
        CAPTURE(group);
        TlsClientOptions only_this_group = offering_http11();
        only_this_group.group_list = std::string(group);
        TestClient client;
        REQUIRE_MESSAGE(client.connect_tls(fixture->port(), only_this_group),
                        std::format("a client offering only {} was refused: {}", group,
                                    client.tls_error()));
        CHECK(client.tls().negotiated_group() == group);
        CHECK(serves_hello(client));
    }
}

TEST_CASE("a_listener_with_no_group_list_prefers_ml_kem_1024_whenever_the_client_can_do_it") {
    const auto fixture =
        started_test_server(make_router(), options_serving(tls_loopback_listener()));

    for (const std::string_view client_groups : kClientsThatCanDoMlKem1024) {
        CAPTURE(client_groups);
        TlsClientOptions capable = offering_http11();
        capable.group_list = std::string(client_groups);
        TestClient client;
        REQUIRE_MESSAGE(client.connect_tls(fixture->port(), capable),
                        std::format("a client offering ML-KEM-1024 was refused: {}",
                                    client.tls_error()));
        const std::string negotiated = client.tls().negotiated_group();
        CHECK_MESSAGE((negotiated == kHybridMlKem1024Group || negotiated == kMlKem1024Group),
                      std::format("negotiated {}; CNSA 2.0 asks for ML-KEM-1024", negotiated));
    }
}

TEST_CASE("starts_and_serves_with_every_server_key_cnsa_2_0_allows") {
    for (const AllowedServerKey& allowed : kAllowedServerKeys) {
        CAPTURE(allowed.description);
        const PemCredentials credentials = issue_certificate(
            CertificateProfile{.common_name = kLeafCommonName, .key = allowed.key});
        REQUIRE(credentials.valid());

        Listener listener = tls_loopback_listener();
        use_inline_credentials(listener.tls, credentials);
        const auto fixture =
            started_test_server(make_router(), options_serving(std::move(listener)));

        TestClient client;
        REQUIRE_MESSAGE(client.connect_tls(fixture->port(), offering_http11()),
                        std::format("a client was refused by a listener holding {}: {}",
                                    allowed.description, client.tls_error()));
        CHECK(serves_hello(client));
    }
}

TEST_CASE("issues_session_tickets_by_default_and_none_once_the_option_turns_them_off") {
    Listener issuing = tls_loopback_listener();
    Listener silent = issuing;
    silent.tls.session_tickets = false;

    const auto issuing_fixture =
        started_test_server(make_router(), options_serving(std::move(issuing)));
    const auto silent_fixture =
        started_test_server(make_router(), options_serving(std::move(silent)));

    const TlsClientOptions tls_options = offering_http11();

    const SslSessionHandle ticketed =
        session_after_one_request(issuing_fixture->port(), tls_options);
    REQUIRE(ticketed != nullptr);
    CHECK_MESSAGE(SSL_SESSION_has_ticket(ticketed.get()) == 1,
                  "the default listener issued no ticket, so nothing would ever resume");

    const SslSessionHandle unticketed =
        session_after_one_request(silent_fixture->port(), tls_options);
    REQUIRE(unticketed != nullptr);
    CHECK_MESSAGE(SSL_SESSION_has_ticket(unticketed.get()) == 0,
                  "session_tickets=false is how an operator evicts resuming clients for good, "
                  "and a ticket was issued anyway");
}

TEST_CASE("a_listener_left_at_its_defaults_advertises_no_early_data") {
    const auto fixture =
        started_test_server(make_router(), options_serving(tls_loopback_listener()));

    const SslSessionHandle session = session_after_one_request(fixture->port(), offering_http11());
    REQUIRE(session != nullptr);
    CHECK_MESSAGE(SSL_SESSION_get_max_early_data(session.get()) == 0,
                  "early data is replayable, so advertising it has to be something an operator "
                  "asked for");
}

TEST_CASE("early_data_on_advertises_the_limit_and_the_server_still_rejects_what_arrives_early") {
    std::atomic<unsigned> served{0};
    Router router = make_router();
    router.get(kCountPath, [&served](const Request&) {
        served.fetch_add(1);
        return Response::text(std::string(kHelloBody));
    });

    Listener listener = tls_loopback_listener();
    listener.tls.early_data = true;
    const auto fixture =
        started_test_server(std::move(router), options_serving(std::move(listener)));

    SslSessionHandle session;
    {
        TestClient first;
        REQUIRE(first.connect_tls(fixture->port(), offering_http11()));
        REQUIRE(is_complete_200(first.request(simple_request("GET", kCountPath))));
        session.reset(first.acquire_tls_session());
    }
    REQUIRE(session != nullptr);
    CHECK(SSL_SESSION_get_max_early_data(session.get()) == kAdvertisedEarlyDataBytes);

    TlsClientOptions zero_rtt = offering_http11();
    zero_rtt.session_to_resume = session.get();
    zero_rtt.early_data = simple_request("GET", kCountPath);

    TestClient resumed;
    REQUIRE_MESSAGE(resumed.connect_tls(fixture->port(), zero_rtt),
                    std::format("the handshake with early data failed: {}", resumed.tls_error()));
    CHECK(resumed.tls().session_was_resumed());
    CHECK_MESSAGE(resumed.tls().early_data_status() == SSL_EARLY_DATA_REJECTED,
                  "the server never reads early data, so it must not tell a client it was taken");

    REQUIRE(resumed.send_raw(simple_request("GET", kCountPath, kCloseConnectionField)));
    const std::string stream = resumed.read_until_closed();
    CHECK(stream.contains(kHelloBody));
    CHECK_MESSAGE(served.load() == kRequestsSentOutsideEarlyData,
                  std::format("{} requests ran; the copy sent as early data must never run, "
                              "because an attacker can replay it",
                              served.load()));
}

TEST_CASE("early_data_on_lets_each_tls_1_3_ticket_resume_only_once") {
    bool early_data = false;
    bool same_ticket_resumes_again = false;
    SUBCASE("a listener left at its defaults") {
        early_data = false;
        same_ticket_resumes_again = true;
    }
    SUBCASE("a listener with early_data on") {
        early_data = true;
        same_ticket_resumes_again = false;
    }

    Listener listener = tls_loopback_listener();
    listener.tls.early_data = early_data;
    const auto fixture = started_test_server(make_router(), options_serving(std::move(listener)));

    const SslSessionHandle session = session_after_one_request(fixture->port(), offering_http11());
    REQUIRE(session != nullptr);
    const SslSessionHandle same_ticket(SSL_SESSION_dup(session.get()));
    REQUIRE(same_ticket != nullptr);

    const TicketOffer first_use = offer_ticket(fixture->port(), session.get());
    REQUIRE(first_use.connected);
    REQUIRE(first_use.served);
    REQUIRE_MESSAGE(first_use.resumed, "a ticket offered for the first time has to resume");

    const TicketOffer second_use = offer_ticket(fixture->port(), same_ticket.get());
    CHECK_MESSAGE(second_use.connected,
                  "a second offer of one ticket was refused, where at most it costs a full "
                  "handshake");
    CHECK_MESSAGE(second_use.served, "a second offer of one ticket was not served");
    CHECK_MESSAGE(second_use.resumed == same_ticket_resumes_again,
                  "early data makes OpenSSL keep sessions in its cache and spend each on its first "
                  "resumption, and the option is documented as costing exactly that");
}

TEST_CASE("asks_openssl_for_kernel_tls_only_while_the_option_is_on") {
    internal::Logger logger{LogSink{}};
    TlsOptions tls = tls_loopback_listener().tls;

#ifdef SSL_OP_ENABLE_KTLS
    CHECK(internal::TlsContext::create(tls, logger)->requests_kernel_tls());
#endif

    tls.kernel_tls = false;
    CHECK_FALSE(internal::TlsContext::create(tls, logger)->requests_kernel_tls());
}

TEST_CASE("reports_the_expiry_of_the_leaf_certificate_to_within_its_days_and_seconds") {
    const PemCredentials credentials = issue_certificate(
        CertificateProfile{.common_name = kLeafCommonName,
                           .not_after_offset_seconds = kLifetimeSeconds});
    REQUIRE(credentials.valid());

    TlsOptions tls = tls_loopback_listener().tls;
    use_inline_credentials(tls, credentials);
    internal::Logger logger{LogSink{}};

    const auto expected =
        std::chrono::system_clock::now() + std::chrono::seconds(kLifetimeSeconds);
    const auto reported = internal::TlsContext::create(tls, logger)->certificate_not_after();
    const auto drift = std::chrono::abs(reported - expected);
    CHECK_MESSAGE(drift < kExpiryTolerance,
                  std::format("the reported expiry is {} away from the one in the certificate",
                              std::chrono::floor<std::chrono::seconds>(drift)));
}

TEST_CASE("warns_about_a_certificate_that_has_already_expired_and_stays_quiet_about_a_current_one") {
    const PemCredentials expired = issue_certificate(
        CertificateProfile{.common_name = kLeafCommonName,
                           .not_before_offset_seconds = -kExpiredCertificateIssuedSecondsAgo,
                           .not_after_offset_seconds = -kExpiredAgeSeconds});
    const PemCredentials current =
        issue_certificate(CertificateProfile{.common_name = kLeafCommonName});
    REQUIRE(expired.valid());
    REQUIRE(current.valid());

    Listener expired_listener = tls_loopback_listener();
    use_inline_credentials(expired_listener.tls, expired);
    const auto expired_fixture =
        started_test_server(make_router(), options_serving(std::move(expired_listener)));
    CHECK_MESSAGE(expired_fixture->log().contains(LogLevel::Warning, kExpiredWarning),
                  "a listener serving an expired certificate fails every client, and the log is "
                  "the only place an operator can learn why");

    Listener current_listener = tls_loopback_listener();
    use_inline_credentials(current_listener.tls, current);
    const auto current_fixture =
        started_test_server(make_router(), options_serving(std::move(current_listener)));
    CHECK_FALSE(current_fixture->log().contains(LogLevel::Warning, kExpiredWarning));
}

TEST_CASE("serves_https_from_inline_pem_and_presents_every_certificate_of_the_chain") {
    const PemCredentials root = issue_certificate(
        CertificateProfile{.common_name = kRootCommonName, .role = CertificateRole::Authority});
    const PemCredentials upper_intermediate =
        issue_certificate(CertificateProfile{.common_name = kUpperIntermediateCommonName,
                                             .role = CertificateRole::Authority,
                                             .issuer = &root});
    const PemCredentials intermediate =
        issue_certificate(CertificateProfile{.common_name = kIntermediateCommonName,
                                             .role = CertificateRole::Authority,
                                             .issuer = &upper_intermediate});
    const PemCredentials leaf = issue_certificate(
        CertificateProfile{.common_name = kLeafCommonName, .issuer = &intermediate});
    REQUIRE(leaf.valid());
    REQUIRE(intermediate.valid());
    REQUIRE(upper_intermediate.valid());

    Listener chained = tls_loopback_listener();
    use_inline_credentials(chained.tls, leaf,
                           intermediate.certificate_pem + upper_intermediate.certificate_pem);
    const auto fixture = started_test_server(make_router(), options_serving(std::move(chained)));

    TestClient client;
    REQUIRE_MESSAGE(client.connect_tls(fixture->port(), offering_http11()),
                    std::format("the inline listener refused a client: {}", client.tls_error()));
    const std::vector<std::string> presented = client.tls().presented_certificate_subjects();
    REQUIRE_MESSAGE(presented.size() == kLeafAndTwoIntermediatesCount,
                    std::format("{} certificates presented; a client that cannot build the chain "
                                "to its root refuses the server",
                                presented.size()));
    CHECK(names_common_name(presented[0], kLeafCommonName));
    CHECK(names_common_name(presented[1], kIntermediateCommonName));
    CHECK(names_common_name(presented[2], kUpperIntermediateCommonName));
    CHECK(serves_hello(client));
}

TEST_CASE("serves_https_from_an_inline_leaf_with_no_intermediates_behind_it") {
    const PemCredentials leaf =
        issue_certificate(CertificateProfile{.common_name = kLeafCommonName});
    REQUIRE(leaf.valid());

    Listener bare = tls_loopback_listener();
    use_inline_credentials(bare.tls, leaf);
    const auto fixture = started_test_server(make_router(), options_serving(std::move(bare)));

    TestClient client;
    REQUIRE(client.connect_tls(fixture->port(), offering_http11()));
    CHECK(client.tls().presented_certificate_subjects().size() == 1);
    CHECK(serves_hello(client));
}

TEST_CASE("an_inline_certificate_takes_precedence_over_the_file_configured_beside_it") {
    const PemCredentials inline_credentials =
        issue_certificate(CertificateProfile{.common_name = kLeafCommonName});
    REQUIRE(inline_credentials.valid());

    Listener both = tls_loopback_listener();
    both.tls.certificate_chain_pem = inline_credentials.certificate_pem;
    both.tls.private_key_pem = inline_credentials.private_key_pem;
    const auto fixture = started_test_server(make_router(), options_serving(std::move(both)));

    TestClient client;
    REQUIRE(client.connect_tls(fixture->port(), offering_http11()));
    const std::vector<std::string> presented = client.tls().presented_certificate_subjects();
    REQUIRE_FALSE(presented.empty());
    CHECK_MESSAGE(names_common_name(presented.front(), kLeafCommonName),
                  std::format("the file was served instead of the inline PEM: {}",
                              presented.front()));
}

TEST_CASE("an_optional_client_certificate_is_verified_when_offered_and_may_be_absent") {
    const PemCredentials root = issue_certificate(
        CertificateProfile{.common_name = kRootCommonName, .role = CertificateRole::Authority});
    const PemCredentials client_credentials = issue_certificate(CertificateProfile{
        .common_name = kClientCommonName, .role = CertificateRole::Client, .issuer = &root});
    const PemCredentials stranger_root = issue_certificate(CertificateProfile{
        .common_name = kStrangerCommonName, .role = CertificateRole::Authority});
    const PemCredentials stranger =
        issue_certificate(CertificateProfile{.common_name = kClientCommonName,
                                             .role = CertificateRole::Client,
                                             .issuer = &stranger_root});
    REQUIRE(client_credentials.valid());
    REQUIRE(stranger.valid());

    const PemFile bundle("root", root.certificate_pem);
    const PemFile client_certificate("client-certificate", client_credentials.certificate_pem);
    const PemFile client_key("client-key", client_credentials.private_key_pem);
    const PemFile stranger_certificate("stranger-certificate", stranger.certificate_pem);
    const PemFile stranger_key("stranger-key", stranger.private_key_pem);
    REQUIRE(bundle.valid());

    Listener optional = tls_loopback_listener();
    optional.tls.client_ca_file = bundle.path();
    const auto fixture = started_test_server(make_router(), options_serving(std::move(optional)));

    TestClient anonymous;
    REQUIRE(anonymous.connect_tls(fixture->port(), offering_http11()));
    const std::optional<HttpResponse> unidentified =
        anonymous.request(simple_request("GET", kIdentityPath));
    REQUIRE_MESSAGE(is_complete_200(unidentified),
                    "a client with no certificate is allowed here and has to be served");
    CHECK(unidentified->body == kNoIdentityBody);

    TlsClientOptions presenting = offering_http11();
    presenting.certificate_file = client_certificate.path();
    presenting.private_key_file = client_key.path();
    TestClient verified;
    REQUIRE(verified.connect_tls(fixture->port(), presenting));
    const std::optional<HttpResponse> identified =
        verified.request(simple_request("GET", kIdentityPath));
    REQUIRE(is_complete_200(identified));
    CHECK(identified->body == kClientIdentity);

    TlsClientOptions unverifiable = offering_http11();
    unverifiable.certificate_file = stranger_certificate.path();
    unverifiable.private_key_file = stranger_key.path();
    TestClient refused;
    bool served_stranger = false;
    if (refused.connect_tls(fixture->port(), unverifiable))
        served_stranger = is_complete_200(refused.request(simple_request("GET", kIdentityPath)));
    CHECK_MESSAGE(!served_stranger,
                  "optional means a certificate may be absent, not that a bad one is ignored");
}

TEST_CASE("names_the_accepted_certificate_authorities_to_a_client_it_asks_for_a_certificate") {
    const PemCredentials root = issue_certificate(
        CertificateProfile{.common_name = kRootCommonName, .role = CertificateRole::Authority});
    REQUIRE(root.valid());
    const PemFile bundle("root", root.certificate_pem);
    REQUIRE(bundle.valid());

    Listener optional = tls_loopback_listener();
    optional.tls.client_ca_file = bundle.path();
    const auto fixture = started_test_server(make_router(), options_serving(std::move(optional)));

    TestClient client;
    REQUIRE(client.connect_tls(fixture->port(), offering_http11()));
    const std::vector<std::string> authorities = client.tls().advertised_client_authorities();
    REQUIRE_MESSAGE(authorities.size() == 1,
                    "a client holding several certificates needs the list to pick the right one");
    CHECK(names_common_name(authorities.front(), kRootCommonName));
}

TEST_CASE("ends_a_tls_connection_with_close_notify_so_a_client_can_rule_out_truncation") {
    const auto fixture =
        started_test_server(make_router(), options_serving(tls_loopback_listener()));

    TestClient client;
    REQUIRE(client.connect_tls(fixture->port(), offering_http11()));
    REQUIRE(client.send_raw(simple_request("GET", kHelloPath, kCloseConnectionField)));

    const std::string received = client.read_until_closed();
    CHECK(received.contains(kHelloBody));
    CHECK_MESSAGE(client.tls().closed_with_close_notify(),
                  "the connection ended with no close_notify, which a strict client reports as "
                  "a truncated response");
    CHECK_FALSE(client.tls().stream_was_truncated());
}

} // namespace erikslund::http

#endif // ERIKSLUND_HTTP_TLS
