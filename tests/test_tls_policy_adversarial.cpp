#include "erikslund/http/build_config.hpp"

#if ERIKSLUND_HTTP_TLS

#include <algorithm>
#include <array>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <openssl/ssl.h>

#include <doctest/doctest.h>

#include "erikslund/http/request.hpp"
#include "erikslund/http/response.hpp"
#include "erikslund/http/router.hpp"
#include "erikslund/http/server.hpp"
#include "erikslund/http/tls.hpp"
#include "support/test_client.hpp"
#include "support/tls_credentials.hpp"

namespace erikslund::http {
namespace {

using test::CertificateKey;
using test::CertificateProfile;
using test::CertificateRole;
using test::HttpResponse;
using test::issue_certificate;
using test::options_serving;
using test::PemCredentials;
using test::PemFile;
using test::SignatureDigest;
using test::simple_request;
using test::SslSessionHandle;
using test::started_test_server;
using test::TestClient;
using test::TestServer;
using test::tls_loopback_listener;
using test::TlsClientOptions;

constexpr int kOkStatus = 200;

constexpr std::string_view kHelloPath = "/hello";
constexpr std::string_view kHelloBody = "hello\n";
constexpr std::string_view kIdentityPath = "/identity";
constexpr std::string_view kNoIdentityBody = "(none)";

constexpr std::string_view kHttp11Protocol = "http/1.1";

// Only the TLS 1.3 floor answers with this alert; a missing classical group fails differently.
constexpr std::string_view kProtocolVersionAlert = "alert protocol version";

constexpr std::string_view kCnsaCipherSuite = "TLS_AES_256_GCM_SHA384";

constexpr std::array<std::string_view, 3> kWeakerCipherSuiteOffers{
    "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256",
};

// Every suite, the strongest last, so only the server's choice can explain getting it.
constexpr std::string_view kEverySuiteWeakestFirst =
    "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384";

constexpr std::array<std::string_view, 4> kQuantumBreakableGroupOffers{
    "X25519:P-256:P-384:P-521:X448",
    "ffdhe2048:ffdhe3072:ffdhe4096",
    "MLKEM512",
    "X25519:MLKEM512",
};

constexpr std::array<std::string_view, 3> kCnsaGroups{
    "SecP384r1MLKEM1024",
    "MLKEM1024",
    "X25519MLKEM768",
};

// SHA-256 signature schemes a server could sign with if the policy did not stop it.
constexpr std::string_view kSha256SignatureSchemes = "rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256";
constexpr std::string_view kEveryServerSignatureScheme =
    "rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384";

constexpr std::string_view kRootCommonName = "erikslund-http-policy-root";
constexpr std::string_view kIntermediateCommonName = "erikslund-http-policy-intermediate";
constexpr std::string_view kClientCommonName = "erikslund-http-policy-client";
constexpr std::string_view kLeafCommonName = "erikslund-http-policy-leaf";
constexpr std::string_view kClientIdentity = "CN=erikslund-http-policy-client";

// OpenSSL's name for the signature algorithm, which a start-up refusal quotes.
constexpr std::string_view kMlDsa65Name = "ML-DSA-65";

constexpr bool kCertificateRequired = true;

struct ServerKeyCase {
    std::string_view description;
    CertificateKey key = CertificateKey::P384;
};

// Every key a server may hold. On RSA, TLS 1.2 key transport needs no group, so only the TLS 1.3
// floor can refuse it there.
constexpr std::array<ServerKeyCase, 5> kServerKeysMeetingCnsa{{
    {.description = "an ML-DSA-87 server key", .key = CertificateKey::MlDsa87},
    {.description = "an ECDSA P-384 server key", .key = CertificateKey::P384},
    {.description = "an ECDSA P-521 server key", .key = CertificateKey::P521},
    {.description = "a 3072-bit RSA server key", .key = CertificateKey::Rsa3072},
    {.description = "a 3072-bit RSA-PSS server key", .key = CertificateKey::RsaPss3072},
}};

struct ClientChainCase {
    std::string_view description;
    CertificateKey leaf_key = CertificateKey::P384;
    SignatureDigest leaf_digest = SignatureDigest::Sha384;
    // Read only when the leaf is issued through an intermediate rather than by the root.
    CertificateKey intermediate_key = CertificateKey::P384;
    bool through_intermediate = false;
};

// Each still signs a CNSA scheme, so it presents its chain and verification has to refuse it.
constexpr std::array<ClientChainCase, 3> kSignableClientChainsBelowCnsa{{
    {.description = "a P-384 client certificate signed with SHA-256",
     .leaf_digest = SignatureDigest::Sha256},
    {.description = "a 2048-bit RSA client certificate", .leaf_key = CertificateKey::ShortRsa},
    {.description = "a P-384 client certificate issued through a P-256 intermediate",
     .intermediate_key = CertificateKey::P256,
     .through_intermediate = true},
}};

// No CNSA signature scheme fits these keys, so the client cannot prove it holds them.
constexpr std::array<ClientChainCase, 3> kUnsignableClientKeys{{
    {.description = "an ECDSA P-256 client key", .leaf_key = CertificateKey::P256},
    {.description = "an Ed25519 client key", .leaf_key = CertificateKey::Ed25519},
    {.description = "an ML-DSA-65 client key", .leaf_key = CertificateKey::MlDsa65},
}};

constexpr std::array<ClientChainCase, 4> kClientChainsMeetingCnsa{{
    {.description = "an ECDSA P-384 client key", .leaf_key = CertificateKey::P384},
    {.description = "an ECDSA P-521 client key", .leaf_key = CertificateKey::P521},
    {.description = "a 3072-bit RSA client key", .leaf_key = CertificateKey::Rsa3072},
    {.description = "an ML-DSA-87 client key", .leaf_key = CertificateKey::MlDsa87},
}};

constexpr ClientChainCase kP384ClientKey{.description = "an ECDSA P-384 client key"};

template <class Version>
concept OffersTls12 = requires { Version::Tls12; };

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

// The identity the handler saw, or nullopt when the client was never served.
[[nodiscard]] std::optional<std::string> identity_served(uint16_t port,
                                                         const TlsClientOptions& tls_options) {
    TestClient client;
    if (!client.connect_tls(port, tls_options))
        return std::nullopt;
    const std::optional<HttpResponse> response =
        client.request(simple_request("GET", kIdentityPath));
    if (!is_complete_200(response))
        return std::nullopt;
    return response->body;
}

// A client certificate chain, leaf first, with the files a client hands to OpenSSL.
class ClientChain {
public:
    ClientChain(const ClientChainCase& shape, const PemCredentials& root) {
        const PemCredentials intermediate =
            shape.through_intermediate
                ? issue_certificate(CertificateProfile{.common_name = kIntermediateCommonName,
                                                       .role = CertificateRole::Authority,
                                                       .issuer = &root,
                                                       .key = shape.intermediate_key})
                : PemCredentials{};
        const PemCredentials leaf = issue_certificate(
            CertificateProfile{.common_name = kClientCommonName,
                               .role = CertificateRole::Client,
                               .issuer = shape.through_intermediate ? &intermediate : &root,
                               .key = shape.leaf_key,
                               .digest = shape.leaf_digest});
        valid_ = leaf.valid() && (!shape.through_intermediate || intermediate.valid());
        certificate_.emplace("policy-client-chain",
                             leaf.certificate_pem + intermediate.certificate_pem);
        key_.emplace("policy-client-key", leaf.private_key_pem);
        valid_ = valid_ && certificate_->valid() && key_->valid();
    }

    [[nodiscard]] bool valid() const noexcept { return valid_; }

    [[nodiscard]] TlsClientOptions tls_options() const {
        TlsClientOptions tls_options = offering_http11();
        tls_options.certificate_file = certificate_->path();
        tls_options.private_key_file = key_->path();
        return tls_options;
    }

private:
    bool valid_ = false;
    std::optional<PemFile> certificate_;
    std::optional<PemFile> key_;
};

[[nodiscard]] Listener verifying_listener(const PemFile& bundle, bool required) {
    Listener listener = tls_loopback_listener();
    listener.tls.client_ca_file = bundle.path();
    listener.tls.require_client_certificate = required;
    return listener;
}

[[nodiscard]] Listener serving_inline(const PemCredentials& leaf) {
    Listener listener = tls_loopback_listener();
    listener.tls.certificate_chain_file.clear();
    listener.tls.private_key_file.clear();
    listener.tls.certificate_chain_pem = leaf.certificate_pem;
    listener.tls.private_key_pem = leaf.private_key_pem;
    return listener;
}

// What start() refused with, or empty when it started.
[[nodiscard]] std::string start_failure_of(Listener listener) {
    TestServer fixture(Router{}, options_serving(std::move(listener)));
    try {
        fixture.start();
    } catch (const ServerError& failure) {
        return failure.what();
    }
    return {};
}

} // namespace

TEST_CASE("the_tls_options_offer_no_way_to_select_tls_1_2") {
    CHECK_MESSAGE(!OffersTls12<TlsVersion>,
                  "CNSA 2.0 allows TLS 1.3 only, so an older floor must not be expressible");
}

TEST_CASE("refuses_a_tls_1_2_client_with_a_protocol_version_alert_whatever_key_the_server_holds") {
    for (const ServerKeyCase& server_key : kServerKeysMeetingCnsa) {
        CAPTURE(server_key.description);
        const PemCredentials leaf = issue_certificate(
            CertificateProfile{.common_name = kLeafCommonName, .key = server_key.key});
        REQUIRE(leaf.valid());
        const auto fixture =
            started_test_server(make_router(), options_serving(serving_inline(leaf)));

        TlsClientOptions tls_1_2_only = offering_http11();
        tls_1_2_only.maximum_version = TLS1_2_VERSION;
        TestClient client;
        const bool connected = client.connect_tls(fixture->port(), tls_1_2_only);
        CHECK_MESSAGE(!connected,
                      std::format("a listener holding {} served TLS 1.2 with {}",
                                  server_key.description, client.tls().negotiated_cipher()));
        if (!connected)
            CHECK_MESSAGE(client.tls_error().contains(kProtocolVersionAlert),
                          std::format("TLS 1.2 failed for a reason other than the TLS 1.3 floor, "
                                      "which hides whether the floor holds: {}",
                                      client.tls_error()));
    }
}

TEST_CASE("refuses_a_client_that_offers_only_aes_128_gcm_or_chacha20_poly1305") {
    const auto fixture =
        started_test_server(make_router(), options_serving(tls_loopback_listener()));

    for (const std::string_view suites : kWeakerCipherSuiteOffers) {
        CAPTURE(suites);
        TlsClientOptions weaker = offering_http11();
        weaker.cipher_suites = std::string(suites);
        TestClient client;
        bool served = false;
        if (client.connect_tls(fixture->port(), weaker))
            served = serves_hello(client);
        CHECK_MESSAGE(!served, std::format("a client offering only {} was served with {}", suites,
                                           client.tls().negotiated_cipher()));
    }

    TestClient recovered;
    CHECK(recovered.connect_tls(fixture->port(), offering_http11()));
}

TEST_CASE("negotiates_aes_256_gcm_with_sha_384_even_with_a_client_that_prefers_another_suite") {
    const auto fixture =
        started_test_server(make_router(), options_serving(tls_loopback_listener()));

    TlsClientOptions every_suite = offering_http11();
    every_suite.cipher_suites = std::string(kEverySuiteWeakestFirst);
    TestClient client;
    REQUIRE_MESSAGE(client.connect_tls(fixture->port(), every_suite), client.tls_error());
    CHECK(client.tls().negotiated_cipher() == kCnsaCipherSuite);
    CHECK(serves_hello(client));
}

TEST_CASE("refuses_a_client_that_offers_only_quantum_breakable_or_ml_kem_512_key_exchange") {
    const auto fixture =
        started_test_server(make_router(), options_serving(tls_loopback_listener()));

    for (const std::string_view groups : kQuantumBreakableGroupOffers) {
        CAPTURE(groups);
        TlsClientOptions classical = offering_http11();
        classical.group_list = std::string(groups);
        TestClient client;
        bool served = false;
        if (client.connect_tls(fixture->port(), classical))
            served = serves_hello(client);
        CHECK_MESSAGE(!served,
                      std::format("traffic recorded today must not be decryptable later, and a "
                                  "client offering only {} was served over {}",
                                  groups, client.tls().negotiated_group()));
    }
}

TEST_CASE("a_resumed_session_still_runs_a_post_quantum_key_exchange") {
    const auto fixture =
        started_test_server(make_router(), options_serving(tls_loopback_listener()));

    TlsClientOptions skipping = offering_http11();
    skipping.offers_resumption_without_key_exchange = true;

    SslSessionHandle session;
    {
        TestClient first;
        REQUIRE(first.connect_tls(fixture->port(), skipping));
        REQUIRE(serves_hello(first));
        session.reset(first.acquire_tls_session());
    }
    REQUIRE(session != nullptr);

    skipping.session_to_resume = session.get();
    TestClient resumed;
    REQUIRE_MESSAGE(resumed.connect_tls(fixture->port(), skipping), resumed.tls_error());
    REQUIRE_MESSAGE(resumed.tls_session_was_resumed(),
                    "nothing was resumed, so this proves nothing about resumption");
    CHECK_MESSAGE(resumed.tls().server_hello_had_key_share() == std::optional<bool>(true),
                  "a ServerHello without key_share resumed on the ticket's key alone, so a quantum "
                  "computer that breaks the first handshake reads this one too");
    CHECK(std::ranges::contains(kCnsaGroups, resumed.tls().negotiated_group()));
    CHECK(serves_hello(resumed));
}

TEST_CASE("refuses_to_sign_with_a_sha_256_scheme_even_when_the_client_offers_nothing_else") {
    const PemCredentials rsa_leaf = issue_certificate(
        CertificateProfile{.common_name = kLeafCommonName, .key = CertificateKey::Rsa3072});
    REQUIRE(rsa_leaf.valid());
    const auto fixture =
        started_test_server(make_router(), options_serving(serving_inline(rsa_leaf)));

    TlsClientOptions sha256_only = offering_http11();
    sha256_only.signature_algorithms = std::string(kSha256SignatureSchemes);
    TestClient refused;
    bool served = false;
    if (refused.connect_tls(fixture->port(), sha256_only))
        served = serves_hello(refused);
    CHECK_MESSAGE(!served, "the server signed its handshake with a SHA-256 scheme");

    TlsClientOptions capable = offering_http11();
    capable.signature_algorithms = std::string(kEveryServerSignatureScheme);
    TestClient accepted;
    REQUIRE_MESSAGE(accepted.connect_tls(fixture->port(), capable), accepted.tls_error());
    CHECK(serves_hello(accepted));
}

TEST_CASE("refuses_a_client_that_can_sign_its_certificate_only_with_a_sha_256_scheme") {
    const PemCredentials root = issue_certificate(
        CertificateProfile{.common_name = kRootCommonName, .role = CertificateRole::Authority});
    REQUIRE(root.valid());
    const PemFile bundle("policy-root", root.certificate_pem);
    REQUIRE(bundle.valid());
    const ClientChain client(ClientChainCase{.description = "a 3072-bit RSA client key",
                                             .leaf_key = CertificateKey::Rsa3072},
                             root);
    REQUIRE(client.valid());

    const auto fixture = started_test_server(
        make_router(), options_serving(verifying_listener(bundle, kCertificateRequired)));

    TlsClientOptions sha256_signer = client.tls_options();
    sha256_signer.client_signature_algorithms = "rsa_pss_rsae_sha256";
    CHECK_MESSAGE(!identity_served(fixture->port(), sha256_signer).has_value(),
                  "a client proved its key with a SHA-256 signature and was served");

    CHECK(identity_served(fixture->port(), client.tls_options()) == kClientIdentity);
}

TEST_CASE("refuses_a_client_chain_below_cnsa_2_0_whether_or_not_a_certificate_is_required") {
    const PemCredentials root = issue_certificate(
        CertificateProfile{.common_name = kRootCommonName, .role = CertificateRole::Authority});
    REQUIRE(root.valid());
    const PemFile bundle("policy-root", root.certificate_pem);
    REQUIRE(bundle.valid());

    for (const bool required : {kCertificateRequired, !kCertificateRequired}) {
        CAPTURE(required);
        const auto fixture = started_test_server(
            make_router(), options_serving(verifying_listener(bundle, required)));

        for (const ClientChainCase& shape : kSignableClientChainsBelowCnsa) {
            CAPTURE(shape.description);
            const ClientChain client(shape, root);
            REQUIRE(client.valid());
            const std::optional<std::string> identity =
                identity_served(fixture->port(), client.tls_options());
            CHECK_MESSAGE(!identity.has_value(),
                          std::format("{} was served as \"{}\"; a bad certificate offered is "
                                      "refused, even where none is required",
                                      shape.description, identity.value_or("")));
        }
    }
}

TEST_CASE("never_identifies_a_client_whose_key_cannot_sign_any_cnsa_2_0_scheme") {
    const PemCredentials root = issue_certificate(
        CertificateProfile{.common_name = kRootCommonName, .role = CertificateRole::Authority});
    REQUIRE(root.valid());
    const PemFile bundle("policy-root", root.certificate_pem);
    REQUIRE(bundle.valid());

    for (const bool required : {kCertificateRequired, !kCertificateRequired}) {
        CAPTURE(required);
        const auto fixture = started_test_server(
            make_router(), options_serving(verifying_listener(bundle, required)));

        for (const ClientChainCase& shape : kUnsignableClientKeys) {
            CAPTURE(shape.description);
            const ClientChain client(shape, root);
            REQUIRE(client.valid());
            const std::optional<std::string> identity =
                identity_served(fixture->port(), client.tls_options());
            if (required)
                CHECK_MESSAGE(!identity.has_value(), "a required certificate was never proven");
            else
                CHECK_MESSAGE(identity.value_or(std::string(kNoIdentityBody)) == kNoIdentityBody,
                              std::format("{} was identified as \"{}\"", shape.description,
                                          identity.value_or("")));
        }
    }
}

TEST_CASE("identifies_a_client_whose_chain_meets_cnsa_2_0") {
    const PemCredentials root = issue_certificate(
        CertificateProfile{.common_name = kRootCommonName, .role = CertificateRole::Authority});
    REQUIRE(root.valid());
    const PemFile bundle("policy-root", root.certificate_pem);
    REQUIRE(bundle.valid());
    const auto fixture = started_test_server(
        make_router(), options_serving(verifying_listener(bundle, kCertificateRequired)));

    for (const ClientChainCase& shape : kClientChainsMeetingCnsa) {
        CAPTURE(shape.description);
        const ClientChain client(shape, root);
        REQUIRE(client.valid());
        CHECK(identity_served(fixture->port(), client.tls_options()) == kClientIdentity);
    }
}

// Trust in a root comes from the client_ca_file that names it, never from its own signature.
TEST_CASE("trusts_a_self_signed_client_root_whatever_digest_signed_it") {
    const PemCredentials root =
        issue_certificate(CertificateProfile{.common_name = kRootCommonName,
                                             .role = CertificateRole::Authority,
                                             .digest = SignatureDigest::Sha256});
    REQUIRE(root.valid());
    const PemFile bundle("policy-sha256-root", root.certificate_pem);
    REQUIRE(bundle.valid());
    const ClientChain client(kP384ClientKey, root);
    REQUIRE(client.valid());

    const auto fixture = started_test_server(
        make_router(), options_serving(verifying_listener(bundle, kCertificateRequired)));
    CHECK(identity_served(fixture->port(), client.tls_options()) == kClientIdentity);
}

TEST_CASE("serves_a_self_signed_leaf_whatever_digest_signed_it") {
    const PemCredentials leaf = issue_certificate(
        CertificateProfile{.common_name = kLeafCommonName, .digest = SignatureDigest::Sha256});
    REQUIRE(leaf.valid());
    const auto fixture = started_test_server(make_router(), options_serving(serving_inline(leaf)));

    TestClient client;
    REQUIRE_MESSAGE(client.connect_tls(fixture->port(), offering_http11()), client.tls_error());
    CHECK(serves_hello(client));
}

TEST_CASE("serves_and_identifies_through_certificates_an_ml_dsa_87_authority_signed") {
    const PemCredentials root =
        issue_certificate(CertificateProfile{.common_name = kRootCommonName,
                                             .role = CertificateRole::Authority,
                                             .key = CertificateKey::MlDsa87});
    REQUIRE(root.valid());
    const PemCredentials leaf =
        issue_certificate(CertificateProfile{.common_name = kLeafCommonName, .issuer = &root});
    REQUIRE(leaf.valid());
    const PemFile bundle("policy-ml-dsa-87-root", root.certificate_pem);
    REQUIRE(bundle.valid());
    const ClientChain client(kP384ClientKey, root);
    REQUIRE(client.valid());

    Listener listener = serving_inline(leaf);
    listener.tls.client_ca_file = bundle.path();
    listener.tls.require_client_certificate = kCertificateRequired;
    const auto fixture = started_test_server(make_router(), options_serving(std::move(listener)));
    CHECK(identity_served(fixture->port(), client.tls_options()) == kClientIdentity);
}

TEST_CASE("refuses_to_start_with_a_leaf_an_ml_dsa_65_authority_signed_and_names_both") {
    const PemCredentials root =
        issue_certificate(CertificateProfile{.common_name = kRootCommonName,
                                             .role = CertificateRole::Authority,
                                             .key = CertificateKey::MlDsa65});
    REQUIRE(root.valid());
    const PemCredentials leaf =
        issue_certificate(CertificateProfile{.common_name = kLeafCommonName, .issuer = &root});
    REQUIRE(leaf.valid());

    const std::string failure = start_failure_of(serving_inline(leaf));
    CHECK_MESSAGE(failure.contains(kLeafCommonName), std::format("start() said \"{}\"", failure));
    CHECK_MESSAGE(failure.contains(kMlDsa65Name), std::format("start() said \"{}\"", failure));
}

} // namespace erikslund::http

#endif // ERIKSLUND_HTTP_TLS
