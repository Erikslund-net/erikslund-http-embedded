#include "erikslund/http/build_config.hpp"

#if ERIKSLUND_HTTP_TLS

#include <array>
#include <atomic>
#include <cstdint>
#include <format>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <openssl/ui.h>

#include <doctest/doctest.h>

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
using test::encrypted_certificate;
using test::encrypted_private_key;
using test::issue_certificate;
using test::options_serving;
using test::PemCredentials;
using test::PemFile;
using test::SignatureDigest;
using test::started_test_server;
using test::TestClient;
using test::TestServer;
using test::tls_loopback_listener;

constexpr std::string_view kLeafCommonName = "erikslund-http-hostile-leaf";
constexpr std::string_view kOtherCommonName = "erikslund-http-hostile-other";
constexpr std::string_view kRootCommonName = "erikslund-http-hostile-root";
constexpr std::string_view kIntermediateCommonName = "erikslund-http-hostile-intermediate";

constexpr std::string_view kSecondLeafCommonName = "erikslund-http-hostile-renewed-leaf";
constexpr std::string_view kClientRootCommonName = "erikslund-http-hostile-client-root";

// Every name is allowed, but OpenSSL refuses the empty entry between the colons.
constexpr std::string_view kUnreadableGroupList = "MLKEM1024::MLKEM768";

struct RefusedGroupList {
    std::string_view list;
    std::string_view refused_group;
};

constexpr std::array<RefusedGroupList, 7> kClassicalOrWeakGroupLists{{
    {"X25519", "X25519"},
    {"P-384", "P-384"},
    {"MLKEM512", "MLKEM512"},
    {"X25519MLKEM768:X25519", "X25519"},
    {"SecP384r1MLKEM1024/secp256r1", "secp256r1"},
    {"DEFAULT", "DEFAULT"},
    // No TLS code point: behind '?' it would start a listener that refuses every handshake.
    {"?X448MLKEM1024", "X448MLKEM1024"},
}};

// A certificate below CNSA 2.0, issued by a P-384 root, and the words its refusal has to use.
struct WeakCertificate {
    std::string_view description;
    CertificateKey key = CertificateKey::P384;
    SignatureDigest digest = SignatureDigest::Sha384;
    std::string_view named_weakness;
};

constexpr std::array<WeakCertificate, 7> kWeakCertificates{{
    {.description = "an ECDSA P-256 key", .key = CertificateKey::P256, .named_weakness = "P-256"},
    {.description = "a 2048-bit RSA key",
     .key = CertificateKey::ShortRsa,
     .named_weakness = "2048-bit RSA"},
    {.description = "an Ed25519 key", .key = CertificateKey::Ed25519, .named_weakness = "ED25519"},
    {.description = "an Ed448 key", .key = CertificateKey::Ed448, .named_weakness = "ED448"},
    {.description = "an ML-DSA-44 key",
     .key = CertificateKey::MlDsa44,
     .named_weakness = "ML-DSA-44"},
    {.description = "an ML-DSA-65 key",
     .key = CertificateKey::MlDsa65,
     .named_weakness = "ML-DSA-65"},
    {.description = "a P-384 key signed with SHA-256",
     .digest = SignatureDigest::Sha256,
     .named_weakness = "SHA256"},
}};

constexpr std::string_view kNotPemText = "this is not PEM at all\n";
constexpr std::string_view kBlockWithBadBase64 =
    "-----BEGIN CERTIFICATE-----\n!!!! not base64 !!!!\n-----END CERTIFICATE-----\n";
constexpr std::string_view kBlockThatIsNotACertificate =
    "-----BEGIN CERTIFICATE-----\naGVsbG8gd29ybGQ=\n-----END CERTIFICATE-----\n";
constexpr std::string_view kBlockCutOffBeforeItsEnd =
    "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n";
constexpr std::string_view kKeyBlockWithBadBase64 =
    "-----BEGIN PRIVATE KEY-----\n!!!! not base64 !!!!\n-----END PRIVATE KEY-----\n";

struct HostileText {
    std::string_view description;
    std::string_view text;
};

// Use a terminal stand-in so a password prompt fails without blocking.
class TerminalPromptRecorder {
public:
    TerminalPromptRecorder()
        : previous_(UI_get_default_method()), method_(UI_create_method("terminal stand-in")) {
        prompts().store(0);
        UI_method_set_opener(method_, &record_prompt);
        UI_set_default_method(method_);
    }

    ~TerminalPromptRecorder() {
        UI_set_default_method(previous_);
        UI_destroy_method(method_);
    }

    TerminalPromptRecorder(const TerminalPromptRecorder&) =
        delete("the default UI method is process-wide state with one owner");
    TerminalPromptRecorder& operator=(const TerminalPromptRecorder&) =
        delete("the default UI method is process-wide state with one owner");

    [[nodiscard]] static bool was_prompted() noexcept { return prompts().load() != 0; }

private:
    [[nodiscard]] static std::atomic<unsigned>& prompts() noexcept {
        static std::atomic<unsigned> count{0};
        return count;
    }

    static int record_prompt([[maybe_unused]] UI* session) {
        prompts().fetch_add(1);
        return 0;
    }

    const UI_METHOD* previous_;
    UI_METHOD* method_;
};

[[nodiscard]] std::string start_failure_of(TlsOptions tls) {
    Listener listener = tls_loopback_listener();
    listener.tls = std::move(tls);
    TestServer fixture(Router{}, options_serving(std::move(listener)));
    try {
        fixture.start();
    } catch (const ServerError& failure) {
        return failure.what();
    }
    return {};
}

[[nodiscard]] TlsOptions inline_tls(std::string certificate_chain_pem,
                                    std::string private_key_pem) {
    TlsOptions tls;
    tls.enabled = true;
    tls.certificate_chain_pem = std::move(certificate_chain_pem);
    tls.private_key_pem = std::move(private_key_pem);
    return tls;
}

[[nodiscard]] PemCredentials issue_leaf() {
    return issue_certificate(CertificateProfile{.common_name = kLeafCommonName});
}

[[nodiscard]] PemCredentials issue_root() {
    return issue_certificate(
        CertificateProfile{.common_name = kRootCommonName, .role = CertificateRole::Authority});
}

[[nodiscard]] PemCredentials issue_weak_leaf(const WeakCertificate& weakness,
                                             const PemCredentials& root) {
    return issue_certificate(CertificateProfile{.common_name = kLeafCommonName,
                                                .issuer = &root,
                                                .key = weakness.key,
                                                .digest = weakness.digest});
}

[[nodiscard]] std::string presented_leaf_subject(uint16_t port) {
    TestClient client;
    if (!client.connect_tls(port))
        return {};
    const std::vector<std::string> presented = client.tls().presented_certificate_subjects();
    return presented.empty() ? std::string{} : presented.front();
}

} // namespace

TEST_CASE("refuses_to_start_on_an_alpn_entry_this_server_cannot_speak") {
    constexpr std::array<std::pair<std::string_view, std::string_view>, 3> kLists{{
        {"h2", "h2"},
        {"http/1.1,h2", "h2"},
        {" spdy/3 , http/1.1", "spdy/3"},
    }};

    for (const auto& [list, unsupported] : kLists) {
        TlsOptions tls = tls_loopback_listener().tls;
        tls.alpn_protocols = std::string(list);
        const std::string failure = start_failure_of(std::move(tls));
        CHECK_MESSAGE(failure.contains("alpn_protocols"), list, " -> ", failure);
        CHECK_MESSAGE(failure.contains(unsupported), list, " -> ", failure);
    }
}

TEST_CASE("refuses_to_start_when_a_client_certificate_is_required_and_no_ca_could_verify_one") {
    TlsOptions tls = tls_loopback_listener().tls;
    tls.require_client_certificate = true;

    const std::string failure = start_failure_of(std::move(tls));
    CHECK_MESSAGE(failure.contains("require_client_certificate"),
                  std::format("a required-mTLS listener with no CA must not start: \"{}\"",
                              failure));
}

TEST_CASE("refuses_to_start_on_a_group_list_openssl_cannot_read_rather_than_using_the_default") {
    TlsOptions tls = tls_loopback_listener().tls;
    tls.group_list = std::string(kUnreadableGroupList);

    const std::string failure = start_failure_of(std::move(tls));
    CHECK_MESSAGE(failure.contains(kUnreadableGroupList),
                  std::format("a list somebody wrote must not be second-guessed: \"{}\"", failure));
}

TEST_CASE("refuses_to_start_with_no_certificate_or_no_key_configured_anywhere") {
    TlsOptions no_certificate;
    no_certificate.enabled = true;
    no_certificate.private_key_file = ERIKSLUND_HTTP_TEST_PRIVATE_KEY_FILE;
    CHECK(start_failure_of(std::move(no_certificate)).contains("no certificate was configured"));

    TlsOptions no_key;
    no_key.enabled = true;
    no_key.certificate_chain_file = ERIKSLUND_HTTP_TEST_CERTIFICATE_FILE;
    CHECK(start_failure_of(std::move(no_key)).contains("no private key was configured"));
}

TEST_CASE("refuses_encrypted_key_and_certificate_files_without_asking_a_terminal_for_a_passphrase") {
    const PemCredentials leaf = issue_leaf();
    REQUIRE(leaf.valid());
    const PemFile plain_certificate("certificate", leaf.certificate_pem);
    const PemFile plain_key("key", leaf.private_key_pem);
    const PemFile sealed_certificate("sealed-certificate", encrypted_certificate(leaf));
    const PemFile sealed_key("sealed-key", encrypted_private_key(leaf));

    const TerminalPromptRecorder terminal;

    SUBCASE("an encrypted private key file") {
        TlsOptions tls;
        tls.enabled = true;
        tls.certificate_chain_file = plain_certificate.path();
        tls.private_key_file = sealed_key.path();
        CHECK(start_failure_of(std::move(tls)).contains("cannot load the private key"));
    }

    SUBCASE("an encrypted certificate chain file") {
        TlsOptions tls;
        tls.enabled = true;
        tls.certificate_chain_file = sealed_certificate.path();
        tls.private_key_file = plain_key.path();
        CHECK(start_failure_of(std::move(tls)).contains("cannot load the certificate chain"));
    }

    CHECK_MESSAGE(!TerminalPromptRecorder::was_prompted(),
                  "start() asked a terminal for a passphrase, and a daemon would hang on it");
}

TEST_CASE("refuses_encrypted_inline_pem_without_asking_a_terminal_for_a_passphrase") {
    const PemCredentials leaf = issue_leaf();
    const PemCredentials intermediate =
        issue_certificate(CertificateProfile{.common_name = kIntermediateCommonName});
    REQUIRE(leaf.valid());
    REQUIRE(intermediate.valid());

    const TerminalPromptRecorder terminal;

    SUBCASE("an encrypted leaf certificate") {
        const std::string failure =
            start_failure_of(inline_tls(encrypted_certificate(leaf), leaf.private_key_pem));
        CHECK_MESSAGE(failure.contains("holds no leaf certificate"), failure);
    }

    SUBCASE("an encrypted intermediate") {
        const std::string failure = start_failure_of(
            inline_tls(leaf.certificate_pem + encrypted_certificate(intermediate),
                       leaf.private_key_pem));
        CHECK_MESSAGE(failure.contains("malformed after the leaf"), failure);
    }

    SUBCASE("an encrypted private key") {
        const std::string failure =
            start_failure_of(inline_tls(leaf.certificate_pem, encrypted_private_key(leaf)));
        CHECK_MESSAGE(failure.contains("private_key_pem could not be parsed"), failure);
    }

    CHECK_MESSAGE(!TerminalPromptRecorder::was_prompted(),
                  "start() asked a terminal for a passphrase, and a daemon would hang on it");
}

TEST_CASE("refuses_inline_certificate_text_that_holds_no_certificate") {
    const PemCredentials leaf = issue_leaf();
    REQUIRE(leaf.valid());

    constexpr std::array<HostileText, 3> kNoLeaf{{
        {"text with no PEM block", kNotPemText},
        {"a block that is not base64", kBlockWithBadBase64},
        {"a block that decodes to something else", kBlockThatIsNotACertificate},
    }};

    for (const HostileText& hostile : kNoLeaf) {
        const std::string failure =
            start_failure_of(inline_tls(std::string(hostile.text), leaf.private_key_pem));
        CHECK_MESSAGE(failure.contains("holds no leaf certificate"), hostile.description, " -> ",
                      failure);
    }
}

TEST_CASE("refuses_an_inline_chain_that_turns_corrupt_after_a_valid_leaf") {
    const PemCredentials leaf = issue_leaf();
    REQUIRE(leaf.valid());

    constexpr std::array<HostileText, 3> kCorruptTails{{
        {"a block that is not base64", kBlockWithBadBase64},
        {"a block that decodes to something else", kBlockThatIsNotACertificate},
        {"a block cut off before its end line", kBlockCutOffBeforeItsEnd},
    }};

    for (const HostileText& tail : kCorruptTails) {
        const std::string failure = start_failure_of(
            inline_tls(leaf.certificate_pem + std::string(tail.text), leaf.private_key_pem));
        CHECK_MESSAGE(failure.contains("malformed after the leaf"), tail.description, " -> ",
                      failure);
    }
}

TEST_CASE("refuses_an_inline_chain_that_turns_corrupt_after_a_valid_intermediate") {
    const PemCredentials root = issue_certificate(
        CertificateProfile{.common_name = kRootCommonName, .role = CertificateRole::Authority});
    const PemCredentials intermediate =
        issue_certificate(CertificateProfile{.common_name = kIntermediateCommonName,
                                             .role = CertificateRole::Authority,
                                             .issuer = &root});
    const PemCredentials leaf = issue_certificate(
        CertificateProfile{.common_name = kLeafCommonName, .issuer = &intermediate});
    REQUIRE(intermediate.valid());
    REQUIRE(leaf.valid());

    constexpr std::array<HostileText, 3> kCorruptTails{{
        {"a block that is not base64", kBlockWithBadBase64},
        {"a block that decodes to something else", kBlockThatIsNotACertificate},
        {"a block cut off before its end line", kBlockCutOffBeforeItsEnd},
    }};

    for (const HostileText& tail : kCorruptTails) {
        const std::string failure = start_failure_of(
            inline_tls(leaf.certificate_pem + intermediate.certificate_pem + std::string(tail.text),
                       leaf.private_key_pem));
        CHECK_MESSAGE(failure.contains("malformed after the leaf"), tail.description, " -> ",
                      failure);
    }
}

TEST_CASE("refuses_an_inline_intermediate_below_the_security_level_instead_of_serving_without_it") {
    const PemCredentials root = issue_certificate(
        CertificateProfile{.common_name = kRootCommonName, .role = CertificateRole::Authority});
    const PemCredentials weak_intermediate =
        issue_certificate(CertificateProfile{.common_name = kIntermediateCommonName,
                                             .role = CertificateRole::Authority,
                                             .issuer = &root,
                                             .key = CertificateKey::WeakRsa});
    const PemCredentials leaf =
        issue_certificate(CertificateProfile{.common_name = kLeafCommonName, .issuer = &root});
    REQUIRE(weak_intermediate.valid());
    REQUIRE(leaf.valid());

    const std::string failure = start_failure_of(inline_tls(
        leaf.certificate_pem + weak_intermediate.certificate_pem, leaf.private_key_pem));
    CHECK_MESSAGE(failure.contains("intermediate in certificate_chain_pem was rejected"),
                  std::format("a chain missing one of its links fails clients, not start(): \"{}\"",
                              failure));
}

TEST_CASE("refuses_inline_key_text_that_cannot_be_parsed") {
    const PemCredentials leaf = issue_leaf();
    REQUIRE(leaf.valid());

    constexpr std::array<HostileText, 2> kUnreadableKeys{{
        {"text with no PEM block", kNotPemText},
        {"a block that is not base64", kKeyBlockWithBadBase64},
    }};

    for (const HostileText& hostile : kUnreadableKeys) {
        const std::string failure =
            start_failure_of(inline_tls(leaf.certificate_pem, std::string(hostile.text)));
        CHECK_MESSAGE(failure.contains("private_key_pem could not be parsed"), hostile.description,
                      " -> ", failure);
    }
}

TEST_CASE("refuses_an_inline_key_that_belongs_to_a_different_certificate") {
    const PemCredentials leaf = issue_leaf();
    const PemCredentials other =
        issue_certificate(CertificateProfile{.common_name = kOtherCommonName});
    REQUIRE(leaf.valid());
    REQUIRE(other.valid());

    const std::string failure =
        start_failure_of(inline_tls(leaf.certificate_pem, other.private_key_pem));
    CHECK_MESSAGE(failure.contains("the key in private_key_pem was rejected"), failure);
}

TEST_CASE("refuses_to_start_on_a_group_list_naming_a_classical_or_ml_kem_512_group") {
    for (const RefusedGroupList& refused : kClassicalOrWeakGroupLists) {
        CAPTURE(refused.list);
        TlsOptions tls = tls_loopback_listener().tls;
        tls.group_list = std::string(refused.list);

        const std::string failure = start_failure_of(std::move(tls));
        CHECK_MESSAGE(failure.contains("group_list"), failure);
        CHECK_MESSAGE(failure.contains(std::format("\"{}\"", refused.refused_group)),
                      std::format("a key exchange a quantum computer can break must not be "
                                  "offered, and the error has to say which: \"{}\"",
                                  failure));
    }
}

TEST_CASE("refuses_to_start_with_a_server_certificate_below_cnsa_2_0_and_names_it") {
    const PemCredentials root = issue_root();
    REQUIRE(root.valid());

    for (const WeakCertificate& weakness : kWeakCertificates) {
        CAPTURE(weakness.description);
        const PemCredentials leaf = issue_weak_leaf(weakness, root);
        REQUIRE(leaf.valid());
        const PemFile chain_file("weak-chain", leaf.certificate_pem);
        const PemFile key_file("weak-key", leaf.private_key_pem);
        REQUIRE(chain_file.valid());
        REQUIRE(key_file.valid());

        TlsOptions from_files;
        from_files.enabled = true;
        from_files.certificate_chain_file = chain_file.path();
        from_files.private_key_file = key_file.path();

        const std::array sources{inline_tls(leaf.certificate_pem, leaf.private_key_pem),
                                 from_files};
        for (const TlsOptions& source : sources) {
            const std::string failure = start_failure_of(source);
            CHECK_MESSAGE(failure.contains(kLeafCommonName), failure);
            CHECK_MESSAGE(failure.contains(weakness.named_weakness), failure);
            CHECK_MESSAGE(failure.contains("CNSA 2.0"), failure);
        }
    }
}

TEST_CASE("refuses_to_start_with_an_intermediate_below_cnsa_2_0_and_names_it") {
    const PemCredentials root = issue_root();
    const PemCredentials weak_intermediate =
        issue_certificate(CertificateProfile{.common_name = kIntermediateCommonName,
                                             .role = CertificateRole::Authority,
                                             .issuer = &root,
                                             .key = CertificateKey::P256});
    const PemCredentials leaf = issue_certificate(
        CertificateProfile{.common_name = kLeafCommonName, .issuer = &weak_intermediate});
    REQUIRE(weak_intermediate.valid());
    REQUIRE(leaf.valid());

    const std::string failure = start_failure_of(inline_tls(
        leaf.certificate_pem + weak_intermediate.certificate_pem, leaf.private_key_pem));
    CHECK_MESSAGE(failure.contains(kIntermediateCommonName), failure);
    CHECK_MESSAGE(failure.contains("P-256"), failure);
}

TEST_CASE("refuses_to_start_with_a_client_ca_below_cnsa_2_0_and_names_it") {
    const PemCredentials strong_root = issue_root();
    REQUIRE(strong_root.valid());

    for (const WeakCertificate& weakness : kWeakCertificates) {
        CAPTURE(weakness.description);
        // A self-signed root's own signature is exempt, so a weak digest needs an issuer above it.
        const bool needs_an_issuer = weakness.digest != SignatureDigest::Sha384;
        const PemCredentials authority = issue_certificate(
            CertificateProfile{.common_name = kClientRootCommonName,
                               .role = CertificateRole::Authority,
                               .issuer = needs_an_issuer ? &strong_root : nullptr,
                               .key = weakness.key,
                               .digest = weakness.digest});
        REQUIRE(authority.valid());
        const PemFile bundle("weak-client-ca", authority.certificate_pem);
        REQUIRE(bundle.valid());

        TlsOptions tls = tls_loopback_listener().tls;
        tls.client_ca_file = bundle.path();
        const std::string failure = start_failure_of(std::move(tls));
        CHECK_MESSAGE(failure.contains(kClientRootCommonName), failure);
        CHECK_MESSAGE(failure.contains("client_ca_file"), failure);
        CHECK_MESSAGE(failure.contains(weakness.named_weakness), failure);
    }
}

TEST_CASE("reload_tls_refuses_a_certificate_below_cnsa_2_0_and_keeps_serving_the_one_it_has") {
    const PemCredentials current = issue_leaf();
    const PemCredentials weak = issue_certificate(
        CertificateProfile{.common_name = kSecondLeafCommonName, .key = CertificateKey::P256});
    REQUIRE(current.valid());
    REQUIRE(weak.valid());

    const PemFile chain_file("reloaded-chain", current.certificate_pem);
    const PemFile key_file("reloaded-key", current.private_key_pem);
    REQUIRE(chain_file.valid());
    REQUIRE(key_file.valid());

    Listener listener = tls_loopback_listener();
    listener.tls.certificate_chain_file = chain_file.path();
    listener.tls.private_key_file = key_file.path();
    const auto fixture = started_test_server(Router{}, options_serving(std::move(listener)));
    REQUIRE(presented_leaf_subject(fixture->port()).contains(kLeafCommonName));

    REQUIRE(chain_file.replace(weak.certificate_pem));
    REQUIRE(key_file.replace(weak.private_key_pem));
    std::string failure;
    try {
        fixture->server().reload_tls();
    } catch (const ServerError& refusal) {
        failure = refusal.what();
    }
    CHECK_MESSAGE(failure.contains(kSecondLeafCommonName), failure);
    CHECK_MESSAGE(failure.contains("P-256"), failure);

    const std::string still_served = presented_leaf_subject(fixture->port());
    CHECK_MESSAGE(still_served.contains(kLeafCommonName),
                  std::format("a refused reload has to leave the old certificate in place, and "
                              "\"{}\" was served",
                              still_served));
}

} // namespace erikslund::http

#endif // ERIKSLUND_HTTP_TLS
