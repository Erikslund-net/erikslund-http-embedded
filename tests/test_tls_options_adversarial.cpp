#include "erikslund/http/build_config.hpp"

#if ERIKSLUND_HTTP_TLS

#include <array>
#include <atomic>
#include <format>
#include <string>
#include <string_view>
#include <utility>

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
using test::TestServer;
using test::tls_loopback_listener;

constexpr std::string_view kLeafCommonName = "erikslund-http-hostile-leaf";
constexpr std::string_view kOtherCommonName = "erikslund-http-hostile-other";
constexpr std::string_view kRootCommonName = "erikslund-http-hostile-root";
constexpr std::string_view kIntermediateCommonName = "erikslund-http-hostile-intermediate";

constexpr std::string_view kUnreadableGroupList = "not-a-key-exchange-group";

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

} // namespace erikslund::http

#endif // ERIKSLUND_HTTP_TLS
