#include "erikslund/http/build_config.hpp"

#if ERIKSLUND_HTTP_TLS

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <format>
#include <fstream>
#include <ios>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <unistd.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <doctest/doctest.h>

#include "erikslund/http/request.hpp"
#include "erikslund/http/response.hpp"
#include "erikslund/http/router.hpp"
#include "erikslund/http/server.hpp"
#include "erikslund/http/sse.hpp"
#include "erikslund/http/tls.hpp"
#include "support/test_client.hpp"

namespace erikslund::http {
namespace {

using test::HttpResponse;
using test::loopback_options;
using test::simple_request;
using test::started_test_server;
using test::TestClient;
using test::TestServer;
using test::TlsClientOptions;

constexpr std::string_view kHttp11Protocol = "http/1.1";
constexpr std::string_view kIdentityPath = "/identity";
constexpr std::string_view kNoIdentityBody = "(none)";
constexpr int kOkStatus = 200;

constexpr std::string_view kRootCommonName = "erikslund-http-test-root";
constexpr std::string_view kSecondRootCommonName = "erikslund-http-test-second-root";
constexpr std::string_view kImpostorCommonName = "erikslund-http-test-impostor";
constexpr std::string_view kIntermediateCommonName = "erikslund-http-test-intermediate";
constexpr std::string_view kClientCommonName = "admin";
constexpr std::string_view kOtherClientCommonName = "operator";
constexpr std::string_view kClientIdentity = "CN=admin";
constexpr std::string_view kOtherClientIdentity = "CN=operator";

constexpr std::string_view kMissingCrlPath = "/nonexistent/erikslund-http-test.crl";

constexpr long kYearInSeconds = 31'536'000;
constexpr long kHourInSeconds = 3'600;
constexpr long kHalfHourInSeconds = 1'800;
constexpr long kAlreadyValidOffsetSeconds = -kHourInSeconds;
constexpr long kNotYetValidOffsetSeconds = kHourInSeconds;

constexpr long kShortLifetimeSeconds = 3;

// About 7,900 years: past a nanosecond steady clock's range, inside GeneralizedTime's year 9999.
constexpr long kBeyondSteadyClockLifetimeSeconds = 250'000'000'000;

constexpr long kX509Version3 = 2;
constexpr long kCrlVersion2 = 1;

constexpr const char* kCrlSigningAuthorityKeyUsage = "critical,keyCertSign,cRLSign";
constexpr const char* kAuthorityWithoutCrlSignKeyUsage = "critical,keyCertSign";

constexpr std::chrono::milliseconds kExpiryPollInterval{50};

constexpr std::string_view kEventsPath = "/events";
constexpr std::string_view kLiveEvent = "live";
constexpr std::string_view kLivePayload = "the stream is still subscribed";
constexpr std::string_view kQueuedEvent = "queued";
constexpr std::string_view kQueuedPayload = "queued before the reload";
constexpr std::string_view kBacklogEvent = "backlog";
constexpr std::string_view kLateEvent = "late";
constexpr std::string_view kLatePayload = "published after the reload retired the stream";

// A small window, so the server's write to a client that stops reading blocks early.
constexpr int kStalledStreamReceiveBufferBytes = 65'536;

// Twice Linux's default tcp_wmem ceiling of 4 MiB, so the kernel cannot take the whole backlog.
constexpr size_t kBacklogBytes = 8 * 1'024 * 1'024;
constexpr size_t kBacklogEventBytes = 64 * 1'024;
constexpr size_t kBacklogEvents = kBacklogBytes / kBacklogEventBytes;

// Room for the whole backlog and its framing, so the channel never drops or displaces it.
constexpr size_t kBacklogQueueBytes = 2 * kBacklogBytes;
constexpr size_t kBacklogMaxEventBytes = 2 * kBacklogEventBytes;

constexpr std::string_view kFinalLineBreak = "\r\n";
constexpr std::string_view kConnectionClose = "close";

// Ample for a reactor to act on a reload, and far below the idle timeouts that could fake it.
constexpr std::chrono::milliseconds kRetirementBound{2'000};
static_assert(kRetirementBound < kDefaultKeepAliveIdle / 2);
static_assert(kRetirementBound < kDefaultStreamIdleTimeout / 2);

// Lets the server fill the kernel's buffers, so its write to a stalled reader stays blocked.
constexpr std::chrono::milliseconds kBackedUpSettle{1'000};

// Outlasts every wait before the client reads, so a blocked write never times out first.
constexpr std::chrono::milliseconds kStalledWriteTimeout{30'000};
static_assert(kBackedUpSettle + kRetirementBound < kStalledWriteTimeout);
static_assert(std::chrono::seconds{kShortLifetimeSeconds} + kRetirementBound <
              kStalledWriteTimeout);

// Enough connections that a reload reaching one reactor only would leave some open.
constexpr unsigned kSeveralReactors = 4;
constexpr size_t kConnectionsAcrossReactors = 8;

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* key) const noexcept { EVP_PKEY_free(key); }
};
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;

struct X509Deleter {
    void operator()(X509* certificate) const noexcept { X509_free(certificate); }
};
using X509Ptr = std::unique_ptr<X509, X509Deleter>;

struct X509NameDeleter {
    void operator()(X509_NAME* name) const noexcept { X509_NAME_free(name); }
};
using X509NamePtr = std::unique_ptr<X509_NAME, X509NameDeleter>;

struct X509CrlDeleter {
    void operator()(X509_CRL* crl) const noexcept { X509_CRL_free(crl); }
};
using X509CrlPtr = std::unique_ptr<X509_CRL, X509CrlDeleter>;

struct X509RevokedDeleter {
    void operator()(X509_REVOKED* entry) const noexcept { X509_REVOKED_free(entry); }
};
using X509RevokedPtr = std::unique_ptr<X509_REVOKED, X509RevokedDeleter>;

struct X509ExtensionDeleter {
    void operator()(X509_EXTENSION* extension) const noexcept { X509_EXTENSION_free(extension); }
};
using X509ExtensionPtr = std::unique_ptr<X509_EXTENSION, X509ExtensionDeleter>;

struct BioDeleter {
    void operator()(BIO* bio) const noexcept { BIO_free(bio); }
};
using BioPtr = std::unique_ptr<BIO, BioDeleter>;

struct Asn1TimeDeleter {
    void operator()(ASN1_TIME* time) const noexcept { ASN1_TIME_free(time); }
};
using Asn1TimePtr = std::unique_ptr<ASN1_TIME, Asn1TimeDeleter>;

struct Asn1IntegerDeleter {
    void operator()(ASN1_INTEGER* integer) const noexcept { ASN1_INTEGER_free(integer); }
};
using Asn1IntegerPtr = std::unique_ptr<ASN1_INTEGER, Asn1IntegerDeleter>;

struct SslSessionDeleter {
    void operator()(SSL_SESSION* session) const noexcept { SSL_SESSION_free(session); }
};
using SslSessionPtr = std::unique_ptr<SSL_SESSION, SslSessionDeleter>;

struct Credentials {
    std::string certificate_pem;
    std::string private_key_pem;

    long serial = 0;

    [[nodiscard]] bool valid() const noexcept {
        return !certificate_pem.empty() && !private_key_pem.empty();
    }
};

enum class CertificateRole : uint8_t {
    Client,
    Authority,
    CrlSigningAuthority,
    AuthorityWithoutCrlSign,
};

[[nodiscard]] const char* key_usage_of(CertificateRole role) noexcept {
    switch (role) {
    case CertificateRole::CrlSigningAuthority:
        return kCrlSigningAuthorityKeyUsage;
    case CertificateRole::AuthorityWithoutCrlSign:
        return kAuthorityWithoutCrlSignKeyUsage;
    case CertificateRole::Client:
    case CertificateRole::Authority:
        return nullptr;
    }
    return nullptr;
}

[[nodiscard]] long next_serial_number() {
    static std::atomic<long> next{1};
    return next.fetch_add(1);
}

[[nodiscard]] std::string read_bio(BIO* bio) {
    char* data = nullptr;
    const long length = BIO_get_mem_data(bio, &data);
    if (data == nullptr || length <= 0)
        return {};
    return std::string(data, static_cast<size_t>(length));
}

[[nodiscard]] X509Ptr read_certificate(std::string_view pem) {
    const BioPtr source(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!source)
        return nullptr;
    return X509Ptr(PEM_read_bio_X509(source.get(), nullptr, nullptr, nullptr));
}

[[nodiscard]] EvpPkeyPtr read_private_key(std::string_view pem) {
    const BioPtr source(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!source)
        return nullptr;
    return EvpPkeyPtr(PEM_read_bio_PrivateKey(source.get(), nullptr, nullptr, nullptr));
}

[[nodiscard]] bool add_extension(X509* certificate, int nid, const char* value) {
    X509V3_CTX context{};
    X509V3_set_ctx_nodb(&context);
    X509V3_set_ctx(&context, certificate, certificate, nullptr, nullptr, 0);
    const X509ExtensionPtr extension(X509V3_EXT_conf_nid(nullptr, &context, nid, value));
    return extension && X509_add_ext(certificate, extension.get(), -1) == 1;
}

[[nodiscard]] Credentials issue_certificate(std::string_view common_name, CertificateRole role,
                                            const Credentials* issuer,
                                            long lifetime_seconds = kYearInSeconds) {
    const EvpPkeyPtr key(EVP_EC_gen("P-256"));
    const X509Ptr certificate(X509_new());
    if (!key || !certificate)
        return {};

    const long serial = next_serial_number();
    if (X509_set_version(certificate.get(), kX509Version3) != 1 ||
        ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), serial) != 1 ||
        X509_gmtime_adj(X509_getm_notBefore(certificate.get()), kAlreadyValidOffsetSeconds) ==
            nullptr ||
        X509_gmtime_adj(X509_getm_notAfter(certificate.get()), lifetime_seconds) == nullptr ||
        X509_set_pubkey(certificate.get(), key.get()) != 1)
        return {};

    const std::string name_text(common_name);
    // Build the name apart: OpenSSL 4 hands out the certificate's own subject read-only.
    const X509NamePtr subject(X509_NAME_new());
    if (!subject ||
        X509_NAME_add_entry_by_txt(subject.get(), "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>(name_text.c_str()), -1,
                                   -1, 0) != 1 ||
        X509_set_subject_name(certificate.get(), subject.get()) != 1)
        return {};

    const X509Ptr issuer_certificate =
        issuer != nullptr ? read_certificate(issuer->certificate_pem) : nullptr;
    const EvpPkeyPtr issuer_key =
        issuer != nullptr ? read_private_key(issuer->private_key_pem) : nullptr;
    if (issuer != nullptr && (!issuer_certificate || !issuer_key))
        return {};
    if (X509_set_issuer_name(certificate.get(),
                             issuer_certificate ? X509_get_subject_name(issuer_certificate.get())
                                                : subject.get()) != 1)
        return {};

    const bool is_authority = role != CertificateRole::Client;
    if (!add_extension(certificate.get(), NID_basic_constraints,
                       is_authority ? "critical,CA:TRUE" : "critical,CA:FALSE"))
        return {};
    if (!is_authority && !add_extension(certificate.get(), NID_ext_key_usage, "clientAuth"))
        return {};
    const char* const key_usage = key_usage_of(role);
    if (key_usage != nullptr && !add_extension(certificate.get(), NID_key_usage, key_usage))
        return {};

    if (X509_sign(certificate.get(), issuer_key ? issuer_key.get() : key.get(), EVP_sha256()) == 0)
        return {};

    const BioPtr certificate_bio(BIO_new(BIO_s_mem()));
    const BioPtr key_bio(BIO_new(BIO_s_mem()));
    if (!certificate_bio || !key_bio ||
        PEM_write_bio_X509(certificate_bio.get(), certificate.get()) != 1 ||
        PEM_write_bio_PrivateKey(key_bio.get(), key.get(), nullptr, nullptr, 0, nullptr,
                                 nullptr) != 1)
        return {};

    Credentials issued;
    issued.certificate_pem = read_bio(certificate_bio.get());
    issued.private_key_pem = read_bio(key_bio.get());
    issued.serial = serial;
    ERR_clear_error();
    return issued;
}

[[nodiscard]] Credentials issue_root() {
    return issue_certificate(kRootCommonName, CertificateRole::Authority, nullptr);
}

[[nodiscard]] Credentials issue_client(std::string_view common_name, const Credentials& issuer,
                                       long lifetime_seconds = kYearInSeconds) {
    return issue_certificate(common_name, CertificateRole::Client, &issuer, lifetime_seconds);
}

[[nodiscard]] std::string issue_crl(const Credentials& issuer,
                                    std::span<const Credentials* const> revoked,
                                    long next_update_offset_seconds = kYearInSeconds,
                                    long this_update_offset_seconds = kAlreadyValidOffsetSeconds) {
    const X509Ptr issuer_certificate = read_certificate(issuer.certificate_pem);
    const EvpPkeyPtr issuer_key = read_private_key(issuer.private_key_pem);
    const X509CrlPtr crl(X509_CRL_new());
    const Asn1TimePtr this_update(X509_gmtime_adj(nullptr, this_update_offset_seconds));
    const Asn1TimePtr next_update(X509_gmtime_adj(nullptr, next_update_offset_seconds));
    if (!issuer_certificate || !issuer_key || !crl || !this_update || !next_update)
        return {};

    if (X509_CRL_set_version(crl.get(), kCrlVersion2) != 1 ||
        X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(issuer_certificate.get())) != 1 ||
        X509_CRL_set1_lastUpdate(crl.get(), this_update.get()) != 1 ||
        X509_CRL_set1_nextUpdate(crl.get(), next_update.get()) != 1)
        return {};

    for (const Credentials* const certificate : revoked) {
        X509RevokedPtr entry(X509_REVOKED_new());
        const Asn1IntegerPtr serial(ASN1_INTEGER_new());
        if (!entry || !serial || ASN1_INTEGER_set(serial.get(), certificate->serial) != 1 ||
            X509_REVOKED_set_serialNumber(entry.get(), serial.get()) != 1 ||
            X509_REVOKED_set_revocationDate(entry.get(), this_update.get()) != 1 ||
            X509_CRL_add0_revoked(crl.get(), entry.get()) != 1)
            return {};
        static_cast<void>(entry.release());
    }

    if (X509_CRL_sort(crl.get()) != 1 ||
        X509_CRL_sign(crl.get(), issuer_key.get(), EVP_sha256()) == 0)
        return {};

    const BioPtr output(BIO_new(BIO_s_mem()));
    if (!output || PEM_write_bio_X509_CRL(output.get(), crl.get()) != 1)
        return {};
    ERR_clear_error();
    return read_bio(output.get());
}

[[nodiscard]] std::string issue_empty_crl(const Credentials& issuer) {
    return issue_crl(issuer, {});
}

[[nodiscard]] std::string issue_stale_crl(const Credentials& issuer) {
    return issue_crl(issuer, {}, -kHalfHourInSeconds);
}

[[nodiscard]] std::string issue_not_yet_valid_crl(const Credentials& issuer) {
    return issue_crl(issuer, {}, kYearInSeconds, kNotYetValidOffsetSeconds);
}

[[nodiscard]] std::string issue_forged_crl(const Credentials& named_issuer) {
    Credentials forger =
        issue_certificate(kImpostorCommonName, CertificateRole::Authority, nullptr);
    if (!forger.valid())
        return {};
    forger.certificate_pem = named_issuer.certificate_pem;
    return issue_crl(forger, {});
}

struct UnusableCrl {
    std::string_view description;
    Credentials authority;
    std::string crl_pem;
    std::string_view named_in_failure;
};

[[nodiscard]] std::vector<UnusableCrl> unusable_crls() {
    const Credentials second_root =
        issue_certificate(kSecondRootCommonName, CertificateRole::Authority, nullptr);
    const Credentials cannot_sign_crls =
        issue_certificate(kSecondRootCommonName, CertificateRole::AuthorityWithoutCrlSign, nullptr);
    return {
        UnusableCrl{"a CRL past its nextUpdate", second_root, issue_stale_crl(second_root),
                    "nextUpdate"},
        UnusableCrl{"a CRL whose lastUpdate is still to come", second_root,
                    issue_not_yet_valid_crl(second_root), "lastUpdate"},
        UnusableCrl{"a CRL its named issuer never signed", second_root,
                    issue_forged_crl(second_root), "signature"},
        UnusableCrl{"a CRL from a CA whose keyUsage leaves out cRLSign", cannot_sign_crls,
                    issue_empty_crl(cannot_sign_crls), "cRLSign"},
    };
}

class PemFile {
public:
    PemFile(std::string_view label, std::string_view contents) {
        static std::atomic<unsigned> sequence{0};
        path_ = (std::filesystem::temp_directory_path() /
                 std::format("erikslund-http-test-identity-{}-{}-{}.pem", label, ::getpid(),
                             sequence.fetch_add(1)))
                    .string();
        if (!replace(contents))
            path_.clear();
    }

    ~PemFile() {
        if (path_.empty())
            return;
        std::error_code ignored;
        static_cast<void>(std::filesystem::remove(path_, ignored));
    }

    PemFile(const PemFile&) = delete("each object removes its own file");
    PemFile& operator=(const PemFile&) = delete("each object removes its own file");

    [[nodiscard]] const std::string& path() const noexcept { return path_; }
    [[nodiscard]] bool valid() const noexcept { return !path_.empty(); }

    [[nodiscard]] bool replace(std::string_view contents) const {
        std::ofstream out(path_, std::ios::binary | std::ios::trunc);
        if (!out)
            return false;
        out.write(contents.data(), static_cast<std::streamsize>(contents.size()));
        out.close();
        return static_cast<bool>(out);
    }

private:
    std::string path_;
};

class ClientFiles {
public:
    explicit ClientFiles(const Credentials& credentials, std::string_view certificate_chain = {})
        : certificate_("client-certificate",
                       credentials.certificate_pem + std::string(certificate_chain)),
          private_key_("client-key", credentials.private_key_pem) {}

    [[nodiscard]] bool valid() const noexcept {
        return certificate_.valid() && private_key_.valid();
    }

    [[nodiscard]] TlsClientOptions tls_options() const {
        TlsClientOptions options;
        options.alpn_protocol = std::string(kHttp11Protocol);
        options.certificate_file = certificate_.path();
        options.private_key_file = private_key_.path();
        return options;
    }

private:
    PemFile certificate_;
    PemFile private_key_;
};

[[nodiscard]] TlsClientOptions anonymous_tls_options() {
    TlsClientOptions options;
    options.alpn_protocol = std::string(kHttp11Protocol);
    return options;
}

[[nodiscard]] Router make_identity_router() {
    Router router;
    router.get(kIdentityPath, [](const Request& request) {
        const std::optional<std::string_view> identity = request.client_certificate_subject();
        return Response::text(identity.has_value() ? std::string(*identity)
                                                   : std::string(kNoIdentityBody));
    });
    return router;
}

[[nodiscard]] Listener mutual_listener(const PemFile& authority_bundle) {
    Listener listener;
    listener.bind_address = test::kLoopbackIpv4;
    listener.port = 0;
    listener.tls.enabled = true;
    listener.tls.certificate_chain_file = ERIKSLUND_HTTP_TEST_CERTIFICATE_FILE;
    listener.tls.private_key_file = ERIKSLUND_HTTP_TEST_PRIVATE_KEY_FILE;
    listener.tls.client_ca_file = authority_bundle.path();
    listener.tls.require_client_certificate = true;
    return listener;
}

[[nodiscard]] Listener revocation_listener(const PemFile& authority_bundle,
                                           const PemFile& revocation_list) {
    Listener listener = mutual_listener(authority_bundle);
    listener.tls.client_crl_file = revocation_list.path();
    return listener;
}

[[nodiscard]] ServerOptions options_with(Listener listener) {
    ServerOptions options = loopback_options();
    options.listeners.clear();
    options.listeners.push_back(std::move(listener));
    return options;
}

[[nodiscard]] std::unique_ptr<TestServer> started_identity_server(Listener listener) {
    return started_test_server(make_identity_router(), options_with(std::move(listener)));
}

[[nodiscard]] std::string start_failure_of(Listener listener) {
    TestServer fixture(make_identity_router(), options_with(std::move(listener)));
    try {
        fixture.start();
    } catch (const ServerError& failure) {
        return failure.what();
    }
    return {};
}

struct Attempt {
    bool served = false;
    bool resumed = false;

    bool issued_ticket = false;

    std::string identity;
    SslSessionPtr session;
};

// A new ticket replaces the session object; no ticket leaves the offered one in place.
[[nodiscard]] bool holds_ticket_issued_here(const SslSessionPtr& held,
                                            const TlsClientOptions& tls_options) {
    return held != nullptr && held.get() != tls_options.session_to_resume &&
           SSL_SESSION_has_ticket(held.get()) == 1;
}

// Handshake success alone does not prove the server accepted the client certificate.
[[nodiscard]] Attempt attempt_identity(uint16_t port, const TlsClientOptions& tls_options) {
    Attempt attempt;
    TestClient client;
    if (!client.connect_tls(port, tls_options))
        return attempt;
    attempt.resumed = client.tls_session_was_resumed();

    const std::optional<HttpResponse> response =
        client.request(simple_request("GET", kIdentityPath));
    SslSessionPtr held(client.acquire_tls_session());
    attempt.issued_ticket = holds_ticket_issued_here(held, tls_options);
    if (!response.has_value() || !response->complete || response->status_code != kOkStatus)
        return attempt;

    attempt.served = true;
    attempt.identity = response->body;
    attempt.session = std::move(held);
    return attempt;
}

// Copy the session because an aborted handshake can mark the offered one unresumable.
[[nodiscard]] SslSessionPtr independent_copy(const SslSessionPtr& session) {
    return SslSessionPtr(SSL_SESSION_dup(session.get()));
}

[[nodiscard]] TlsClientOptions resuming(TlsClientOptions tls_options,
                                        const SslSessionPtr& session) {
    tls_options.session_to_resume = session.get();
    return tls_options;
}

// Wait until the second AFTER moment: OpenSSL 4, like RFC 5280, still accepts the moment itself.
void wait_until_past(const ASN1_TIME* moment) {
    while (ASN1_TIME_cmp_time_t(moment, std::time(nullptr)) >= 0)
        std::this_thread::sleep_for(kExpiryPollInterval);
}

void wait_until_expired(const Credentials& credentials) {
    const X509Ptr certificate = read_certificate(credentials.certificate_pem);
    REQUIRE(certificate);
    wait_until_past(X509_get0_notAfter(certificate.get()));
}

void wait_until_lapsed(std::string_view crl_pem) {
    const BioPtr source(BIO_new_mem_buf(crl_pem.data(), static_cast<int>(crl_pem.size())));
    REQUIRE(source);
    const X509CrlPtr crl(PEM_read_bio_X509_CRL(source.get(), nullptr, nullptr, nullptr));
    REQUIRE(crl);
    wait_until_past(X509_CRL_get0_nextUpdate(crl.get()));
}

struct ResumptionRoute {
    std::string_view description;
    TlsVersion minimum_version = TlsVersion::Tls13;
    bool session_tickets = true;
    bool early_data = false;
    int client_maximum_version = 0;
    bool client_offers_tickets = true;
    bool resumes_while_certificate_is_valid = false;
};

constexpr std::array kResumptionRoutes{
    ResumptionRoute{.description = "a TLS 1.3 stateless ticket",
                    .resumes_while_certificate_is_valid = true},
    ResumptionRoute{.description = "a TLS 1.2 ticket",
                    .minimum_version = TlsVersion::Tls12,
                    .client_maximum_version = TLS1_2_VERSION,
                    .resumes_while_certificate_is_valid = true},
    ResumptionRoute{.description = "a TLS 1.2 session id on a listener with tickets",
                    .minimum_version = TlsVersion::Tls12,
                    .client_maximum_version = TLS1_2_VERSION,
                    .client_offers_tickets = false},
    ResumptionRoute{.description = "a TLS 1.2 session id on a listener without tickets",
                    .minimum_version = TlsVersion::Tls12,
                    .session_tickets = false,
                    .client_maximum_version = TLS1_2_VERSION},
    ResumptionRoute{.description = "a TLS 1.3 ticket on a listener with early_data set",
                    .early_data = true,
                    .resumes_while_certificate_is_valid = true},
    ResumptionRoute{.description = "a TLS 1.3 client of a listener without tickets",
                    .session_tickets = false},
};

[[nodiscard]] Listener route_listener(const PemFile& authority_bundle,
                                      const ResumptionRoute& route) {
    Listener listener = mutual_listener(authority_bundle);
    listener.tls.minimum_version = route.minimum_version;
    listener.tls.session_tickets = route.session_tickets;
    listener.tls.early_data = route.early_data;
    return listener;
}

[[nodiscard]] TlsClientOptions route_client_options(const ClientFiles& files,
                                                    const ResumptionRoute& route) {
    TlsClientOptions tls_options = files.tls_options();
    tls_options.maximum_version = route.client_maximum_version;
    tls_options.offers_session_tickets = route.client_offers_tickets;
    return tls_options;
}

template <class WaitForExpiry>
void check_ticket_expiry(const Listener& listener, const ClientFiles& files,
                        WaitForExpiry wait_for_expiry) {
    ServerOptions options = loopback_options();
    options.listeners.clear();
    for (const ResumptionRoute& route : kResumptionRoutes) {
        Listener configured = listener;
        configured.tls.minimum_version = route.minimum_version;
        configured.tls.session_tickets = route.session_tickets;
        configured.tls.early_data = route.early_data;
        options.listeners.push_back(std::move(configured));
    }
    const auto fixture = started_test_server(make_identity_router(), std::move(options));

    std::vector<SslSessionPtr> original;
    std::vector<SslSessionPtr> renewed;
    for (size_t index = 0; index < kResumptionRoutes.size(); ++index) {
        const ResumptionRoute& route = kResumptionRoutes[index];
        CAPTURE(route.description);
        const TlsClientOptions tls_options = route_client_options(files, route);
        Attempt first = attempt_identity(fixture->port(index), tls_options);
        REQUIRE(first.served);
        REQUIRE(first.session != nullptr);
        original.push_back(independent_copy(first.session));
        REQUIRE(original.back() != nullptr);
        for (unsigned hop = 0; hop < 2; ++hop) {
            Attempt next = attempt_identity(fixture->port(index),
                                            resuming(tls_options, first.session));
            REQUIRE(next.served);
            REQUIRE(next.resumed == route.resumes_while_certificate_is_valid);
            REQUIRE(next.session != nullptr);
            first = std::move(next);
        }
        renewed.push_back(std::move(first.session));
    }

    wait_for_expiry();

    for (size_t index = 0; index < kResumptionRoutes.size(); ++index) {
        const ResumptionRoute& route = kResumptionRoutes[index];
        CAPTURE(route.description);
        const TlsClientOptions tls_options = route_client_options(files, route);
        CHECK_FALSE(attempt_identity(fixture->port(index), tls_options).served);
        for (const auto* ticket : {&original[index], &renewed[index]}) {
            const Attempt expired =
                attempt_identity(fixture->port(index), resuming(tls_options, *ticket));
            CHECK_FALSE(expired.resumed);
            CHECK_FALSE(expired.served);
            CHECK_FALSE(expired.issued_ticket);
        }
    }
}

[[nodiscard]] SseOptions quiet_sse_options() {
    return SseOptions{.heartbeat_interval = std::chrono::seconds::zero(),
                      .retry_hint = std::chrono::seconds::zero()};
}

[[nodiscard]] SseOptions backlog_sse_options() {
    SseOptions options = quiet_sse_options();
    options.max_queued_bytes_per_subscriber = kBacklogQueueBytes;
    options.max_event_bytes = kBacklogMaxEventBytes;
    return options;
}

[[nodiscard]] Router make_identity_and_events_router(SseChannel& channel) {
    Router router = make_identity_router();
    router.get(kEventsPath, channel.handler());
    return router;
}

[[nodiscard]] Listener anonymous_tls_listener() {
    Listener listener;
    listener.bind_address = test::kLoopbackIpv4;
    listener.port = 0;
    listener.tls.enabled = true;
    listener.tls.certificate_chain_file = ERIKSLUND_HTTP_TEST_CERTIFICATE_FILE;
    listener.tls.private_key_file = ERIKSLUND_HTTP_TEST_PRIVATE_KEY_FILE;
    return listener;
}

// True once the event stream's head arrives, which is after the channel holds the subscriber.
[[nodiscard]] bool open_stream(TestClient& client, uint16_t port,
                               const TlsClientOptions& tls_options) {
    if (!client.connect_tls(port, tls_options) ||
        !client.send_raw(simple_request("GET", kEventsPath)))
        return false;
    const std::optional<HttpResponse> head = client.read_head();
    return head.has_value() && head->status_code == kOkStatus;
}

// True once the payload arrives; false when the stream ends or the time runs out first.
[[nodiscard]] bool receives(TestClient& client, std::string_view payload,
                            std::chrono::milliseconds timeout = test::kDefaultResponseTimeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::string received;
    while (!received.contains(payload)) {
        const auto left = std::chrono::ceil<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (left <= std::chrono::milliseconds::zero())
            return false;
        if (client.saw_end_of_stream() && client.buffered().empty())
            return false;
        received += client.read_some(left);
    }
    return true;
}

// At least a millisecond, so a socket wait never turns into a wait without a timeout.
[[nodiscard]] std::chrono::milliseconds time_left_until(
    std::chrono::steady_clock::time_point deadline) {
    return std::max(std::chrono::ceil<std::chrono::milliseconds>(
                        deadline - std::chrono::steady_clock::now()),
                    test::kMinimumSocketTimeout);
}

// A keep-alive connection that has answered once, so keep_alive_idle governs its idle time.
[[nodiscard]] bool open_answered_connection(TestClient& client, uint16_t port,
                                            const TlsClientOptions& tls_options,
                                            std::string_view expected_identity) {
    if (!client.connect_tls(port, tls_options))
        return false;
    const std::optional<HttpResponse> answer = client.request(simple_request("GET", kIdentityPath));
    return answer.has_value() && answer->status_code == kOkStatus &&
           answer->body == expected_identity;
}

} // namespace

TEST_CASE("client_tickets_do_not_outlive_the_verified_chain") {
    bool expires_at_root = false;
    SUBCASE("expired intermediate") {}
    SUBCASE("expired root") { expires_at_root = true; }
    const Credentials root = issue_certificate(kRootCommonName, CertificateRole::Authority,
                                               nullptr, expires_at_root ? kShortLifetimeSeconds
                                                                        : kYearInSeconds);
    const Credentials intermediate = issue_certificate(
        kIntermediateCommonName, CertificateRole::Authority, &root,
        expires_at_root ? kYearInSeconds : kShortLifetimeSeconds);
    const Credentials client = issue_client(kClientCommonName, intermediate);
    REQUIRE(root.valid());
    REQUIRE(intermediate.valid());
    REQUIRE(client.valid());
    const PemFile bundle("root", root.certificate_pem);
    const ClientFiles files(client, intermediate.certificate_pem);
    check_ticket_expiry(mutual_listener(bundle), files, [&] {
        wait_until_expired(expires_at_root ? root : intermediate);
    });
}

TEST_CASE("client_tickets_do_not_outlive_a_crl_in_the_verified_chain") {
    bool root_crl_expires = false;
    SUBCASE("leaf CRL expires") {}
    SUBCASE("intermediate CRL expires") { root_crl_expires = true; }
    const Credentials root = issue_root();
    const Credentials intermediate =
        issue_certificate(kIntermediateCommonName, CertificateRole::Authority, &root);
    const Credentials client = issue_client(kClientCommonName, intermediate);
    REQUIRE(root.valid());
    REQUIRE(intermediate.valid());
    REQUIRE(client.valid());
    const std::string lapsing = issue_crl(root_crl_expires ? root : intermediate, {},
                                         kShortLifetimeSeconds);
    const PemFile bundle("root", root.certificate_pem);
    const PemFile crls("crls", lapsing + issue_empty_crl(root_crl_expires ? intermediate : root));
    const ClientFiles files(client, intermediate.certificate_pem);
    check_ticket_expiry(revocation_listener(bundle, crls), files,
                        [&] { wait_until_lapsed(lapsing); });
}

TEST_CASE("an_expired_chain_or_crl_ticket_cannot_retain_an_optional_client_identity") {
    bool crl_expires = false;
    SUBCASE("expired intermediate") {}
    SUBCASE("expired CRL") { crl_expires = true; }
    const Credentials root = issue_root();
    const Credentials intermediate = issue_certificate(
        kIntermediateCommonName, CertificateRole::Authority, &root,
        crl_expires ? kYearInSeconds : kShortLifetimeSeconds);
    const Credentials client = issue_client(kClientCommonName, intermediate);
    REQUIRE(root.valid());
    REQUIRE(intermediate.valid());
    REQUIRE(client.valid());
    const std::string crl = issue_crl(intermediate, {},
                                     crl_expires ? kShortLifetimeSeconds : kYearInSeconds);
    const PemFile bundle("root", root.certificate_pem);
    const PemFile crls("crls", crl + issue_empty_crl(root));
    const ClientFiles files(client, intermediate.certificate_pem);
    Listener listener = revocation_listener(bundle, crls);
    listener.tls.require_client_certificate = false;
    const auto fixture = started_identity_server(std::move(listener));
    const Attempt first = attempt_identity(fixture->port(), files.tls_options());
    REQUIRE(first.served);
    REQUIRE(first.identity == kClientIdentity);
    REQUIRE(first.session != nullptr);
    if (crl_expires)
        wait_until_lapsed(crl);
    else
        wait_until_expired(intermediate);
    const Attempt anonymous =
        attempt_identity(fixture->port(), resuming(anonymous_tls_options(), first.session));
    REQUIRE(anonymous.served);
    CHECK_FALSE(anonymous.resumed);
    CHECK(anonymous.identity == kNoIdentityBody);
    REQUIRE(anonymous.session != nullptr);
    const Attempt again =
        attempt_identity(fixture->port(), resuming(anonymous_tls_options(), anonymous.session));
    CHECK(again.served);
    CHECK(again.resumed);
    CHECK(again.identity == kNoIdentityBody);
}

TEST_CASE("an_unrelated_crl_expiring_does_not_end_client_resumption") {
    const Credentials root = issue_root();
    const Credentials other =
        issue_certificate(kSecondRootCommonName, CertificateRole::Authority, nullptr);
    const Credentials client = issue_client(kClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(other.valid());
    REQUIRE(client.valid());
    const std::string lapsing = issue_crl(other, {}, kShortLifetimeSeconds);
    const PemFile bundle("roots", root.certificate_pem + other.certificate_pem);
    const PemFile crls("crls", issue_empty_crl(root) + lapsing);
    const ClientFiles files(client);
    const auto fixture = started_identity_server(revocation_listener(bundle, crls));
    const Attempt first = attempt_identity(fixture->port(), files.tls_options());
    REQUIRE(first.served);
    REQUIRE(first.session != nullptr);
    wait_until_lapsed(lapsing);
    CHECK(attempt_identity(fixture->port(), files.tls_options()).served);
    const Attempt resumed =
        attempt_identity(fixture->port(), resuming(files.tls_options(), first.session));
    CHECK(resumed.served);
    CHECK(resumed.resumed);
    CHECK(resumed.identity == kClientIdentity);
}

TEST_CASE("a_client_whose_certificate_has_expired_cannot_keep_chaining_tickets_it_earned_earlier") {
    const Credentials root = issue_root();
    const Credentials client = issue_client(kClientCommonName, root, kShortLifetimeSeconds);
    const Credentials renewed = issue_client(kClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(client.valid());
    REQUIRE(renewed.valid());

    const PemFile bundle("root", root.certificate_pem);
    const ClientFiles client_files(client);
    const ClientFiles renewed_files(renewed);
    REQUIRE(bundle.valid());
    REQUIRE(client_files.valid());
    REQUIRE(renewed_files.valid());

    const auto fixture = started_identity_server(mutual_listener(bundle));

    const Attempt first = attempt_identity(fixture->port(), client_files.tls_options());
    REQUIRE_MESSAGE(first.served, "a certificate in date has to pass a full handshake");
    CHECK_FALSE(first.resumed);
    REQUIRE(first.session != nullptr);

    const Attempt chained =
        attempt_identity(fixture->port(), resuming(client_files.tls_options(), first.session));
    REQUIRE_MESSAGE(chained.served, "a ticket for a certificate in date has to keep working");
    CHECK_MESSAGE(chained.resumed, "a ticket for a certificate in date has to keep resuming");
    CHECK(chained.identity == kClientIdentity);
    REQUIRE(chained.session != nullptr);
    const SslSessionPtr stale_ticket_after_renewal = independent_copy(chained.session);
    REQUIRE(stale_ticket_after_renewal != nullptr);

    wait_until_expired(client);

    const Attempt expired =
        attempt_identity(fixture->port(), resuming(client_files.tls_options(), chained.session));
    CHECK_MESSAGE(!expired.resumed,
                  "resumption runs no chain verification, so a ticket for an expired certificate "
                  "has to be turned into a full handshake");
    CHECK_MESSAGE(!expired.served,
                  "the full handshake has to fail on the expired certificate, or the ticket is "
                  "still an identity that never ends");
    CHECK_MESSAGE(!expired.issued_ticket,
                  "a handshake that refuses the expired certificate must not hand out a ticket "
                  "that outlives it");

    const Attempt after_renewal = attempt_identity(
        fixture->port(), resuming(renewed_files.tls_options(), stale_ticket_after_renewal));
    CHECK_MESSAGE(after_renewal.served,
                  "the stale ticket must only cost a full handshake: a client that renewed its "
                  "certificate is still admitted while offering it");
    CHECK_FALSE(after_renewal.resumed);
    CHECK(after_renewal.identity == kClientIdentity);
    REQUIRE(after_renewal.session != nullptr);

    const Attempt renewed_resumes = attempt_identity(
        fixture->port(), resuming(renewed_files.tls_options(), after_renewal.session));
    CHECK_MESSAGE(renewed_resumes.resumed,
                  "the full handshake that verified the renewed certificate has to issue a fresh "
                  "ticket, or a client that keeps offering the stale one pays a full handshake on "
                  "every connection until it expires");
    CHECK(renewed_resumes.identity == kClientIdentity);
}

TEST_CASE("a_client_in_good_standing_offering_a_ticket_from_before_a_reload_gets_a_fresh_one") {
    TlsVersion minimum_version = TlsVersion::Tls13;
    int client_maximum_version = 0;
    SUBCASE("a_tls_1_3_ticket") {}
    SUBCASE("a_tls_1_2_ticket") {
        minimum_version = TlsVersion::Tls12;
        client_maximum_version = TLS1_2_VERSION;
    }

    const Credentials root = issue_root();
    const Credentials client = issue_client(kClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(client.valid());

    const PemFile bundle("root", root.certificate_pem);
    const ClientFiles client_files(client);
    REQUIRE(bundle.valid());
    REQUIRE(client_files.valid());

    Listener listener = mutual_listener(bundle);
    listener.tls.minimum_version = minimum_version;
    const auto fixture = started_identity_server(std::move(listener));

    TlsClientOptions tls_options = client_files.tls_options();
    tls_options.maximum_version = client_maximum_version;

    const Attempt first = attempt_identity(fixture->port(), tls_options);
    REQUIRE_MESSAGE(first.served, "a certificate in date has to pass a full handshake");
    REQUIRE_MESSAGE(first.issued_ticket, "nothing could show a ticket outliving its key");

    fixture->server().reload_tls();

    const Attempt after_reload =
        attempt_identity(fixture->port(), resuming(tls_options, first.session));
    CHECK_MESSAGE(after_reload.served,
                  "a reload leaves every outstanding ticket undecryptable, and that alone must not "
                  "cost a client in good standing its connection");
    CHECK_FALSE(after_reload.resumed);
    CHECK(after_reload.identity == kClientIdentity);
    REQUIRE(after_reload.session != nullptr);

    const Attempt resumes_again =
        attempt_identity(fixture->port(), resuming(tls_options, after_reload.session));
    CHECK_MESSAGE(resumes_again.resumed,
                  "the full handshake after a reload has to issue a ticket under the new key, or "
                  "every client still holding an old one pays a full handshake each time");
}

TEST_CASE("a_ticket_alone_no_longer_proves_the_identity_of_a_certificate_that_has_expired") {
    const Credentials root = issue_root();
    const Credentials client = issue_client(kClientCommonName, root, kShortLifetimeSeconds);
    REQUIRE(root.valid());
    REQUIRE(client.valid());

    const PemFile bundle("root", root.certificate_pem);
    const ClientFiles client_files(client);
    REQUIRE(bundle.valid());
    REQUIRE(client_files.valid());

    Listener optional = mutual_listener(bundle);
    optional.tls.require_client_certificate = false;
    const auto fixture = started_identity_server(std::move(optional));

    const Attempt first = attempt_identity(fixture->port(), client_files.tls_options());
    REQUIRE(first.served);
    CHECK(first.identity == kClientIdentity);
    REQUIRE(first.session != nullptr);

    wait_until_expired(client);

    const Attempt ticket_only =
        attempt_identity(fixture->port(), resuming(anonymous_tls_options(), first.session));
    REQUIRE_MESSAGE(ticket_only.served,
                    "client certificates are optional here, so the peer may continue anonymously");
    CHECK_FALSE(ticket_only.resumed);
    CHECK_MESSAGE(ticket_only.identity == kNoIdentityBody,
                  "the handler must not see the subject of a certificate that has expired");
}

TEST_CASE("no_route_to_resumption_readmits_a_client_certificate_once_it_has_expired") {
    const Credentials root = issue_root();
    const Credentials client = issue_client(kClientCommonName, root, kShortLifetimeSeconds);
    REQUIRE(root.valid());
    REQUIRE(client.valid());

    const PemFile bundle("root", root.certificate_pem);
    const ClientFiles client_files(client);
    REQUIRE(bundle.valid());
    REQUIRE(client_files.valid());

    ServerOptions options = loopback_options();
    options.listeners.clear();
    for (const ResumptionRoute& route : kResumptionRoutes)
        options.listeners.push_back(route_listener(bundle, route));
    const auto fixture = started_test_server(make_identity_router(), std::move(options));

    std::vector<SslSessionPtr> sessions;
    for (size_t index = 0; index < kResumptionRoutes.size(); ++index) {
        const ResumptionRoute& route = kResumptionRoutes[index];
        CAPTURE(route.description);
        const TlsClientOptions tls_options = route_client_options(client_files, route);

        const Attempt first = attempt_identity(fixture->port(index), tls_options);
        REQUIRE_MESSAGE(first.served, "a certificate in date has to pass a full handshake");
        REQUIRE(first.session != nullptr);

        Attempt again =
            attempt_identity(fixture->port(index), resuming(tls_options, first.session));
        REQUIRE(again.served);
        CHECK_MESSAGE(again.resumed == route.resumes_while_certificate_is_valid,
                      "only a route that can refuse an expired certificate may resume at all");
        REQUIRE(again.session != nullptr);
        sessions.push_back(std::move(again.session));
    }

    wait_until_expired(client);

    for (size_t index = 0; index < kResumptionRoutes.size(); ++index) {
        const ResumptionRoute& route = kResumptionRoutes[index];
        CAPTURE(route.description);
        const Attempt expired = attempt_identity(
            fixture->port(index),
            resuming(route_client_options(client_files, route), sessions[index]));
        CHECK_MESSAGE(!expired.resumed, "an expired certificate resumed a session");
        CHECK_MESSAGE(!expired.served, "an expired certificate was admitted");
        CHECK_MESSAGE(!expired.issued_ticket, "an expired certificate was issued a ticket");
    }
}

TEST_CASE("a_session_without_a_client_certificate_still_resumes_on_a_listener_that_verifies_them") {
    const Credentials root = issue_root();
    REQUIRE(root.valid());
    const PemFile bundle("root", root.certificate_pem);
    REQUIRE(bundle.valid());

    Listener optional = mutual_listener(bundle);
    optional.tls.require_client_certificate = false;
    const auto fixture = started_identity_server(std::move(optional));

    const Attempt first = attempt_identity(fixture->port(), anonymous_tls_options());
    REQUIRE(first.served);
    REQUIRE(first.session != nullptr);

    const Attempt second =
        attempt_identity(fixture->port(), resuming(anonymous_tls_options(), first.session));
    CHECK(second.served);
    CHECK_MESSAGE(second.resumed, "a session holding no certificate has nothing that can expire");
    CHECK(second.identity == kNoIdentityBody);
}

TEST_CASE("early_data_is_advertised_only_by_a_listener_that_verifies_no_client_certificates") {
    const Credentials root = issue_root();
    const Credentials client = issue_client(kClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(client.valid());

    const PemFile bundle("root", root.certificate_pem);
    const ClientFiles client_files(client);
    REQUIRE(bundle.valid());
    REQUIRE(client_files.valid());

    Listener verifying = mutual_listener(bundle);
    verifying.tls.early_data = true;
    const auto verifying_fixture = started_identity_server(std::move(verifying));

    Listener anonymous = mutual_listener(bundle);
    anonymous.tls.client_ca_file.clear();
    anonymous.tls.require_client_certificate = false;
    anonymous.tls.early_data = true;
    const auto anonymous_fixture = started_identity_server(std::move(anonymous));

    const Attempt verified =
        attempt_identity(verifying_fixture->port(), client_files.tls_options());
    REQUIRE(verified.session != nullptr);
    CHECK_MESSAGE(SSL_SESSION_get_max_early_data(verified.session.get()) == 0,
                  "a ticket allowing early data lives in the session cache, which a verifying "
                  "listener keeps off, so it could never resume");

    const Attempt unverified = attempt_identity(anonymous_fixture->port(), anonymous_tls_options());
    REQUIRE(unverified.session != nullptr);
    CHECK_MESSAGE(SSL_SESSION_get_max_early_data(unverified.session.get()) > 0,
                  "the option has to keep working where no client certificate can expire");
}

TEST_CASE("refuses_a_revoked_client_certificate_and_keeps_serving_the_others") {
    const Credentials root = issue_root();
    const Credentials revoked = issue_client(kClientCommonName, root);
    const Credentials standing = issue_client(kOtherClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(revoked.valid());
    REQUIRE(standing.valid());

    const std::array<const Credentials*, 1> revocations{&revoked};
    const PemFile bundle("root", root.certificate_pem);
    const PemFile revocation_list("crl", issue_crl(root, revocations));
    const ClientFiles revoked_files(revoked);
    const ClientFiles standing_files(standing);
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());

    const auto fixture = started_identity_server(revocation_listener(bundle, revocation_list));

    CHECK_MESSAGE(!attempt_identity(fixture->port(), revoked_files.tls_options()).served,
                  "a revoked client certificate was admitted");

    const Attempt admitted = attempt_identity(fixture->port(), standing_files.tls_options());
    CHECK_MESSAGE(admitted.served, "a client the CRL does not name has to be admitted");
    CHECK(admitted.identity == kOtherClientIdentity);
}

TEST_CASE("a_listener_with_optional_certificates_still_refuses_one_the_crl_revokes") {
    const Credentials root = issue_root();
    const Credentials revoked = issue_client(kClientCommonName, root);
    const Credentials standing = issue_client(kOtherClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(revoked.valid());
    REQUIRE(standing.valid());

    const std::array<const Credentials*, 1> revocations{&revoked};
    const PemFile bundle("root", root.certificate_pem);
    const PemFile revocation_list("crl", issue_crl(root, revocations));
    const ClientFiles revoked_files(revoked);
    const ClientFiles standing_files(standing);
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());

    Listener optional = revocation_listener(bundle, revocation_list);
    optional.tls.require_client_certificate = false;
    const auto fixture = started_identity_server(std::move(optional));

    CHECK_MESSAGE(!attempt_identity(fixture->port(), revoked_files.tls_options()).served,
                  "a certificate may be left out here, but one that is offered and revoked must "
                  "still be refused");

    const Attempt admitted = attempt_identity(fixture->port(), standing_files.tls_options());
    CHECK_MESSAGE(admitted.served, "a client the CRL does not name has to be admitted");
    CHECK(admitted.identity == kOtherClientIdentity);

    const Attempt anonymous = attempt_identity(fixture->port(), anonymous_tls_options());
    CHECK_MESSAGE(anonymous.served, "a client with no certificate is allowed on this listener");
    CHECK(anonymous.identity == kNoIdentityBody);
}

TEST_CASE("checks_every_certificate_of_a_chain_against_the_crl_of_its_own_issuer") {
    const Credentials root = issue_root();
    const Credentials intermediate =
        issue_certificate(kIntermediateCommonName, CertificateRole::Authority, &root);
    const Credentials revoked_leaf = issue_client(kClientCommonName, intermediate);
    const Credentials standing_leaf = issue_client(kOtherClientCommonName, intermediate);
    REQUIRE(root.valid());
    REQUIRE(intermediate.valid());
    REQUIRE(revoked_leaf.valid());
    REQUIRE(standing_leaf.valid());

    const PemFile bundle("root", root.certificate_pem);
    const ClientFiles revoked_files(revoked_leaf, intermediate.certificate_pem);
    const ClientFiles standing_files(standing_leaf, intermediate.certificate_pem);

    const std::array<const Credentials*, 1> leaf_revocation{&revoked_leaf};
    const std::array<const Credentials*, 1> intermediate_revocation{&intermediate};

    SUBCASE("a_leaf_revoked_by_its_intermediate_is_refused_and_its_sibling_is_served") {
        const PemFile revocation_list(
            "crl", issue_crl(intermediate, leaf_revocation) + issue_empty_crl(root));
        REQUIRE(revocation_list.valid());
        const auto fixture = started_identity_server(revocation_listener(bundle, revocation_list));

        CHECK_MESSAGE(!attempt_identity(fixture->port(), revoked_files.tls_options()).served,
                      "a leaf revoked by its issuing intermediate was admitted");
        CHECK_MESSAGE(attempt_identity(fixture->port(), standing_files.tls_options()).served,
                      "a leaf the intermediate's CRL does not name has to be admitted");
    }

    SUBCASE("every_leaf_behind_an_intermediate_the_root_revoked_is_refused") {
        const PemFile revocation_list(
            "crl", issue_empty_crl(intermediate) + issue_crl(root, intermediate_revocation));
        REQUIRE(revocation_list.valid());
        const auto fixture = started_identity_server(revocation_listener(bundle, revocation_list));

        CHECK_MESSAGE(!attempt_identity(fixture->port(), standing_files.tls_options()).served,
                      "a client chaining through a revoked intermediate was admitted");
    }

    SUBCASE("a_client_chaining_through_an_intermediate_with_no_crl_is_refused_not_waved_through") {
        const PemFile revocation_list("crl", issue_empty_crl(root));
        REQUIRE(revocation_list.valid());
        const auto fixture = started_identity_server(revocation_listener(bundle, revocation_list));

        CHECK_MESSAGE(!attempt_identity(fixture->port(), standing_files.tls_options()).served,
                      "nothing says this intermediate's clients are in good standing");
    }
}

TEST_CASE("refuses_a_client_ca_file_holding_a_crl_and_names_the_option_that_would_honour_it") {
    const Credentials root = issue_root();
    const Credentials revoked = issue_client(kClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(revoked.valid());

    const std::array<const Credentials*, 1> revocations{&revoked};
    const PemFile bundle("root-and-crl", root.certificate_pem + issue_crl(root, revocations));
    REQUIRE(bundle.valid());

    const std::string failure = start_failure_of(mutual_listener(bundle));
    REQUIRE_MESSAGE(!failure.empty(),
                    "a CRL in the CA bundle loads and is never consulted, so accepting it would "
                    "leave the operator believing the certificate is revoked");
    CHECK(failure.find("client_crl_file") != std::string::npos);
    CHECK(failure.find(bundle.path()) != std::string::npos);
}

TEST_CASE("refuses_to_start_on_a_crl_past_its_next_update_because_it_would_lock_out_every_client") {
    const Credentials root = issue_root();
    REQUIRE(root.valid());
    const PemFile bundle("root", root.certificate_pem);
    const PemFile revocation_list("crl", issue_stale_crl(root));
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());

    const std::string failure = start_failure_of(revocation_listener(bundle, revocation_list));
    REQUIRE_FALSE(failure.empty());
    CHECK(failure.find("nextUpdate") != std::string::npos);
    CHECK(failure.find(revocation_list.path()) != std::string::npos);
}

TEST_CASE("a_reload_that_finds_a_stale_crl_fails_and_leaves_the_previous_context_in_service") {
    const Credentials root = issue_root();
    const Credentials revoked = issue_client(kClientCommonName, root);
    const Credentials standing = issue_client(kOtherClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(revoked.valid());
    REQUIRE(standing.valid());

    const std::array<const Credentials*, 1> revocations{&revoked};
    const PemFile bundle("root", root.certificate_pem);
    const PemFile revocation_list("crl", issue_crl(root, revocations));
    const ClientFiles revoked_files(revoked);
    const ClientFiles standing_files(standing);
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());

    const auto fixture = started_identity_server(revocation_listener(bundle, revocation_list));
    REQUIRE(attempt_identity(fixture->port(), standing_files.tls_options()).served);

    REQUIRE(revocation_list.replace(issue_stale_crl(root)));
    std::string failure;
    try {
        fixture->server().reload_tls();
    } catch (const ServerError& error) {
        failure = error.what();
    }
    REQUIRE_MESSAGE(!failure.empty(), "reload_tls accepted a CRL past its nextUpdate");
    CHECK(failure.find("nextUpdate") != std::string::npos);

    CHECK_MESSAGE(attempt_identity(fixture->port(), standing_files.tls_options()).served,
                  "a failed reload has to leave the listener serving");
    CHECK_MESSAGE(!attempt_identity(fixture->port(), revoked_files.tls_options()).served,
                  "a failed reload must not lose the revocations already in service");
}

TEST_CASE("a_reload_rereads_the_crl_and_ends_the_resumption_of_the_client_it_newly_revokes") {
    const Credentials root = issue_root();
    const Credentials client = issue_client(kClientCommonName, root);
    const Credentials standing = issue_client(kOtherClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(client.valid());
    REQUIRE(standing.valid());

    const PemFile bundle("root", root.certificate_pem);
    const PemFile revocation_list("crl", issue_empty_crl(root));
    const ClientFiles client_files(client);
    const ClientFiles standing_files(standing);
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());

    const auto fixture = started_identity_server(revocation_listener(bundle, revocation_list));

    const Attempt before = attempt_identity(fixture->port(), client_files.tls_options());
    REQUIRE_MESSAGE(before.served, "the CRL does not name this client yet");
    REQUIRE(before.session != nullptr);

    const std::array<const Credentials*, 1> revocations{&client};
    REQUIRE(revocation_list.replace(issue_crl(root, revocations)));
    fixture->server().reload_tls();

    const Attempt resumed =
        attempt_identity(fixture->port(), resuming(client_files.tls_options(), before.session));
    CHECK_MESSAGE(!resumed.resumed, "a ticket minted before the reload still resumed");
    CHECK_MESSAGE(!resumed.served, "a client revoked before the reload was admitted");
    CHECK_MESSAGE(!attempt_identity(fixture->port(), client_files.tls_options()).served,
                  "the reload did not pick up the replaced CRL");
    CHECK(attempt_identity(fixture->port(), standing_files.tls_options()).served);
}

TEST_CASE("a_crl_that_lapses_while_running_refuses_clients_rather_than_skipping_the_check") {
    const Credentials root = issue_root();
    const Credentials client = issue_client(kClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(client.valid());

    const PemFile bundle("root", root.certificate_pem);
    const std::string lapsing_crl = issue_crl(root, {}, kShortLifetimeSeconds);
    const PemFile revocation_list("crl", lapsing_crl);
    const ClientFiles client_files(client);
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());

    const auto fixture = started_identity_server(revocation_listener(bundle, revocation_list));
    REQUIRE(attempt_identity(fixture->port(), client_files.tls_options()).served);

    wait_until_lapsed(lapsing_crl);

    CHECK_MESSAGE(!attempt_identity(fixture->port(), client_files.tls_options()).served,
                  "with no current CRL the server cannot know the client is in good standing");
}

TEST_CASE("refuses_a_crl_file_that_is_missing_unreadable_as_pem_or_holds_no_crl") {
    const Credentials root = issue_root();
    REQUIRE(root.valid());
    const PemFile bundle("root", root.certificate_pem);
    REQUIRE(bundle.valid());

    SUBCASE("a_path_that_does_not_exist") {
        Listener listener = mutual_listener(bundle);
        listener.tls.client_crl_file = kMissingCrlPath;
        const std::string failure = start_failure_of(std::move(listener));
        REQUIRE_FALSE(failure.empty());
        CHECK(failure.find(kMissingCrlPath) != std::string::npos);
    }

    SUBCASE("a_crl_block_with_a_corrupt_body") {
        const PemFile corrupt("crl",
                              "-----BEGIN X509 CRL-----\nnot base64\n-----END X509 CRL-----\n");
        REQUIRE(corrupt.valid());
        CHECK_FALSE(start_failure_of(revocation_listener(bundle, corrupt)).empty());
    }

    SUBCASE("a_file_holding_certificates_but_no_crl") {
        const PemFile certificates_only("crl", root.certificate_pem);
        REQUIRE(certificates_only.valid());
        const std::string failure =
            start_failure_of(revocation_listener(bundle, certificates_only));
        REQUIRE_FALSE(failure.empty());
        CHECK(failure.find("no CRL") != std::string::npos);
    }
}

TEST_CASE("refuses_a_crl_file_on_a_listener_with_no_ca_bundle_to_check_it_against") {
    const Credentials root = issue_root();
    REQUIRE(root.valid());
    const PemFile bundle("root", root.certificate_pem);
    const PemFile revocation_list("crl", issue_empty_crl(root));
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());

    Listener listener = revocation_listener(bundle, revocation_list);
    listener.tls.client_ca_file.clear();
    listener.tls.require_client_certificate = false;

    const std::string failure = start_failure_of(std::move(listener));
    REQUIRE_FALSE(failure.empty());
    CHECK(failure.find("client_ca_file") != std::string::npos);
}

TEST_CASE("refuses_a_crl_file_without_a_crl_for_each_ca_rather_than_locking_out_its_clients") {
    const Credentials root = issue_root();
    const Credentials intermediate =
        issue_certificate(kIntermediateCommonName, CertificateRole::Authority, &root);
    REQUIRE(root.valid());
    REQUIRE(intermediate.valid());

    const PemFile bundle("root", root.certificate_pem);
    const PemFile revocation_list("crl", issue_empty_crl(intermediate));
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());

    const std::string failure = start_failure_of(revocation_listener(bundle, revocation_list));
    REQUIRE_FALSE(failure.empty());
    CHECK(failure.find(kRootCommonName) != std::string::npos);
}

TEST_CASE("refuses_a_crl_file_missing_the_crl_of_a_ca_listed_after_the_first_in_the_bundle") {
    const Credentials root = issue_root();
    const Credentials second_root =
        issue_certificate(kSecondRootCommonName, CertificateRole::Authority, nullptr);
    REQUIRE(root.valid());
    REQUIRE(second_root.valid());

    const PemFile bundle("roots", root.certificate_pem + second_root.certificate_pem);
    const PemFile revocation_list("crl", issue_empty_crl(root));
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());

    const std::string failure = start_failure_of(revocation_listener(bundle, revocation_list));
    REQUIRE_MESSAGE(!failure.empty(),
                    "every client of the second CA would be refused for want of its CRL");
    CHECK(failure.find(kSecondRootCommonName) != std::string::npos);
}

TEST_CASE("refuses_to_start_on_a_crl_that_could_never_verify_wherever_it_sits_in_the_file") {
    const Credentials root = issue_root();
    REQUIRE(root.valid());

    for (const UnusableCrl& unusable : unusable_crls()) {
        CAPTURE(unusable.description);
        REQUIRE(unusable.authority.valid());
        REQUIRE_FALSE(unusable.crl_pem.empty());

        const PemFile bundle("roots", root.certificate_pem + unusable.authority.certificate_pem);
        const PemFile revocation_list("crl", issue_empty_crl(root) + unusable.crl_pem);
        REQUIRE(bundle.valid());
        REQUIRE(revocation_list.valid());

        const std::string failure = start_failure_of(revocation_listener(bundle, revocation_list));
        CHECK_MESSAGE(!failure.empty(),
                      "start() accepted a CRL that would refuse every client it covers");
        if (failure.empty())
            continue;
        CHECK_MESSAGE(failure.find(unusable.named_in_failure) != std::string::npos, failure);
        CHECK_MESSAGE(failure.find(revocation_list.path()) != std::string::npos, failure);
        CHECK_MESSAGE(failure.find(kSecondRootCommonName) != std::string::npos, failure);
    }
}

TEST_CASE("a_reload_finding_a_crl_that_could_never_verify_fails_and_keeps_the_previous_context") {
    const Credentials root = issue_root();
    const Credentials revoked = issue_client(kClientCommonName, root);
    const Credentials standing = issue_client(kOtherClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(revoked.valid());
    REQUIRE(standing.valid());

    const std::array<const Credentials*, 1> revocations{&revoked};
    const PemFile bundle("roots", root.certificate_pem);
    const PemFile revocation_list("crl", issue_crl(root, revocations));
    const ClientFiles revoked_files(revoked);
    const ClientFiles standing_files(standing);
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());

    const std::array<const Credentials*, 1> reversed_revocations{&standing};
    const std::string reversed_root_crl = issue_crl(root, reversed_revocations);
    REQUIRE_FALSE(reversed_root_crl.empty());

    const auto fixture = started_identity_server(revocation_listener(bundle, revocation_list));
    REQUIRE(attempt_identity(fixture->port(), standing_files.tls_options()).served);
    REQUIRE_FALSE(attempt_identity(fixture->port(), revoked_files.tls_options()).served);

    for (const UnusableCrl& unusable : unusable_crls()) {
        CAPTURE(unusable.description);
        REQUIRE(unusable.authority.valid());
        REQUIRE(bundle.replace(root.certificate_pem + unusable.authority.certificate_pem));
        REQUIRE(revocation_list.replace(reversed_root_crl + unusable.crl_pem));

        std::string failure;
        try {
            fixture->server().reload_tls();
        } catch (const ServerError& error) {
            failure = error.what();
        }
        CHECK_MESSAGE(!failure.empty(),
                      "reload_tls() swapped in a CRL that refuses every client it covers");
        if (!failure.empty()) {
            CHECK_MESSAGE(failure.find(unusable.named_in_failure) != std::string::npos, failure);
            CHECK_MESSAGE(failure.find(revocation_list.path()) != std::string::npos, failure);
        }

        CHECK_MESSAGE(attempt_identity(fixture->port(), standing_files.tls_options()).served,
                      "a failed reload put the replacement CRL in service, which revokes a client "
                      "the previous context admits");
        CHECK_MESSAGE(!attempt_identity(fixture->port(), revoked_files.tls_options()).served,
                      "a failed reload lost the revocations already in service");
    }
}

TEST_CASE("a_ca_whose_key_usage_allows_crl_signing_is_accepted_and_its_crl_enforced") {
    const Credentials root =
        issue_certificate(kRootCommonName, CertificateRole::CrlSigningAuthority, nullptr);
    const Credentials revoked = issue_client(kClientCommonName, root);
    const Credentials standing = issue_client(kOtherClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(revoked.valid());
    REQUIRE(standing.valid());

    const std::array<const Credentials*, 1> revocations{&revoked};
    const PemFile bundle("root", root.certificate_pem);
    const PemFile revocation_list("crl", issue_crl(root, revocations));
    const ClientFiles revoked_files(revoked);
    const ClientFiles standing_files(standing);
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());

    const auto fixture = started_identity_server(revocation_listener(bundle, revocation_list));
    CHECK_MESSAGE(!attempt_identity(fixture->port(), revoked_files.tls_options()).served,
                  "a revoked client certificate was admitted");
    CHECK_MESSAGE(attempt_identity(fixture->port(), standing_files.tls_options()).served,
                  "a client the CRL does not name has to be admitted");
}

TEST_CASE("a reload that revokes a client ends its open stream only after the backlog queued for "
          "it is sent") {
    const Credentials root = issue_root();
    const Credentials client = issue_client(kClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(client.valid());

    const PemFile bundle("root", root.certificate_pem);
    const PemFile revocation_list("crl", issue_empty_crl(root));
    const ClientFiles client_files(client);
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());
    REQUIRE(client_files.valid());

    SseChannel channel(backlog_sse_options());
    const auto fixture =
        started_test_server(make_identity_and_events_router(channel),
                            options_with(revocation_listener(bundle, revocation_list)));

    TestClient stream;
    REQUIRE(open_stream(stream, fixture->port(), client_files.tls_options()));
    channel.publish(kLiveEvent, kLivePayload);
    REQUIRE(receives(stream, kLivePayload));

    // The client reads nothing until the reload, so most of the backlog waits in the server.
    const std::string backlog_payload(kBacklogEventBytes, 'x');
    for (size_t event = 0; event < kBacklogEvents; ++event)
        channel.publish(kBacklogEvent, backlog_payload);
    channel.publish(kQueuedEvent, kQueuedPayload);

    const std::array<const Credentials*, 1> revocations{&client};
    REQUIRE(revocation_list.replace(issue_crl(root, revocations)));
    fixture->server().reload_tls();

    const std::string rest = stream.read_until_closed();
    CHECK_MESSAGE(rest.contains(kQueuedPayload),
                  "the last event queued before the reload has to reach the stream before it ends");
    CHECK_MESSAGE(stream.saw_end_of_stream(),
                  "the stream of a client the reloaded CRL revokes kept running");
    CHECK_MESSAGE(stream.tls().closed_with_close_notify(),
                  "the stream has to end with close_notify, like a finished one");
    CHECK(test::wait_until([&channel] { return channel.subscriber_count() == 0; }));
    CHECK_FALSE(attempt_identity(fixture->port(), client_files.tls_options()).served);
}

TEST_CASE("a backed up stream receives no event published after a reload or its certificate's "
          "expiry retires it") {
    bool certificate_expires = false;
    SUBCASE("a reload revokes the client") {}
    SUBCASE("the client certificate expires") { certificate_expires = true; }

    const Credentials root = issue_root();
    const Credentials client = issue_client(
        kClientCommonName, root, certificate_expires ? kShortLifetimeSeconds : kYearInSeconds);
    REQUIRE(root.valid());
    REQUIRE(client.valid());

    const PemFile bundle("root", root.certificate_pem);
    const PemFile revocation_list("crl", issue_empty_crl(root));
    const ClientFiles client_files(client);
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());
    REQUIRE(client_files.valid());

    ServerOptions options = options_with(revocation_listener(bundle, revocation_list));
    options.write_timeout = kStalledWriteTimeout;
    SseChannel channel(backlog_sse_options());
    const auto fixture =
        started_test_server(make_identity_and_events_router(channel), std::move(options));

    // One reactor serves both, so the idle one closing shows the retirement has begun.
    TestClient idle;
    REQUIRE(open_answered_connection(idle, fixture->port(), client_files.tls_options(),
                                     kClientIdentity));
    TestClient stream;
    stream.limit_receive_buffer(kStalledStreamReceiveBufferBytes);
    REQUIRE(open_stream(stream, fixture->port(), client_files.tls_options()));
    channel.publish(kLiveEvent, kLivePayload);
    REQUIRE(receives(stream, kLivePayload));

    // The client reads nothing until the end, so the server's write is blocked at retirement.
    const std::string backlog_payload(kBacklogEventBytes, 'x');
    for (size_t event = 0; event < kBacklogEvents; ++event)
        channel.publish(kBacklogEvent, backlog_payload);
    channel.publish(kQueuedEvent, kQueuedPayload);

    if (certificate_expires) {
        wait_until_expired(client);
    } else {
        std::this_thread::sleep_for(kBackedUpSettle);
        const std::array<const Credentials*, 1> revocations{&client};
        REQUIRE(revocation_list.replace(issue_crl(root, revocations)));
        fixture->server().reload_tls();
    }
    REQUIRE_MESSAGE(idle.wait_for_close(kRetirementBound),
                    "nothing retired the connections verified before the revocation or expiry");

    // Wait for the stream to leave the channel: it may retire just after the idle one.
    CHECK_MESSAGE(test::wait_until([&channel] { return channel.subscriber_count() == 0; },
                                   kRetirementBound),
                  "a retired stream has to stop taking events at once, not after its backlog");
    channel.publish(kLateEvent, kLatePayload);

    const std::string rest = stream.read_until_closed();
    CHECK_MESSAGE(rest.contains(kQueuedPayload),
                  "the last event queued before retirement has to reach the stream before it ends");
    CHECK_FALSE_MESSAGE(rest.contains(kLatePayload),
                        "a client received an event published after its stream retired");
    CHECK(stream.saw_end_of_stream());
    CHECK_MESSAGE(stream.tls().closed_with_close_notify(),
                  "the stream has to end with close_notify, like a finished one");
}

TEST_CASE("a reload that revokes a client closes its idle keep alive connection instead of "
          "serving it again") {
    const Credentials root = issue_root();
    const Credentials client = issue_client(kClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(client.valid());

    const PemFile bundle("root", root.certificate_pem);
    const PemFile revocation_list("crl", issue_empty_crl(root));
    const ClientFiles client_files(client);
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());
    REQUIRE(client_files.valid());

    const auto fixture = started_identity_server(revocation_listener(bundle, revocation_list));

    TestClient kept;
    REQUIRE(open_answered_connection(kept, fixture->port(), client_files.tls_options(),
                                     kClientIdentity));

    const std::array<const Credentials*, 1> revocations{&client};
    REQUIRE(revocation_list.replace(issue_crl(root, revocations)));
    fixture->server().reload_tls();

    CHECK_MESSAGE(kept.wait_for_close(kRetirementBound),
                  "the keep-alive connection of a client the reloaded CRL revokes stayed open");
    CHECK_FALSE_MESSAGE(kept.request(simple_request("GET", kIdentityPath), kRetirementBound)
                            .has_value(),
                        "a connection opened before the reload answered as the revoked subject");
}

TEST_CASE("a reload disconnects a client in good standing on every reactor and the client "
          "reconnects at once") {
    const Credentials root = issue_root();
    const Credentials revoked = issue_client(kClientCommonName, root);
    const Credentials standing = issue_client(kOtherClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(revoked.valid());
    REQUIRE(standing.valid());

    const PemFile bundle("root", root.certificate_pem);
    const PemFile revocation_list("crl", issue_empty_crl(root));
    const ClientFiles standing_files(standing);
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());
    REQUIRE(standing_files.valid());

    ServerOptions options = options_with(revocation_listener(bundle, revocation_list));
    options.worker_threads = kSeveralReactors;
    SseChannel channel(quiet_sse_options());
    const auto fixture =
        started_test_server(make_identity_and_events_router(channel), std::move(options));

    std::array<TestClient, kConnectionsAcrossReactors> kept;
    for (TestClient& connection : kept)
        REQUIRE(open_answered_connection(connection, fixture->port(),
                                         standing_files.tls_options(), kOtherClientIdentity));
    TestClient stream;
    REQUIRE(open_stream(stream, fixture->port(), standing_files.tls_options()));

    const std::array<const Credentials*, 1> revocations{&revoked};
    REQUIRE(revocation_list.replace(issue_crl(root, revocations)));
    fixture->server().reload_tls();

    // One deadline for all, so later connections cannot reach keep_alive_idle first.
    const auto retired_by = std::chrono::steady_clock::now() + kRetirementBound;
    for (size_t index = 0; index < kept.size(); ++index) {
        CAPTURE(index);
        CHECK_MESSAGE(kept[index].wait_for_close(time_left_until(retired_by)),
                      "a connection verified under the old CRL stayed open after the reload");
    }
    CHECK_MESSAGE(stream.wait_for_close(time_left_until(retired_by)),
                  "a stream verified under the old CRL kept running after the reload");

    const Attempt again = attempt_identity(fixture->port(), standing_files.tls_options());
    CHECK_MESSAGE(again.served, "a client in good standing has to be admitted again at once");
    CHECK(again.identity == kOtherClientIdentity);

    TestClient resubscribed;
    REQUIRE(open_stream(resubscribed, fixture->port(), standing_files.tls_options()));
    channel.publish(kLiveEvent, kLivePayload);
    CHECK_MESSAGE(receives(resubscribed, kLivePayload),
                  "a client in good standing has to be able to subscribe again at once");
}

TEST_CASE("a reload leaves open every connection of a listener that verifies no client "
          "certificates") {
    constexpr size_t kVerifyingListener = 0;
    constexpr size_t kAnonymousListener = 1;

    const Credentials root = issue_root();
    const Credentials client = issue_client(kClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(client.valid());

    const PemFile bundle("root", root.certificate_pem);
    const PemFile revocation_list("crl", issue_empty_crl(root));
    const ClientFiles client_files(client);
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());
    REQUIRE(client_files.valid());

    ServerOptions options = options_with(revocation_listener(bundle, revocation_list));
    options.listeners.push_back(anonymous_tls_listener());
    SseChannel channel(quiet_sse_options());
    const auto fixture =
        started_test_server(make_identity_and_events_router(channel), std::move(options));

    TestClient verified;
    REQUIRE(open_answered_connection(verified, fixture->port(kVerifyingListener),
                                     client_files.tls_options(), kClientIdentity));
    TestClient anonymous;
    REQUIRE(open_answered_connection(anonymous, fixture->port(kAnonymousListener),
                                     anonymous_tls_options(), kNoIdentityBody));
    TestClient anonymous_stream;
    REQUIRE(open_stream(anonymous_stream, fixture->port(kAnonymousListener),
                        anonymous_tls_options()));

    fixture->server().reload_tls();

    REQUIRE_MESSAGE(verified.wait_for_close(kRetirementBound),
                    "the verifying listener's connection has to end, or this reload proves "
                    "nothing about the other listener");

    const std::optional<HttpResponse> again =
        anonymous.request(simple_request("GET", kIdentityPath));
    CHECK_MESSAGE(again.has_value(),
                  "a listener that verifies no client keeps its open connections across a reload");
    channel.publish(kLiveEvent, kLivePayload);
    CHECK_MESSAGE(receives(anonymous_stream, kLivePayload),
                  "a listener that verifies no client keeps its open streams across a reload");
}

TEST_CASE("a stream and a keep alive connection end when the client certificate behind them "
          "expires") {
    const Credentials root = issue_root();
    const Credentials client = issue_client(kClientCommonName, root, kShortLifetimeSeconds);
    REQUIRE(root.valid());
    REQUIRE(client.valid());

    const PemFile bundle("root", root.certificate_pem);
    const ClientFiles client_files(client);
    REQUIRE(bundle.valid());
    REQUIRE(client_files.valid());

    SseChannel channel(quiet_sse_options());
    const auto fixture = started_test_server(make_identity_and_events_router(channel),
                                             options_with(mutual_listener(bundle)));

    TestClient stream;
    REQUIRE(open_stream(stream, fixture->port(), client_files.tls_options()));
    channel.publish(kLiveEvent, kLivePayload);
    REQUIRE_MESSAGE(receives(stream, kLivePayload),
                    "a stream has to run while the certificate is in date");
    TestClient kept;
    REQUIRE(open_answered_connection(kept, fixture->port(), client_files.tls_options(),
                                     kClientIdentity));

    wait_until_expired(client);

    CHECK_MESSAGE(stream.wait_for_close(kRetirementBound),
                  "a stream outlived the client certificate it was verified with");
    CHECK_MESSAGE(stream.tls().closed_with_close_notify(),
                  "the stream has to end with close_notify, like a finished one");
    CHECK_MESSAGE(kept.wait_for_close(kRetirementBound),
                  "a keep-alive connection outlived the client certificate it was verified with");
}

TEST_CASE("an open connection ends when its chain or a crl covering it expires, whether its "
          "handshake was full or resumed") {
    bool crl_lapses = false;
    SUBCASE("the intermediate expires before the client certificate") {}
    SUBCASE("the crl of the intermediate lapses") { crl_lapses = true; }

    const Credentials root = issue_root();
    const Credentials intermediate = issue_certificate(
        kIntermediateCommonName, CertificateRole::Authority, &root,
        crl_lapses ? kYearInSeconds : kShortLifetimeSeconds);
    const Credentials client = issue_client(kClientCommonName, intermediate);
    REQUIRE(root.valid());
    REQUIRE(intermediate.valid());
    REQUIRE(client.valid());

    const std::string intermediate_crl =
        issue_crl(intermediate, {}, crl_lapses ? kShortLifetimeSeconds : kYearInSeconds);
    const PemFile bundle("root", root.certificate_pem);
    const PemFile crls("crls", intermediate_crl + issue_empty_crl(root));
    const ClientFiles files(client, intermediate.certificate_pem);
    REQUIRE(bundle.valid());
    REQUIRE(crls.valid());
    REQUIRE(files.valid());

    const auto fixture = started_identity_server(revocation_listener(bundle, crls));

    const Attempt first = attempt_identity(fixture->port(), files.tls_options());
    REQUIRE(first.served);
    REQUIRE(first.session != nullptr);
    TestClient full;
    REQUIRE(open_answered_connection(full, fixture->port(), files.tls_options(), kClientIdentity));
    TestClient resumed;
    REQUIRE(open_answered_connection(resumed, fixture->port(),
                                     resuming(files.tls_options(), first.session),
                                     kClientIdentity));
    REQUIRE_MESSAGE(resumed.tls_session_was_resumed(),
                    "the second connection has to resume, or nothing shows how a resumed one ends");

    // Answer again before the expiry, or a connection cut at once would pass the waits below.
    CHECK_MESSAGE(full.request(simple_request("GET", kIdentityPath)).has_value(),
                  "a fully verified connection ended before its chain or CRL expired");
    CHECK_MESSAGE(resumed.request(simple_request("GET", kIdentityPath)).has_value(),
                  "a resumed connection ended before its chain or CRL expired");

    if (crl_lapses)
        wait_until_lapsed(intermediate_crl);
    else
        wait_until_expired(intermediate);

    // One deadline for both, so the second wait cannot borrow time from the first.
    const auto ended_by = std::chrono::steady_clock::now() + kRetirementBound;
    CHECK_MESSAGE(full.wait_for_close(time_left_until(ended_by)),
                  "a fully verified connection outlived its chain or the CRL covering it");
    CHECK_MESSAGE(resumed.wait_for_close(time_left_until(ended_by)),
                  "a resumed connection outlived the chain or CRL its ticket was issued under");
    CHECK_FALSE(attempt_identity(fixture->port(), files.tls_options()).served);
}

TEST_CASE("a client chain valid beyond the steady clock's range keeps its connection open") {
    const Credentials root = issue_certificate(kRootCommonName, CertificateRole::Authority,
                                               nullptr, kBeyondSteadyClockLifetimeSeconds);
    const Credentials client = issue_client(kClientCommonName, root,
                                            kBeyondSteadyClockLifetimeSeconds);
    REQUIRE(root.valid());
    REQUIRE(client.valid());

    const PemFile bundle("root", root.certificate_pem);
    const ClientFiles client_files(client);
    REQUIRE(bundle.valid());
    REQUIRE(client_files.valid());

    const auto fixture = started_identity_server(mutual_listener(bundle));

    TestClient kept;
    REQUIRE(open_answered_connection(kept, fixture->port(), client_files.tls_options(),
                                     kClientIdentity));
    const std::optional<HttpResponse> again = kept.request(simple_request("GET", kIdentityPath));
    CHECK_MESSAGE(again.has_value(),
                  "an expiry too far away to represent must mean never, not an overflow into the "
                  "past");
}

TEST_CASE("a request half received when a reload lands is still answered in full, with "
          "connection close") {
    const Credentials root = issue_root();
    const Credentials client = issue_client(kClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(client.valid());

    const PemFile bundle("root", root.certificate_pem);
    const ClientFiles client_files(client);
    REQUIRE(bundle.valid());
    REQUIRE(client_files.valid());

    // One reactor serves both, so the idle one closing shows the reload's retirement pass ran.
    const auto fixture = started_identity_server(mutual_listener(bundle));
    TestClient idle;
    REQUIRE(open_answered_connection(idle, fixture->port(), client_files.tls_options(),
                                     kClientIdentity));

    const std::string whole = simple_request("GET", kIdentityPath);
    REQUIRE(whole.ends_with(kFinalLineBreak));
    const std::string_view first_part =
        std::string_view(whole).substr(0, whole.size() - kFinalLineBreak.size());
    TestClient half;
    REQUIRE(half.connect_tls(fixture->port(), client_files.tls_options()));
    REQUIRE(half.send_raw(first_part));
    // A later round trip on the same reactor makes it read the first part before the reload.
    REQUIRE(idle.request(simple_request("GET", kIdentityPath)).has_value());

    fixture->server().reload_tls();
    REQUIRE_MESSAGE(idle.wait_for_close(kRetirementBound),
                    "the reload never retired the connections verified before it");

    REQUIRE(half.send_raw(kFinalLineBreak));
    const std::optional<HttpResponse> answer = half.read_response();
    REQUIRE_MESSAGE(answer.has_value(), "the reload cut off a request that had begun to arrive");
    CHECK(answer->status_code == kOkStatus);
    CHECK(answer->body == kClientIdentity);
    CHECK_MESSAGE(answer->header_value("Connection") == kConnectionClose,
                  "the last response of a retired connection has to announce the close");
    CHECK_MESSAGE(half.wait_for_close(kRetirementBound),
                  "the connection has to end after the response it owed");
}

TEST_CASE("a superseded crl lapsing ends no connection while a current crl from its issuer covers "
          "it") {
    const Credentials root = issue_root();
    const Credentials client = issue_client(kClientCommonName, root);
    REQUIRE(root.valid());
    REQUIRE(client.valid());

    const PemFile bundle("root", root.certificate_pem);
    const std::string superseded = issue_crl(root, {}, kShortLifetimeSeconds);
    const PemFile revocation_list("crl", superseded + issue_empty_crl(root));
    const ClientFiles client_files(client);
    REQUIRE(bundle.valid());
    REQUIRE(revocation_list.valid());
    REQUIRE(client_files.valid());

    const auto fixture = started_identity_server(revocation_listener(bundle, revocation_list));
    TestClient kept;
    REQUIRE(open_answered_connection(kept, fixture->port(), client_files.tls_options(),
                                     kClientIdentity));

    wait_until_lapsed(superseded);

    CHECK_MESSAGE(!kept.wait_for_close(kRetirementBound),
                  "an open connection ended when a CRL its issuer had already replaced lapsed");
    TestClient fresh;
    REQUIRE_MESSAGE(open_answered_connection(fresh, fixture->port(), client_files.tls_options(),
                                             kClientIdentity),
                    "the current CRL still covers the client, so OpenSSL accepts it");
    CHECK_MESSAGE(!fresh.wait_for_close(kRetirementBound),
                  "a new connection ended straight after its handshake over a lapsed old CRL");
}

} // namespace erikslund::http

#endif // ERIKSLUND_HTTP_TLS
