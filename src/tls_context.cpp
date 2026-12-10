#include "internal/tls_context.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <exception>
#include <format>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>

#if ERIKSLUND_HTTP_TLS
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#endif

#include "erikslund/http/contracts.hpp"
#include "erikslund/http/server.hpp"
#include "erikslund/http/tls.hpp"
#include "internal/logger.hpp"
#include "internal/transport.hpp"

namespace erikslund::http::internal {

#if ERIKSLUND_HTTP_TLS

namespace {

inline constexpr size_t kOpenSslErrorTextBytes = 256;

inline constexpr size_t kMaxReportedOpenSslErrors = 4;

inline constexpr size_t kDistinguishedNameTextBytes = 256;

inline constexpr uint32_t kMaxEarlyDataBytes = 16'384;

inline constexpr size_t kMaxEncodedTicketDeadlineBytes = 32;

// ASN1_TIME_cmp_time_t answers -2 for a time it cannot read.
inline constexpr int kUnreadableTimeComparison = -2;

// Level 2 refuses 1024-bit RSA and SHA-1 signatures. It is OpenSSL's default, but openssl.cnf can
// lower it. The CNSA 2.0 certificate checks add to this floor and never replace it.
inline constexpr int kMinimumSecurityLevel = 2;

// CNSA 2.0 certificate keys: ML-DSA-87, ECDSA on P-384 or P-521, or RSA of at least 3072 bits.
inline constexpr int kMinimumRsaKeyBits = 3'072;
inline constexpr std::array kCnsaCurves{NID_secp384r1, NID_secp521r1};

// CNSA 2.0 certificate signatures: SHA-384 or stronger, or ML-DSA-87, which hashes internally.
inline constexpr std::array kCnsaSignatureDigests{NID_sha384, NID_sha512, NID_sha3_384,
                                                  NID_sha3_512};

inline constexpr std::string_view kCnsaKeyRule =
    "CNSA 2.0 needs an ML-DSA-87, ECDSA P-384 or P-521, or 3072-bit or larger RSA key";
inline constexpr std::string_view kCnsaSignatureRule =
    "CNSA 2.0 needs a signature made with SHA-384 or stronger, or with ML-DSA-87";

inline constexpr size_t kCurveNameBytes = 64;

// Bind resumed sessions to the client-certificate policy that originally verified them.
inline constexpr std::string_view kAnonymousSessionContext = "erikslund-http/anon";
inline constexpr std::string_view kMutualSessionContext = "erikslund-http/mtls";
static_assert(kAnonymousSessionContext.size() <= SSL_MAX_SID_CTX_LENGTH &&
                  kMutualSessionContext.size() <= SSL_MAX_SID_CTX_LENGTH,
              "a session id context longer than OpenSSL's limit is rejected at run time, and a "
              "listener that cannot set one would resume across verification policies");

// Drain the thread-local OpenSSL queue so stale errors cannot be blamed on a later operation.
[[nodiscard]] std::string drain_openssl_errors() {
    std::string detail;
    size_t appended = 0;
    for (unsigned long code = ERR_get_error(); code != 0; code = ERR_get_error()) {
        if (appended >= kMaxReportedOpenSslErrors)
            continue;
        std::array<char, kOpenSslErrorTextBytes> text{};
        ERR_error_string_n(code, text.data(), text.size());
        if (!detail.empty())
            detail += "; ";
        detail += text.data();
        ++appended;
    }
    if (detail.empty())
        detail = "no further detail from OpenSSL";
    return detail;
}

// Fail encrypted keys instead of blocking a daemon on OpenSSL's terminal prompt.
int refuse_passphrase([[maybe_unused]] char* buffer, [[maybe_unused]] int size,
                      [[maybe_unused]] int read_or_write, [[maybe_unused]] void* user_data) {
    return 0;
}

struct SslCtxDeleter {
    void operator()(SSL_CTX* context) const noexcept { SSL_CTX_free(context); }
};
using SslCtxPtr = std::unique_ptr<SSL_CTX, SslCtxDeleter>;

struct BioDeleter {
    void operator()(BIO* bio) const noexcept { BIO_free(bio); }
};
using BioPtr = std::unique_ptr<BIO, BioDeleter>;

struct X509Deleter {
    void operator()(X509* certificate) const noexcept { X509_free(certificate); }
};
using X509Ptr = std::unique_ptr<X509, X509Deleter>;

struct Asn1TimeDeleter {
    void operator()(ASN1_TIME* time) const noexcept { ASN1_TIME_free(time); }
};
using Asn1TimePtr = std::unique_ptr<ASN1_TIME, Asn1TimeDeleter>;

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* key) const noexcept { EVP_PKEY_free(key); }
};
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;

struct X509NameStackDeleter {
    void operator()(STACK_OF(X509_NAME)* names) const noexcept {
        sk_X509_NAME_pop_free(names, X509_NAME_free);
    }
};
using X509NameStackPtr = std::unique_ptr<STACK_OF(X509_NAME), X509NameStackDeleter>;

struct X509InfoStackDeleter {
    void operator()(STACK_OF(X509_INFO)* objects) const noexcept {
        sk_X509_INFO_pop_free(objects, X509_INFO_free);
    }
};
using X509InfoStackPtr = std::unique_ptr<STACK_OF(X509_INFO), X509InfoStackDeleter>;

struct X509ObjectStackDeleter {
    void operator()(STACK_OF(X509_OBJECT)* objects) const noexcept {
        sk_X509_OBJECT_pop_free(objects, X509_OBJECT_free);
    }
};
using X509ObjectStackPtr = std::unique_ptr<STACK_OF(X509_OBJECT), X509ObjectStackDeleter>;

// Compare with now through the one time API that OpenSSL 3.5 and 4.x both keep undeprecated.
// Answers 1 when the time is later, 0 when equal, -1 when earlier, -2 when unreadable.
[[nodiscard]] int compare_with_now(const ASN1_TIME* time) noexcept {
    return ASN1_TIME_cmp_time_t(time, std::time(nullptr));
}

[[nodiscard]] std::string_view trim_ascii_spaces(std::string_view text) noexcept {
    const size_t first = text.find_first_not_of(" \t");
    if (first == std::string_view::npos)
        return {};
    return text.substr(first, text.find_last_not_of(" \t") - first + 1);
}

void reject_unsupported_alpn(const TlsOptions& options) {
    std::string_view remaining = options.alpn_protocols;
    while (!remaining.empty()) {
        const size_t separator = remaining.find(',');
        const std::string_view entry = trim_ascii_spaces(remaining.substr(0, separator));
        remaining = separator == std::string_view::npos ? std::string_view{}
                                                        : remaining.substr(separator + 1);
        if (entry.empty())
            continue;
        if (entry != kAlpnHttp11Name)
            throw ServerError(std::format(
                "TLS: alpn_protocols names \"{}\", which this server cannot speak. Only \"{}\" is "
                "implemented; see docs/http2-plan.md.",
                entry, kAlpnHttp11Name));
    }
}

int select_alpn_protocol([[maybe_unused]] SSL* ssl, const unsigned char** out,
                         unsigned char* out_length,
                         const unsigned char* client_protocols, unsigned int client_length,
                         [[maybe_unused]] void* argument) {
    unsigned char* selected = nullptr;
    const int outcome = SSL_select_next_proto(
        &selected, out_length, reinterpret_cast<const unsigned char*>(kAlpnHttp11Wire.data()),
        static_cast<unsigned int>(kAlpnHttp11Wire.size()), client_protocols, client_length);

    // NO_OVERLAP points at the client's first protocol; never advertise that as a match.
    if (outcome != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = selected;
    return SSL_TLSEXT_ERR_OK;
}

// TLS 1.3 only, whatever TlsOptions::minimum_version or openssl.cnf says: CNSA 2.0 allows no older.
void apply_protocol_floor(SSL_CTX* context) {
    if (SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION) != 1)
        throw ServerError(std::format("TLS: cannot set the minimum protocol version to TLS 1.3: {}",
                                      drain_openssl_errors()));
}

void apply_cipher_suites(SSL_CTX* context) {
    if (SSL_CTX_set_ciphersuites(context, kCipherSuites) != 1)
        throw ServerError(std::format("TLS: this OpenSSL refused the cipher suite {}: {}",
                                      kCipherSuites, drain_openssl_errors()));
}

// Covers the server's own CertificateVerify and the schemes a CertificateRequest offers clients.
void apply_signature_algorithms(SSL_CTX* context) {
    if (SSL_CTX_set1_sigalgs_list(context, kSignatureAlgorithms) != 1 ||
        SSL_CTX_set1_client_sigalgs_list(context, kSignatureAlgorithms) != 1)
        throw ServerError(std::format("TLS: this OpenSSL refused the signature algorithms {}: {}",
                                      kSignatureAlgorithms, drain_openssl_errors()));
}

void apply_hardening_options(SSL_CTX* context, const TlsOptions& options) {
    // Renegotiation amplifies asymmetric work; TLS compression enables CRIME.
    SSL_CTX_set_options(context, SSL_OP_NO_RENEGOTIATION | SSL_OP_CIPHER_SERVER_PREFERENCE |
                                     SSL_OP_NO_COMPRESSION);

    // Resumption MUST still run a key exchange: openssl.cnf can allow psk_ke, which resumes on the
    // ticket's key alone and so falls with the first handshake to a quantum computer.
    SSL_CTX_clear_options(context, SSL_OP_ALLOW_NO_DHE_KEX | SSL_OP_PREFER_NO_DHE_KEX);

    // Release record buffers while keep-alive connections idle.
    SSL_CTX_set_mode(context, SSL_MODE_RELEASE_BUFFERS);

    // Hold level 2 BEFORE any certificate loads; keep a higher configured one.
    if (SSL_CTX_get_security_level(context) < kMinimumSecurityLevel)
        SSL_CTX_set_security_level(context, kMinimumSecurityLevel);

    // Keep SSL_write_ex all-or-nothing to preserve the identical-buffer retry rule.

#ifdef SSL_OP_ENABLE_KTLS
    if (options.kernel_tls)
        SSL_CTX_set_options(context, SSL_OP_ENABLE_KTLS);
#else
    static_cast<void>(options);
#endif
}

void refuse_group_list_outside_policy(const std::string& group_list) {
    const std::optional<std::string_view> outside = first_group_outside_policy(group_list);
    if (!outside)
        return;
    if (outside->empty())
        throw ServerError(std::format(
            "TLS: group_list \"{}\" names no key-exchange group; leave it empty for the default",
            group_list));
    throw ServerError(std::format(
        "TLS: group_list names \"{}\", which is not an allowed group. CNSA 2.0 allows no key "
        "exchange a quantum computer can break, so only these may be named: {:n}",
        *outside, kPostQuantumGroups));
}

// Post-quantum only, with no classical fallback: traffic recorded today must stay unreadable to a
// quantum computer later, so a listener that cannot offer ML-KEM does not start.
void apply_group_list(SSL_CTX* context, const TlsOptions& options) {
    const std::string group_list =
        options.group_list.empty() ? std::string(kDefaultGroupList) : options.group_list;
    refuse_group_list_outside_policy(group_list);
    if (SSL_CTX_set1_groups_list(context, group_list.c_str()) != 1)
        throw ServerError(std::format(
            "TLS: this OpenSSL rejected the key-exchange group list \"{}\", and CNSA 2.0 allows no "
            "classical fallback. OpenSSL 3.5 and later support every default group: {}",
            group_list, drain_openssl_errors()));
}

void apply_session_policy(SSL_CTX* context, const TlsOptions& options) {
    if (!options.session_tickets) {
        SSL_CTX_set_options(context, SSL_OP_NO_TICKET);
        if (SSL_CTX_set_num_tickets(context, 0) != 1)
            throw ServerError(
                std::format("TLS: cannot disable session tickets: {}", drain_openssl_errors()));
    }
    // A fresh SSL_CTX also rotates ticket keys.

    // Stateful tickets bypass the client-verification deadline check.
    const bool allows_early_data = options.early_data && options.client_ca_file.empty();
    const uint32_t early_data_bytes = allows_early_data ? kMaxEarlyDataBytes : 0;
    if (SSL_CTX_set_max_early_data(context, early_data_bytes) != 1)
        throw ServerError(
            std::format("TLS: cannot set the early-data limit: {}", drain_openssl_errors()));
}

void use_chain_from_file(SSL_CTX* context, const std::string& path) {
    if (SSL_CTX_use_certificate_chain_file(context, path.c_str()) != 1)
        throw ServerError(std::format("TLS: cannot load the certificate chain from \"{}\": {}",
                                      path, drain_openssl_errors()));
}

void use_chain_from_pem(SSL_CTX* context, const std::string& pem) {
    const BioPtr source(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!source)
        throw ServerError(std::format("TLS: cannot wrap certificate_chain_pem for reading: {}",
                                      drain_openssl_errors()));

    const X509Ptr leaf(PEM_read_bio_X509_AUX(source.get(), nullptr, &refuse_passphrase, nullptr));
    if (!leaf)
        throw ServerError(std::format("TLS: certificate_chain_pem holds no leaf certificate: {}",
                                      drain_openssl_errors()));
    if (SSL_CTX_use_certificate(context, leaf.get()) != 1)
        throw ServerError(std::format("TLS: the leaf certificate in certificate_chain_pem was "
                                      "rejected: {}",
                                      drain_openssl_errors()));
    if (SSL_CTX_clear_chain_certs(context) != 1)
        throw ServerError(std::format("TLS: cannot reset the certificate chain: {}",
                                      drain_openssl_errors()));

    while (true) {
        X509Ptr intermediate(
            PEM_read_bio_X509(source.get(), nullptr, &refuse_passphrase, nullptr));
        if (!intermediate)
            break;
        if (SSL_CTX_add0_chain_cert(context, intermediate.get()) != 1)
            throw ServerError(std::format("TLS: an intermediate in certificate_chain_pem was "
                                          "rejected: {}",
                                          drain_openssl_errors()));
        std::ignore = intermediate.release();
    }

    const unsigned long last = ERR_peek_last_error();
    if (ERR_GET_LIB(last) == ERR_LIB_PEM && ERR_GET_REASON(last) == PEM_R_NO_START_LINE) {
        ERR_clear_error();
        return;
    }
    if (last != 0)
        throw ServerError(std::format("TLS: certificate_chain_pem is malformed after the leaf "
                                      "certificate: {}",
                                      drain_openssl_errors()));
}

void use_private_key_from_file(SSL_CTX* context, const std::string& path) {
    if (SSL_CTX_use_PrivateKey_file(context, path.c_str(), SSL_FILETYPE_PEM) != 1)
        throw ServerError(std::format("TLS: cannot load the private key from \"{}\": {}", path,
                                      drain_openssl_errors()));
}

void use_private_key_from_pem(SSL_CTX* context, const std::string& pem) {
    const BioPtr source(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!source)
        throw ServerError(std::format("TLS: cannot wrap private_key_pem for reading: {}",
                                      drain_openssl_errors()));

    const EvpPkeyPtr key(
        PEM_read_bio_PrivateKey(source.get(), nullptr, &refuse_passphrase, nullptr));
    if (!key)
        throw ServerError(std::format("TLS: private_key_pem could not be parsed -- an encrypted "
                                      "key is not usable here, because a daemon has no terminal to "
                                      "take a passphrase from: {}",
                                      drain_openssl_errors()));
    if (SSL_CTX_use_PrivateKey(context, key.get()) != 1)
        throw ServerError(
            std::format("TLS: the key in private_key_pem was rejected: {}",
                        drain_openssl_errors()));
}

void load_certificate_material(SSL_CTX* context, const TlsOptions& options) {
    SSL_CTX_set_default_passwd_cb(context, &refuse_passphrase);

    const bool chain_is_inline = !options.certificate_chain_pem.empty();
    const bool key_is_inline = !options.private_key_pem.empty();

    if (!chain_is_inline && options.certificate_chain_file.empty())
        throw ServerError("TLS: enabled but no certificate was configured. Set "
                          "certificate_chain_file or certificate_chain_pem.");
    if (!key_is_inline && options.private_key_file.empty())
        throw ServerError("TLS: enabled but no private key was configured. Set private_key_file or "
                          "private_key_pem.");

    if (chain_is_inline)
        use_chain_from_pem(context, options.certificate_chain_pem);
    else
        use_chain_from_file(context, options.certificate_chain_file);

    if (key_is_inline)
        use_private_key_from_pem(context, options.private_key_pem);
    else
        use_private_key_from_file(context, options.private_key_file);

    if (SSL_CTX_check_private_key(context) != 1)
        throw ServerError(std::format(
            "TLS: the private key ({}) does not match the certificate ({}): {}",
            key_is_inline ? std::string("private_key_pem") : options.private_key_file,
            chain_is_inline ? std::string("certificate_chain_pem")
                            : options.certificate_chain_file,
            drain_openssl_errors()));
}

void apply_session_id_context(SSL_CTX* context, bool verifies_client_certificates) {
    const std::string_view identifier =
        verifies_client_certificates ? kMutualSessionContext : kAnonymousSessionContext;
    if (SSL_CTX_set_session_id_context(context,
                                       reinterpret_cast<const unsigned char*>(identifier.data()),
                                       static_cast<unsigned int>(identifier.size())) != 1)
        throw ServerError(std::format("TLS: cannot set the session id context: {}",
                                      drain_openssl_errors()));
}

[[nodiscard]] bool include_expiry(const ASN1_TIME*& earliest, const ASN1_TIME* candidate) noexcept {
    if (candidate == nullptr || ASN1_TIME_check(candidate) != 1)
        return false;
    if (earliest == nullptr || ASN1_TIME_compare(candidate, earliest) < 0)
        earliest = candidate;
    return true;
}

// When OpenSSL stops accepting this issuer's CRLs: the latest nextUpdate among the ones its key
// signed, since a superseded CRL lapsing leaves the current one in force. Null when none bounds it.
[[nodiscard]] bool latest_crl_lapse(const ASN1_TIME*& latest, const STACK_OF(X509_OBJECT)* objects,
                                    const X509_NAME* issuer_name, EVP_PKEY* issuer_key) noexcept {
    latest = nullptr;
    for (int index = 0; index < sk_X509_OBJECT_num(objects); ++index) {
        X509_CRL* const crl = X509_OBJECT_get0_X509_CRL(sk_X509_OBJECT_value(objects, index));
        if (crl == nullptr || X509_NAME_cmp(X509_CRL_get_issuer(crl), issuer_name) != 0 ||
            X509_CRL_verify(crl, issuer_key) != 1)
            continue;
        const ASN1_TIME* const next_update = X509_CRL_get0_nextUpdate(crl);
        // A CRL without nextUpdate never lapses, so nothing bounds this issuer.
        if (next_update == nullptr) {
            latest = nullptr;
            return true;
        }
        if (ASN1_TIME_check(next_update) != 1)
            return false;
        if (latest == nullptr || ASN1_TIME_compare(next_update, latest) > 0)
            latest = next_update;
    }
    return true;
}

// Fold in, for each certificate of the chain, when its issuer's CRLs lapse; false when unreadable.
[[nodiscard]] bool include_crl_expiry(const ASN1_TIME*& expiry, const STACK_OF(X509_OBJECT)* objects,
                                      const STACK_OF(X509)* chain) noexcept {
    const int length = sk_X509_num(chain);
    for (int index = 0; index < length; ++index) {
        X509* const subject = sk_X509_value(chain, index);
        // The issuer is the next certificate up, or the certificate itself at a self-signed root.
        X509* const issuer = index + 1 < length ? sk_X509_value(chain, index + 1) : subject;
        EVP_PKEY* const issuer_key = X509_get0_pubkey(issuer);
        if (issuer_key == nullptr)
            continue;
        const ASN1_TIME* lapse = nullptr;
        if (!latest_crl_lapse(lapse, objects, X509_get_issuer_name(subject), issuer_key))
            return false;
        if (lapse != nullptr && !include_expiry(expiry, lapse))
            return false;
    }
    // A CRL some other key signed fails X509_CRL_verify and leaves its error behind.
    ERR_clear_error();
    return true;
}

// The earliest notAfter in the verified chain, or lapse of the CRLs covering it; null when one is
// unreadable. Copied, because the CRL it may come from belongs to the store snapshot.
[[nodiscard]] Asn1TimePtr verified_client_deadline(SSL* ssl) noexcept {
    const STACK_OF(X509)* const chain = SSL_get0_verified_chain(ssl);
    if (sk_X509_num(chain) <= 0 || SSL_get_verify_result(ssl) != X509_V_OK)
        return nullptr;
    const ASN1_TIME* expiry = nullptr;
    for (int index = 0; index < sk_X509_num(chain); ++index)
        if (!include_expiry(expiry, X509_get0_notAfter(sk_X509_value(chain, index))))
            return nullptr;

    X509_STORE* const store = SSL_CTX_get_cert_store(SSL_get_SSL_CTX(ssl));
    if (store == nullptr)
        return nullptr;
    // The copy takes the store lock itself, so NEVER hold it here.
    const X509ObjectStackPtr objects(X509_STORE_get1_objects(store));
    if (!objects || !include_crl_expiry(expiry, objects.get(), chain))
        return nullptr;
    return Asn1TimePtr(ASN1_TIME_dup(expiry));
}

// The deadline stamped into a client ticket; null unless the ticket carries exactly one.
[[nodiscard]] Asn1TimePtr stamped_client_deadline(SSL_SESSION* session) noexcept {
    void* data = nullptr;
    size_t length = 0;
    if (session == nullptr || SSL_SESSION_get0_ticket_appdata(session, &data, &length) != 1 ||
        data == nullptr || length == 0 || length > kMaxEncodedTicketDeadlineBytes)
        return nullptr;
    const auto* cursor = static_cast<const unsigned char*>(data);
    const auto* const end = cursor + length;
    Asn1TimePtr expiry(d2i_ASN1_TIME(nullptr, &cursor, static_cast<long>(length)));
    if (cursor != end)
        return nullptr;
    return expiry;
}

int stamp_client_ticket_deadline(SSL* ssl, [[maybe_unused]] void* argument) noexcept {
    SSL_SESSION* const session = SSL_get_session(ssl);
    if (session == nullptr)
        return 0;
    // OpenSSL copies ticket appdata on renewal; never extend the original deadline.
    if (SSL_session_reused(ssl) || SSL_SESSION_get0_peer(session) == nullptr)
        return 1;

    const Asn1TimePtr expiry = verified_client_deadline(ssl);
    if (!expiry)
        return 0;

    std::array<unsigned char, kMaxEncodedTicketDeadlineBytes> encoded{};
    const int length = i2d_ASN1_TIME(expiry.get(), nullptr);
    if (length <= 0 || static_cast<size_t>(length) > encoded.size())
        return 0;
    unsigned char* destination = encoded.data();
    if (i2d_ASN1_TIME(expiry.get(), &destination) != length)
        return 0;
    return SSL_SESSION_set1_ticket_appdata(session, encoded.data(), static_cast<size_t>(length));
}

[[nodiscard]] bool client_ticket_is_current(SSL_SESSION* session) noexcept {
    const Asn1TimePtr expiry = stamped_client_deadline(session);
    const bool current = expiry && compare_with_now(expiry.get()) > 0;
    ERR_clear_error();
    return current;
}

SSL_TICKET_RETURN refuse_expired_client_ticket([[maybe_unused]] SSL* ssl, SSL_SESSION* session,
                                               [[maybe_unused]] const unsigned char* key_name,
                                               [[maybe_unused]] size_t key_name_length,
                                               SSL_TICKET_STATUS status,
                                               [[maybe_unused]] void* argument) noexcept {
    if (status != SSL_TICKET_SUCCESS && status != SSL_TICKET_SUCCESS_RENEW)
        return SSL_TICKET_RETURN_IGNORE_RENEW;

    if (SSL_SESSION_get0_peer(session) != nullptr && !client_ticket_is_current(session))
        return SSL_TICKET_RETURN_IGNORE_RENEW;

    return status == SSL_TICKET_SUCCESS ? SSL_TICKET_RETURN_USE : SSL_TICKET_RETURN_USE_RENEW;
}

void bind_resumption_to_client_verification(SSL_CTX* context) {
    if (SSL_CTX_set_session_ticket_cb(context, &stamp_client_ticket_deadline,
                                      &refuse_expired_client_ticket, nullptr) != 1)
        throw ServerError(
            std::format("TLS: cannot install the ticket check: {}", drain_openssl_errors()));

    // Session IDs bypass the ticket expiry check.
    SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_OFF);
}

[[nodiscard]] X509InfoStackPtr read_pem_objects(const std::string& path,
                                                std::string_view description) {
    const BioPtr source(BIO_new_file(path.c_str(), "r"));
    X509InfoStackPtr objects(
        source ? PEM_X509_INFO_read_bio(source.get(), nullptr, &refuse_passphrase, nullptr)
               : nullptr);
    if (!objects)
        throw ServerError(std::format("TLS: cannot load the {} \"{}\": {}", description, path,
                                      drain_openssl_errors()));
    return objects;
}

void refuse_crl_in_ca_bundle(const STACK_OF(X509_INFO)* bundle, const std::string& path) {
    for (int index = 0; index < sk_X509_INFO_num(bundle); ++index)
        if (sk_X509_INFO_value(bundle, index)->crl != nullptr)
            throw ServerError(std::format(
                "TLS: the client CA bundle \"{}\" contains a CRL. OpenSSL would load it and never "
                "consult it, so the certificates it names would stay accepted; move it to "
                "client_crl_file.",
                path));
}

[[nodiscard]] std::string distinguished_name_text(const X509_NAME* name) {
    std::array<char, kDistinguishedNameTextBytes> text{};
    if (X509_NAME_oneline(name, text.data(), static_cast<int>(text.size())) == nullptr)
        return "(unreadable name)";
    return text.data();
}

// The NID of an EC key's named curve; nullopt for explicit curve parameters.
[[nodiscard]] std::optional<int> named_curve(const EVP_PKEY* key) noexcept {
    std::array<char, kCurveNameBytes> name{};
    size_t length = 0;
    if (EVP_PKEY_get_group_name(key, name.data(), name.size(), &length) != 1)
        return std::nullopt;
    const int curve = OBJ_txt2nid(name.data());
    if (curve == NID_undef)
        return std::nullopt;
    return curve;
}

[[nodiscard]] bool key_meets_cnsa(const EVP_PKEY* key) noexcept {
    if (key == nullptr)
        return false;
    if (EVP_PKEY_is_a(key, "ML-DSA-87") == 1)
        return true;
    if (EVP_PKEY_is_a(key, "EC") == 1) {
        const std::optional<int> curve = named_curve(key);
        return curve.has_value() && std::ranges::contains(kCnsaCurves, *curve);
    }
    if (EVP_PKEY_is_a(key, "RSA") == 1 || EVP_PKEY_is_a(key, "RSA-PSS") == 1)
        return EVP_PKEY_get_bits(key) >= kMinimumRsaKeyBits;
    return false;
}

[[nodiscard]] bool signature_meets_cnsa(X509* certificate) noexcept {
    // Exempt a self-signed certificate's own signature, as OpenSSL does: trust in it comes from
    // the configuration that names it, never from that signature.
    if ((X509_get_extension_flags(certificate) & EXFLAG_SS) != 0)
        return true;
    int digest = NID_undef;
    int algorithm = NID_undef;
    if (X509_get_signature_info(certificate, &digest, &algorithm, nullptr, nullptr) != 1)
        return false;
    if (digest == NID_undef)
        return algorithm == NID_ML_DSA_87;
    return std::ranges::contains(kCnsaSignatureDigests, digest);
}

[[nodiscard]] std::string describe_key(const EVP_PKEY* key) {
    if (key == nullptr)
        return "no readable public key";
    if (EVP_PKEY_is_a(key, "EC") == 1) {
        const std::optional<int> curve = named_curve(key);
        if (!curve.has_value())
            return "an ECDSA key on explicit curve parameters";
        const char* const nist_name = EC_curve_nid2nist(*curve);
        const char* const short_name = OBJ_nid2sn(*curve);
        return std::format("an ECDSA {} key", nist_name != nullptr    ? nist_name
                                              : short_name != nullptr ? short_name
                                                                      : "unknown-curve");
    }
    if (EVP_PKEY_is_a(key, "RSA") == 1 || EVP_PKEY_is_a(key, "RSA-PSS") == 1)
        return std::format("a {}-bit RSA key", EVP_PKEY_get_bits(key));
    const char* const type = EVP_PKEY_get0_type_name(key);
    return std::format("a key of type {}", type != nullptr ? type : "unknown");
}

[[nodiscard]] std::string describe_signature(X509* certificate) {
    int digest = NID_undef;
    int algorithm = NID_undef;
    if (X509_get_signature_info(certificate, &digest, &algorithm, nullptr, nullptr) != 1)
        return "a signature algorithm OpenSSL cannot identify";
    const char* const name = digest != NID_undef ? OBJ_nid2sn(digest) : OBJ_nid2ln(algorithm);
    return std::format("a signature made with {}", name != nullptr ? name : "an unknown algorithm");
}

// Names the certificate and what falls short, so an operator knows which one to reissue.
void refuse_certificate_below_cnsa(X509* certificate, std::string_view source) {
    const EVP_PKEY* const key = X509_get0_pubkey(certificate);
    if (!key_meets_cnsa(key))
        throw ServerError(std::format(
            "TLS: the certificate {} in {} has {}; {}.",
            distinguished_name_text(X509_get_subject_name(certificate)), source,
            describe_key(key), kCnsaKeyRule));
    if (!signature_meets_cnsa(certificate))
        throw ServerError(std::format(
            "TLS: the certificate {} in {} carries {}; {}.",
            distinguished_name_text(X509_get_subject_name(certificate)), source,
            describe_signature(certificate), kCnsaSignatureRule));
}

void refuse_server_chain_below_cnsa(SSL_CTX* context, const TlsOptions& options) {
    const std::string source =
        options.certificate_chain_pem.empty()
            ? std::format("certificate_chain_file \"{}\"", options.certificate_chain_file)
            : std::string("certificate_chain_pem");
    X509* const leaf = SSL_CTX_get0_certificate(context);
    if (leaf == nullptr)
        throw ServerError(std::format("TLS: {} left no certificate to serve.", source));
    refuse_certificate_below_cnsa(leaf, source);

    // SSL_CTX_get0_chain_certs, spelled out so the cast to void* is explicit.
    STACK_OF(X509)* chain = nullptr;
    if (SSL_CTX_ctrl(context, SSL_CTRL_GET_CHAIN_CERTS, 0, static_cast<void*>(&chain)) != 1)
        throw ServerError(std::format("TLS: cannot read back the chain loaded from {}: {}", source,
                                      drain_openssl_errors()));
    for (int index = 0; index < sk_X509_num(chain); ++index)
        refuse_certificate_below_cnsa(sk_X509_value(chain, index), source);
}

void refuse_client_authorities_below_cnsa(const STACK_OF(X509_INFO)* bundle,
                                          const std::string& path) {
    const std::string source = std::format("client_ca_file \"{}\"", path);
    for (int index = 0; index < sk_X509_INFO_num(bundle); ++index)
        if (X509* const authority = sk_X509_INFO_value(bundle, index)->x509; authority != nullptr)
            refuse_certificate_below_cnsa(authority, source);
}

// Holds every certificate of a client chain, trust anchor included, to the same rules. OpenSSL
// never asks its security callback about a peer's certificates, so the check lives here.
int refuse_client_chain_below_cnsa(int preverified, X509_STORE_CTX* store) noexcept {
    if (preverified != 1)
        return preverified;
    X509* const certificate = X509_STORE_CTX_get_current_cert(store);
    if (certificate == nullptr) {
        X509_STORE_CTX_set_error(store, X509_V_ERR_UNSPECIFIED);
        return 0;
    }
    if (!key_meets_cnsa(X509_get0_pubkey(certificate))) {
        X509_STORE_CTX_set_error(store, X509_STORE_CTX_get_error_depth(store) == 0
                                            ? X509_V_ERR_EE_KEY_TOO_SMALL
                                            : X509_V_ERR_CA_KEY_TOO_SMALL);
        return 0;
    }
    if (!signature_meets_cnsa(certificate)) {
        X509_STORE_CTX_set_error(store, X509_V_ERR_CA_MD_TOO_WEAK);
        return 0;
    }
    return 1;
}

void refuse_stale_crl(const X509_CRL* crl, const std::string& path) {
    const ASN1_TIME* const next_update = X509_CRL_get0_nextUpdate(crl);

    // Refuse a nextUpdate that is now, past or unreadable; all three compare at or below zero.
    if (next_update != nullptr && compare_with_now(next_update) <= 0)
        throw ServerError(std::format(
            "TLS: the CRL issued by {} in client_crl_file \"{}\" is past its nextUpdate, and "
            "every client it covers would be refused. Install a current CRL.",
            distinguished_name_text(X509_CRL_get_issuer(crl)), path));
}

void refuse_crl_not_yet_valid(const X509_CRL* crl, const std::string& path) {
    const ASN1_TIME* const last_update = X509_CRL_get0_lastUpdate(crl);

    // A lastUpdate equal to now is valid, so refuse only a later or unreadable one.
    const int last_update_against_now =
        last_update == nullptr ? kUnreadableTimeComparison : compare_with_now(last_update);
    if (last_update_against_now > 0 || last_update_against_now == kUnreadableTimeComparison)
        throw ServerError(std::format(
            "TLS: the CRL issued by {} in client_crl_file \"{}\" has a lastUpdate in the future or "
            "one that cannot be read, and every client it covers would be refused. Check the "
            "clocks of this host and of the CA.",
            distinguished_name_text(X509_CRL_get_issuer(crl)), path));
}

void refuse_crl_its_issuer_cannot_vouch_for(X509_CRL* crl, const STACK_OF(X509_INFO)* ca_bundle,
                                            const std::string& path) {
    const X509_NAME* const issuer_name = X509_CRL_get_issuer(crl);
    bool issuer_is_listed = false;
    bool issuer_may_sign_crls = false;

    for (int index = 0; index < sk_X509_INFO_num(ca_bundle); ++index) {
        X509* const authority = sk_X509_INFO_value(ca_bundle, index)->x509;
        if (authority == nullptr ||
            X509_NAME_cmp(X509_get_subject_name(authority), issuer_name) != 0)
            continue;
        issuer_is_listed = true;

        // With no keyUsage extension every bit is reported, so only an explicit omission refuses.
        if ((X509_get_key_usage(authority) & KU_CRL_SIGN) == 0)
            continue;
        issuer_may_sign_crls = true;
        if (X509_CRL_verify(crl, X509_get0_pubkey(authority)) == 1) {
            ERR_clear_error();
            return;
        }
    }

    if (!issuer_is_listed)
        return;
    const std::string issuer_text = distinguished_name_text(issuer_name);
    if (!issuer_may_sign_crls)
        throw ServerError(std::format(
            "TLS: the CA {} in client_ca_file has a keyUsage extension without cRLSign, so OpenSSL "
            "refuses the CRL it issued in client_crl_file \"{}\" and every client chaining to it.",
            issuer_text, path));
    throw ServerError(std::format(
        "TLS: the signature of the CRL issued by {} in client_crl_file \"{}\" does not verify with "
        "the public key of that CA in client_ca_file, and every client it covers would be "
        "refused: {}",
        issuer_text, path, drain_openssl_errors()));
}

[[nodiscard]] bool holds_crl_issued_by(const STACK_OF(X509_INFO)* objects,
                                       const X509_NAME* issuer) {
    for (int index = 0; index < sk_X509_INFO_num(objects); ++index) {
        const X509_CRL* const crl = sk_X509_INFO_value(objects, index)->crl;
        if (crl != nullptr && X509_NAME_cmp(X509_CRL_get_issuer(crl), issuer) == 0)
            return true;
    }
    return false;
}

void refuse_ca_without_crl(const STACK_OF(X509_INFO)* bundle, const STACK_OF(X509_INFO)* crls,
                           const std::string& crl_path) {
    for (int index = 0; index < sk_X509_INFO_num(bundle); ++index) {
        const X509* const authority = sk_X509_INFO_value(bundle, index)->x509;
        if (authority == nullptr || holds_crl_issued_by(crls, X509_get_subject_name(authority)))
            continue;
        throw ServerError(std::format(
            "TLS: client_crl_file \"{}\" has no CRL issued by {} from client_ca_file, and every "
            "client chaining to that CA would be refused.",
            crl_path, distinguished_name_text(X509_get_subject_name(authority))));
    }
}

void check_clients_against_crls(SSL_CTX* context, const std::string& path,
                                const STACK_OF(X509_INFO)* ca_bundle) {
    const X509InfoStackPtr objects = read_pem_objects(path, "client CRL file");
    X509_STORE* const store = SSL_CTX_get_cert_store(context);

    bool holds_crl = false;
    for (int index = 0; index < sk_X509_INFO_num(objects.get()); ++index) {
        X509_CRL* const crl = sk_X509_INFO_value(objects.get(), index)->crl;
        if (crl == nullptr)
            continue;
        refuse_stale_crl(crl, path);
        refuse_crl_not_yet_valid(crl, path);
        refuse_crl_its_issuer_cannot_vouch_for(crl, ca_bundle, path);
        if (X509_STORE_add_crl(store, crl) != 1)
            throw ServerError(std::format("TLS: cannot use a CRL from client_crl_file \"{}\": {}",
                                          path, drain_openssl_errors()));
        holds_crl = true;
    }
    if (!holds_crl)
        throw ServerError(std::format("TLS: client_crl_file \"{}\" holds no CRL.", path));
    refuse_ca_without_crl(ca_bundle, objects.get(), path);

    if (X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL) != 1)
        throw ServerError(std::format("TLS: cannot enable CRL checking: {}",
                                      drain_openssl_errors()));
}

void configure_client_verification(SSL_CTX* context, const TlsOptions& options) {
    apply_session_id_context(context, !options.client_ca_file.empty());

    if (options.client_ca_file.empty()) {
        if (options.require_client_certificate)
            throw ServerError("TLS: require_client_certificate is set but client_ca_file is empty. "
                              "With no CA to verify against, every client certificate would fail "
                              "and the listener would refuse every connection.");
        if (!options.client_crl_file.empty())
            throw ServerError("TLS: client_crl_file is set but client_ca_file is empty. With no CA "
                              "to verify against, no client certificate is ever checked and the "
                              "CRL would revoke nothing.");
        SSL_CTX_set_verify(context, SSL_VERIFY_NONE, nullptr);
        return;
    }

    const X509InfoStackPtr ca_bundle = read_pem_objects(options.client_ca_file, "client CA bundle");
    refuse_crl_in_ca_bundle(ca_bundle.get(), options.client_ca_file);
    refuse_client_authorities_below_cnsa(ca_bundle.get(), options.client_ca_file);

    if (SSL_CTX_load_verify_locations(context, options.client_ca_file.c_str(), nullptr) != 1)
        throw ServerError(std::format("TLS: cannot load the client CA bundle \"{}\": {}",
                                      options.client_ca_file, drain_openssl_errors()));

    X509NameStackPtr accepted_names(SSL_load_client_CA_file(options.client_ca_file.c_str()));
    if (!accepted_names)
        throw ServerError(std::format("TLS: cannot read subject names from the client CA bundle "
                                      "\"{}\": {}",
                                      options.client_ca_file, drain_openssl_errors()));
    SSL_CTX_set_client_CA_list(context, accepted_names.release());

    if (!options.client_crl_file.empty())
        check_clients_against_crls(context, options.client_crl_file, ca_bundle.get());

    // Bound unauthenticated signature-verification work.
    SSL_CTX_set_verify_depth(context, kMaxClientCertificateChainDepth);

    int verify_mode = SSL_VERIFY_PEER;
    if (options.require_client_certificate)
        // SSL_VERIFY_PEER alone still permits a missing certificate.
        verify_mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    SSL_CTX_set_verify(context, verify_mode, &refuse_client_chain_below_cnsa);

    bind_resumption_to_client_verification(context);
}

[[nodiscard]] std::chrono::system_clock::time_point leaf_certificate_not_after(SSL_CTX* context) {
    X509* const leaf = SSL_CTX_get0_certificate(context);
    if (leaf == nullptr)
        return {};
    const ASN1_TIME* const not_after = X509_get0_notAfter(leaf);
    if (not_after == nullptr)
        return {};

    int day_difference = 0;
    int second_difference = 0;
    if (ASN1_TIME_diff(&day_difference, &second_difference, nullptr, not_after) != 1)
        return {};
    return std::chrono::time_point_cast<std::chrono::system_clock::duration>(
        std::chrono::system_clock::now() + std::chrono::days(day_difference) +
        std::chrono::seconds(second_difference));
}

void warn_when_certificate_already_expired(std::chrono::system_clock::time_point not_after,
                                           Logger& logger) {
    if (not_after == std::chrono::system_clock::time_point{})
        return;
    if (not_after > std::chrono::system_clock::now())
        return;
    logger.writef(LogLevel::Warning,
                  "tls: the configured certificate expired at {:%Y-%m-%d %H:%M:%S} UTC",
                  std::chrono::floor<std::chrono::seconds>(not_after));
}

} // namespace

std::chrono::seconds client_verification_time_left(SSL* ssl) noexcept {
    // A resumed session keeps no chain, so read what its full handshake stamped into the ticket.
    const Asn1TimePtr deadline = SSL_session_reused(ssl) == 1
                                     ? stamped_client_deadline(SSL_get_session(ssl))
                                     : verified_client_deadline(ssl);
    int day_difference = 0;
    int second_difference = 0;
    const bool readable = deadline && ASN1_TIME_diff(&day_difference, &second_difference, nullptr,
                                                     deadline.get()) == 1;
    ERR_clear_error();
    // Fail closed: a deadline that cannot be read ends the connection now.
    if (!readable)
        return std::chrono::seconds::zero();
    return std::chrono::days(day_difference) + std::chrono::seconds(second_difference);
}

#else // ERIKSLUND_HTTP_TLS

namespace {

inline constexpr const char* kNoTlsSupportMessage =
    "erikslund-http was built without TLS support; reconfigure with -DERIKSLUND_HTTP_TLS=ON";

} // namespace

#endif // ERIKSLUND_HTTP_TLS

TlsContext::~TlsContext() {
#if ERIKSLUND_HTTP_TLS
    SSL_CTX_free(context_);
#endif
}

// Build a new immutable context for reloads. In-flight handshakes retain the old one, and invalid
// replacement material never disturbs the active listener.
std::shared_ptr<TlsContext> TlsContext::create(const TlsOptions& options, Logger& logger) {
#if ERIKSLUND_HTTP_TLS
    ERR_clear_error();

    SslCtxPtr context(SSL_CTX_new(TLS_server_method()));
    if (!context)
        throw ServerError(std::format("TLS: SSL_CTX_new failed: {}", drain_openssl_errors()));

    reject_unsupported_alpn(options);
    apply_protocol_floor(context.get());
    apply_hardening_options(context.get(), options);
    apply_cipher_suites(context.get());
    apply_signature_algorithms(context.get());
    apply_group_list(context.get(), options);
    apply_session_policy(context.get(), options);
    SSL_CTX_set_alpn_select_cb(context.get(), &select_alpn_protocol, nullptr);
    load_certificate_material(context.get(), options);
    refuse_server_chain_below_cnsa(context.get(), options);
    configure_client_verification(context.get(), options);

    const std::chrono::system_clock::time_point not_after =
        leaf_certificate_not_after(context.get());
    warn_when_certificate_already_expired(not_after, logger);

    std::unique_ptr<TlsContext> loaded(new TlsContext());
    loaded->not_after_ = not_after;
    loaded->requires_client_certificate_ = options.require_client_certificate;
    loaded->logger_ = &logger;
    loaded->context_ = context.release();

    // Do not leak setup errors into the first handshake on this thread.
    ERR_clear_error();
    return std::shared_ptr<TlsContext>(std::move(loaded));
#else
    static_cast<void>(options);
    static_cast<void>(logger);
    throw ServerError(kNoTlsSupportMessage);
#endif
}

bool TlsContext::requests_kernel_tls() const noexcept {
#ifdef SSL_OP_ENABLE_KTLS
    return context_ != nullptr && (SSL_CTX_get_options(context_) & SSL_OP_ENABLE_KTLS) != 0;
#else
    return false;
#endif
}

std::optional<TlsTransport> TlsContext::make_transport(int fd) const {
#if ERIKSLUND_HTTP_TLS
    ERIKSLUND_HTTP_ASSERT(fd >= 0);
    if (context_ == nullptr)
        return std::nullopt;

    ERR_clear_error();
    SSL* const ssl = SSL_new(context_);
    if (ssl == nullptr) {
        logger_->write_peerf(LogLevel::Error, "tls: SSL_new failed: {}",
                             drain_openssl_errors());
        return std::nullopt;
    }

    // SSL_set_fd uses BIO_NOCLOSE; Connection remains the descriptor owner.
    if (SSL_set_fd(ssl, fd) != 1) {
        const std::string detail = drain_openssl_errors();
        SSL_free(ssl);
        logger_->write_peerf(LogLevel::Error, "tls: SSL_set_fd failed: {}", detail);
        return std::nullopt;
    }

    SSL_set_accept_state(ssl);
    return TlsTransport(fd, ssl, *logger_);
#else
    static_cast<void>(fd);
    return std::nullopt;
#endif
}

} // namespace erikslund::http::internal
