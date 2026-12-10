#pragma once
#include "erikslund/http/build_config.hpp"

#if ERIKSLUND_HTTP_TLS

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <fstream>
#include <ios>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include <unistd.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "erikslund/http/server.hpp"
#include "support/test_server.hpp"

namespace erikslund::http::test {

inline constexpr long kYearInSeconds = 31'536'000;
inline constexpr long kHourInSeconds = 3'600;

inline constexpr long kX509Version3 = 2;

// 80 bits of security, which the default OpenSSL security level refuses to serve in a chain.
inline constexpr int kWeakRsaKeyBits = 1'024;

// Below CNSA 2.0's 3072-bit floor, yet accepted by OpenSSL's default security level.
inline constexpr int kShortRsaKeyBits = 2'048;
inline constexpr int kCnsaRsaKeyBits = 3'072;

inline constexpr std::string_view kPemPassphrase = "a passphrase no daemon could supply";

template <auto Release>
struct OpenSslRelease {
    template <class Object>
    void operator()(Object* object) const noexcept {
        Release(object);
    }
};

using EvpPkeyHandle = std::unique_ptr<EVP_PKEY, OpenSslRelease<EVP_PKEY_free>>;
using X509Handle = std::unique_ptr<X509, OpenSslRelease<X509_free>>;
using X509NameHandle = std::unique_ptr<X509_NAME, OpenSslRelease<X509_NAME_free>>;
using BioHandle = std::unique_ptr<BIO, OpenSslRelease<BIO_free>>;
using X509ExtensionHandle = std::unique_ptr<X509_EXTENSION, OpenSslRelease<X509_EXTENSION_free>>;
using SslSessionHandle = std::unique_ptr<SSL_SESSION, OpenSslRelease<SSL_SESSION_free>>;

struct PemCredentials {
    std::string certificate_pem;
    std::string private_key_pem;

    [[nodiscard]] bool valid() const noexcept {
        return !certificate_pem.empty() && !private_key_pem.empty();
    }
};

enum class CertificateRole : uint8_t { Server, Client, Authority };

// P384 meets CNSA 2.0 and is the default; the policy tests use the rest.
enum class CertificateKey : uint8_t {
    P384,
    P521,
    Rsa3072,
    RsaPss3072,
    MlDsa87,
    P256,
    ShortRsa,
    WeakRsa,
    Ed25519,
    Ed448,
    MlDsa44,
    MlDsa65,
};

enum class SignatureDigest : uint8_t { Sha384, Sha256 };

struct CertificateProfile {
    std::string_view common_name;
    CertificateRole role = CertificateRole::Server;

    // Null self-signs.
    const PemCredentials* issuer = nullptr;

    long not_before_offset_seconds = -kHourInSeconds;
    long not_after_offset_seconds = kYearInSeconds;
    CertificateKey key = CertificateKey::P384;

    // Ignored when the signing key is EdDSA or ML-DSA, which hash internally.
    SignatureDigest digest = SignatureDigest::Sha384;
};

// EVP_PKEY_Q_keygen takes a size only for plain RSA, so RSA-PSS needs the long way round.
[[nodiscard]] inline EvpPkeyHandle generate_rsa_pss_key(int bits) {
    using EvpPkeyContextHandle =
        std::unique_ptr<EVP_PKEY_CTX, OpenSslRelease<EVP_PKEY_CTX_free>>;
    const EvpPkeyContextHandle context(EVP_PKEY_CTX_new_from_name(nullptr, "RSA-PSS", nullptr));
    EVP_PKEY* key = nullptr;
    if (!context || EVP_PKEY_keygen_init(context.get()) != 1 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(context.get(), bits) != 1 ||
        EVP_PKEY_generate(context.get(), &key) != 1)
        return nullptr;
    return EvpPkeyHandle(key);
}

[[nodiscard]] inline EvpPkeyHandle generate_key(CertificateKey kind) {
    switch (kind) {
    case CertificateKey::P384:
        return EvpPkeyHandle(EVP_EC_gen("P-384"));
    case CertificateKey::P521:
        return EvpPkeyHandle(EVP_EC_gen("P-521"));
    case CertificateKey::Rsa3072:
        return EvpPkeyHandle(EVP_RSA_gen(kCnsaRsaKeyBits));
    case CertificateKey::RsaPss3072:
        return generate_rsa_pss_key(kCnsaRsaKeyBits);
    case CertificateKey::MlDsa87:
        return EvpPkeyHandle(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87"));
    case CertificateKey::P256:
        return EvpPkeyHandle(EVP_EC_gen("P-256"));
    case CertificateKey::ShortRsa:
        return EvpPkeyHandle(EVP_RSA_gen(kShortRsaKeyBits));
    case CertificateKey::WeakRsa:
        return EvpPkeyHandle(EVP_RSA_gen(kWeakRsaKeyBits));
    case CertificateKey::Ed25519:
        return EvpPkeyHandle(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"));
    case CertificateKey::Ed448:
        return EvpPkeyHandle(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED448"));
    case CertificateKey::MlDsa44:
        return EvpPkeyHandle(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-44"));
    case CertificateKey::MlDsa65:
        return EvpPkeyHandle(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65"));
    }
    return nullptr;
}

// EdDSA and ML-DSA sign the whole message, so X509_sign must be given no digest.
[[nodiscard]] inline bool signs_without_digest(const EVP_PKEY* key) {
    for (const char* const algorithm : {"ED25519", "ED448", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
        if (EVP_PKEY_is_a(key, algorithm) == 1)
            return true;
    return false;
}

[[nodiscard]] inline const EVP_MD* signature_digest_for(const EVP_PKEY* signer,
                                                        SignatureDigest digest) {
    if (signs_without_digest(signer))
        return nullptr;
    return digest == SignatureDigest::Sha256 ? EVP_sha256() : EVP_sha384();
}

[[nodiscard]] inline X509Handle read_certificate(std::string_view pem) {
    const BioHandle source(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!source)
        return nullptr;
    return X509Handle(PEM_read_bio_X509(source.get(), nullptr, nullptr, nullptr));
}

[[nodiscard]] inline EvpPkeyHandle read_private_key(std::string_view pem) {
    const BioHandle source(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!source)
        return nullptr;
    return EvpPkeyHandle(PEM_read_bio_PrivateKey(source.get(), nullptr, nullptr, nullptr));
}

template <class Writer>
[[nodiscard]] std::string pem_written_by(Writer write) {
    const BioHandle memory(BIO_new(BIO_s_mem()));
    if (!memory || !write(memory.get()))
        return {};
    char* data = nullptr;
    const long length = BIO_get_mem_data(memory.get(), &data);
    if (data == nullptr || length <= 0)
        return {};
    return std::string(data, static_cast<size_t>(length));
}

[[nodiscard]] inline bool add_certificate_extension(X509* certificate, int nid,
                                                    const char* value) {
    X509V3_CTX context{};
    X509V3_set_ctx_nodb(&context);
    X509V3_set_ctx(&context, certificate, certificate, nullptr, nullptr, 0);
    const X509ExtensionHandle extension(X509V3_EXT_conf_nid(nullptr, &context, nid, value));
    return extension && X509_add_ext(certificate, extension.get(), -1) == 1;
}

[[nodiscard]] inline PemCredentials issue_certificate(const CertificateProfile& profile) {
    static std::atomic<long> next_serial{1};

    const EvpPkeyHandle key = generate_key(profile.key);
    const X509Handle certificate(X509_new());
    if (!key || !certificate)
        return {};

    const std::string common_name(profile.common_name);
    // Build the name apart: OpenSSL 4 hands out the certificate's own subject read-only.
    const X509NameHandle subject(X509_NAME_new());
    if (!subject || X509_set_version(certificate.get(), kX509Version3) != 1 ||
        ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), next_serial.fetch_add(1)) != 1 ||
        X509_gmtime_adj(X509_getm_notBefore(certificate.get()),
                        profile.not_before_offset_seconds) == nullptr ||
        X509_gmtime_adj(X509_getm_notAfter(certificate.get()),
                        profile.not_after_offset_seconds) == nullptr ||
        X509_set_pubkey(certificate.get(), key.get()) != 1 ||
        X509_NAME_add_entry_by_txt(subject.get(), "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>(common_name.c_str()), -1,
                                   -1, 0) != 1 ||
        X509_set_subject_name(certificate.get(), subject.get()) != 1)
        return {};

    const X509Handle issuer_certificate =
        profile.issuer != nullptr ? read_certificate(profile.issuer->certificate_pem) : nullptr;
    const EvpPkeyHandle issuer_key =
        profile.issuer != nullptr ? read_private_key(profile.issuer->private_key_pem) : nullptr;
    if (profile.issuer != nullptr && (!issuer_certificate || !issuer_key))
        return {};
    if (X509_set_issuer_name(certificate.get(),
                             issuer_certificate ? X509_get_subject_name(issuer_certificate.get())
                                                : subject.get()) != 1)
        return {};

    const bool is_authority = profile.role == CertificateRole::Authority;
    if (!add_certificate_extension(certificate.get(), NID_basic_constraints,
                                   is_authority ? "critical,CA:TRUE" : "critical,CA:FALSE"))
        return {};
    if (profile.role == CertificateRole::Client &&
        !add_certificate_extension(certificate.get(), NID_ext_key_usage, "clientAuth"))
        return {};

    EVP_PKEY* const signer = issuer_key ? issuer_key.get() : key.get();
    if (X509_sign(certificate.get(), signer, signature_digest_for(signer, profile.digest)) == 0)
        return {};

    PemCredentials issued;
    issued.certificate_pem = pem_written_by(
        [&](BIO* bio) { return PEM_write_bio_X509(bio, certificate.get()) == 1; });
    issued.private_key_pem = pem_written_by([&](BIO* bio) {
        return PEM_write_bio_PrivateKey(bio, key.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1;
    });
    ERR_clear_error();
    return issued;
}

[[nodiscard]] inline const unsigned char* pem_passphrase_bytes() noexcept {
    return reinterpret_cast<const unsigned char*>(kPemPassphrase.data());
}

[[nodiscard]] inline std::string encrypted_private_key(const PemCredentials& credentials) {
    const EvpPkeyHandle key = read_private_key(credentials.private_key_pem);
    if (!key)
        return {};
    return pem_written_by([&](BIO* bio) {
        return PEM_write_bio_PrivateKey(bio, key.get(), EVP_aes_256_cbc(), pem_passphrase_bytes(),
                                        static_cast<int>(kPemPassphrase.size()), nullptr,
                                        nullptr) == 1;
    });
}

[[nodiscard]] inline std::string encrypted_certificate(const PemCredentials& credentials) {
    const X509Handle certificate = read_certificate(credentials.certificate_pem);
    if (!certificate)
        return {};
    return pem_written_by([&](BIO* bio) {
        return PEM_ASN1_write_bio(CHECKED_I2D_OF(X509, i2d_X509), PEM_STRING_X509, bio,
                                  certificate.get(), EVP_aes_256_cbc(), pem_passphrase_bytes(),
                                  static_cast<int>(kPemPassphrase.size()), nullptr, nullptr) == 1;
    });
}

class PemFile {
public:
    PemFile(std::string_view label, std::string_view contents) {
        static std::atomic<unsigned> sequence{0};
        path_ = (std::filesystem::temp_directory_path() /
                 std::format("erikslund-http-test-listener-{}-{}-{}.pem", label, ::getpid(),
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

    // Rewrites the file in place, as an operator renewing material before reload_tls() would.
    [[nodiscard]] bool replace(std::string_view contents) const {
        std::ofstream out(path_, std::ios::binary | std::ios::trunc);
        out.write(contents.data(), static_cast<std::streamsize>(contents.size()));
        out.close();
        return static_cast<bool>(out);
    }

private:
    std::string path_;
};

[[nodiscard]] inline Listener tls_loopback_listener() {
    Listener listener;
    listener.bind_address = kLoopbackIpv4;
    listener.port = 0;
    listener.tls.enabled = true;
    listener.tls.certificate_chain_file = ERIKSLUND_HTTP_TEST_CERTIFICATE_FILE;
    listener.tls.private_key_file = ERIKSLUND_HTTP_TEST_PRIVATE_KEY_FILE;
    return listener;
}

[[nodiscard]] inline ServerOptions options_serving(Listener listener) {
    ServerOptions options = loopback_options();
    options.listeners.clear();
    options.listeners.push_back(std::move(listener));
    return options;
}

} // namespace erikslund::http::test

#endif // ERIKSLUND_HTTP_TLS
