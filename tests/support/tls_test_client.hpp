#pragma once
#include "erikslund/http/build_config.hpp"

#if ERIKSLUND_HTTP_TLS

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <sys/socket.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

namespace erikslund::http::test {

struct TlsClientOptions {
    std::string alpn_protocol{};
    std::string server_name = "localhost";
    int minimum_version = 0;
    int maximum_version = 0;
    std::string certificate_file{};
    std::string private_key_file{};

    // Borrowed for the duration of connect().
    SSL_SESSION* session_to_resume = nullptr;

    bool offers_session_tickets = true;

    std::string group_list{};

    // TLS 1.3 suites in OpenSSL's colon-separated syntax; empty keeps OpenSSL's defaults.
    std::string cipher_suites{};

    // What the client accepts from the server, and what it signs its own certificate with.
    std::string signature_algorithms{};
    std::string client_signature_algorithms{};

    // Offers psk_ke beside psk_dhe_ke, inviting the server to resume without a key exchange.
    bool offers_resumption_without_key_exchange = false;

    std::string early_data{};
};

// TLS 1.3 key_share extension type, RFC 8446 section 4.2.
inline constexpr unsigned kKeyShareExtensionType = 0x0033;

// ServerHello layout up to its extensions, RFC 8446 section 4.1.3.
inline constexpr size_t kHandshakeHeaderBytes = 4;
inline constexpr size_t kLegacyVersionBytes = 2;
inline constexpr size_t kServerRandomBytes = 32;
inline constexpr size_t kSessionIdLengthBytes = 1;
inline constexpr size_t kCipherSuiteBytes = 2;
inline constexpr size_t kCompressionMethodBytes = 1;
inline constexpr size_t kExtensionsLengthBytes = 2;
inline constexpr size_t kExtensionTypeBytes = 2;
inline constexpr size_t kExtensionLengthBytes = 2;
inline constexpr unsigned kBitsPerByte = 8;

[[nodiscard]] constexpr size_t read_big_endian_u16(const unsigned char* bytes) noexcept {
    return (static_cast<size_t>(bytes[0]) << kBitsPerByte) | bytes[1];
}

// Whether a ServerHello message carries key_share; nullopt when it is too short to tell.
[[nodiscard]] inline std::optional<bool> server_hello_has_key_share(
    std::span<const unsigned char> message) noexcept {
    size_t offset = kHandshakeHeaderBytes + kLegacyVersionBytes + kServerRandomBytes;
    if (offset + kSessionIdLengthBytes > message.size())
        return std::nullopt;
    offset += kSessionIdLengthBytes + message[offset] + kCipherSuiteBytes + kCompressionMethodBytes;
    if (offset + kExtensionsLengthBytes > message.size())
        return std::nullopt;
    const size_t end = offset + kExtensionsLengthBytes + read_big_endian_u16(&message[offset]);
    if (end > message.size())
        return std::nullopt;
    offset += kExtensionsLengthBytes;
    while (offset + kExtensionTypeBytes + kExtensionLengthBytes <= end) {
        if (read_big_endian_u16(&message[offset]) == kKeyShareExtensionType)
            return true;
        offset += kExtensionTypeBytes + kExtensionLengthBytes +
                  read_big_endian_u16(&message[offset + kExtensionTypeBytes]);
    }
    return false;
}

// A stream that ends without close_notify may have lost its tail, however complete it looks.
enum class TlsReadOutcome : uint8_t { Data, WouldBlock, CleanClose, Truncated };

class TlsTestClient {
public:
    TlsTestClient() = default;
    ~TlsTestClient() { close(); }
    TlsTestClient(const TlsTestClient&) = delete("an SSL session is unique");
    TlsTestClient& operator=(const TlsTestClient&) = delete("an SSL session is unique");
    TlsTestClient(TlsTestClient&& other) noexcept
        : context_(std::exchange(other.context_, nullptr)),
          ssl_(std::exchange(other.ssl_, nullptr)), alpn_(std::move(other.alpn_)),
          error_(std::move(other.error_)),
          stream_end_(std::exchange(other.stream_end_, TlsReadOutcome::Data)),
          server_hello_key_share_(std::exchange(other.server_hello_key_share_, std::nullopt)) {}
    TlsTestClient& operator=(TlsTestClient&& other) noexcept {
        if (this != &other) {
            close();
            context_ = std::exchange(other.context_, nullptr);
            ssl_ = std::exchange(other.ssl_, nullptr);
            alpn_ = std::move(other.alpn_);
            error_ = std::move(other.error_);
            stream_end_ = std::exchange(other.stream_end_, TlsReadOutcome::Data);
            server_hello_key_share_ = std::exchange(other.server_hello_key_share_, std::nullopt);
        }
        return *this;
    }

    template <class ApplyDeadline>
    [[nodiscard]] bool connect(int fd, const TlsClientOptions& options,
                               std::chrono::steady_clock::time_point deadline,
                               ApplyDeadline apply_deadline) {
        close();
        error_.clear();
        alpn_.clear();
        stream_end_ = TlsReadOutcome::Data;
        context_ = SSL_CTX_new(TLS_client_method());
        if (context_ == nullptr)
            return fail("SSL_CTX_new");
        SSL_CTX_set_verify(context_, SSL_VERIFY_NONE, nullptr);
        if (options.minimum_version != 0 &&
            SSL_CTX_set_min_proto_version(context_, options.minimum_version) != 1)
            return fail("SSL_CTX_set_min_proto_version");
        if (options.maximum_version != 0 &&
            SSL_CTX_set_max_proto_version(context_, options.maximum_version) != 1)
            return fail("SSL_CTX_set_max_proto_version");
        if (!options.certificate_file.empty()) {
            if (SSL_CTX_use_certificate_chain_file(context_, options.certificate_file.c_str()) != 1)
                return fail("SSL_CTX_use_certificate_chain_file");
            if (SSL_CTX_use_PrivateKey_file(context_, options.private_key_file.c_str(),
                                            SSL_FILETYPE_PEM) != 1)
                return fail("SSL_CTX_use_PrivateKey_file");
        }
        if (!options.offers_session_tickets)
            SSL_CTX_set_options(context_, SSL_OP_NO_TICKET);
        if (!options.group_list.empty() &&
            SSL_CTX_set1_groups_list(context_, options.group_list.c_str()) != 1)
            return fail("SSL_CTX_set1_groups_list");
        if (!options.cipher_suites.empty() &&
            SSL_CTX_set_ciphersuites(context_, options.cipher_suites.c_str()) != 1)
            return fail("SSL_CTX_set_ciphersuites");
        if (!options.signature_algorithms.empty() &&
            SSL_CTX_set1_sigalgs_list(context_, options.signature_algorithms.c_str()) != 1)
            return fail("SSL_CTX_set1_sigalgs_list");
        if (!options.client_signature_algorithms.empty() &&
            SSL_CTX_set1_client_sigalgs_list(context_,
                                             options.client_signature_algorithms.c_str()) != 1)
            return fail("SSL_CTX_set1_client_sigalgs_list");
        if (options.offers_resumption_without_key_exchange)
            SSL_CTX_set_options(context_, SSL_OP_ALLOW_NO_DHE_KEX);
        ssl_ = SSL_new(context_);
        if (ssl_ == nullptr)
            return fail("SSL_new");
        server_hello_key_share_.reset();
        SSL_set_msg_callback(ssl_, &record_server_hello);
        SSL_set_msg_callback_arg(ssl_, this);
        const ServerHelloWatch watch{ssl_};
        if (options.session_to_resume != nullptr &&
            SSL_set_session(ssl_, options.session_to_resume) != 1)
            return fail("SSL_set_session");
        if (!options.alpn_protocol.empty()) {
            constexpr size_t kMaxAlpnNameBytes = 255;
            if (options.alpn_protocol.size() > kMaxAlpnNameBytes)
                return fail("the ALPN name is longer than one length byte can describe");
            std::string wire(1, static_cast<char>(options.alpn_protocol.size()));
            wire += options.alpn_protocol;
            if (SSL_set_alpn_protos(ssl_, reinterpret_cast<const unsigned char*>(wire.data()),
                                    static_cast<unsigned int>(wire.size())) != 0)
                return fail("SSL_set_alpn_protos");
        }
        if (!options.server_name.empty())
            static_cast<void>(SSL_set_tlsext_host_name(ssl_, options.server_name.c_str()));
        if (SSL_set_fd(ssl_, fd) != 1)
            return fail("SSL_set_fd");
        if (!options.early_data.empty() &&
            !write_early_data(options.early_data, deadline, apply_deadline))
            return false;

        while (true) {
            if (!apply_deadline(SO_RCVTIMEO, deadline) ||
                !apply_deadline(SO_SNDTIMEO, deadline)) {
                error_ = "the TLS handshake did not finish before the deadline";
                return false;
            }
            ERR_clear_error();
            const int result = SSL_connect(ssl_);
            if (result == 1) {
                const unsigned char* protocol = nullptr;
                unsigned int protocol_length = 0;
                SSL_get0_alpn_selected(ssl_, &protocol, &protocol_length);
                if (protocol != nullptr && protocol_length > 0)
                    alpn_.assign(reinterpret_cast<const char*>(protocol), protocol_length);
                return true;
            }
            const int reason = SSL_get_error(ssl_, result);
            if (reason == SSL_ERROR_WANT_READ || reason == SSL_ERROR_WANT_WRITE)
                continue;
            return fail("SSL_connect");
        }
    }

    [[nodiscard]] TlsReadOutcome read(char* out, size_t capacity, size_t& received) noexcept {
        received = 0;
        ERR_clear_error();
        if (SSL_read_ex(ssl_, out, capacity, &received) == 1)
            return TlsReadOutcome::Data;
        const int reason = SSL_get_error(ssl_, 0);
        if (reason == SSL_ERROR_WANT_READ || reason == SSL_ERROR_WANT_WRITE ||
            (reason == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK)))
            return TlsReadOutcome::WouldBlock;
        if (reason == SSL_ERROR_ZERO_RETURN) {
            stream_end_ = TlsReadOutcome::CleanClose;
            return stream_end_;
        }
        capture_error("SSL_read_ex");
        stream_end_ = TlsReadOutcome::Truncated;
        return stream_end_;
    }

    [[nodiscard]] bool write(const char* data, size_t length, size_t& written) noexcept {
        written = 0;
        ERR_clear_error();
        if (SSL_write_ex(ssl_, data, length, &written) == 1)
            return true;
        capture_error("SSL_write_ex");
        return false;
    }

    void close() noexcept {
        if (ssl_ != nullptr) {
            static_cast<void>(SSL_shutdown(ssl_));
            SSL_free(ssl_);
            ssl_ = nullptr;
        }
        if (context_ != nullptr) {
            SSL_CTX_free(context_);
            context_ = nullptr;
        }
    }

    [[nodiscard]] bool is_active() const noexcept { return ssl_ != nullptr; }
    [[nodiscard]] std::string_view negotiated_alpn() const noexcept { return alpn_; }
    [[nodiscard]] std::string_view error() const noexcept { return error_; }

    [[nodiscard]] bool session_was_resumed() const noexcept {
        return ssl_ != nullptr && SSL_session_reused(ssl_) == 1;
    }

    [[nodiscard]] bool closed_with_close_notify() const noexcept {
        return stream_end_ == TlsReadOutcome::CleanClose;
    }

    [[nodiscard]] bool stream_was_truncated() const noexcept {
        return stream_end_ == TlsReadOutcome::Truncated;
    }

    [[nodiscard]] int negotiated_version() const noexcept {
        return ssl_ != nullptr ? SSL_version(ssl_) : 0;
    }

    [[nodiscard]] std::string negotiated_group() const {
        if (ssl_ == nullptr)
            return {};
        const char* const name = SSL_group_to_name(ssl_, SSL_get_negotiated_group(ssl_));
        return name != nullptr ? std::string(name) : std::string{};
    }

    [[nodiscard]] std::string negotiated_cipher() const {
        const SSL_CIPHER* const cipher = ssl_ != nullptr ? SSL_get_current_cipher(ssl_) : nullptr;
        return cipher != nullptr ? std::string(SSL_CIPHER_get_name(cipher)) : std::string{};
    }

    // Whether the last ServerHello carried key_share: a resumption without one ran no key exchange.
    [[nodiscard]] std::optional<bool> server_hello_had_key_share() const noexcept {
        return server_hello_key_share_;
    }

    [[nodiscard]] int early_data_status() const noexcept {
        return ssl_ != nullptr ? SSL_get_early_data_status(ssl_) : SSL_EARLY_DATA_NOT_SENT;
    }

    [[nodiscard]] std::vector<std::string> presented_certificate_subjects() const {
        std::vector<std::string> subjects;
        const STACK_OF(X509)* const chain =
            ssl_ != nullptr ? SSL_get_peer_cert_chain(ssl_) : nullptr;
        for (int index = 0; index < sk_X509_num(chain); ++index)
            subjects.push_back(name_text(X509_get_subject_name(sk_X509_value(chain, index))));
        return subjects;
    }

    [[nodiscard]] std::vector<std::string> advertised_client_authorities() const {
        std::vector<std::string> names;
        const STACK_OF(X509_NAME)* const received =
            ssl_ != nullptr ? SSL_get0_peer_CA_list(ssl_) : nullptr;
        for (int index = 0; index < sk_X509_NAME_num(received); ++index)
            names.push_back(name_text(sk_X509_NAME_value(received, index)));
        return names;
    }

    // Caller owns the reference. Tickets may arrive after the handshake.
    [[nodiscard]] SSL_SESSION* acquire_session() const noexcept {
        return ssl_ != nullptr ? SSL_get1_session(ssl_) : nullptr;
    }

private:
    // Unhooks the ServerHello watch as connect() returns: the hook holds this object's address.
    struct ServerHelloWatch {
        SSL* ssl;
        ~ServerHelloWatch() { SSL_set_msg_callback(ssl, nullptr); }
    };

    static void record_server_hello(int write_p, [[maybe_unused]] int version, int content_type,
                                    const void* buffer, size_t length, [[maybe_unused]] SSL* ssl,
                                    void* argument) {
        const auto* const message = static_cast<const unsigned char*>(buffer);
        if (write_p != 0 || content_type != SSL3_RT_HANDSHAKE || length == 0 ||
            message[0] != SSL3_MT_SERVER_HELLO)
            return;
        static_cast<TlsTestClient*>(argument)->server_hello_key_share_ =
            server_hello_has_key_share(std::span(message, length));
    }

    template <class ApplyDeadline>
    [[nodiscard]] bool write_early_data(std::string_view data,
                                        std::chrono::steady_clock::time_point deadline,
                                        ApplyDeadline apply_deadline) {
        while (true) {
            if (!apply_deadline(SO_RCVTIMEO, deadline) ||
                !apply_deadline(SO_SNDTIMEO, deadline)) {
                error_ = "the early data was not written before the deadline";
                return false;
            }
            ERR_clear_error();
            size_t written = 0;
            const int result = SSL_write_early_data(ssl_, data.data(), data.size(), &written);
            if (result == 1)
                return true;
            const int reason = SSL_get_error(ssl_, result);
            if (reason != SSL_ERROR_WANT_READ && reason != SSL_ERROR_WANT_WRITE)
                return fail("SSL_write_early_data");
        }
    }

    [[nodiscard]] static std::string name_text(const X509_NAME* name) {
        constexpr size_t kNameTextBytes = 256;
        std::array<char, kNameTextBytes> text{};
        return X509_NAME_oneline(name, text.data(), static_cast<int>(text.size())) != nullptr
                   ? std::string(text.data())
                   : std::string{};
    }

    void capture_error(std::string_view operation) noexcept {
        std::string detail;
        for (unsigned long code = ERR_get_error(); code != 0; code = ERR_get_error()) {
            std::array<char, 256> text{};
            ERR_error_string_n(code, text.data(), text.size());
            try {
                if (!detail.empty())
                    detail += "; ";
                detail += text.data();
            } catch (const std::exception&) {
                detail.clear();
            }
        }
        try {
            error_ = detail.empty() ? std::string(operation) : std::string(operation) + ": " + detail;
        } catch (const std::exception&) {
            error_.clear();
        }
    }
    [[nodiscard]] bool fail(std::string_view operation) {
        capture_error(operation);
        return false;
    }

    SSL_CTX* context_ = nullptr;
    SSL* ssl_ = nullptr;
    std::string alpn_;
    std::string error_;

    TlsReadOutcome stream_end_ = TlsReadOutcome::Data;
    std::optional<bool> server_hello_key_share_;
};

} // namespace erikslund::http::test

#endif
