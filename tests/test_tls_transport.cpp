#include "erikslund/http/build_config.hpp"

#if ERIKSLUND_HTTP_TLS

#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <string>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <doctest/doctest.h>

#include "internal/logger.hpp"
#include "internal/transport.hpp"

namespace erikslund::http::internal {
namespace {

using SslContext = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
using SslSession = std::unique_ptr<SSL, decltype(&SSL_free)>;

class TlsPair {
public:
    TlsPair() {
        const SslContext server_context(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
        const SslContext client_context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
        REQUIRE(server_context);
        REQUIRE(client_context);
        REQUIRE(SSL_CTX_use_certificate_chain_file(
                    server_context.get(), ERIKSLUND_HTTP_TEST_CERTIFICATE_FILE) == 1);
        REQUIRE(SSL_CTX_use_PrivateKey_file(server_context.get(),
                                            ERIKSLUND_HTTP_TEST_PRIVATE_KEY_FILE,
                                            SSL_FILETYPE_PEM) == 1);

        SslSession server_session(SSL_new(server_context.get()), SSL_free);
        client.reset(SSL_new(client_context.get()));
        REQUIRE(server_session);
        REQUIRE(client);

        BIO* server_bio = nullptr;
        BIO* client_bio = nullptr;
        REQUIRE(BIO_new_bio_pair(&server_bio, 1'024, &client_bio, 1'024) == 1);
        SSL_set_bio(server_session.get(), server_bio, server_bio);
        SSL_set_bio(client.get(), client_bio, client_bio);
        SSL_set_accept_state(server_session.get());
        SSL_set_connect_state(client.get());
        server.emplace(-1, server_session.release(), logger);

        for (unsigned pass = 0; pass < 128; ++pass) {
            const TransportResult accepted = server->handshake();
            REQUIRE_FALSE(accepted.is_terminal());
            ERR_clear_error();
            const int connected = SSL_connect(client.get());
            if (connected != 1) {
                const int error = SSL_get_error(client.get(), connected);
                REQUIRE((error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE));
            }
            if (accepted.status == TransportStatus::Ok && connected == 1)
                return;
        }
        FAIL("TLS handshake did not complete");
    }

    Logger logger{LogSink{}};
    SslSession client{nullptr, SSL_free};
    std::optional<TlsTransport> server;
};

} // namespace

TEST_CASE("TLS writes stay bounded and preserve bytes across stalled retries") {
    bool vectored = false;
    SUBCASE("a contiguous body") { vectored = false; }
    SUBCASE("headers and body in separate vectors") { vectored = true; }

    TlsPair pair;
    std::string payload(kTlsWriteChunkBytes * 5 + 321, '\0');
    for (size_t index = 0; index < payload.size(); ++index)
        payload[index] = static_cast<char>(index % 251);

    constexpr size_t header_bytes = 37;
    std::string received;
    std::array<char, kTlsWriteChunkBytes> read_buffer{};
    size_t offset = 0;
    bool stalled = false;
    for (unsigned pass = 0; pass < 1'024 && received.size() < payload.size(); ++pass) {
        if (offset < payload.size()) {
            TransportResult written;
            if (vectored) {
                std::array<iovec, 3> vectors{};
                if (offset < header_bytes) {
                    vectors[1] = iovec{payload.data() + offset, header_bytes - offset};
                    vectors[2] =
                        iovec{payload.data() + header_bytes, payload.size() - header_bytes};
                } else {
                    vectors[2] = iovec{payload.data() + offset, payload.size() - offset};
                }
                written = pair.server->writev(vectors);
            } else {
                written = pair.server->write(
                    std::span<const char>(payload.data() + offset, payload.size() - offset));
            }
            REQUIRE_FALSE(written.is_terminal());
            if (written.is_blocked()) {
                stalled = true;
            } else {
                REQUIRE(written.bytes > 0);
                REQUIRE(written.bytes <= kTlsWriteChunkBytes);
                offset += written.bytes;
            }
        }

        ERR_clear_error();
        size_t bytes = 0;
        const int result = SSL_read_ex(pair.client.get(), read_buffer.data(), read_buffer.size(),
                                       &bytes);
        if (result == 1) {
            received.append(read_buffer.data(), bytes);
        } else {
            const int error = SSL_get_error(pair.client.get(), result);
            REQUIRE((error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE));
        }
    }

    CHECK(stalled);
    CHECK(offset == payload.size());
    CHECK(received == payload);
}

} // namespace erikslund::http::internal

#endif
