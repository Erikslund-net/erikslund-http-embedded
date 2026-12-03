#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>

#include "erikslund/http/build_config.hpp"
#include "erikslund/http/tls.hpp"
#include "internal/transport.hpp"

struct ssl_ctx_st;

namespace erikslund::http::internal {

class Logger;

// Length-prefixed ALPN wire format.
inline constexpr std::string_view kAlpnHttp11Wire{"\x08http/1.1", 9};

inline constexpr std::string_view kAlpnHttp11Name = "http/1.1";

// Immutable after creation and safe to share across reactor threads.
class TlsContext {
public:
    ~TlsContext();
    TlsContext(const TlsContext&) = delete("an SSL_CTX has one owner; share the shared_ptr");
    TlsContext& operator=(const TlsContext&) = delete("an SSL_CTX has one owner");

    // Loads, validates, and hardens a context. Failures throw ServerError.
    [[nodiscard]] static std::shared_ptr<TlsContext> create(const TlsOptions& options,
                                                            Logger& logger);

    [[nodiscard]] std::optional<TlsTransport> make_transport(int fd) const;

    [[nodiscard]] std::chrono::system_clock::time_point certificate_not_after() const noexcept {
        return not_after_;
    }

    [[nodiscard]] bool requires_client_certificate() const noexcept {
        return requires_client_certificate_;
    }

    [[nodiscard]] bool requests_kernel_tls() const noexcept;

private:
    TlsContext() = default;

    ssl_ctx_st* context_ = nullptr;
    Logger* logger_ = nullptr;
    std::chrono::system_clock::time_point not_after_{};
    bool requires_client_certificate_ = false;
};

// Lock-free reload slot; shared ownership keeps old contexts alive for existing connections.
class TlsContextSlot {
public:
    TlsContextSlot() = default;
    explicit TlsContextSlot(std::shared_ptr<TlsContext> initial) : context_(std::move(initial)) {}

    [[nodiscard]] std::shared_ptr<TlsContext> load() const noexcept {
        return context_.load(std::memory_order_acquire);
    }

    // Bump AFTER the swap: a reader then never pairs a new generation with an old context.
    void store(std::shared_ptr<TlsContext> context) noexcept {
        context_.store(std::move(context), std::memory_order_release);
        generation_.fetch_add(1, std::memory_order_release);
    }

    // Read BEFORE load(): a connection then carries a generation no newer than its context.
    [[nodiscard]] uint64_t generation() const noexcept {
        return generation_.load(std::memory_order_acquire);
    }

    [[nodiscard]] bool empty() const noexcept { return load() == nullptr; }

private:
    std::atomic<std::shared_ptr<TlsContext>> context_;
    std::atomic<uint64_t> generation_{0};
};

// Seconds until a verified client's chain or a CRL covering it expires; zero when unreadable.
// A resumption answers from its ticket, so it ends when its full handshake's connection would.
[[nodiscard]] std::chrono::seconds client_verification_time_left(ssl_st* ssl) noexcept;

} // namespace erikslund::http::internal
