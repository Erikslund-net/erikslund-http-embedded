#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <inplace_vector>
#include <memory>
#include <optional>
#include <string>

#include "erikslund/http/cidr.hpp"
#include "erikslund/http/peer_address.hpp"
#include "erikslund/http/request.hpp"
#include "erikslund/http/response.hpp"
#include "erikslund/http/router.hpp"
#include "erikslund/http/server.hpp"
#include "erikslund/http/status.hpp"
#include "internal/buffer.hpp"
#include "internal/request_parser.hpp"
#include "internal/server_state.hpp"
#include "internal/transport.hpp"
#include "internal/unique_fd.hpp"

namespace erikslund::http::internal {

class Reactor;
class ServerMetrics;
class TlsContextSlot;

inline constexpr unsigned kMaxStreamPullsPerStep = 8;

inline constexpr unsigned kMaxPipelinedRequestsPerStep = 8;

enum class ConnectionState : uint8_t {
    Handshaking,
    ReadingHeaders,
    ReadingBody,
    Writing,
    Streaming,
    Closing,
};

// DeadlineOnly leaves epoll entirely: only the connection's deadline wakes it again.
enum class EpollInterest : uint8_t { Done, Quiescent, Read, Write, ReadWrite, DeadlineOnly };

// Owned and accessed exclusively by one Reactor. Cross-thread stream notifications reach the
// reactor's eventfd and never touch this object.
class Connection {
public:
    Connection(UniqueFd fd, PeerAddress peer, Transport transport, Reactor& reactor,
               const Router& router, const ServerOptions& options, const Listener& listener,
               ServerMetrics* metrics, ConnectionAdmission admission);
    ~Connection();
    Connection(const Connection&) = delete("a Connection owns its descriptor and buffers");
    Connection& operator=(const Connection&) = delete("a Connection owns its descriptor");

    [[nodiscard]] EpollInterest step(uint32_t epoll_events);

    [[nodiscard]] EpollInterest on_deadline_expired();

    // The phase deadline, or the client certificate's expiry when that comes first.
    [[nodiscard]] std::chrono::steady_clock::time_point deadline() const noexcept {
        return std::min(deadline_, certificate_expires_at_);
    }

    // Marks a connection on a listener that verifies clients; a later reload of slot retires it.
    void follow_tls_reloads(const TlsContextSlot& slot, uint64_t generation) noexcept {
        tls_slot_ = &slot;
        tls_generation_ = generation;
    }

    [[nodiscard]] bool tls_reloaded_since_accept() const noexcept;

    // Ends after the current response. Idle connections close now; a stream stops taking events
    // at once and closes once what it had queued is sent.
    [[nodiscard]] EpollInterest retire();

    [[nodiscard]] ConnectionState state() const noexcept { return state_; }
    [[nodiscard]] int fd() const noexcept { return fd_.get(); }
    [[nodiscard]] const PeerAddress& peer() const noexcept { return peer_; }

    // Orderly close: a TCP connection lingers in Closing until its peer has acknowledged the send
    // queue, or write_timeout resets it. Its slot stays held, and displaceable, meanwhile.
    void begin_close() noexcept;

    // Abortive close for timeouts and displacement: bytes a TCP peer has not acknowledged are reset
    // rather than left to the kernel. A Unix socket leaves no orphan, so it closes in order.
    // Returns Done.
    [[nodiscard]] EpollInterest close_without_linger() noexcept;

    void close_after_response() noexcept { close_after_response_ = true; }

    [[nodiscard]] EpollInterest on_stream_notified();

    [[nodiscard]] bool is_streaming() const noexcept { return state_ == ConnectionState::Streaming; }

    [[nodiscard]] bool evicted() const noexcept { return admission_.evicted(); }

    // Another request took this one's budget while it was still arriving.
    [[nodiscard]] bool reading_into_reclaimed_budget() const noexcept;

    // Answers 408 and closes, freeing the read buffer first.
    [[nodiscard]] EpollInterest answer_reclaimed_reservation();

private:
    [[nodiscard]] EpollInterest drive_handshake();
    [[nodiscard]] EpollInterest drive_read_headers();
    [[nodiscard]] EpollInterest drive_read_body();
    [[nodiscard]] EpollInterest drive_write();
    [[nodiscard]] EpollInterest drive_stream();
    [[nodiscard]] EpollInterest drive_close();

    [[nodiscard]] bool adopt_parsed_request(ParsedRequest parsed);
    void dispatch_and_serialize();

    // Sends nothing when the peer has not sent any bytes.
    void serialize_error(Status status);

    [[nodiscard]] bool make_read_room(size_t writable_bytes, size_t target_capacity);

    [[nodiscard]] EpollInterest refuse_for_lack_of_memory();

    void reclaim_read_buffer();

    void enter_state(ConnectionState next) noexcept;
    void arm_deadline(std::chrono::milliseconds budget) noexcept;

    // Idempotent.
    void release_stream_source() noexcept;

    // Takes what the stream has queued, then detaches it, as a displaced subscriber stops at once.
    void detach_retired_stream();

    [[nodiscard]] std::chrono::milliseconds stream_liveness_budget() const noexcept;
    void arm_stream_liveness_deadline() noexcept;
    void note_stream_peer_progress() noexcept;

    void note_write_progress() noexcept;
    void note_blocked_write() noexcept;

    // Marks the slot stalled once its send queue has not shrunk for first_byte_timeout.
    void judge_peer_progress() noexcept;

    void arm_linger_check() noexcept;

    UniqueFd fd_;
    PeerAddress peer_;
    Transport transport_;
    ConnectionAdmission admission_;

    // Non-owning; all outlive this connection.
    Reactor* reactor_ = nullptr;
    const Router* router_ = nullptr;
    const ServerOptions* options_ = nullptr;
    const Listener* listener_ = nullptr;
    ServerMetrics* metrics_ = nullptr;

    // Null unless the listener verifies clients, and again once retirement has begun.
    const TlsContextSlot* tls_slot_ = nullptr;
    uint64_t tls_generation_ = 0;

    // Never, until a handshake verifies a client certificate.
    std::chrono::steady_clock::time_point certificate_expires_at_ =
        std::chrono::steady_clock::time_point::max();

    // Grows into mappings, so a freed body returns its pages whatever the reactor's malloc arena
    // still holds. Resident request memory then follows the buffered-request budget.
    Buffer read_buffer_;
    Buffer write_buffer_;

    RequestParser request_parser_;
    Request request_;

    // Keeps borrowed response views valid through the write.
    std::optional<Response> pending_response_;

    // Stable storage referenced by write_vectors_ during compressed writes.
    std::string compressed_body_;

    std::inplace_vector<iovec, kMaxWriteVectors> write_vectors_;
    size_t write_offset_ = 0;

    // Possession begins before attachment so every exit path can release the source.
    std::shared_ptr<StreamSource> stream_;
    std::shared_ptr<StreamNotifier> notifier_;

    // Kept apart from write_buffer_: a blocked TLS write must be retried from the same address.
    std::string retired_stream_batch_;

    std::chrono::steady_clock::time_point deadline_{};
    std::chrono::steady_clock::time_point request_deadline_{};

    std::chrono::steady_clock::time_point stream_peer_progress_at_{};
    size_t stream_send_queue_after_write_ = 0;

    // write_timeout from entering Writing or Closing; deadline_ may wake earlier to judge progress.
    std::chrono::steady_clock::time_point phase_deadline_{};

    std::chrono::steady_clock::time_point write_progress_at_{};
    size_t send_queue_at_last_block_ = 0;

    unsigned requests_served_ = 0;
    ConnectionState state_ = ConnectionState::Handshaking;

    bool saw_any_bytes_ = false;
    bool stream_waiting_for_write_progress_ = false;
    bool close_after_response_ = false;
    bool write_stalled_ = false;
    bool peer_finished_sending_ = false;

    // Set once the send queue was seen empty at close, so the destructor need not reset it.
    bool closed_with_empty_queue_ = false;
};

} // namespace erikslund::http::internal
