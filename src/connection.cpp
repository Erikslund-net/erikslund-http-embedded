#include "internal/connection.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <expected>
#include <inplace_vector>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include <sys/epoll.h>
#include <sys/uio.h>

#include "erikslund/http/contracts.hpp"
#include "erikslund/http/method.hpp"
#include "erikslund/http/status.hpp"
#include "internal/reactor.hpp"
#include "internal/response_encoder.hpp"
#include "internal/server_metrics.hpp"
#include "internal/socket.hpp"
#include "internal/tls_context.hpp"

namespace erikslund::http::internal {
namespace {

// Drives a phase with no readiness to report, the way a spurious wakeup would.
constexpr uint32_t kNoEpollEvents = 0;

constexpr size_t kReadChunkBytes = 4'096;

constexpr size_t kAnyReadRoom = 1;

constexpr unsigned kCloseDrainPasses = 4;
constexpr size_t kCloseDrainChunkBytes = 1'024;

// An acknowledgement wakes nothing, so a lingering close polls its send queue this often.
constexpr std::chrono::milliseconds kLingerCheckInterval{100};

[[nodiscard]] std::chrono::steady_clock::time_point now() noexcept {
    return std::chrono::steady_clock::now();
}

[[nodiscard]] std::string& stream_scratch() {
    static thread_local std::string scratch;
    return scratch;
}

[[nodiscard]] constexpr size_t saturating_add(size_t left, size_t right) noexcept {
    const size_t available = std::numeric_limits<size_t>::max() - left;
    return right > available ? std::numeric_limits<size_t>::max() : left + right;
}

// Saturates both ways: a lifetime of centuries or one long past must not overflow the clock.
[[nodiscard]] std::chrono::steady_clock::time_point moment_after(
    std::chrono::seconds time_left) noexcept {
    const std::chrono::steady_clock::time_point moment = now();
    if (time_left <= std::chrono::seconds::zero())
        return moment;
    const auto room =
        std::chrono::floor<std::chrono::seconds>(std::chrono::steady_clock::time_point::max() -
                                                 moment);
    return time_left < room ? moment + time_left : std::chrono::steady_clock::time_point::max();
}

} // namespace

Connection::Connection(UniqueFd fd, PeerAddress peer, Transport transport, Reactor& reactor,
                       const Router& router, const ServerOptions& options, const Listener& listener,
                       ServerMetrics* metrics, ConnectionAdmission admission)
    : fd_(std::move(fd)), peer_(peer), transport_(std::move(transport)),
      admission_(std::move(admission)), reactor_(&reactor), router_(&router), options_(&options),
      listener_(&listener), metrics_(metrics),
      read_buffer_(kInitialBufferBytes, BufferGrowth::Mapped), write_buffer_(kInitialBufferBytes) {
    request_.set_peer(peer_);
    request_.set_secure(transport_is_secure(transport_));
    enter_state(ConnectionState::Handshaking);
}

Connection::~Connection() {
    release_stream_source();
    // Reset whatever the peer never acknowledged, so no orphaned socket keeps it in the kernel.
    if (!closed_with_empty_queue_ && !peer_.is_unix && !send_queue_empty(fd_.get()))
        static_cast<void>(reset_on_close(fd_.get()));
    // Count a displacement here, once, whichever path closed the displaced connection.
    if (metrics_ != nullptr && admission_.evicted())
        metrics_->connection_rejected(ConnectionRejection::Evicted);
}

EpollInterest Connection::step(uint32_t epoll_events) {
    // ERR is terminal: the kernel already dropped the connection and its queue.
    if ((epoll_events & static_cast<uint32_t>(EPOLLERR)) != 0)
        return EpollInterest::Done;
    // HUP is terminal too, except in Closing, where it is the peer's half of an orderly close.
    if ((epoll_events & static_cast<uint32_t>(EPOLLHUP)) != 0 && state_ != ConnectionState::Closing)
        return EpollInterest::Done;

    // RDHUP is not terminal: it closes only the peer's write side, so a response may still leave.
    switch (state_) {
    case ConnectionState::Handshaking:
        return drive_handshake();
    case ConnectionState::ReadingHeaders:
        return drive_read_headers();
    case ConnectionState::ReadingBody: {
        const EpollInterest interest = drive_read_body();
        // TLS can buffer a pipeline even when the request buffer is empty.
        if (state_ == ConnectionState::ReadingHeaders)
            return drive_read_headers();
        return interest;
    }
    case ConnectionState::Writing: {
        const EpollInterest interest = drive_write();
        if (state_ == ConnectionState::ReadingHeaders)
            return drive_read_headers();
        return interest;
    }
    case ConnectionState::Streaming:
        if ((epoll_events & static_cast<uint32_t>(EPOLLRDHUP)) != 0) {
            begin_close();
            return drive_close();
        }
        return drive_stream();
    case ConnectionState::Closing:
        return drive_close();
    }
    return EpollInterest::Done;
}

EpollInterest Connection::drive_handshake() {
    const TransportResult result = transport_handshake(transport_);
    switch (result.status) {
    case TransportStatus::Ok:
        if (transport_is_secure(transport_) && metrics_ != nullptr)
            metrics_->tls_handshake_completed();
        request_.set_secure(transport_is_secure(transport_));
        // A verified client retires its connection when its chain or a CRL covering it expires.
        if (const std::optional<std::chrono::seconds> time_left =
                transport_peer_certificate_time_left(transport_))
            certificate_expires_at_ = moment_after(*time_left);
        enter_state(ConnectionState::ReadingHeaders);
        return drive_read_headers();
    case TransportStatus::WantRead:
        return EpollInterest::Read;
    case TransportStatus::WantWrite:
        return EpollInterest::Write;
    case TransportStatus::Closed:
    case TransportStatus::Error:
        if (transport_is_secure(transport_) && metrics_ != nullptr)
            metrics_->tls_handshake_failed();
        return EpollInterest::Done;
    }
    return EpollInterest::Done;
}

EpollInterest Connection::drive_read_headers() {
    const RequestLimits& limits = options_->limits;

    const unsigned pipeline_budget = reactor_->pipeline_budget();
    for (unsigned pass = 0; pass < pipeline_budget; ++pass) {
        bool body_pending = false;

        while (true) {
            // Another request owns this one's budget now, so read no more of it.
            if (admission_.reservation_reclaimed())
                return answer_reclaimed_reservation();
            const std::string_view buffered = read_buffer_.readable();
            if (!buffered.empty()) {
                std::expected<ParsedRequest, ParseError> parsed =
                    request_parser_.parse(buffered, limits);
                if (parsed.has_value()) {
                    if (!adopt_parsed_request(std::move(*parsed)))
                        return close_without_linger();
                    // The last bytes can race a reclaim, which ends the request with 408 too.
                    if (admission_.reservation_reclaimed())
                        return answer_reclaimed_reservation();
                    dispatch_and_serialize();
                    enter_state(ConnectionState::Writing);
                    break;
                }

                const ParseError error = parsed.error();
                if (error != ParseError::NeedsMoreData) {
                    if (metrics_ != nullptr)
                        metrics_->connection_rejected(ConnectionRejection::Parse);
                    serialize_error(status_for(error));
                    enter_state(ConnectionState::Writing);
                    break;
                }

                if (request_parser_.waiting_for_body()) {
                    enter_state(ConnectionState::ReadingBody);
                    body_pending = true;
                    break;
                }
            }

            if (!make_read_room(kAnyReadRoom,
                                std::max(read_buffer_.size() + kReadChunkBytes,
                                         read_buffer_.capacity() * kBufferGrowthFactor)))
                return refuse_for_lack_of_memory();

            const std::span<char> tail = read_buffer_.writable_tail(kAnyReadRoom);
            const TransportResult result = transport_read(transport_, tail);
            if (result.status == TransportStatus::WantRead)
                return EpollInterest::Read;
            if (result.status == TransportStatus::WantWrite)
                return EpollInterest::Write;
            if (result.is_terminal() || result.bytes == 0) {
                // Remember the peer's end, so the close never reads past it.
                if (result.status == TransportStatus::Closed)
                    peer_finished_sending_ = true;
                begin_close();
                return drive_close();
            }

            read_buffer_.commit(result.bytes);
            admission_.note_received_bytes(result.bytes);
            if (!saw_any_bytes_) {
                saw_any_bytes_ = true;
                // The first byte starts the absolute slowloris budget.
                request_deadline_ = now() + options_->request_deadline;
                arm_deadline(options_->header_timeout);
            }
        }

        const EpollInterest interest = body_pending ? drive_read_body() : drive_write();
        if (state_ != ConnectionState::ReadingHeaders)
            return interest;
    }

    if (!read_buffer_.empty() || transport_is_secure(transport_))
        return EpollInterest::ReadWrite;
    return EpollInterest::Read;
}

EpollInterest Connection::drive_read_body() {
    const RequestLimits& limits = options_->limits;

    while (true) {
        // Another request owns this one's budget now, so read no more of it.
        if (admission_.reservation_reclaimed())
            return answer_reclaimed_reservation();
        const std::string_view buffered = read_buffer_.readable();
        std::expected<ParsedRequest, ParseError> parsed = request_parser_.parse(buffered, limits);
        if (parsed.has_value()) {
            if (!adopt_parsed_request(std::move(*parsed)))
                return close_without_linger();
            // The last bytes can race a reclaim, which ends the request with 408 too.
            if (admission_.reservation_reclaimed())
                return answer_reclaimed_reservation();
            dispatch_and_serialize();
            enter_state(ConnectionState::Writing);
            return drive_write();
        }

        const ParseError error = parsed.error();
        if (error != ParseError::NeedsMoreData) {
            if (metrics_ != nullptr)
                metrics_->connection_rejected(ConnectionRejection::Parse);
            serialize_error(status_for(error));
            enter_state(ConnectionState::Writing);
            return drive_write();
        }

        const size_t missing = request_parser_.body_bytes_missing(buffered.size());
        if (!make_read_room(missing, saturating_add(buffered.size(), missing)))
            return refuse_for_lack_of_memory();

        const std::span<char> tail = read_buffer_.writable_tail(missing);
        const TransportResult result = transport_read(transport_, tail);
        if (result.status == TransportStatus::WantRead)
            return EpollInterest::Read;
        if (result.status == TransportStatus::WantWrite)
            return EpollInterest::Write;
        if (result.is_terminal() || result.bytes == 0) {
            // Remember the peer's end, so the close never reads past it.
            if (result.status == TransportStatus::Closed)
                peer_finished_sending_ = true;
            begin_close();
            return drive_close();
        }
        read_buffer_.commit(result.bytes);
        admission_.note_received_bytes(result.bytes);
    }
}

bool Connection::adopt_parsed_request(ParsedRequest parsed) {
    admission_.mark_serving();
    if (admission_.evicted())
        return false;
    const size_t consumed = parsed.consumed_bytes;
    request_ = std::move(parsed.request);
    request_.set_peer(peer_);
    request_.set_secure(transport_is_secure(transport_));
    request_.set_received_at(now());
    read_buffer_.consume(consumed);
    if (std::optional<std::string> subject = transport_peer_certificate_subject(transport_))
        request_.set_client_certificate_subject(std::move(*subject));
    return true;
}

EpollInterest Connection::drive_write() {
    size_t pending_bytes = 0;
    for (const iovec& entry : write_vectors_)
        pending_bytes += entry.iov_len;

    while (write_offset_ < pending_bytes) {
        // Keep buffer addresses stable across OpenSSL write retries.
        std::inplace_vector<iovec, kMaxWriteVectors> batch;
        size_t skipped = write_offset_;
        for (const iovec& entry : write_vectors_) {
            if (skipped >= entry.iov_len) {
                skipped -= entry.iov_len;
                continue;
            }
            iovec piece = entry;
            piece.iov_base = static_cast<char*>(piece.iov_base) + skipped;
            piece.iov_len -= skipped;
            skipped = 0;
            batch.push_back(piece);
        }
        if (batch.empty())
            break;

        const TransportResult result = transport_writev(transport_, std::span<const iovec>(batch));
        if (result.is_terminal())
            return EpollInterest::Done;
        if (result.is_blocked() || result.bytes == 0) {
            note_blocked_write();
            return result.status == TransportStatus::WantRead ? EpollInterest::Read
                                                              : EpollInterest::Write;
        }

        note_write_progress();
        write_offset_ += result.bytes;
        if (metrics_ != nullptr)
            metrics_->bytes_written(result.bytes);
    }

    // Attach streams after their head is written; HEAD discards without attaching.
    const bool streaming = pending_response_.has_value() && pending_response_->is_stream();
    if (streaming && stream_ && !close_after_response_ && request_.method() != Method::Head) {
        write_vectors_.clear();
        write_offset_ = 0;
        reclaim_response_buffers(write_buffer_, compressed_body_);
        pending_response_.reset();
        // A stream outlives its request, and that request's views borrow the read buffer.
        request_.reset();
        reclaim_read_buffer();
        notifier_ = reactor_->make_notifier(fd_.get());
        try {
            stream_->on_attached(notifier_);
        } catch (...) {
            begin_close();
            return drive_close();
        }
        enter_state(ConnectionState::Streaming);
        return drive_stream();
    }

    const Status answered =
        pending_response_.has_value() ? pending_response_->status() : Status::InternalServerError;
    if (metrics_ != nullptr) {
        std::optional<std::chrono::duration<double>> service_time;
        if (request_.received_at() != std::chrono::steady_clock::time_point{})
            service_time = now() - request_.received_at();
        metrics_->response_completed(answered, service_time);
    }

    ++requests_served_;
    release_stream_source();
    pending_response_.reset();
    write_vectors_.clear();
    write_offset_ = 0;
    reclaim_response_buffers(write_buffer_, compressed_body_);

    // Error responses and streams converge here with keep_alive disabled.
    // A reclaimed connection closes too: its budget never comes back, so it could not grow again.
    const bool keep_alive =
        !close_after_response_ && !streaming && request_.keep_alive() &&
        requests_served_ < options_->max_requests_per_connection &&
        !admission_.reservation_reclaimed();
    if (!keep_alive) {
        begin_close();
        return drive_close();
    }

    request_.reset();
    reclaim_read_buffer();
    saw_any_bytes_ = !read_buffer_.empty();
    admission_.mark_idle();
    request_deadline_ = saw_any_bytes_ ? now() + options_->request_deadline
                                       : std::chrono::steady_clock::time_point{};
    enter_state(ConnectionState::ReadingHeaders);
    return EpollInterest::Read;
}

EpollInterest Connection::drive_stream() {
    ERIKSLUND_HTTP_ASSERT(state_ == ConnectionState::Streaming);

    unsigned pulls_this_step = 0;
    while (true) {
        size_t pending_bytes = 0;
        for (const iovec& entry : write_vectors_)
            pending_bytes += entry.iov_len;

        while (write_offset_ < pending_bytes) {
            std::inplace_vector<iovec, kMaxWriteVectors> batch;
            size_t skipped = write_offset_;
            for (const iovec& entry : write_vectors_) {
                if (skipped >= entry.iov_len) {
                    skipped -= entry.iov_len;
                    continue;
                }
                iovec piece = entry;
                piece.iov_base = static_cast<char*>(piece.iov_base) + skipped;
                piece.iov_len -= skipped;
                skipped = 0;
                batch.push_back(piece);
            }
            if (batch.empty())
                break;

            note_stream_peer_progress();
            const TransportResult result =
                transport_writev(transport_, std::span<const iovec>(batch));
            // A failed write means the connection is gone; there is nothing left to linger for.
            if (result.is_terminal())
                return close_without_linger();
            if (result.is_blocked() || result.bytes == 0) {
                if (!stream_waiting_for_write_progress_) {
                    stream_waiting_for_write_progress_ = true;
                    arm_deadline(options_->write_timeout);
                }
                return result.status == TransportStatus::WantRead ? EpollInterest::Read
                                                                  : EpollInterest::Write;
            }
            write_offset_ += result.bytes;
            stream_send_queue_after_write_ = unacknowledged_send_bytes(fd_.get()).value_or(0);
            stream_waiting_for_write_progress_ = false;
            arm_deadline(options_->write_timeout);
            if (metrics_ != nullptr)
                metrics_->bytes_written(result.bytes);
        }

        if (pending_bytes > 0) {
            stream_waiting_for_write_progress_ = false;
            arm_stream_liveness_deadline();
        }

        write_vectors_.clear();
        write_offset_ = 0;
        write_buffer_.clear();

        if (!stream_) {
            // A retired stream's last batch goes out only after the bytes in flight at retirement.
            if (retired_stream_batch_.empty()) {
                begin_close();
                return drive_close();
            }
            write_buffer_.append(std::exchange(retired_stream_batch_, {}));
            write_vectors_.push_back(
                iovec{const_cast<char*>(write_buffer_.read_pointer()), write_buffer_.size()});
            continue;
        }

        // A yielded socket can stop reporting writable before a write blocks; arm its deadline now.
        if (pulls_this_step == kMaxStreamPullsPerStep) {
            stream_waiting_for_write_progress_ = true;
            arm_deadline(options_->write_timeout);
            return EpollInterest::Write;
        }
        ++pulls_this_step;

        std::string& scratch = stream_scratch();
        scratch.clear();
        StreamSource::Pull outcome = StreamSource::Pull::Finished;
        try {
            outcome = stream_->pull(scratch);
        } catch (...) {
            outcome = StreamSource::Pull::Finished;
        }
        // A stream told to close after its response sends what this pull took, then ends.
        if (close_after_response_)
            outcome = StreamSource::Pull::Finished;

        if (outcome == StreamSource::Pull::Finished) {
            if (!scratch.empty())
                write_buffer_.append(scratch);
            if (write_buffer_.empty()) {
                begin_close();
                return drive_close();
            }
            write_vectors_.push_back(
                iovec{const_cast<char*>(write_buffer_.read_pointer()), write_buffer_.size()});
            release_stream_source();
            continue;
        }

        if (outcome == StreamSource::Pull::Idle || scratch.empty()) {
            if (stream_waiting_for_write_progress_) {
                stream_waiting_for_write_progress_ = false;
                arm_stream_liveness_deadline();
            }
            return EpollInterest::Quiescent;
        }

        write_buffer_.append(scratch);
        write_vectors_.push_back(
            iovec{const_cast<char*>(write_buffer_.read_pointer()), write_buffer_.size()});
    }
}

EpollInterest Connection::drive_close() {
    ERIKSLUND_HTTP_ASSERT(state_ == ConnectionState::Closing);

    // Drain what the peer still sends, so the final close() is not turned into a reset.
    std::array<char, kCloseDrainChunkBytes> scratch{};
    // Skip the drain after the peer's end: OpenSSL 4 fails any read that follows an unexpected end.
    bool input_drained = peer_finished_sending_;
    for (unsigned pass = 0; pass < kCloseDrainPasses && !input_drained; ++pass) {
        const TransportResult result = transport_read(transport_, std::span<char>(scratch));
        // A failed read means the connection is gone or the peer broke the protocol: stop here.
        if (result.status == TransportStatus::Error)
            return EpollInterest::Done;
        if (result.status == TransportStatus::Closed)
            peer_finished_sending_ = true;
        input_drained = result.is_terminal() || result.is_blocked() || result.bytes == 0;
    }
    // More input than the drain takes: close() resets the socket whatever happens here.
    if (!input_drained)
        return EpollInterest::Done;

    // Unix sockets hand bytes straight to the peer, and an evicted connection's slot is gone.
    if (peer_.is_unix || admission_.evicted())
        return EpollInterest::Done;
    if (send_queue_empty(fd_.get())) {
        closed_with_empty_queue_ = true;
        return EpollInterest::Done;
    }
    // Linger until the peer has acknowledged the whole queue, so a reader gets all of it.
    judge_peer_progress();
    arm_linger_check();
    // After the peer's FIN, readiness stays level-triggered, so only the deadline may wake it.
    return peer_finished_sending_ ? EpollInterest::DeadlineOnly : EpollInterest::Read;
}

void Connection::dispatch_and_serialize() {
    if (!pending_response_.has_value()) {
        try {
            pending_response_ =
                router_->dispatch(request_, [this](std::string_view failure) noexcept {
                    reactor_->logger().write_peer(LogLevel::Error, failure);
                });
        } catch (const std::exception&) {
            // Application exceptions become generic 500 responses.
            pending_response_ =
                Response::text("Internal Server Error\n", Status::InternalServerError);
        } catch (...) {
            pending_response_ =
                Response::text("Internal Server Error\n", Status::InternalServerError);
        }

        apply_conditional_request(request_, *pending_response_);
    }

    if (pending_response_->is_stream())
        stream_ = pending_response_->stream_source();

    const Response& response = *pending_response_;
    const bool keep_alive = !close_after_response_ && !response.is_stream() &&
                            request_.keep_alive() &&
                            requests_served_ + 1 < options_->max_requests_per_connection;
    const ResponseEncodingOptions encoding_options{
        .server_header = options_->server_header,
        .keep_alive = keep_alive,
        .secure = transport_is_secure(transport_),
        .strict_transport_security = listener_->tls.strict_transport_security,
        .hsts_max_age_seconds = listener_->tls.hsts_max_age_seconds,
    };
    const EncodedResponse encoded = encode_response(request_, response, encoding_options,
                                                    write_buffer_, compressed_body_);

    // Build vectors only after their backing storage has its final address.
    write_vectors_.clear();
    write_offset_ = 0;
    write_vectors_.push_back(
        iovec{const_cast<char*>(write_buffer_.read_pointer()), write_buffer_.size()});
    if (!encoded.suppress_body && !encoded.body.empty())
        write_vectors_.push_back(
            iovec{const_cast<char*>(encoded.body.data()), encoded.body.size()});

    // Once handling completes, the write timeout replaces the request budget.
    request_deadline_ = std::chrono::steady_clock::time_point{};
}

void Connection::serialize_error(Status status) {
    admission_.mark_serving();
    request_parser_.reset();
    request_.reset();
    request_.set_peer(peer_);
    request_.set_secure(transport_is_secure(transport_));
    request_.set_received_at(now());

    std::string body(reason_phrase(status));
    body.push_back('\n');
    pending_response_ = Response::text(std::move(body), status);
    dispatch_and_serialize();
}

bool Connection::make_read_room(size_t writable_bytes, size_t target_capacity) {
    if (read_buffer_.writable_capacity() >= writable_bytes)
        return true;
    read_buffer_.compact();
    if (read_buffer_.writable_capacity() >= writable_bytes)
        return true;

    // The phase deadline sets the pace that keeps this reservation safe from a reclaim.
    if (!admission_.charge_buffered_bytes(target_capacity - read_buffer_.capacity(), deadline_))
        return false;
    read_buffer_.reserve_exactly(target_capacity);
    return true;
}

EpollInterest Connection::refuse_for_lack_of_memory() {
    if (metrics_ != nullptr)
        metrics_->connection_rejected(ConnectionRejection::Memory);
    serialize_error(Status::ServiceUnavailable);
    enter_state(ConnectionState::Writing);
    return drive_write();
}

bool Connection::reading_into_reclaimed_budget() const noexcept {
    return (state_ == ConnectionState::ReadingHeaders || state_ == ConnectionState::ReadingBody) &&
           admission_.reservation_reclaimed();
}

EpollInterest Connection::answer_reclaimed_reservation() {
    if (metrics_ != nullptr)
        metrics_->connection_rejected(ConnectionRejection::Memory);
    close_after_response();
    serialize_error(Status::RequestTimeout);
    // Free the buffer now: its budget already counts for the request that took it.
    read_buffer_.clear();
    reclaim_read_buffer();
    enter_state(ConnectionState::Writing);
    return drive_write();
}

void Connection::reclaim_read_buffer() {
    const size_t capacity_before = read_buffer_.capacity();
    // Growth past the initial buffer is charged to the shared budget, so an idle connection or an
    // attached stream keeps none of it; only bytes already pipelined stay.
    read_buffer_.compact_and_reclaim(kInitialBufferBytes);
    admission_.refund_buffered_bytes(capacity_before - read_buffer_.capacity());
}

void Connection::begin_close() noexcept {
    if (state_ == ConnectionState::Closing)
        return;
    release_stream_source();
    // Half-close to deliver FIN instead of RST. Do not stall shutdown for another TLS round trip.
    static_cast<void>(transport_shutdown(transport_));
    enter_state(ConnectionState::Closing);
}

EpollInterest Connection::close_without_linger() noexcept {
    // A Unix socket leaves no orphan behind, so it keeps the orderly close and its input drain.
    if (peer_.is_unix) {
        begin_close();
        return drive_close();
    }
    release_stream_source();
    closed_with_empty_queue_ = send_queue_empty(fd_.get());
    // Nothing queued keeps the orderly FIN or close_notify; anything queued is reset at close.
    if (closed_with_empty_queue_ && state_ != ConnectionState::Closing)
        static_cast<void>(transport_shutdown(transport_));
    state_ = ConnectionState::Closing;
    return EpollInterest::Done;
}

EpollInterest Connection::on_stream_notified() {
    // A lingering close outlives its stream, so a late notification must not end it early.
    if (state_ == ConnectionState::Closing)
        return drive_close();
    if (state_ != ConnectionState::Streaming)
        return EpollInterest::Read;
    return drive_stream();
}

bool Connection::tls_reloaded_since_accept() const noexcept {
    return tls_slot_ != nullptr && tls_slot_->generation() != tls_generation_;
}

EpollInterest Connection::retire() {
    tls_slot_ = nullptr;
    certificate_expires_at_ = std::chrono::steady_clock::time_point::max();

    // Drop a handshake the way a failed one is dropped: OpenSSL refuses SSL_shutdown mid-handshake.
    if (state_ == ConnectionState::Handshaking)
        return EpollInterest::Done;
    // Nothing is owed while idle between requests.
    if (state_ == ConnectionState::ReadingHeaders && !saw_any_bytes_) {
        begin_close();
        return drive_close();
    }
    close_after_response_ = true;
    if (state_ == ConnectionState::Streaming)
        detach_retired_stream();
    // Re-driving the current phase keeps the epoll interest it already holds.
    return step(kNoEpollEvents);
}

void Connection::detach_retired_stream() {
    if (!stream_)
        return;
    try {
        static_cast<void>(stream_->pull(retired_stream_batch_));
    } catch (...) {
        retired_stream_batch_.clear();
    }
    // Detaching must not restart the deadline of a write that is already blocked.
    const bool write_blocked = stream_waiting_for_write_progress_;
    release_stream_source();
    stream_waiting_for_write_progress_ = write_blocked;
}

EpollInterest Connection::on_deadline_expired() {
    if (state_ != ConnectionState::Closing && certificate_expires_at_ <= now())
        return retire();

    switch (state_) {
    case ConnectionState::Handshaking:
        if (metrics_ != nullptr && transport_is_secure(transport_))
            metrics_->tls_handshake_failed();
        begin_close();
        return drive_close();

    case ConnectionState::ReadingHeaders:
    case ConnectionState::ReadingBody:
        if (!saw_any_bytes_) {
            begin_close();
            return drive_close();
        }
        serialize_error(Status::RequestTimeout);
        enter_state(ConnectionState::Writing);
        return drive_write();

    case ConnectionState::Writing: {
        if (now() >= phase_deadline_)
            return close_without_linger();
        // Before write_timeout this is a progress check, which retrying the write performs.
        const EpollInterest interest = drive_write();
        if (state_ == ConnectionState::ReadingHeaders)
            return drive_read_headers();
        return interest;
    }

    case ConnectionState::Streaming:
        return close_without_linger();

    case ConnectionState::Closing:
        return now() >= phase_deadline_ ? close_without_linger() : drive_close();
    }
    return EpollInterest::Done;
}

void Connection::enter_state(ConnectionState next) noexcept {
    state_ = next;
    switch (next) {
    case ConnectionState::Handshaking:
        arm_deadline(transport_is_secure(transport_) ? options_->handshake_timeout
                                                     : options_->first_byte_timeout);
        return;
    case ConnectionState::ReadingHeaders:
        if (saw_any_bytes_)
            arm_deadline(options_->header_timeout);
        else
            arm_deadline(requests_served_ > 0 ? options_->keep_alive_idle
                                              : options_->first_byte_timeout);
        return;
    case ConnectionState::ReadingBody:
        arm_deadline(options_->body_timeout);
        return;
    case ConnectionState::Writing:
        arm_deadline(options_->write_timeout);
        phase_deadline_ = deadline_;
        write_progress_at_ = now();
        // The first blocked write sets the queue level that later ones must shrink below.
        send_queue_at_last_block_ = std::numeric_limits<size_t>::max();
        return;
    case ConnectionState::Streaming:
        stream_peer_progress_at_ = now();
        arm_stream_liveness_deadline();
        return;
    case ConnectionState::Closing:
        arm_deadline(options_->write_timeout);
        phase_deadline_ = deadline_;
        admission_.mark_closing();
        // Judge the peer afresh: the first linger check sets the queue level later ones must beat.
        write_progress_at_ = now();
        send_queue_at_last_block_ = std::numeric_limits<size_t>::max();
        write_stalled_ = false;
        arm_linger_check();
        return;
    }
}

void Connection::release_stream_source() noexcept {
    stream_waiting_for_write_progress_ = false;
    if (stream_) {
        stream_->on_detached();
        stream_.reset();
    }
    notifier_.reset();
}

void Connection::arm_deadline(std::chrono::milliseconds budget) noexcept {
    deadline_ = now() + budget;
    // The absolute request deadline clamps every phase.
    if (request_deadline_ != std::chrono::steady_clock::time_point{} &&
        state_ != ConnectionState::Streaming && deadline_ > request_deadline_)
        deadline_ = request_deadline_;
}

std::chrono::milliseconds Connection::stream_liveness_budget() const noexcept {
    return options_->stream_idle_timeout;
}

void Connection::arm_stream_liveness_deadline() noexcept {
    deadline_ = stream_peer_progress_at_ + stream_liveness_budget();
}

void Connection::note_stream_peer_progress() noexcept {
    // A shrinking send queue proves peer progress; a successful write alone does not.
    const std::optional<size_t> queued = unacknowledged_send_bytes(fd_.get());
    if (!queued.has_value() || *queued == 0 || *queued < stream_send_queue_after_write_)
        stream_peer_progress_at_ = now();
}

void Connection::note_write_progress() noexcept {
    // A response is written at once until the buffer fills, so any later write needed an ACK.
    write_progress_at_ = now();
    if (!write_stalled_)
        return;
    write_stalled_ = false;
    // A recovered close goes back behind the waiters; a recovered response is protected again.
    if (state_ == ConnectionState::Closing)
        admission_.mark_closing();
    else
        admission_.mark_serving();
}

void Connection::note_blocked_write() noexcept {
    judge_peer_progress();
    const auto next_judgement =
        (write_stalled_ ? now() : write_progress_at_) + options_->first_byte_timeout;
    deadline_ = std::min(phase_deadline_, next_judgement);
}

void Connection::judge_peer_progress() noexcept {
    // Judge the peer as the stream path does: only a shrinking send queue proves progress.
    const std::optional<size_t> queued = unacknowledged_send_bytes(fd_.get());
    if (!queued.has_value() || *queued == 0 || *queued < send_queue_at_last_block_)
        note_write_progress();
    send_queue_at_last_block_ = queued.value_or(0);

    // Silence for first_byte_timeout puts the slot first in line until the peer resumes.
    if (!write_stalled_ && now() - write_progress_at_ >= options_->first_byte_timeout) {
        write_stalled_ = true;
        admission_.mark_stalled();
    }
}

void Connection::arm_linger_check() noexcept {
    deadline_ = std::min(phase_deadline_, now() + kLingerCheckInterval);
}

} // namespace erikslund::http::internal
