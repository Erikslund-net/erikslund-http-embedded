#include "internal/reactor.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <exception>
#include <format>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "erikslund/http/build_config.hpp"

#if ERIKSLUND_HTTP_STACKTRACE
#include <stacktrace>
#endif

#include <sys/epoll.h>
#include <sys/socket.h>

#include "erikslund/http/contracts.hpp"
#include "internal/tls_context.hpp"
#include "internal/transport.hpp"
#include "internal/server_metrics.hpp"

// Each worker owns an epoll instance and, when supported, SO_REUSEPORT listener sockets. Shared
// listeners use EPOLLEXCLUSIVE to avoid waking every worker.

namespace erikslund::http::internal {
namespace {

constexpr size_t kErrorTextBytes = 256;
constexpr size_t kMaxAcceptsPerTurn = 64;

[[nodiscard]] unsigned pipeline_budget_for(int ready_count) noexcept {
    const auto share =
        static_cast<unsigned>(kEpollBatchSize / static_cast<size_t>(std::max(ready_count, 1)));
    return std::min(share, kMaxPipelinedRequestsPerStep);
}

constexpr size_t kMinTableCapacity = 16;
constexpr size_t kTableGrowthFactor = 2;

constexpr std::string_view kOutOfDescriptorsReason = "out of file descriptors";
constexpr std::string_view kOutOfMemoryReason = "out of kernel memory";
constexpr std::string_view kAcceptRefusedReason =
    "so a firewall rule or security module is refusing connections";

// std::flat_map clears itself if insertion throws. Reserve first to preserve existing entries.
template <class FlatMap>
void make_room_for_one_more(FlatMap& table) {
    const size_t size = table.size();
    if (size < table.keys().capacity() && size < table.values().capacity())
        return;

    auto storage = std::exchange(table, FlatMap{}).extract();
    try {
        const size_t wanted = std::max(kMinTableCapacity, size * kTableGrowthFactor);
        storage.keys.reserve(wanted);
        storage.values.reserve(wanted);
    } catch (...) {
        table.replace(std::move(storage.keys), std::move(storage.values));
        throw;
    }
    table.replace(std::move(storage.keys), std::move(storage.values));
}

// Reserve the freed slot for the reactor shedding a client, not another accept.
[[nodiscard]] std::shared_mutex& descriptor_table_gate() noexcept {
    static std::shared_mutex gate;
    return gate;
}

[[nodiscard]] constexpr std::string_view accept_refusal_name(int error_number) noexcept {
    return error_number == EACCES ? "EACCES" : "EPERM";
}

[[nodiscard]] AcceptResult accept_through_gate(int listen_fd) {
    const std::shared_lock guard(descriptor_table_gate());
    return accept_connection(listen_fd);
}

[[nodiscard]] std::string errno_text(int error_number) {
    std::array<char, kErrorTextBytes> storage{};
    const char* text = ::strerror_r(error_number, storage.data(), storage.size());
    return text != nullptr ? std::string(text) : std::string("unknown error");
}

void log_stacktrace(Logger& logger) noexcept {
#if ERIKSLUND_HTTP_STACKTRACE
    try {
        logger.write(LogLevel::Error, std::to_string(std::stacktrace::current()));
    } catch (...) {
        logger.write(LogLevel::Error, "stacktrace formatting failed");
    }
#else
    static_cast<void>(logger);
#endif
}

// Initialize libbacktrace before a failure leaves too little memory for its first allocation.
void prepare_stacktrace() noexcept {
#if ERIKSLUND_HTTP_STACKTRACE
    static_cast<void>(std::stacktrace::current());
#endif
}

// Only resting streams need EPOLLRDHUP. Watching reads there would spin on unread input.
[[nodiscard]] uint32_t epoll_mask_for(EpollInterest interest) noexcept {
    switch (interest) {
    case EpollInterest::Read:
        return static_cast<uint32_t>(EPOLLIN);
    case EpollInterest::Write:
        return static_cast<uint32_t>(EPOLLOUT);
    case EpollInterest::ReadWrite:
        return static_cast<uint32_t>(EPOLLIN) | static_cast<uint32_t>(EPOLLOUT);
    case EpollInterest::Quiescent:
        return static_cast<uint32_t>(EPOLLRDHUP);
    case EpollInterest::Done:
    case EpollInterest::DeadlineOnly:
        return 0;
    }
    return 0;
}

} // namespace

void WakeState::notify_stream(uint64_t stream_id) noexcept {
    if (!alive.load(std::memory_order_acquire))
        return;
    try {
        const std::scoped_lock guard(mutex);
        // One pending entry per stream bounds a hot publisher while the reactor is busy.
        if (std::ranges::find(pending_streams, stream_id) == pending_streams.end())
            pending_streams.push_back(stream_id);
    } catch (const std::exception&) {
        return;
    }
    signal_event_fd(event_fd.get());
}

void WakeState::wake() noexcept {
    signal_event_fd(event_fd.get());
}

void WakeState::connection_evicted() noexcept {
    evictions_pending.store(true, std::memory_order_release);
    signal_event_fd(event_fd.get());
}

void WakeState::tls_reloaded() noexcept {
    tls_reload_pending.store(true, std::memory_order_release);
    signal_event_fd(event_fd.get());
}

void ReactorNotifier::notify() noexcept {
    if (wake_)
        wake_->notify_stream(stream_id_);
}

Reactor::Reactor(unsigned index, const Router& router, const ServerOptions& options,
                  const CidrAllowList& allow_list, ServerMetrics* metrics,
                  ServerState& server_state)
    : index_(index), epoll_fd_(::epoll_create1(EPOLL_CLOEXEC)),
      wake_(std::make_shared<WakeState>()), router_(&router), options_(&options),
      allow_list_(&allow_list), metrics_(metrics), server_state_(&server_state),
      logger_(&server_state.logger()) {
    if (!epoll_fd_)
        throw ServerError(std::format("epoll_create1() failed: {}", errno_text(errno)));

    wake_->event_fd = make_event_fd();

    epoll_event registration{};
    registration.events = static_cast<uint32_t>(EPOLLIN);
    registration.data.fd = wake_->event_fd.get();
    if (::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_ADD, wake_->event_fd.get(), &registration) != 0)
        throw ServerError(std::format("registering the wakeup eventfd failed: {}",
                                      errno_text(errno)));

    spare_fd_ = make_spare_descriptor();

    prepare_stacktrace();
}

Reactor::~Reactor() {
    wake_->alive.store(false, std::memory_order_release);

    // Deregister descriptors before their owning objects close them.
    for (const auto& [connection_fd, connection] : connections_)
        ::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_DEL, connection_fd, nullptr);

    if (metrics_ != nullptr && !connections_.empty())
        metrics_->connections_active_changed(-static_cast<int64_t>(connections_.size()));

    connections_.clear();
    streaming_.clear();
}

void Reactor::add_listener(ListenerState& listener, int listen_fd, bool exclusive) {
    ListenerBinding binding{&listener, listen_fd, exclusive};
    if (!register_listener(binding))
        throw ServerError(std::format("registering a listening socket on reactor {} failed: {}",
                                      index_, errno_text(errno)));

    listeners_.push_back(binding);
    listener.reactor_wakes.push_back(wake_);
}

bool Reactor::register_listener(ListenerBinding& binding) noexcept {
    epoll_event registration{};
    registration.events = static_cast<uint32_t>(EPOLLIN);
    if (binding.exclusive) {
        registration.events |= static_cast<uint32_t>(EPOLLEXCLUSIVE);
    }
    registration.data.fd = binding.listen_fd;
    binding.registered =
        ::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_ADD, binding.listen_fd, &registration) == 0;
    return binding.registered;
}

void Reactor::run(const std::stop_token& stop, std::latch& ready) noexcept {
    struct ReadyGuard {
        std::latch* pending = nullptr;
        ~ReadyGuard() {
            if (pending != nullptr)
                pending->count_down();
        }
        void release() noexcept {
            if (pending != nullptr) {
                pending->count_down();
                pending = nullptr;
            }
        }
    } ready_guard{&ready};

    try {
        const std::stop_callback stop_wake(stop, [this] { wake(); });

        ready_guard.release();

        std::array<epoll_event, kEpollBatchSize> events{};
        while (!stop.stop_requested()) {
            restore_spare_descriptor();
            resume_accepting_when_due();

            const int count =
                ::epoll_wait(epoll_fd_.get(), events.data(), static_cast<int>(events.size()),
                             epoll_wait_timeout_ms());
            if (count < 0) {
                if (errno == EINTR)
                    continue;
                throw ServerError(std::format("epoll_wait() failed: {}", errno_text(errno)));
            }

            pipeline_budget_ = pipeline_budget_for(count);

            for (int index = 0; index < count; ++index) {
                const int ready_fd = events[static_cast<size_t>(index)].data.fd;
                if (ready_fd == wake_->event_fd.get())
                    continue;
                if (std::ranges::any_of(listeners_, [ready_fd](const ListenerBinding& binding) {
                        return binding.listen_fd == ready_fd;
                    }))
                    continue;
                handle_connection_event(ready_fd, events[static_cast<size_t>(index)].events);
            }

            for (int index = 0; index < count; ++index) {
                const int ready_fd = events[static_cast<size_t>(index)].data.fd;
                if (ready_fd == wake_->event_fd.get()) {
                    drain_event_fd(ready_fd);
                    drain_stream_wakeups();
                    close_evicted_connections();
                    retire_connections_after_tls_reload();
                    continue;
                }
                const auto binding =
                    std::ranges::find_if(listeners_, [ready_fd](const ListenerBinding& entry) {
                        return entry.listen_fd == ready_fd;
                    });
                if (binding != listeners_.end())
                    accept_ready(*binding);
            }

            // Scan after every wait because continuous traffic may prevent timeout returns.
            scan_deadlines();
        }

        drain_writing_connections();
    } catch (const std::exception& error) {
        logger_->writef(LogLevel::Error, "reactor {} stopped: {}", index_, error.what());
        log_stacktrace(*logger_);
        server_state_->fail(std::current_exception());
    } catch (...) {
        logger_->writef(LogLevel::Error, "reactor {} stopped on an unknown exception", index_);
        log_stacktrace(*logger_);
        server_state_->fail(std::current_exception());
    }

    wake_->alive.store(false, std::memory_order_release);

    for (const auto& [connection_fd, connection] : connections_)
        connection->begin_close();
}

void Reactor::drain_writing_connections() {
    wake_->alive.store(false, std::memory_order_release);

    for (const ListenerBinding& binding : listeners_) {
        ::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_DEL, binding.listen_fd, nullptr);
        ::shutdown(binding.listen_fd, SHUT_RD);
    }

    for (const auto& [connection_fd, connection] : connections_) {
        if (connection->state() == ConnectionState::Writing)
            connection->close_after_response();
        else
            connection->begin_close();
    }

    // A closing connection lingers until its peer has the rest, so wait for it like a writer.
    const auto has_writing_connection = [this] {
        for (const auto& [connection_fd, connection] : connections_)
            if (connection->state() == ConnectionState::Writing ||
                connection->state() == ConnectionState::Closing)
                return true;
        return false;
    };

    std::array<epoll_event, kEpollBatchSize> events{};
    while (has_writing_connection()) {
        const int count =
            ::epoll_wait(epoll_fd_.get(), events.data(), static_cast<int>(events.size()),
                         static_cast<int>(kMaxEpollWait.count()));
        if (count < 0) {
            if (errno == EINTR)
                continue;
            throw ServerError(std::format("epoll_wait() failed: {}", errno_text(errno)));
        }

        for (int index = 0; index < count; ++index) {
            const int ready_fd = events[static_cast<size_t>(index)].data.fd;
            if (ready_fd == wake_->event_fd.get())
                drain_event_fd(ready_fd);
            else
                handle_connection_event(ready_fd, events[static_cast<size_t>(index)].events);
        }

        scan_deadlines();
    }
}

void Reactor::wake() noexcept {
    wake_->wake();
}

std::shared_ptr<StreamNotifier> Reactor::make_notifier(int connection_fd) {
    make_room_for_one_more(streaming_);
    const uint64_t stream_id = next_stream_id_++;
    streaming_.insert_or_assign(stream_id, connection_fd);
    return std::make_shared<ReactorNotifier>(wake_, stream_id);
}

void Reactor::accept_ready(ListenerBinding& binding) {
    ERIKSLUND_HTTP_ASSERT(binding.listener != nullptr);

    const int listen_fd = binding.listen_fd;
    ListenerState& listener = *binding.listener;

    for (size_t accepted_count = 0; accepted_count < kMaxAcceptsPerTurn; ++accepted_count) {
        AcceptResult accepted = accept_through_gate(listen_fd);
        switch (accepted.status) {
        case AcceptStatus::Accepted:
            note_accept_succeeded();
            try {
                admit(std::move(accepted.fd), accepted.peer, listener);
            } catch (const std::exception& error) {
                logger_->write_peerf(LogLevel::Error, "admitting a connection failed: {}",
                                     error.what());
            } catch (...) {
                logger_->write_peer(LogLevel::Error,
                                    "admitting a connection failed on an unknown exception");
            }
            break;

        case AcceptStatus::WouldBlock:
            return;

        case AcceptStatus::TransientError:
            break;

        case AcceptStatus::Refused:
            pause_refused_listener(binding, accepted.error_number);
            return;

        case AcceptStatus::OutOfDescriptors:
            shed_waiting_connections(listen_fd);
            pause_accepting(kOutOfDescriptorsReason);
            return;

        case AcceptStatus::OutOfMemory:
            pause_accepting(kOutOfMemoryReason);
            return;

        case AcceptStatus::FatalError: {
            const int accept_error = accepted.error_number;
            // A worker sharing the listener may have shut it down first.
            if (accept_error == EINVAL && server_state_->stop_token().stop_requested())
                return;
            throw ServerError(std::format("accept() failed on reactor {}: {}", index_,
                                          errno_text(accept_error)));
        }
        }
    }
}

void Reactor::restore_spare_descriptor() {
    if (spare_fd_)
        return;

    const std::shared_lock guard(descriptor_table_gate());
    spare_fd_ = make_spare_descriptor();
}

void Reactor::shed_waiting_connections(int listen_fd) {
    if (!spare_fd_)
        return;

    const std::scoped_lock guard(descriptor_table_gate());

    spare_fd_.reset();
    for (size_t shed_count = 0; shed_count < kMaxAcceptsPerTurn; ++shed_count) {
        const AcceptResult shed = accept_connection(listen_fd);
        if (shed.status != AcceptStatus::Accepted)
            break;
        if (metrics_ != nullptr) {
            metrics_->connection_accepted();
            metrics_->connection_rejected(ConnectionRejection::Limit);
        }
    }

    spare_fd_ = make_spare_descriptor();
}

void Reactor::pause_accepting(std::string_view reason) noexcept {
    const auto moment = std::chrono::steady_clock::now();
    for (ListenerBinding& binding : listeners_)
        pause_listener(binding, moment + kAcceptExhaustionPause);

    if (!accept_exhausted_at_.has_value())
        logger_->writef(LogLevel::Warning, "reactor {} stopped accepting connections: {}", index_,
                        reason);
    accept_exhausted_at_ = moment;
}

void Reactor::pause_listener(ListenerBinding& binding,
                             std::chrono::steady_clock::time_point until) noexcept {
    if (binding.registered &&
        ::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_DEL, binding.listen_fd, nullptr) == 0)
        binding.registered = false;
    if (binding.registered)
        return;

    binding.resumes_at = std::max(binding.resumes_at, until);
    if (!accepting_resumes_at_.has_value() || binding.resumes_at < *accepting_resumes_at_)
        accepting_resumes_at_ = binding.resumes_at;
}

void Reactor::pause_refused_listener(ListenerBinding& binding, int error_number) noexcept {
    const auto moment = std::chrono::steady_clock::now();
    pause_listener(binding, moment + kAcceptRefusedPause);

    if (binding.refusal_reported_at.has_value() &&
        moment - *binding.refusal_reported_at < kAcceptRefusedReportInterval)
        return;
    binding.refusal_reported_at = moment;

    const ListenerState& listener = *binding.listener;
    if (listener.is_unix)
        logger_->writef(LogLevel::Warning,
                        "reactor {} paused accepting on {} for {} ms: accept failed with {}, {}",
                        index_, listener.config.unix_socket_path, kAcceptRefusedPause.count(),
                        accept_refusal_name(error_number), kAcceptRefusedReason);
    else
        logger_->writef(LogLevel::Warning,
                        "reactor {} paused accepting on {} port {} for {} ms: accept failed with "
                        "{}, {}",
                        index_, listener.config.bind_address, listener.resolved_port,
                        kAcceptRefusedPause.count(), accept_refusal_name(error_number),
                        kAcceptRefusedReason);
}

void Reactor::resume_accepting_when_due() noexcept {
    const auto moment = std::chrono::steady_clock::now();
    if (!accepting_resumes_at_.has_value() || moment < *accepting_resumes_at_)
        return;

    accepting_resumes_at_.reset();
    for (ListenerBinding& binding : listeners_) {
        if (binding.registered)
            continue;
        if (binding.resumes_at <= moment) {
            if (register_listener(binding))
                continue;
            binding.resumes_at = moment + kAcceptExhaustionPause;
        }
        if (!accepting_resumes_at_.has_value() || binding.resumes_at < *accepting_resumes_at_)
            accepting_resumes_at_ = binding.resumes_at;
    }
}

void Reactor::note_accept_succeeded() noexcept {
    if (!accept_exhausted_at_.has_value() ||
        std::chrono::steady_clock::now() - *accept_exhausted_at_ < kAcceptRecoveryQuietPeriod)
        return;

    accept_exhausted_at_.reset();
    logger_->writef(LogLevel::Info, "reactor {} accepting connections again", index_);
}

int Reactor::epoll_wait_timeout_ms() const noexcept {
    if (!accepting_resumes_at_.has_value())
        return static_cast<int>(kMaxEpollWait.count());

    const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
        *accepting_resumes_at_ - std::chrono::steady_clock::now());
    return static_cast<int>(
        std::clamp(remaining, std::chrono::milliseconds::zero(), kMaxEpollWait).count());
}

void Reactor::admit(UniqueFd fd, PeerAddress peer, ListenerState& listener) {
    if (metrics_ != nullptr)
        metrics_->connection_accepted();

    if (!peer.is_unix && !allow_list_->empty() && !allow_list_->allows(peer)) {
        if (metrics_ != nullptr)
            metrics_->connection_rejected(ConnectionRejection::Cidr);
        return;
    }

    peer.source_prefix_bits = server_state_->source_prefix_bits_for(peer);

    std::expected<ConnectionAdmission, AdmissionRejection> admission =
        server_state_->admit(peer, wake_.get());
    if (!admission.has_value()) {
        if (metrics_ != nullptr)
            metrics_->connection_rejected(admission.error() == AdmissionRejection::GlobalLimit
                                              ? ConnectionRejection::Limit
                                              : ConnectionRejection::SourceLimit);
        return;
    }

    if (options_->tcp_nodelay && !listener.is_unix)
        static_cast<void>(set_tcp_nodelay(fd.get()));

    // Backstop: the kernel drops what no peer acknowledges for longer than any write may wait.
    if (!listener.is_unix)
        static_cast<void>(set_tcp_user_timeout(
            fd.get(), std::max(options_->write_timeout, options_->stream_idle_timeout)));

    const int connection_fd = fd.get();
    Transport transport{PlainTransport(connection_fd)};

    // Read BEFORE the context: a reload in between then retires this connection, never skips it.
    const uint64_t tls_generation = listener.tls.generation();
#if ERIKSLUND_HTTP_TLS
    if (!listener.tls.empty()) {
        const std::shared_ptr<TlsContext> context = listener.tls.load();
        std::optional<TlsTransport> secure;
        if (context)
            secure = context->make_transport(connection_fd);
        if (!secure.has_value()) {
            if (metrics_ != nullptr)
                metrics_->connection_rejected(ConnectionRejection::Tls);
            return;
        }
        transport = Transport{std::move(*secure)};
    }
#endif

    auto connection = std::make_unique<Connection>(std::move(fd), peer, std::move(transport), *this,
                                                   *router_, *options_, listener.config, metrics_,
                                                   std::move(*admission));
    if (listener.verifies_client_certificates())
        connection->follow_tls_reloads(listener.tls, tls_generation);

    epoll_event registration{};
    registration.events = epoll_mask_for(EpollInterest::Read);
    registration.data.fd = connection_fd;
    if (::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_ADD, connection_fd, &registration) != 0) {
        logger_->write_peerf(LogLevel::Warning,
                             "reactor {} could not register an accepted connection: {}", index_,
                             errno_text(errno));
        return;
    }

    make_room_for_one_more(connections_);
    connections_.insert_or_assign(connection_fd, std::move(connection));
    if (metrics_ != nullptr)
        metrics_->connections_active_changed(1);
}

void Reactor::handle_connection_event(int fd, uint32_t events) {
    const auto entry = connections_.find(fd);
    if (entry == connections_.end())
        return;

    run_contained(fd, [&entry, events] { return entry->second->step(events); });
}

template <class Work>
void Reactor::run_contained(int fd, Work work) {
    try {
        const EpollInterest interest = work();
        if (interest != EpollInterest::Done) {
            arm(fd, interest);
            return;
        }
    } catch (const std::exception& error) {
        logger_->write_peerf(LogLevel::Error, "connection {} failed: {}", fd, error.what());
    } catch (...) {
        logger_->write_peerf(LogLevel::Error,
                             "connection {} failed on an unknown exception", fd);
    }

    if (connections_.contains(fd))
        close_connection(fd);
}

void Reactor::scan_deadlines() {
    const auto moment = std::chrono::steady_clock::now();

    // Scan backward so erasing a flat_map entry does not shift unvisited entries.
    for (size_t position = connections_.size(); position-- > 0;) {
        const auto entry = connections_.begin() + static_cast<std::ptrdiff_t>(position);
        if (entry->second->deadline() > moment)
            continue;
        const int connection_fd = entry->first;
        run_contained(connection_fd, [&entry] { return entry->second->on_deadline_expired(); });
    }
}

void Reactor::drain_stream_wakeups() {
    std::vector<uint64_t> pending;
    {
        const std::scoped_lock guard(wake_->mutex);
        pending.swap(wake_->pending_streams);
    }

    for (const uint64_t stream_id : pending) {
        const auto mapping = streaming_.find(stream_id);
        if (mapping == streaming_.end())
            continue;
        const int connection_fd = mapping->second;
        const auto entry = connections_.find(connection_fd);
        if (entry == connections_.end())
            continue;

        run_contained(connection_fd, [&entry] { return entry->second->on_stream_notified(); });
    }
}

void Reactor::close_evicted_connections() {
    if (!wake_->evictions_pending.exchange(false, std::memory_order_acquire))
        return;

    for (size_t position = connections_.size(); position-- > 0;) {
        const auto entry = connections_.begin() + static_cast<std::ptrdiff_t>(position);
        // Its budget already belongs to the newcomer, so a request still arriving ends now.
        if (!entry->second->evicted() && entry->second->reading_into_reclaimed_budget()) {
            run_contained(entry->first,
                          [&entry] { return entry->second->answer_reclaimed_reservation(); });
            continue;
        }
        if (!entry->second->evicted())
            continue;
        const int connection_fd = entry->first;
        // Its slot already belongs to the newcomer, so it must not linger on its peer.
        run_contained(connection_fd, [&entry] { return entry->second->close_without_linger(); });
    }
}

// A reloaded CRL or CA must reach clients verified under the old one, not only new handshakes.
void Reactor::retire_connections_after_tls_reload() {
    if (!wake_->tls_reload_pending.exchange(false, std::memory_order_acquire))
        return;

    for (size_t position = connections_.size(); position-- > 0;) {
        const auto entry = connections_.begin() + static_cast<std::ptrdiff_t>(position);
        // A closing connection is already ending on its own path.
        if (entry->second->state() == ConnectionState::Closing ||
            !entry->second->tls_reloaded_since_accept())
            continue;
        const int connection_fd = entry->first;
        run_contained(connection_fd, [&entry] { return entry->second->retire(); });
    }
}

void Reactor::arm(int fd, EpollInterest interest) {
    ERIKSLUND_HTTP_ASSERT(interest != EpollInterest::Done);

    // HUP cannot be masked and stays raised, so a deadline-only connection leaves epoll.
    if (interest == EpollInterest::DeadlineOnly) {
        static_cast<void>(::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_DEL, fd, nullptr));
        return;
    }

    epoll_event registration{};
    registration.events = epoll_mask_for(interest);
    registration.data.fd = fd;
    // Always update the kernel instead of maintaining a second cached mask.
    if (::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_MOD, fd, &registration) != 0) {
        logger_->write_peerf(LogLevel::Debug,
                             "reactor {} could not re-arm a connection: {}", index_,
                             errno_text(errno));
        close_connection(fd);
    }
}

void Reactor::close_connection(int fd) {
    const auto entry = connections_.find(fd);
    if (entry == connections_.end())
        return;

    // Remove from epoll before destruction closes the descriptor.
    ::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_DEL, fd, nullptr);

    for (auto mapping = streaming_.begin(); mapping != streaming_.end();) {
        if (mapping->second == fd)
            mapping = streaming_.erase(mapping);
        else
            ++mapping;
    }

    connections_.erase(entry);
    if (metrics_ != nullptr)
        metrics_->connections_active_changed(-1);
}

} // namespace erikslund::http::internal
