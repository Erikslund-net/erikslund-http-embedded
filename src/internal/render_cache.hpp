#pragma once

#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <utility>

namespace erikslund::http::internal {

class RenderCache {
public:
    explicit RenderCache(std::chrono::milliseconds time_to_live) noexcept : ttl_(time_to_live) {}
    RenderCache(const RenderCache&) = delete("callers share one in-flight render");
    RenderCache& operator=(const RenderCache&) = delete("callers share one in-flight render");

    // Only the first render blocks other callers; refreshes serve stale results.
    template <class Render>
    [[nodiscard]] std::shared_ptr<const std::string> get(const Render& render) {
        if (ttl_ <= std::chrono::milliseconds::zero())
            return render_to_fit(render);

        {
            std::unique_lock lock(mutex_);
            while (true) {
                if (body_ != nullptr && (rendering_ || is_fresh()))
                    return body_;
                if (!rendering_)
                    break;
                render_finished_.wait(lock);
            }
            rendering_ = true;
        }

        try {
            auto rendered = render_to_fit(render);
            finish_render(rendered);
            return rendered;
        } catch (...) {
            finish_render(nullptr);
            throw;
        }
    }

private:
    // Fit the capacity BEFORE sharing: every response holding the body pins all of it, and a
    // render built by appends can end with its own size again in spare room.
    template <class Render>
    [[nodiscard]] static std::shared_ptr<const std::string> render_to_fit(const Render& render) {
        std::string rendered = render();
        rendered.shrink_to_fit();
        return std::make_shared<const std::string>(std::move(rendered));
    }

    [[nodiscard]] bool is_fresh() const noexcept {
        return std::chrono::steady_clock::now() - rendered_at_ < ttl_;
    }

    void finish_render(std::shared_ptr<const std::string> rendered) noexcept {
        {
            const std::scoped_lock lock(mutex_);
            rendering_ = false;
            if (rendered != nullptr) {
                body_ = std::move(rendered);
                rendered_at_ = std::chrono::steady_clock::now();
            }
        }
        render_finished_.notify_all();
    }

    const std::chrono::milliseconds ttl_;
    std::mutex mutex_;
    std::condition_variable render_finished_;
    std::shared_ptr<const std::string> body_;
    std::chrono::steady_clock::time_point rendered_at_{};
    bool rendering_ = false;
};

} // namespace erikslund::http::internal
