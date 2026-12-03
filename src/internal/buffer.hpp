#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <span>
#include <string_view>

#include <sys/mman.h>

#include "erikslund/http/contracts.hpp"

namespace erikslund::http::internal {

inline constexpr size_t kInitialBufferBytes = 4'096;
inline constexpr size_t kBufferGrowthFactor = 2;

// Where a Buffer takes storage larger than the initial buffer from.
enum class BufferGrowth : uint8_t {
    Heap,
    // One private mapping per block. Releasing it returns its pages to the kernel at once,
    // whatever a malloc arena still holds above it.
    Mapped,
};

// Storage stays uninitialized, so resident memory grows with the bytes written, not capacity.
// Mapped growth also gives those bytes back the moment the buffer shrinks or dies.
class Buffer {
public:
    Buffer() = default;
    explicit Buffer(size_t initial_capacity, BufferGrowth growth = BufferGrowth::Heap)
        : storage_(Block::allocate(initial_capacity, growth)), capacity_(initial_capacity),
          growth_(growth) {}
    Buffer(const Buffer&) = delete("a Buffer owns its storage");
    Buffer& operator=(const Buffer&) = delete("a Buffer owns its storage");

    // Invalidated by the next non-const call.
    [[nodiscard]] std::span<char> writable_tail(size_t minimum) {
        if (writable_capacity() < minimum)
            reallocate(std::max({write_cursor_ + minimum, capacity_ * kBufferGrowthFactor,
                                 kInitialBufferBytes}));
        return std::span<char>(storage_.data() + write_cursor_, capacity_ - write_cursor_);
    }

    void reserve_exactly(size_t capacity) ERIKSLUND_HTTP_PRE(capacity >= size()) {
        reallocate(capacity);
    }

    void commit(size_t bytes) ERIKSLUND_HTTP_PRE(bytes <= writable_capacity()) {
        write_cursor_ += bytes;
    }

    [[nodiscard]] std::string_view readable() const noexcept {
        return std::string_view(storage_.data() + read_cursor_, write_cursor_ - read_cursor_);
    }

    void consume(size_t bytes) ERIKSLUND_HTTP_PRE(bytes <= size()) {
        read_cursor_ += bytes;
        if (read_cursor_ == write_cursor_)
            clear();
    }

    void compact() {
        if (read_cursor_ == 0)
            return;
        const size_t live = size();
        if (live > 0)
            std::copy_n(storage_.data() + read_cursor_, live, storage_.data());
        read_cursor_ = 0;
        write_cursor_ = live;
    }

    void compact_and_reclaim(size_t retained_capacity) {
        compact();
        const size_t target = std::max({size(), retained_capacity, kInitialBufferBytes});
        if (capacity_ > target)
            reallocate(target);
    }

    void clear() noexcept {
        read_cursor_ = 0;
        write_cursor_ = 0;
    }

    void append(std::string_view bytes) {
        const std::span<char> tail = writable_tail(bytes.size());
        std::copy_n(bytes.data(), bytes.size(), tail.data());
        commit(bytes.size());
    }

    [[nodiscard]] size_t size() const noexcept { return write_cursor_ - read_cursor_; }
    [[nodiscard]] bool empty() const noexcept { return write_cursor_ == read_cursor_; }
    [[nodiscard]] size_t capacity() const noexcept { return capacity_; }
    [[nodiscard]] size_t writable_capacity() const noexcept { return capacity_ - write_cursor_; }

    [[nodiscard]] const char* read_pointer() const noexcept {
        return storage_.data() + read_cursor_;
    }

private:
    // One block of storage, taken from the heap or from a mapping of its own.
    class Block {
    public:
        // A failed mapping throws std::bad_alloc, so callers handle it as a failed allocation.
        [[nodiscard]] static Block allocate(size_t bytes, BufferGrowth growth) {
            Block block;
            if (growth == BufferGrowth::Heap || bytes <= kInitialBufferBytes) {
                block.heap_ = std::make_unique_for_overwrite<char[]>(bytes);
                return block;
            }
            // The kernel rounds the length up to whole pages here and again in munmap.
            void* mapping = ::mmap(nullptr, bytes, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (mapping == MAP_FAILED)
                throw std::bad_alloc();
            block.mapped_ = MappedBytes(static_cast<char*>(mapping), Unmap{.bytes = bytes});
            return block;
        }

        [[nodiscard]] char* data() const noexcept {
            return mapped_ != nullptr ? mapped_.get() : heap_.get();
        }

    private:
        // No member initializer: it would keep this nested deleter from being default
        // constructible while Buffer is still being defined.
        struct Unmap {
            size_t bytes;
            void operator()(char* mapping) const noexcept {
                static_cast<void>(::munmap(mapping, bytes));
            }
        };
        using MappedBytes = std::unique_ptr<char, Unmap>;

        std::unique_ptr<char[]> heap_;
        MappedBytes mapped_;
    };

    // Allocate before releasing: a failure leaves the buffer and its bytes as they were.
    void reallocate(size_t target) {
        Block replacement = Block::allocate(target, growth_);
        const size_t live = size();
        if (live > 0)
            std::copy_n(storage_.data() + read_cursor_, live, replacement.data());
        storage_ = std::move(replacement);
        capacity_ = target;
        read_cursor_ = 0;
        write_cursor_ = live;
    }

    Block storage_;
    size_t capacity_ = 0;
    size_t read_cursor_ = 0;
    size_t write_cursor_ = 0;
    BufferGrowth growth_ = BufferGrowth::Heap;
};

} // namespace erikslund::http::internal
