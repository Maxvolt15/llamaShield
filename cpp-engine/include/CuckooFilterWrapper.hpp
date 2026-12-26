#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>
#include "URLNormalizer.hpp"
#include "coherent_memory_manager.hpp"

// ---------------------------------------------------------------------------
// High-Performance 16-bit Cuckoo Filter (L2 Dynamic Authoritative Layer)
// ---------------------------------------------------------------------------
// - 4 x 16-bit fingerprints packed into a single std::atomic<uint64_t> bucket.
// - Power-of-2 bucket count + fixed-seed fp hash guarantees exact XOR involution:
//       alt(alt(i, fp), fp) == i
// - Lock-free SWAR reads with seqlock consistency across concurrent kicks.
// - True O(1) delete via remove() / remove_hash().
// - Small overflow stash to absorb transient kick failures at high load.
// ---------------------------------------------------------------------------

class CuckooFilterWrapper {
private:
    static constexpr size_t SLOTS_PER_BUCKET = 4;
    static constexpr size_t MAX_STASH_SIZE = 64;

    struct Bucket {
        std::atomic<uint64_t> packed;
    };
    static_assert(sizeof(Bucket) == sizeof(uint64_t), "Bucket must be 8 bytes");
    static_assert(std::is_trivially_destructible_v<Bucket>, "Bucket must be trivially destructible");

    struct StashEntry {
        std::atomic<size_t> index1{0};
        std::atomic<size_t> index2{0};
        std::atomic<uint16_t> fp{0};
    };

    std::unique_ptr<Bucket, CoherentMemoryManager::ArrayDeleter<Bucket>> buckets_;
    size_t num_buckets_ = 0;
    uint64_t bucket_mask_ = 0;
    size_t capacity_ = 0;
    double false_positive_rate_ = 0.001;
    bool initialized_ = false;
    size_t max_kicks_ = 500;

    // Small overflow stash (only touched when kick chain fails)
    std::array<StashEntry, MAX_STASH_SIZE> stash_{};
    std::atomic<size_t> stash_count_{0};

    // Seqlock version for linearizable lock-free reads during concurrent kicks/deletes
    mutable std::atomic<uint64_t> version_{0};
    mutable std::mutex write_mutex_;

    std::atomic<size_t> items_count_{0};
    std::atomic<size_t> kick_count_{0};
    std::mt19937_64 rng_;

    static inline size_t next_power_of_two(size_t v) noexcept {
        if (v <= 2) return 2;
        --v;
        v |= v >> 1;
        v |= v >> 2;
        v |= v >> 4;
        v |= v >> 8;
        v |= v >> 16;
        v |= v >> 32;
        return v + 1;
    }

    // Exact SWAR check: true iff any of the 4 16-bit lanes in `packed` equals `fp`
    static inline bool bucket_has_fp(uint64_t packed, uint16_t fp) noexcept {
        constexpr uint64_t LO = 0x0001000100010001ULL;
        constexpr uint64_t HI = 0x8000800080008000ULL;
        const uint64_t x = packed ^ (LO * static_cast<uint64_t>(fp));
        return (((x - LO) & ~x) & HI) != 0;
    }

    static inline uint16_t get_slot(uint64_t packed, size_t slot) noexcept {
        return static_cast<uint16_t>((packed >> (slot * 16)) & 0xFFFFULL);
    }

    static inline uint64_t set_slot(uint64_t packed, size_t slot, uint16_t fp) noexcept {
        const uint64_t shift = slot * 16;
        return (packed & ~(0xFFFFULL << shift)) | (static_cast<uint64_t>(fp) << shift);
    }

    static inline uint16_t get_fingerprint(const llamashield::URLHash& h) noexcept {
        uint16_t fp = static_cast<uint16_t>(h.h2 & 0xFFFFULL);
        return fp == 0 ? 1 : fp;
    }

    inline size_t get_index(const llamashield::URLHash& h) const noexcept {
        return static_cast<size_t>(h.h1 & bucket_mask_);
    }

    // Exact involution: alt(alt(i, fp), fp) == i because:
    // 1. fp_hash depends ONLY on fp (fixed seed, never on index)
    // 2. num_buckets_ is a power of 2 (bucket_mask_ = num_buckets_ - 1)
    inline size_t get_alt_index(size_t index, uint16_t fp) const noexcept {
        uint64_t fp_hash = static_cast<uint64_t>(fp) * 0x5bd1e995ULL;
        fp_hash ^= (fp_hash >> 15);
        fp_hash *= 0xbf58476d1ce4e5b9ULL;
        fp_hash ^= (fp_hash >> 31);
        // Ensure non-zero offset so alt_index != index
        uint64_t offset = fp_hash & bucket_mask_;
        if (offset == 0) offset = 1;
        return (index ^ offset) & bucket_mask_;
    }

    bool insert_unlocked(uint16_t fp, size_t index);
    bool remove_unlocked(uint16_t fp, size_t index);

public:
    CuckooFilterWrapper();
    ~CuckooFilterWrapper() = default;

    bool initialize(size_t capacity, double false_positive_rate = 0.001, int numa_node = -1);

    // Pre-hashed hot-path operations
    bool insert_hash(const llamashield::URLHash& h);
    bool contains_hash(const llamashield::URLHash& h) const noexcept;
    bool remove_hash(const llamashield::URLHash& h);

    // String operations
    bool insert(std::string_view element);
    bool contains(std::string_view element) const noexcept;
    bool remove(std::string_view element);

    bool insert_batch(const std::vector<std::string>& elements);
    bool contains_batch(const std::vector<std::string>& elements, std::vector<bool>& results) const;

    void clear();
    size_t get_memory_usage() const noexcept;
    size_t get_count() const noexcept;
    size_t get_stash_count() const noexcept;
    size_t get_kick_count() const noexcept;
    double get_load_factor() const noexcept;

    bool save_to_file(const std::string& path) const;
    bool load_from_file(const std::string& path, int numa_node = -1);
};
