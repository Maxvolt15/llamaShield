#pragma once

#include <array>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <vector>
#include "URLNormalizer.hpp"
#include "coherent_memory_manager.hpp"

#if defined(__AVX2__)
#include <immintrin.h>
#endif

// ---------------------------------------------------------------------------
// Register-Split Blocked Bloom Filter (L0 / L1)
// ---------------------------------------------------------------------------
// Based on Putze et al. (2009) & Apache Impala SimdBlockFilter:
// - Each block is 32 bytes (256 bits = 8 x uint32_t lanes), 32-byte aligned.
// - Each insert/query sets/tests 1 bit in each of the 8 32-bit lanes (k = 8)
//   using Dietzfelbinger multiply-shift hashing.
// - AVX2 and scalar paths compute the EXACT same bit positions (100% bit-exact).
// - Power-of-2 block count eliminates 64-bit modulo division on the hot path.
// - Thread-safe concurrent reads + lock-free atomic_ref relaxed inserts.
// ---------------------------------------------------------------------------

constexpr size_t CACHE_LINE_SIZE = 64;
constexpr size_t SPLIT_BLOCK_BYTES = 32;
constexpr size_t SPLIT_BLOCK_BITS = SPLIT_BLOCK_BYTES * 8; // 256 bits (8 x 32-bit lanes)

struct alignas(32) SplitFilterBlock {
    uint32_t words[8];
};

static_assert(sizeof(SplitFilterBlock) == 32, "SplitFilterBlock must be exactly 32 bytes");

class BlockedBloomFilter {
private:
    static constexpr uint32_t REHASH[8] = {
        0x47b6137bU, 0x44974d91U, 0x8824ad5bU, 0xa2b7289dU,
        0x705495c7U, 0x2df1424bU, 0x9efc4947U, 0x5c6bfb31U
    };

    std::unique_ptr<SplitFilterBlock, CoherentMemoryManager::ArrayDeleter<SplitFilterBlock>> blocks_;
    size_t num_blocks_ = 0;
    uint64_t block_mask_ = 0;
    int numa_node_ = -1;

    static inline size_t next_power_of_two(size_t v) noexcept {
        if (v <= 1) return 1;
        --v;
        v |= v >> 1;
        v |= v >> 2;
        v |= v >> 4;
        v |= v >> 8;
        v |= v >> 16;
        v |= v >> 32;
        return v + 1;
    }

#if defined(__AVX2__)
    static inline __m256i make_mask_avx2(uint32_t hash) noexcept {
        const __m256i ones = _mm256_set1_epi32(1);
        const __m256i rehash = _mm256_setr_epi32(
            static_cast<int>(REHASH[0]), static_cast<int>(REHASH[1]),
            static_cast<int>(REHASH[2]), static_cast<int>(REHASH[3]),
            static_cast<int>(REHASH[4]), static_cast<int>(REHASH[5]),
            static_cast<int>(REHASH[6]), static_cast<int>(REHASH[7])
        );
        __m256i h = _mm256_set1_epi32(static_cast<int>(hash));
        h = _mm256_mullo_epi32(rehash, h);
        h = _mm256_srli_epi32(h, 27); // 5-bit shift in [0..31]
        return _mm256_sllv_epi32(ones, h);
    }
#endif

public:
    BlockedBloomFilter() = default;

    // ----------------------------------------
    // Initialize filter sized for n_hot items at target FPR p
    // ----------------------------------------
    bool initialize(size_t n_hot = 2000, double p = 0.01, int numa_node = -1) {
        if (n_hot == 0) n_hot = 1;
        if (p <= 0.0 || p >= 1.0) p = 0.01;
        numa_node_ = numa_node;

        // Register-split blocked bloom needs ~1.1x the bits of a standard bloom
        // due to Poisson variance across blocks.
        double m = -1.1 * (static_cast<double>(n_hot) * std::log(p)) / (std::log(2.0) * std::log(2.0));
        size_t min_blocks = static_cast<size_t>(std::ceil(m / static_cast<double>(SPLIT_BLOCK_BITS)));
        if (min_blocks < 1) min_blocks = 1;
        num_blocks_ = next_power_of_two(min_blocks);
        block_mask_ = static_cast<uint64_t>(num_blocks_ - 1);

        void* mem = CoherentMemoryManager::allocate_numa_local(
            num_blocks_ * sizeof(SplitFilterBlock), numa_node);
        if (!mem) {
            return false;
        }
        std::memset(mem, 0, num_blocks_ * sizeof(SplitFilterBlock));
        blocks_.reset(static_cast<SplitFilterBlock*>(mem));
        return true;
    }

    void clear() noexcept {
        if (blocks_ && num_blocks_ > 0) {
            std::memset(blocks_.get(), 0, num_blocks_ * sizeof(SplitFilterBlock));
        }
    }

    // ----------------------------------------
    // Pre-hashed operations (Zero redundant hashing, hot path)
    // ----------------------------------------
    inline void insert_hash(const llamashield::URLHash& h) noexcept {
        if (!blocks_) return;
        SplitFilterBlock& block = blocks_.get()[h.h1 & block_mask_];
        const uint32_t mask_seed = static_cast<uint32_t>(h.h2);
        for (int j = 0; j < 8; ++j) {
            const uint32_t bit = (mask_seed * REHASH[j]) >> 27;
            std::atomic_ref<uint32_t>(block.words[j]).fetch_or(1u << bit, std::memory_order_relaxed);
        }
    }

    inline bool contains_scalar_hash(const llamashield::URLHash& h) const noexcept {
        if (!blocks_) return false;
        const SplitFilterBlock& block = blocks_.get()[h.h1 & block_mask_];
        const uint32_t mask_seed = static_cast<uint32_t>(h.h2);
        for (int j = 0; j < 8; ++j) {
            const uint32_t bit = (mask_seed * REHASH[j]) >> 27;
            const uint32_t w = std::atomic_ref<uint32_t>(
                const_cast<uint32_t&>(block.words[j])).load(std::memory_order_relaxed);
            if ((w & (1u << bit)) == 0) {
                return false;
            }
        }
        return true;
    }

    inline bool contains_simd_hash(const llamashield::URLHash& h) const noexcept {
#if defined(__AVX2__)
        if (!blocks_) return false;
        const SplitFilterBlock& block = blocks_.get()[h.h1 & block_mask_];
        const __m256i mask = make_mask_avx2(static_cast<uint32_t>(h.h2));
        const __m256i data = _mm256_load_si256(reinterpret_cast<const __m256i*>(block.words));
        return _mm256_testc_si256(data, mask) != 0;
#else
        return contains_scalar_hash(h);
#endif
    }

    inline bool contains_hash(const llamashield::URLHash& h) const noexcept {
#if defined(__AVX2__) && !defined(__SANITIZE_THREAD__)
        return contains_simd_hash(h);
#else
        return contains_scalar_hash(h);
#endif
    }

    // ----------------------------------------
    // String convenience wrappers
    // ----------------------------------------
    void build_from_keys(const std::vector<std::string>& keys) {
        if (!blocks_) return;
        clear();
        for (const auto& key : keys) {
            insert(key);
        }
    }

    void build_from_hashes(const std::vector<llamashield::URLHash>& hashes) {
        if (!blocks_) return;
        clear();
        for (const auto& h : hashes) {
            insert_hash(h);
        }
    }

    inline void insert(std::string_view key) noexcept {
        insert_hash(llamashield::URLNormalizer::hash_bytes(key));
    }

    inline bool contains(std::string_view key) const noexcept {
        return contains_hash(llamashield::URLNormalizer::hash_bytes(key));
    }

    inline bool contains_scalar(std::string_view key) const noexcept {
        return contains_scalar_hash(llamashield::URLNormalizer::hash_bytes(key));
    }

    inline bool contains_simd(std::string_view key) const noexcept {
        return contains_simd_hash(llamashield::URLNormalizer::hash_bytes(key));
    }

    void contains_batch(const std::vector<std::string>& keys, std::vector<bool>& results) const {
        results.resize(keys.size());
        for (size_t i = 0; i < keys.size(); ++i) {
            results[i] = contains(keys[i]);
        }
    }

    // ----------------------------------------
    // Inspection / Metadata
    // ----------------------------------------
    size_t num_blocks() const noexcept { return num_blocks_; }
    static constexpr int num_hashes() noexcept { return 8; }
    size_t get_memory_usage() const noexcept { return num_blocks_ * sizeof(SplitFilterBlock); }
    static constexpr bool has_avx2() noexcept {
#if defined(__AVX2__)
        return true;
#else
        return false;
#endif
    }

    void print_stats() const {
        std::cout << "[BlockedBloom] " << num_blocks_ << " blocks ("
                  << (get_memory_usage() / 1024.0) << " KB), k=8, AVX2="
                  << (has_avx2() ? "ON" : "OFF") << std::endl;
    }
};
