#pragma once

#include <vector>
#include <cstdint>
#include <string>
#include <cmath>
#include <array>
#include <atomic>
#include <memory>
#include <iostream>
#include "xxhash.h"
#include "coherent_memory_manager.hpp"

#ifdef _WIN32
#include <intrin.h>
#endif

// --------------------------- 
// Blocked Bloom Filter (L1)
// --------------------------- 
// Each block is 64 bytes (512 bits), aligned to cache line boundaries.
// Designed for cache efficiency and future SIMD optimization.
// --------------------------- 

// Cache line alignment (for NUMA and SIMD efficiency)
constexpr size_t CACHE_LINE_SIZE = 64;
constexpr size_t BITS_PER_BLOCK = CACHE_LINE_SIZE * 8; // 512 bits per block

// Aligned block structure
struct alignas(CACHE_LINE_SIZE) FilterBlock {
    std::array<uint8_t, CACHE_LINE_SIZE> data;
    FilterBlock() { data.fill(0); }
};

class BlockedBloomFilter {
private:
    std::unique_ptr<FilterBlock, CoherentMemoryManager::Deleter<FilterBlock>> blocks_;
    size_t num_blocks_;
    int k_;

    // Stats
    mutable std::atomic<size_t> hits_{0};
    mutable std::atomic<size_t> misses_{0};

    // ----------------------------------------
    // Hashing Helper
    // ----------------------------------------
    static void get_hashes(const std::string& key, uint64_t& hash1, uint64_t& hash2) {
        XXH128_hash_t h = XXH3_128bits(key.data(), key.size());
        hash1 = h.low64;
        hash2 = h.high64;
    }

    // Compute bit index within a 512-bit block
    inline uint64_t get_bit_index(uint64_t hash2, int i) const noexcept {
        constexpr uint64_t DELTA = 0x9e3779b97f4a7c15ULL; // golden ratio constant
        return (hash2 + i * DELTA) & (BITS_PER_BLOCK - 1);
    }

public:
    BlockedBloomFilter()
        : blocks_(nullptr, CoherentMemoryManager::Deleter<FilterBlock>{}),
          num_blocks_(0),
          k_(0) {}

    // ----------------------------------------
    // Initialize filter
    // ----------------------------------------
    void initialize(size_t n_hot = 2000, double p = 0.01, int numa_node = -1) {
        if (n_hot == 0) n_hot = 1;

        // total bits needed
        double m = - (static_cast<double>(n_hot) * std::log(p)) / (std::log(2) * std::log(2));
        // number of hashes
        k_ = static_cast<int>(std::round((m / n_hot) * std::log(2)));
        if (k_ < 2) k_ = 2;
        if (k_ > 8) k_ = 8; // Cap k_ at 8 for SIMD

        // number of 512-bit blocks
        num_blocks_ = static_cast<size_t>(std::ceil(m / BITS_PER_BLOCK));
        if (num_blocks_ == 0) num_blocks_ = 1;

        // allocate memory
        void* mem = CoherentMemoryManager::allocate_numa_local(num_blocks_ * sizeof(FilterBlock), numa_node);
        if (!mem) {
            std::cerr << "[L1 BlockedBloom] Failed to allocate memory on NUMA node " << numa_node << std::endl;
            return;
        }
        blocks_.reset(new (mem) FilterBlock[num_blocks_]);

        std::cout << "[L1 BlockedBloom] Initialized: " 
                  << num_blocks_ << " blocks (" 
                  << (num_blocks_ * CACHE_LINE_SIZE) / 1024.0 << " KB), "
                  << "k=" << k_ << std::endl;
    }

    // ----------------------------------------
    // Insert a batch of keys (build mode)
    // ----------------------------------------
    void build_from_keys(const std::vector<std::string>& keys) {
        if (!blocks_) {
            std::cerr << "[L1 BlockedBloom] Error: filter not initialized\n";
            return;
        }

        // clear
        for (size_t i = 0; i < num_blocks_; ++i) {
            blocks_.get()[i].data.fill(0);
        }

        for (const auto& key : keys) {
            insert(key);
        }

        std::cout << "[L1 BlockedBloom] Built with " << keys.size() 
                  << " keys across " << num_blocks_ << " blocks.\n";
    }

    // ----------------------------------------
    // Insert a single key (optional incremental add)
    // ----------------------------------------
    void insert(const std::string& key) {
        if (!blocks_) return;

        uint64_t h1, h2;
        get_hashes(key, h1, h2);
        size_t block_index = h1 % num_blocks_;
        auto& block = blocks_.get()[block_index];

        for (int i = 0; i < k_; ++i) {
            uint64_t bit_index = get_bit_index(h2, i);
            block.data[bit_index / 8] |= (1u << (bit_index % 8));
        }
    }

    // ----------------------------------------
    // Query membership
    // ----------------------------------------
    bool contains(const std::string& key) const noexcept {
#if defined(__AVX2__)
        return contains_simd(key);
#else
        return contains_scalar(key);
#endif
    }

    bool contains_scalar(const std::string& key) const noexcept {
        if (!blocks_) return false;

        uint64_t h1, h2;
        get_hashes(key, h1, h2);
        const auto& block = blocks_.get()[h1 % num_blocks_];

        for (int i = 0; i < k_; ++i) {
            uint64_t bit_index = get_bit_index(h2, i);
            if (!(block.data[bit_index / 8] & (1u << (bit_index % 8)))) {
                misses_++;
                return false;
            }
        }
        hits_++;
        return true;
    }

    bool contains_simd(const std::string& key) const noexcept {
        if (!blocks_) return false;

        uint64_t h1, h2;
        get_hashes(key, h1, h2);
        const auto& block = blocks_.get()[h1 % num_blocks_];

        __m256i masks = _mm256_set_epi64x(
            1ULL << get_bit_index(h2, 0),
            1ULL << get_bit_index(h2, 1),
            1ULL << get_bit_index(h2, 2),
            1ULL << get_bit_index(h2, 3)
        );

        __m256i data = _mm256_load_si256(reinterpret_cast<const __m256i*>(block.data.data()));
        __m256i result = _mm256_and_si256(data, masks);
        __m256i cmp = _mm256_cmpeq_epi64(result, masks);
        int mask = _mm256_movemask_epi8(cmp);

        if (mask == 0xFFFFFFFF) {
            hits_++;
            return true;
        } else {
            misses_++;
            return false;
        }
    }

    void contains_batch(const std::vector<std::string>& keys, std::vector<bool>& results) const noexcept {
        results.resize(keys.size());
        for (size_t i = 0; i < keys.size(); ++i) {
            results[i] = contains(keys[i]);
        }
    }

    // ----------------------------------------
    // Debug / Stats
    // ----------------------------------------
    void print_stats() const {
        size_t bits = num_blocks_ * BITS_PER_BLOCK;
        std::cout << "[L1 BlockedBloom] Stats: " << num_blocks_ 
                  << " blocks, " << bits << " bits total, k=" << k_ << std::endl;
    }

    size_t num_blocks() const noexcept { return num_blocks_; }
    int num_hashes() const noexcept { return k_; }

    // ----------------------------------------
    // Debug / Stats
    // ----------------------------------------
    
    size_t get_hits() const { 
        return hits_.load(); 
    } 
    
    size_t get_misses() const { 
        return misses_.load(); 
    } 
    
    size_t get_memory_usage() const { 
        return num_blocks_ * CACHE_LINE_SIZE; 
    }
};