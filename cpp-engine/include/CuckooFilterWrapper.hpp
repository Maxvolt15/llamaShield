#pragma once

#include <vector>
#include <string>
#include <memory>
#include <cstdint>
#include <random>
#include <atomic>
#include <mutex>
#include <array>
#include <xxhash.h>
#include "coherent_memory_manager.hpp"

class CuckooFilterWrapper {
private:
    static constexpr size_t MAX_ENTRIES_PER_BUCKET = 4;

    struct Bucket {
        std::array<uint16_t, MAX_ENTRIES_PER_BUCKET> fingerprints;
        Bucket() { fingerprints.fill(0); }
    };
    
    std::unique_ptr<Bucket, CoherentMemoryManager::Deleter<Bucket>> buckets_;
    size_t num_buckets_;
    size_t capacity_;
    double false_positive_rate_;
    bool initialized_;
    size_t fingerprint_bits_;
    size_t max_kicks_;
    
    mutable std::atomic<size_t> items_count_;
    mutable std::atomic<size_t> total_inserts_;
    mutable std::atomic<size_t> total_lookups_;
    mutable std::atomic<size_t> kick_count_;
    mutable std::mutex mutex_;
    mutable std::mt19937 rng_;

public:
    CuckooFilterWrapper();
    ~CuckooFilterWrapper() = default;
    
    bool initialize(size_t capacity, double false_positive_rate = 0.01, int numa_node = -1);
    bool insert(const std::string& element);
    bool contains(const std::string& element) const;
    bool insert_batch(const std::vector<std::string>& elements);
    bool contains_batch(const std::vector<std::string>& elements, std::vector<bool>& results) const;
    size_t get_memory_usage() const;
    size_t get_count() const;
    bool save_to_file(const std::string& path) const;
    bool load_from_file(const std::string& path, int numa_node = -1);

private:
    uint64_t hash_string(const std::string& str) const;
    uint16_t get_fingerprint(uint64_t hash) const;
    size_t get_index(uint64_t hash) const;
    size_t get_alt_index(size_t index, uint16_t fingerprint) const;
    bool insert_impl(uint16_t fingerprint, size_t index);
};