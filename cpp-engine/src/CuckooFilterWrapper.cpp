
#include "CuckooFilterWrapper.hpp"
#include <iostream>
#include <fstream>
#include <algorithm>

CuckooFilterWrapper::CuckooFilterWrapper() 
    : buckets_(nullptr, CoherentMemoryManager::Deleter<Bucket>{}),
      num_buckets_(0),
      capacity_(0), 
      false_positive_rate_(0.01), 
      initialized_(false), 
      fingerprint_bits_(12), 
      max_kicks_(500) {
    items_count_.store(0);
    total_inserts_.store(0);
    total_lookups_.store(0);
    kick_count_.store(0);
    rng_.seed(std::random_device{}());
}

bool CuckooFilterWrapper::initialize(size_t capacity, double false_positive_rate, int numa_node) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (initialized_) return true;

    capacity_ = capacity;
    false_positive_rate_ = false_positive_rate;
    
    if (false_positive_rate <= 0.001) {
        fingerprint_bits_ = 16;
    } else if (false_positive_rate <= 0.01) {
        fingerprint_bits_ = 12;
    } else {
        fingerprint_bits_ = 8;
    }
    
    num_buckets_ = static_cast<size_t>(capacity / MAX_ENTRIES_PER_BUCKET * 1.05);
    
    void* mem = CoherentMemoryManager::allocate_numa_local(num_buckets_ * sizeof(Bucket), numa_node);
    if (!mem) {
        std::cerr << "[CuckooFilter] Failed to allocate memory on NUMA node " << numa_node << std::endl;
        return false;
    }
    buckets_.reset(new (mem) Bucket[num_buckets_]);
    
    std::cout << "[CuckooFilter] Initialized with capacity: " << capacity 
              << ", FPR: " << false_positive_rate 
              << ", fingerprint bits: " << fingerprint_bits_ 
              << ", buckets: " << num_buckets_ 
              << ", bucket size: " << MAX_ENTRIES_PER_BUCKET << std::endl;
    
    initialized_ = true;
    return true;
}

uint64_t CuckooFilterWrapper::hash_string(const std::string& str) const {
    return XXH3_64bits(str.data(), str.size());
}

uint16_t CuckooFilterWrapper::get_fingerprint(uint64_t hash) const {
    uint16_t mask = (1ULL << fingerprint_bits_) - 1;
    uint16_t fingerprint = static_cast<uint16_t>(hash & mask);
    return fingerprint == 0 ? 1 : fingerprint;
}

size_t CuckooFilterWrapper::get_index(uint64_t hash) const {
    return hash % num_buckets_;
}

size_t CuckooFilterWrapper::get_alt_index(size_t index, uint16_t fingerprint) const {
    uint64_t hash = XXH64(&fingerprint, sizeof(fingerprint), index);
    return (index ^ hash) % num_buckets_;
}

bool CuckooFilterWrapper::insert(const std::string& element) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_) {
        std::cerr << "[CuckooFilter] Filter not initialized" << std::endl;
        return false;
    }
    
    total_inserts_++;
    uint64_t hash = hash_string(element);
    uint16_t fingerprint = get_fingerprint(hash);
    size_t index = get_index(hash);
    
    if (insert_impl(fingerprint, index)) {
        items_count_++;
        return true;
    }
    
    std::cerr << "[CuckooFilter] Insert failed for: " << element << " (filter might be full)" << std::endl;
    return false;
}

bool CuckooFilterWrapper::insert_impl(uint16_t fingerprint, size_t index) {
    Bucket& bucket1 = buckets_.get()[index];
    for (auto& fp : bucket1.fingerprints) {
        if (fp == 0) {
            fp = fingerprint;
            return true;
        }
    }
    
    size_t alt_index = get_alt_index(index, fingerprint);
    Bucket& bucket2 = buckets_.get()[alt_index];
    for (auto& fp : bucket2.fingerprints) {
        if (fp == 0) {
            fp = fingerprint;
            return true;
        }
    }
    
    size_t current_index = (std::uniform_int_distribution<size_t>(0, 1)(rng_) == 0 ? index : alt_index);
    uint16_t current_fingerprint = fingerprint;
    
    for (size_t i = 0; i < max_kicks_; ++i) {
        kick_count_++;
        
        Bucket& current_bucket = buckets_.get()[current_index];
        size_t victim_pos = std::uniform_int_distribution<size_t>(0, MAX_ENTRIES_PER_BUCKET - 1)(rng_);
        uint16_t victim_fingerprint = current_bucket.fingerprints[victim_pos];
        
        current_bucket.fingerprints[victim_pos] = current_fingerprint;
        
        current_index = get_alt_index(current_index, victim_fingerprint);
        current_fingerprint = victim_fingerprint;
        
        Bucket& new_bucket = buckets_.get()[current_index];
        for (auto& fp : new_bucket.fingerprints) {
            if (fp == 0) {
                fp = current_fingerprint;
                return true;
            }
        }
    }
    
    return false;
}

bool CuckooFilterWrapper::contains(const std::string& element) const {
    if (!initialized_) return false;
    
    total_lookups_++;
    
    uint64_t hash = hash_string(element);
    uint16_t fingerprint = get_fingerprint(hash);
    size_t index = get_index(hash);
    size_t alt_index = get_alt_index(index, fingerprint);
    
    const Bucket& bucket1 = buckets_.get()[index];
    for (uint16_t fp : bucket1.fingerprints) {
        if (fp == fingerprint) {
            return true;
        }
    }
    
    const Bucket& bucket2 = buckets_.get()[alt_index];
    for (uint16_t fp : bucket2.fingerprints) {
        if (fp == fingerprint) {
            return true;
        }
    }
    
    return false;
}

bool CuckooFilterWrapper::insert_batch(const std::vector<std::string>& elements) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_) return false;
    
    bool all_success = true;
    for (const auto& element : elements) {
        if (!insert(element)) {
            all_success = false;
        }
    }
    
    return all_success;
}

bool CuckooFilterWrapper::contains_batch(const std::vector<std::string>& elements, std::vector<bool>& results) const {
    if (!initialized_) return false;
    
    results.clear();
    results.reserve(elements.size());
    
    for (const auto& element : elements) {
        results.push_back(contains(element));
    }
    
    return true;
}

size_t CuckooFilterWrapper::get_memory_usage() const {
    if (!initialized_) return 0;
    return num_buckets_ * sizeof(Bucket);
}

size_t CuckooFilterWrapper::get_count() const {
    return items_count_.load();
}

bool CuckooFilterWrapper::save_to_file(const std::string& path) const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_) return false;
    
    std::ofstream out(path, std::ios::binary);
    if (!out) return false;
    
    out.write(reinterpret_cast<const char*>(&capacity_), sizeof(capacity_));
    out.write(reinterpret_cast<const char*>(&false_positive_rate_), sizeof(false_positive_rate_));
    out.write(reinterpret_cast<const char*>(&fingerprint_bits_), sizeof(fingerprint_bits_));
    out.write(reinterpret_cast<const char*>(&num_buckets_), sizeof(num_buckets_));
    
    out.write(reinterpret_cast<const char*>(buckets_.get()), num_buckets_ * sizeof(Bucket));
    
    std::cout << "[CuckooFilter] Saved " << items_count_.load() << " elements to " << path << std::endl;
    return out.good();
}

bool CuckooFilterWrapper::load_from_file(const std::string& path, int numa_node) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (initialized_) return false;

    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    
    in.read(reinterpret_cast<char*>(&capacity_), sizeof(capacity_));
    in.read(reinterpret_cast<char*>(&false_positive_rate_), sizeof(false_positive_rate_));
    in.read(reinterpret_cast<char*>(&fingerprint_bits_), sizeof(fingerprint_bits_));
    in.read(reinterpret_cast<char*>(&num_buckets_), sizeof(num_buckets_));
    
    void* mem = CoherentMemoryManager::allocate_numa_local(num_buckets_ * sizeof(Bucket), numa_node);
    if (!mem) {
        std::cerr << "[CuckooFilter] Failed to allocate memory on NUMA node " << numa_node << std::endl;
        return false;
    }
    buckets_.reset(new (mem) Bucket[num_buckets_]);
    
    in.read(reinterpret_cast<char*>(buckets_.get()), num_buckets_ * sizeof(Bucket));
    
    initialized_ = true;
    std::cout << "[CuckooFilter] Loaded filter from " << path << std::endl;
    return in.good();
}
