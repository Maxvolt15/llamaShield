#pragma once

#include <vector>
#include <cstdint>
#include <string>
#include <cmath>
#include <memory>
#include <xxhash.h>

class TinyBloomFilter {
private:
    std::vector<uint64_t> bit_array_;
    size_t num_bits_;
    size_t num_hashes_;
    size_t capacity_;
    double error_rate_;
    
    // Statistics
    size_t hits_ = 0;
    size_t misses_ = 0;
    size_t false_positives_ = 0;

public:
    TinyBloomFilter(size_t capacity = 100000, double error_rate = 0.01);
    
    // Core operations
    void add(const std::string& element);
    bool contains(const std::string& element) const;
    
    // Memory management
    size_t get_memory_usage() const;
    
    // Statistics
    size_t get_hits() const { return hits_; }
    size_t get_misses() const { return misses_; }
    size_t get_false_positives() const { return false_positives_; }
    double get_false_positive_rate() const;
    
    // Configuration
    size_t get_capacity() const { return capacity_; }
    double get_error_rate() const { return error_rate_; }
    size_t get_num_bits() const { return num_bits_; }
    size_t get_num_hashes() const { return num_hashes_; }

private:
    size_t calculate_num_bits(size_t n, double p) const;
    size_t calculate_num_hashes(size_t m, size_t n) const;
    std::vector<size_t> get_hashes(const std::string& element) const;
};