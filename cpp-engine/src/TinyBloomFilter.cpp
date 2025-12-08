#include "TinyBloomFilter.hpp"
#include <iostream>
#include <cmath>

TinyBloomFilter::TinyBloomFilter(size_t capacity, double error_rate) 
    : capacity_(capacity), error_rate_(error_rate) {
    
    // Calculate optimal parameters
    num_bits_ = calculate_num_bits(capacity, error_rate);
    num_hashes_ = calculate_num_hashes(num_bits_, capacity);
    
    // Initialize bit array (rounded up to nearest 64-bit boundary)
    size_t array_size = (num_bits_ + 63) / 64;
    bit_array_.resize(array_size, 0);
    
    std::cout << "[TinyBloom] Initialized with capacity: " << capacity 
              << ", bits: " << num_bits_ 
              << ", hashes: " << num_hashes_ 
              << ", memory: " << get_memory_usage() << " bytes" << std::endl;
}

size_t TinyBloomFilter::calculate_num_bits(size_t n, double p) const {
    return static_cast<size_t>(-n * std::log(p) / (std::log(2) * std::log(2)));
}

size_t TinyBloomFilter::calculate_num_hashes(size_t m, size_t n) const {
    return static_cast<size_t>((static_cast<double>(m) / n) * std::log(2));
}

std::vector<size_t> TinyBloomFilter::get_hashes(const std::string& element) const {
    std::vector<size_t> hashes;
    hashes.reserve(num_hashes_);
    
    // Generate multiple hash values using different seeds
    uint64_t h1 = XXH3_64bits(element.data(), element.size());
    uint64_t h2 = XXH3_64bits(element.data(), element.size(), 0xDEADBEEF);
    
    for (size_t i = 0; i < num_hashes_; ++i) {
        uint64_t combined_hash = h1 + i * h2;
        hashes.push_back(combined_hash % num_bits_);
    }
    
    return hashes;
}

void TinyBloomFilter::add(const std::string& element) {
    auto hashes = get_hashes(element);
    
    for (size_t bit_index : hashes) {
        size_t array_index = bit_index / 64;
        size_t bit_offset = bit_index % 64;
        bit_array_[array_index] |= (1ULL << bit_offset);
    }
}

bool TinyBloomFilter::contains(const std::string& element) const {
    auto hashes = get_hashes(element);
    
    for (size_t bit_index : hashes) {
        size_t array_index = bit_index / 64;
        size_t bit_offset = bit_index % 64;
        
        if (!(bit_array_[array_index] & (1ULL << bit_offset))) {
            const_cast<TinyBloomFilter*>(this)->misses_++;
            return false;
        }
    }
    
    const_cast<TinyBloomFilter*>(this)->hits_++;
    return true;
}

size_t TinyBloomFilter::get_memory_usage() const {
    return bit_array_.size() * sizeof(uint64_t);
}

double TinyBloomFilter::get_false_positive_rate() const {
    size_t total_checks = hits_ + misses_;
    if (total_checks == 0) return 0.0;
    return static_cast<double>(false_positives_) / total_checks;
}

