#pragma once

#include <vector>
#include <string>
#include <memory>
#include <atomic>
#include "BlockedBloomFilter.hpp"
#include "CuckooFilterWrapper.hpp"
#include "BinaryFuseWrapper.hpp"

class MultiLayerFilter {
public:
    struct FilterStats {
        size_t l1_checks;
        size_t l2_checks;
        size_t l3_checks;
        size_t total_checks;
        size_t l1_hits;
        size_t l1_misses;
        size_t l2_count;
        double l1_hit_rate;
        double l2_hit_rate;
        size_t memory_usage;
    };

    MultiLayerFilter();

    bool initialize(size_t l1_capacity, double l1_error_rate,
                    size_t l2_capacity, double l2_error_rate,
                    const std::vector<uint64_t>& l3_keys, int numa_node = -1);

    bool contains(const std::string& url) const;
    std::string check_url(const std::string& url) const;
    void add_threat(const std::string& url);
    void add_threats_batch(const std::vector<std::string>& urls);
    FilterStats get_stats() const;
    void print_stats() const;

private:
    void initialize_l3_with_test_data(int numa_node);

    std::unique_ptr<BlockedBloomFilter> l1_bloom_;
    std::unique_ptr<CuckooFilterWrapper> l2_cuckoo_;
    std::unique_ptr<BinaryFuseWrapper> l3_binary_fuse_;

    mutable std::atomic<size_t> l1_checks_{0};
    mutable std::atomic<size_t> l2_checks_{0};
    mutable std::atomic<size_t> l3_checks_{0};
    mutable std::atomic<size_t> total_checks_{0};
};