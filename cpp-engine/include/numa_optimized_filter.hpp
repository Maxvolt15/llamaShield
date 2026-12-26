#pragma once

#include <atomic>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>
#include "MultiLayerFilter.hpp"
#include "URLNormalizer.hpp"
#include "coherent_memory_manager.hpp"
#include "concurrentqueue.h"

class NUMAOptimizedFilter {
public:
    NUMAOptimizedFilter();
    ~NUMAOptimizedFilter();

    bool initialize(size_t total_capacity = 1000000,
                    const std::vector<uint64_t>& l3_keys = {},
                    const std::vector<std::string>& allowlist = {});

    bool load_l3_from_file(const std::string& path);
    void build_allowlist(const std::vector<std::string>& safe_domains);

    bool contains(std::string_view url) const;
    std::string check_url(std::string_view url) const;

    // Async insert via lock-free per-node queue
    void insert(const std::string& url);
    void insert_batch(const std::vector<std::string>& urls);

    // Synchronous insert & true delete
    bool insert_sync(std::string_view url);
    bool remove(std::string_view url);

    MultiLayerFilter::FilterStats get_stats() const;
    void print_stats() const;
    int num_nodes() const noexcept { return num_numa_nodes_; }

private:
    void worker_loop(int numa_node);
    size_t route_to_numa(std::string_view url) const noexcept;

    int num_numa_nodes_ = 1;
    std::vector<std::unique_ptr<MultiLayerFilter>> per_node_filters_;
    std::vector<moodycamel::ConcurrentQueue<std::string>> per_node_queues_;
    std::vector<std::thread> worker_threads_;
    std::atomic<bool> running_{false};

    std::unique_ptr<std::atomic<uint64_t>[]> processed_counts_;
    size_t processed_counts_size_ = 0;
};
