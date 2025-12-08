#pragma once

#include "concurrentqueue.h"
#include "coherent_memory_manager.hpp"
#include "MultiLayerFilter.hpp"
#include <vector>
#include <thread>
#include <string>
#include <atomic>
#include <functional>
#include <iostream>
#include <memory>

class NUMAOptimizedFilter {
public:
    NUMAOptimizedFilter();
    ~NUMAOptimizedFilter();
    
    bool initialize(size_t total_capacity);
    
    bool contains(const std::string& url) const;
    std::string check_url(const std::string& url) const;
    
    void insert(const std::string& url);
    
    void insert_batch(const std::vector<std::string>& urls);
    
    void print_stats() const;

private:
    void worker_loop(int numa_node);
    size_t route_to_numa(const std::string& url) const;
    
    int num_numa_nodes_;
    std::vector<std::unique_ptr<MultiLayerFilter>> per_node_filters_;
    std::vector<moodycamel::ConcurrentQueue<std::string>> per_node_queues_;
    std::vector<std::thread> worker_threads_;
    std::atomic<bool> running_{true};
    
    std::unique_ptr<std::atomic<uint64_t>[]> processed_counts_;
    size_t processed_counts_size_{0};
};