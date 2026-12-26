#include "numa_optimized_filter.hpp"
#include <algorithm>
#include <chrono>
#include <iostream>

NUMAOptimizedFilter::NUMAOptimizedFilter() = default;

NUMAOptimizedFilter::~NUMAOptimizedFilter() {
    running_.store(false, std::memory_order_release);
    for (auto& t : worker_threads_) {
        if (t.joinable()) {
            t.join();
        }
    }
}

bool NUMAOptimizedFilter::initialize(size_t total_capacity,
                                     const std::vector<uint64_t>& l3_keys,
                                     const std::vector<std::string>& allowlist) {
    // Stop any previous worker threads before re-initializing
    running_.store(false, std::memory_order_release);
    for (auto& t : worker_threads_) {
        if (t.joinable()) t.join();
    }
    worker_threads_.clear();
    per_node_filters_.clear();
    per_node_queues_.clear();

    CoherentMemoryManager::initialize();
    num_numa_nodes_ = std::max(1, CoherentMemoryManager::get_num_numa_nodes());

    const size_t per_node_cap = std::max<size_t>(1000, total_capacity / static_cast<size_t>(num_numa_nodes_));
    // Proper cache hierarchy sizing: L1 (hot) << L2 (warm) << L3 (cold)
    const size_t l1_cap = std::clamp<size_t>(per_node_cap / 20, 2000, 32768);
    const size_t l2_cap = std::max<size_t>(l1_cap * 4, per_node_cap / 2);

    processed_counts_size_ = static_cast<size_t>(num_numa_nodes_);
    processed_counts_ = std::make_unique<std::atomic<uint64_t>[]>(processed_counts_size_);
    per_node_queues_.resize(static_cast<size_t>(num_numa_nodes_));

    for (int i = 0; i < num_numa_nodes_; ++i) {
        processed_counts_[i].store(0, std::memory_order_relaxed);
        auto filter = std::make_unique<MultiLayerFilter>();
        if (!filter->initialize(l1_cap, 0.01, l2_cap, 0.001, l3_keys, i)) {
            return false;
        }
        if (!allowlist.empty()) {
            filter->build_allowlist(allowlist);
        }
        per_node_filters_.push_back(std::move(filter));
    }

    running_.store(true, std::memory_order_release);
    for (int i = 0; i < num_numa_nodes_; ++i) {
        worker_threads_.emplace_back(&NUMAOptimizedFilter::worker_loop, this, i);
    }
    return true;
}

bool NUMAOptimizedFilter::load_l3_from_file(const std::string& path) {
    bool all_ok = !per_node_filters_.empty();
    for (int i = 0; i < static_cast<int>(per_node_filters_.size()); ++i) {
        if (!per_node_filters_[i]->load_l3_from_file(path, i)) {
            all_ok = false;
        }
    }
    return all_ok;
}

void NUMAOptimizedFilter::build_allowlist(const std::vector<std::string>& safe_domains) {
    for (auto& f : per_node_filters_) {
        f->build_allowlist(safe_domains);
    }
}

size_t NUMAOptimizedFilter::route_to_numa(std::string_view url) const noexcept {
    if (num_numa_nodes_ <= 1) return 0;
    const auto norm = llamashield::URLNormalizer::normalize_hashes(url);
    return static_cast<size_t>(norm.host_hash.h1 % static_cast<uint64_t>(num_numa_nodes_));
}

bool NUMAOptimizedFilter::contains(std::string_view url) const {
    if (per_node_filters_.empty()) return false;
    return per_node_filters_[route_to_numa(url)]->contains(url);
}

std::string NUMAOptimizedFilter::check_url(std::string_view url) const {
    if (per_node_filters_.empty()) return "ALLOWED";
    return per_node_filters_[route_to_numa(url)]->check_url(url);
}

void NUMAOptimizedFilter::insert(const std::string& url) {
    if (per_node_queues_.empty()) return;
    per_node_queues_[route_to_numa(url)].enqueue(url);
}

void NUMAOptimizedFilter::insert_batch(const std::vector<std::string>& urls) {
    if (per_node_queues_.empty()) return;
    for (const auto& url : urls) {
        per_node_queues_[route_to_numa(url)].enqueue(url);
    }
}

bool NUMAOptimizedFilter::insert_sync(std::string_view url) {
    if (per_node_filters_.empty()) return false;
    return per_node_filters_[route_to_numa(url)]->add_threat(url, true);
}

bool NUMAOptimizedFilter::remove(std::string_view url) {
    if (per_node_filters_.empty()) return false;
    return per_node_filters_[route_to_numa(url)]->remove_threat(url);
}

void NUMAOptimizedFilter::worker_loop(int numa_node) {
    CoherentMemoryManager::pin_thread_to_numa(numa_node);

    auto& queue = per_node_queues_[static_cast<size_t>(numa_node)];
    auto* filter = per_node_filters_[static_cast<size_t>(numa_node)].get();

    std::string url;
    while (running_.load(std::memory_order_acquire)) {
        size_t drained = 0;
        while (queue.try_dequeue(url)) {
            filter->add_threat(url, true);
            ++drained;
        }
        if (drained > 0) {
            processed_counts_[static_cast<size_t>(numa_node)].fetch_add(
                drained, std::memory_order_relaxed);
        } else {
            std::this_thread::sleep_for(std::chrono::microseconds(50));
        }
    }
}

MultiLayerFilter::FilterStats NUMAOptimizedFilter::get_stats() const {
    MultiLayerFilter::FilterStats agg{};
    for (const auto& f : per_node_filters_) {
        const auto s = f->get_stats();
        agg.l0_checks += s.l0_checks;
        agg.l0_hits += s.l0_hits;
        agg.l1_checks += s.l1_checks;
        agg.l1_hits += s.l1_hits;
        agg.l2_checks += s.l2_checks;
        agg.l2_hits += s.l2_hits;
        agg.l3_checks += s.l3_checks;
        agg.l3_hits += s.l3_hits;
        agg.total_checks += s.total_checks;
        agg.l2_count += s.l2_count;
        agg.l1_promotions += s.l1_promotions;
        agg.memory_usage += s.memory_usage;
    }
    agg.l0_hit_rate = agg.l0_checks ? static_cast<double>(agg.l0_hits) / agg.l0_checks : 0.0;
    agg.l1_hit_rate = agg.l1_checks ? static_cast<double>(agg.l1_hits) / agg.l1_checks : 0.0;
    agg.l2_hit_rate = agg.l2_checks ? static_cast<double>(agg.l2_hits) / agg.l2_checks : 0.0;
    agg.l3_hit_rate = agg.l3_checks ? static_cast<double>(agg.l3_hits) / agg.l3_checks : 0.0;
    return agg;
}

void NUMAOptimizedFilter::print_stats() const {
    const auto s = get_stats();
    std::cout << "\n=== NUMA Filter Statistics ===\n"
              << "NUMA Nodes      : " << num_numa_nodes_ << "\n"
              << "Total Checks    : " << s.total_checks << "\n"
              << "L0 Hits         : " << s.l0_hits << "\n"
              << "L1 Hits         : " << s.l1_hits << " (promotions=" << s.l1_promotions << ")\n"
              << "L2 Hits/Entries : " << s.l2_hits << " / " << s.l2_count << "\n"
              << "L3 Hits         : " << s.l3_hits << "\n"
              << "Total Memory    : " << (s.memory_usage / 1024.0) << " KB\n";
    uint64_t total_queued = 0;
    for (size_t i = 0; i < processed_counts_size_; ++i) {
        total_queued += processed_counts_[i].load(std::memory_order_relaxed);
    }
    std::cout << "Async Processed : " << total_queued << " URLs\n"
              << "==============================" << std::endl;
}
