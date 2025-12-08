#include "MultiLayerFilter.hpp"
#include <iostream>

MultiLayerFilter::MultiLayerFilter() = default;

bool MultiLayerFilter::initialize(size_t l1_capacity, double l1_error_rate,
                                  size_t l2_capacity, double l2_error_rate,
                                  const std::vector<uint64_t>& l3_keys, int numa_node) {
    
    std::cout << "\n🚀 Initializing Multi-Layer Filter System on NUMA node " << numa_node << std::endl;
    std::cout << "=========================================" << std::endl;
    
    l1_bloom_ = std::make_unique<BlockedBloomFilter>();
    l1_bloom_->initialize(l1_capacity, l1_error_rate, numa_node);
    
    l2_cuckoo_ = std::make_unique<CuckooFilterWrapper>();
    if (!l2_cuckoo_->initialize(l2_capacity, l2_error_rate, numa_node)) {
        std::cerr << "[L2] Failed to initialize Cuckoo filter" << std::endl;
        return false;
    }
    
    l3_binary_fuse_ = std::make_unique<BinaryFuseWrapper>();
    if (l3_keys.empty()) {
        initialize_l3_with_test_data(numa_node);
    } else {
        if (!l3_binary_fuse_->build_from_keys(l3_keys, numa_node)) {
            std::cerr << "[L3] Failed to build Binary Fuse filter from provided keys" << std::endl;
            return false;
        }
    }
    
    std::cout << "✅ Multi-Layer Filter System initialized successfully!" << std::endl;
    std::cout << "   Architecture: L1(BlockedBloom) → L2(Cuckoo) → L3(BinaryFuse)" << std::endl;
    return true;
}

void MultiLayerFilter::initialize_l3_with_test_data(int numa_node) {
    std::vector<std::string> known_threats = {
        "malicious.com", "phishing.net", "malware.org", 
        "scam-site.com", "fake-login.net", "virus-distributor.org",
        "credential-stealer.com", "exploit-kit.net", "ransomware-download.org"
    };
    
    std::vector<uint64_t> l3_keys;
    for (const auto& threat : known_threats) {
        l3_keys.push_back(BinaryFuseWrapper::hash_url(threat));
    }
    
    if (!l3_binary_fuse_->build_from_keys(l3_keys, numa_node)) {
        std::cerr << "[L3] Warning: Failed to build Binary Fuse with test data" << std::endl;
    }
}

bool MultiLayerFilter::contains(const std::string& url) const {
    total_checks_++;
    
    l1_checks_++;
    if (l1_bloom_->contains(url)) {
        return true;
    }
    
    l2_checks_++;
    if (l2_cuckoo_->contains(url)) {
        l1_bloom_->insert(url);
        return true;
    }
    
    uint64_t hash = BinaryFuseWrapper::hash_url(url);
    l3_checks_++;
    if (l3_binary_fuse_->contains(hash)) {
        l1_bloom_->insert(url);
        l2_cuckoo_->insert(url);
        return true;
    }
    
    return false;
}

std::string MultiLayerFilter::check_url(const std::string& url) const {
    total_checks_++;
    
    l1_checks_++;
    if (l1_bloom_->contains(url)) {
        return "L1_Bloom";
    }
    
    l2_checks_++;
    if (l2_cuckoo_->contains(url)) {
        l1_bloom_->insert(url);
        return "L2_Cuckoo";
    }
    
    uint64_t hash = BinaryFuseWrapper::hash_url(url);
    l3_checks_++;
    if (l3_binary_fuse_->contains(hash)) {
        l1_bloom_->insert(url);
        l2_cuckoo_->insert(url);
        return "L3_BinaryFuse";
    }
    
    return "ALLOWED";
}

void MultiLayerFilter::add_threat(const std::string& url) {
    l1_bloom_->insert(url);
    l2_cuckoo_->insert(url);
}

void MultiLayerFilter::add_threats_batch(const std::vector<std::string>& urls) {
    for (const auto& url : urls) {
        l1_bloom_->insert(url);
    }
    l2_cuckoo_->insert_batch(urls);
}

MultiLayerFilter::FilterStats MultiLayerFilter::get_stats() const {
    FilterStats stats{};
    
    stats.l1_checks = l1_checks_.load();
    stats.l2_checks = l2_checks_.load();
    stats.l3_checks = l3_checks_.load();
    stats.total_checks = total_checks_.load();
    
    stats.l1_hits = l1_bloom_->get_hits(); 
    stats.l1_misses = l1_bloom_->get_misses();
    
    stats.l2_count = l2_cuckoo_->get_count();
    
    stats.l1_hit_rate = (stats.l1_checks > 0) ? 
        static_cast<double>(stats.l1_hits) / stats.l1_checks : 0.0;
    
    stats.l2_hit_rate = (stats.l2_checks > 0) ? 
        static_cast<double>(stats.l2_count) / stats.l2_checks : 0.0; 
    
    stats.memory_usage = l1_bloom_->get_memory_usage() + l2_cuckoo_->get_memory_usage();
    
    return stats;
}

void MultiLayerFilter::print_stats() const {
    auto stats = get_stats();
    
    std::cout << "\n📊 Multi-Layer Filter Statistics" << std::endl;
    std::cout << "=========================================" << std::endl;
    std::cout << "Total URL Checks: " << stats.total_checks << std::endl;
    std::cout << std::endl;
    
    std::cout << "L1 (Blocked Bloom Filter):" << std::endl;
    std::cout << "  - Checks: " << stats.l1_checks << std::endl;
    std::cout << "  - Hits: " << stats.l1_hits << std::endl;
    std::cout << "  - Misses: " << stats.l1_misses << std::endl;
    std::cout << "  - Hit Rate: " << (stats.l1_hit_rate * 100) << "%" << std::endl;
    std::cout << "  - Memory: " << l1_bloom_->get_memory_usage() << " bytes" << std::endl;
    std::cout << std::endl;
    
    std::cout << "L2 (Cuckoo Filter):" << std::endl;
    std::cout << "  - Checks: " << stats.l2_checks << std::endl;
    std::cout << "  - Entries: " << stats.l2_count << std::endl;
    std::cout << "  - Hit Rate (approx): " << (stats.l2_hit_rate * 100) << "%" << std::endl;
    std::cout << "  - Memory: " << l2_cuckoo_->get_memory_usage() << " bytes" << std::endl;
    std::cout << std::endl;
    
    std::cout << "L3 (Binary Fuse Filter):" << std::endl;
    std::cout << "  - Checks: " << stats.l3_checks << std::endl;
    std::cout << "  - Static threat database" << std::endl;
    std::cout << std::endl;
    
    std::cout << "Total Memory Usage (L1+L2): " << stats.memory_usage << " bytes" << std::endl;
    std::cout << "=========================================" << std::endl;
}
