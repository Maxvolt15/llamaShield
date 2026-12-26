#include "MultiLayerFilter.hpp"
#include <algorithm>
#include <iostream>

MultiLayerFilter::MultiLayerFilter() {
    for (auto& c : cms_row0_) c.store(0, std::memory_order_relaxed);
    for (auto& c : cms_row1_) c.store(0, std::memory_order_relaxed);
}

bool MultiLayerFilter::initialize(size_t l1_capacity, double l1_error_rate,
                                  size_t l2_capacity, double l2_error_rate,
                                  const std::vector<uint64_t>& l3_keys, int numa_node,
                                  size_t l0_capacity, double l0_error_rate) {
    l0_allowlist_ = std::make_unique<BlockedBloomFilter>();
    if (!l0_allowlist_->initialize(l0_capacity, l0_error_rate, numa_node)) {
        return false;
    }
    l0_populated_.store(false, std::memory_order_relaxed);

    l1_bloom_ = std::make_unique<BlockedBloomFilter>();
    if (!l1_bloom_->initialize(l1_capacity, l1_error_rate, numa_node)) {
        return false;
    }

    l2_cuckoo_ = std::make_unique<CuckooFilterWrapper>();
    if (!l2_cuckoo_->initialize(l2_capacity, l2_error_rate, numa_node)) {
        return false;
    }

    l3_binary_fuse_ = std::make_unique<BinaryFuseWrapper>();
    if (l3_keys.empty()) {
        initialize_l3_with_test_data(numa_node);
    } else {
        if (!l3_binary_fuse_->build_from_keys(l3_keys, numa_node)) {
            return false;
        }
    }

    {
        std::unique_lock<std::shared_mutex> lock(l0_revoke_mutex_);
        l0_revoked_.clear();
        l0_revoke_count_.store(0, std::memory_order_release);
    }
    {
        std::unique_lock<std::shared_mutex> lock(l1_revoke_mutex_);
        l1_revoked_.clear();
        l1_revoke_count_.store(0, std::memory_order_release);
    }

    reset_stats();
    return true;
}

void MultiLayerFilter::initialize_l3_with_test_data(int numa_node) {
    static const std::vector<std::string> known_threats = {
        "malicious.com", "phishing.net", "malware.org",
        "scam-site.com", "fake-login.net", "virus-distributor.org",
        "credential-stealer.com", "exploit-kit.net", "ransomware-download.org"
    };

    std::vector<uint64_t> l3_keys;
    l3_keys.reserve(known_threats.size());
    for (const auto& threat : known_threats) {
        auto norm = llamashield::URLNormalizer::normalize(threat);
        l3_keys.push_back(norm.url_hash.h1);
    }
    l3_binary_fuse_->build_from_keys(l3_keys, numa_node);
}

bool MultiLayerFilter::load_l3_from_file(const std::string& path, int numa_node) {
    if (!l3_binary_fuse_) {
        l3_binary_fuse_ = std::make_unique<BinaryFuseWrapper>();
    }
    return l3_binary_fuse_->load_from_file(path, numa_node);
}

bool MultiLayerFilter::save_l3_to_file(const std::string& path) const {
    return l3_binary_fuse_ ? l3_binary_fuse_->save_to_file(path) : false;
}

void MultiLayerFilter::build_allowlist(const std::vector<std::string>& safe_domains) {
    if (!l0_allowlist_) return;
    l0_allowlist_->clear();
    {
        std::unique_lock<std::shared_mutex> lock(l0_revoke_mutex_);
        l0_revoked_.clear();
        l0_revoke_count_.store(0, std::memory_order_release);
    }
    for (const auto& d : safe_domains) {
        auto norm = llamashield::URLNormalizer::normalize(d);
        if (!norm.host.empty()) {
            l0_allowlist_->insert_hash(norm.host_hash);
        }
    }
    l0_populated_.store(!safe_domains.empty(), std::memory_order_release);
}

void MultiLayerFilter::add_allowlist_domain(std::string_view domain) {
    if (!l0_allowlist_) return;
    auto norm = llamashield::URLNormalizer::normalize(domain);
    if (norm.host.empty()) return;
    l0_allowlist_->insert_hash(norm.host_hash);
    if (l0_revoke_count_.load(std::memory_order_acquire) > 0) {
        std::unique_lock<std::shared_mutex> lock(l0_revoke_mutex_);
        l0_revoked_.erase(norm.host_hash.h1);
        l0_revoke_count_.store(l0_revoked_.size(), std::memory_order_release);
    }
    l0_populated_.store(true, std::memory_order_release);
}

void MultiLayerFilter::revoke_allowlist_domain(std::string_view domain) {
    auto norm = llamashield::URLNormalizer::normalize(domain);
    if (norm.host.empty()) return;
    std::unique_lock<std::shared_mutex> lock(l0_revoke_mutex_);
    l0_revoked_.insert(norm.host_hash.h1);
    if (norm.has_path) {
        l0_revoked_.insert(norm.url_hash.h1);
    }
    l0_revoke_count_.store(l0_revoked_.size(), std::memory_order_release);
}

bool MultiLayerFilter::is_l0_revoked(uint64_t h1) const noexcept {
    if (l0_revoke_count_.load(std::memory_order_acquire) == 0) {
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(l0_revoke_mutex_);
    return l0_revoked_.find(h1) != l0_revoked_.end();
}

bool MultiLayerFilter::is_l1_revoked(uint64_t h1) const noexcept {
    if (l1_revoke_count_.load(std::memory_order_acquire) == 0) {
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(l1_revoke_mutex_);
    return l1_revoked_.find(h1) != l1_revoked_.end();
}

uint8_t MultiLayerFilter::record_hot_hit(const llamashield::URLHash& h) const noexcept {
    const size_t idx0 = static_cast<size_t>(h.h1 & CMS_MASK);
    const size_t idx1 = static_cast<size_t>(h.h2 & CMS_MASK);

    uint8_t v0 = cms_row0_[idx0].load(std::memory_order_relaxed);
    if (v0 < 255) cms_row0_[idx0].store(static_cast<uint8_t>(v0 + 1), std::memory_order_relaxed);

    uint8_t v1 = cms_row1_[idx1].load(std::memory_order_relaxed);
    if (v1 < 255) cms_row1_[idx1].store(static_cast<uint8_t>(v1 + 1), std::memory_order_relaxed);

    return std::min<uint8_t>(static_cast<uint8_t>(v0 < 255 ? v0 + 1 : 255),
                             static_cast<uint8_t>(v1 < 255 ? v1 + 1 : 255));
}

bool MultiLayerFilter::add_threat(std::string_view url, bool promote_to_l1) {
    if (!l2_cuckoo_) return false;
    auto norm = llamashield::URLNormalizer::normalize_hashes(url);
    if (!norm.valid) return false;

    const bool ok = l2_cuckoo_->insert_hash(norm.url_hash);
    if (ok) {
        // If previously removed from L1, clear its revocation entry
        if (l1_revoke_count_.load(std::memory_order_acquire) > 0) {
            std::unique_lock<std::shared_mutex> lock(l1_revoke_mutex_);
            l1_revoked_.erase(norm.url_hash.h1);
            l1_revoke_count_.store(l1_revoked_.size(), std::memory_order_release);
        }
        if (promote_to_l1 && l1_bloom_) {
            l1_bloom_->insert_hash(norm.url_hash);
        }
    }
    return ok;
}

bool MultiLayerFilter::add_threats_batch(const std::vector<std::string>& urls, bool promote_to_l1) {
    bool all_ok = true;
    for (const auto& u : urls) {
        if (!add_threat(u, promote_to_l1)) {
            all_ok = false;
        }
    }
    return all_ok;
}

bool MultiLayerFilter::remove_threat(std::string_view url) {
    if (!l2_cuckoo_) return false;
    auto norm = llamashield::URLNormalizer::normalize_hashes(url);
    if (!norm.valid) return false;

    bool removed = l2_cuckoo_->remove_hash(norm.url_hash);
    if (norm.has_path) {
        // Also attempt removing host-only entry if caller passed full URL
        removed = l2_cuckoo_->remove_hash(norm.host_hash) || removed;
    }

    // Immediately suppress any stale positive in L1 Bloom until next rebuild
    {
        std::unique_lock<std::shared_mutex> lock(l1_revoke_mutex_);
        l1_revoked_.insert(norm.url_hash.h1);
        l1_revoke_count_.store(l1_revoked_.size(), std::memory_order_release);
    }
    return removed;
}

void MultiLayerFilter::clear_l1_hot_cache() {
    if (l1_bloom_) {
        l1_bloom_->clear();
    }
    std::unique_lock<std::shared_mutex> lock(l1_revoke_mutex_);
    l1_revoked_.clear();
    l1_revoke_count_.store(0, std::memory_order_release);
    for (auto& c : cms_row0_) c.store(0, std::memory_order_relaxed);
    for (auto& c : cms_row1_) c.store(0, std::memory_order_relaxed);
}

MultiLayerFilter::DecisionLayer MultiLayerFilter::query_hash_fast(
    const llamashield::URLHash& h) const noexcept {
    // L0: Allowlist fast-exit
    if (l0_populated_.load(std::memory_order_relaxed) &&
        l0_allowlist_->contains_hash(h) &&
        !is_l0_revoked(h.h1)) {
        return DecisionLayer::L0_ALLOWLIST;
    }

    // L1: Hot blocklist (AVX2 register-split bloom)
    if (l1_bloom_->contains_hash(h) && !is_l1_revoked(h.h1)) {
        return DecisionLayer::L1_BLOOM;
    }

    // L2: Warm dynamic blocklist (lock-free SWAR Cuckoo)
    if (l2_cuckoo_->contains_hash(h)) {
        return DecisionLayer::L2_CUCKOO;
    }

    // L3: Cold static blocklist (Binary Fuse 8)
    if (l3_binary_fuse_->contains_hash(h)) {
        return DecisionLayer::L3_BINARY_FUSE;
    }

    return DecisionLayer::ALLOWED;
}

bool MultiLayerFilter::contains_hash_fast(const llamashield::URLHash& h) const noexcept {
    const auto layer = query_hash_fast(h);
    return layer == DecisionLayer::L1_BLOOM ||
           layer == DecisionLayer::L2_CUCKOO ||
           layer == DecisionLayer::L3_BINARY_FUSE;
}

MultiLayerFilter::DecisionLayer MultiLayerFilter::check_url_layer(std::string_view url) const {
    if (stats_enabled_) {
        total_checks_.fetch_add(1, std::memory_order_relaxed);
    }

    const auto norm = llamashield::URLNormalizer::normalize_hashes(url);
    if (!norm.valid) {
        return DecisionLayer::ALLOWED;
    }

    // L0: Domain allowlist fast-path exit
    if (l0_populated_.load(std::memory_order_relaxed)) {
        if (stats_enabled_) l0_checks_.fetch_add(1, std::memory_order_relaxed);
        if (l0_allowlist_->contains_hash(norm.host_hash) &&
            !is_l0_revoked(norm.host_hash.h1) &&
            (!norm.has_path || !is_l0_revoked(norm.url_hash.h1))) {
            if (stats_enabled_) l0_hits_.fetch_add(1, std::memory_order_relaxed);
            return DecisionLayer::L0_ALLOWLIST;
        }
    }

    // L1: Hot blocklist
    if (stats_enabled_) l1_checks_.fetch_add(1, std::memory_order_relaxed);
    if ((l1_bloom_->contains_hash(norm.url_hash) && !is_l1_revoked(norm.url_hash.h1)) ||
        (norm.has_path && l1_bloom_->contains_hash(norm.host_hash) && !is_l1_revoked(norm.host_hash.h1))) {
        if (stats_enabled_) l1_hits_.fetch_add(1, std::memory_order_relaxed);
        return DecisionLayer::L1_BLOOM;
    }

    // L2: Warm dynamic Cuckoo blocklist
    if (stats_enabled_) l2_checks_.fetch_add(1, std::memory_order_relaxed);
    bool l2_hit_url = l2_cuckoo_->contains_hash(norm.url_hash);
    bool l2_hit_host = (!l2_hit_url && norm.has_path) && l2_cuckoo_->contains_hash(norm.host_hash);
    if (l2_hit_url || l2_hit_host) {
        if (stats_enabled_) l2_hits_.fetch_add(1, std::memory_order_relaxed);
        if (promotion_enabled_) {
            const auto& hit_hash = l2_hit_url ? norm.url_hash : norm.host_hash;
            if (record_hot_hit(hit_hash) >= promotion_threshold_) {
                l1_bloom_->insert_hash(hit_hash);
                if (stats_enabled_) l1_promotions_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        return DecisionLayer::L2_CUCKOO;
    }

    // L3: Cold static Binary Fuse blocklist
    if (stats_enabled_) l3_checks_.fetch_add(1, std::memory_order_relaxed);
    bool l3_hit_url = l3_binary_fuse_->contains_hash(norm.url_hash);
    bool l3_hit_host = (!l3_hit_url && norm.has_path) && l3_binary_fuse_->contains_hash(norm.host_hash);
    if (l3_hit_url || l3_hit_host) {
        if (stats_enabled_) l3_hits_.fetch_add(1, std::memory_order_relaxed);
        if (promotion_enabled_) {
            const auto& hit_hash = l3_hit_url ? norm.url_hash : norm.host_hash;
            if (record_hot_hit(hit_hash) >= promotion_threshold_) {
                l1_bloom_->insert_hash(hit_hash);
                if (stats_enabled_) l1_promotions_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        return DecisionLayer::L3_BINARY_FUSE;
    }

    return DecisionLayer::ALLOWED;
}

bool MultiLayerFilter::contains(std::string_view url) const {
    const auto layer = check_url_layer(url);
    return layer == DecisionLayer::L1_BLOOM ||
           layer == DecisionLayer::L2_CUCKOO ||
           layer == DecisionLayer::L3_BINARY_FUSE;
}

std::string MultiLayerFilter::check_url(std::string_view url) const {
    return layer_to_string(check_url_layer(url));
}

const char* MultiLayerFilter::layer_to_string(DecisionLayer layer) noexcept {
    switch (layer) {
        case DecisionLayer::L0_ALLOWLIST:   return "L0_Allowlist";
        case DecisionLayer::L1_BLOOM:       return "L1_BlockedBloom";
        case DecisionLayer::L2_CUCKOO:      return "L2_Cuckoo";
        case DecisionLayer::L3_BINARY_FUSE: return "L3_BinaryFuse";
        case DecisionLayer::ALLOWED:
        default:                            return "ALLOWED";
    }
}

MultiLayerFilter::FilterStats MultiLayerFilter::get_stats() const {
    FilterStats s{};
    s.l0_checks = l0_checks_.load(std::memory_order_relaxed);
    s.l0_hits = l0_hits_.load(std::memory_order_relaxed);
    s.l1_checks = l1_checks_.load(std::memory_order_relaxed);
    s.l1_hits = l1_hits_.load(std::memory_order_relaxed);
    s.l2_checks = l2_checks_.load(std::memory_order_relaxed);
    s.l2_hits = l2_hits_.load(std::memory_order_relaxed);
    s.l3_checks = l3_checks_.load(std::memory_order_relaxed);
    s.l3_hits = l3_hits_.load(std::memory_order_relaxed);
    s.total_checks = total_checks_.load(std::memory_order_relaxed);
    s.l2_count = l2_cuckoo_ ? l2_cuckoo_->get_count() : 0;
    s.l1_promotions = l1_promotions_.load(std::memory_order_relaxed);

    s.l0_hit_rate = s.l0_checks ? static_cast<double>(s.l0_hits) / s.l0_checks : 0.0;
    s.l1_hit_rate = s.l1_checks ? static_cast<double>(s.l1_hits) / s.l1_checks : 0.0;
    s.l2_hit_rate = s.l2_checks ? static_cast<double>(s.l2_hits) / s.l2_checks : 0.0;
    s.l3_hit_rate = s.l3_checks ? static_cast<double>(s.l3_hits) / s.l3_checks : 0.0;

    s.memory_usage =
        (l0_allowlist_ ? l0_allowlist_->get_memory_usage() : 0) +
        (l1_bloom_ ? l1_bloom_->get_memory_usage() : 0) +
        (l2_cuckoo_ ? l2_cuckoo_->get_memory_usage() : 0) +
        (l3_binary_fuse_ ? l3_binary_fuse_->get_memory_usage() : 0);
    return s;
}

void MultiLayerFilter::reset_stats() {
    l0_checks_.store(0, std::memory_order_relaxed);
    l0_hits_.store(0, std::memory_order_relaxed);
    l1_checks_.store(0, std::memory_order_relaxed);
    l1_hits_.store(0, std::memory_order_relaxed);
    l2_checks_.store(0, std::memory_order_relaxed);
    l2_hits_.store(0, std::memory_order_relaxed);
    l3_checks_.store(0, std::memory_order_relaxed);
    l3_hits_.store(0, std::memory_order_relaxed);
    total_checks_.store(0, std::memory_order_relaxed);
    l1_promotions_.store(0, std::memory_order_relaxed);
}

void MultiLayerFilter::print_stats() const {
    const auto s = get_stats();
    std::cout << "\nMulti-Layer Filter Statistics\n"
              << "=========================================\n"
              << "Total URL Checks : " << s.total_checks << "\n"
              << "L0 (Allowlist)   : " << s.l0_hits << " / " << s.l0_checks
              << " (" << (s.l0_hit_rate * 100.0) << "%)\n"
              << "L1 (BlockedBloom): " << s.l1_hits << " / " << s.l1_checks
              << " (" << (s.l1_hit_rate * 100.0) << "%), promotions=" << s.l1_promotions << "\n"
              << "L2 (Cuckoo 16b)  : " << s.l2_hits << " / " << s.l2_checks
              << " (" << (s.l2_hit_rate * 100.0) << "%), entries=" << s.l2_count << "\n"
              << "L3 (BinaryFuse8) : " << s.l3_hits << " / " << s.l3_checks
              << " (" << (s.l3_hit_rate * 100.0) << "%)\n"
              << "Total Memory     : " << (s.memory_usage / 1024.0) << " KB\n"
              << "=========================================" << std::endl;
}
