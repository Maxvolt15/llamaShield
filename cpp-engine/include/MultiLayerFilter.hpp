#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>
#include "BinaryFuseWrapper.hpp"
#include "BlockedBloomFilter.hpp"
#include "CuckooFilterWrapper.hpp"
#include "URLNormalizer.hpp"

// ---------------------------------------------------------------------------
// MultiLayerFilter (Variant A: L0 Allowlist -> L1 Hot -> L2 Warm -> L3 Cold)
// ---------------------------------------------------------------------------
// - Computes a single XXH3_128bits hash per normalized URL/host.
// - L0: Register-split AVX2 Blocked Bloom allowlist + exact revoke set.
// - L1: Register-split AVX2 Blocked Bloom hot blocklist + revoke set.
// - L2: Lock-free-read 16-bit SWAR Cuckoo filter with true delete & stash.
// - L3: Static Binary Fuse 8-bit filter (RAM or zero-copy mmapped).
// - Adaptive backward promotion: compact lock-free Count-Min Sketch promotes
//   repeatedly hit L2/L3 threats into L1 automatically.
// ---------------------------------------------------------------------------

class MultiLayerFilter {
public:
    enum class DecisionLayer : uint8_t {
        ALLOWED = 0,
        L0_ALLOWLIST = 1,
        L1_BLOOM = 2,
        L2_CUCKOO = 3,
        L3_BINARY_FUSE = 4
    };

    struct FilterStats {
        size_t l0_checks = 0;
        size_t l0_hits = 0;
        size_t l1_checks = 0;
        size_t l1_hits = 0;
        size_t l2_checks = 0;
        size_t l2_hits = 0;
        size_t l3_checks = 0;
        size_t l3_hits = 0;
        size_t total_checks = 0;
        size_t l2_count = 0;
        size_t l1_promotions = 0;
        double l0_hit_rate = 0.0;
        double l1_hit_rate = 0.0;
        double l2_hit_rate = 0.0;
        double l3_hit_rate = 0.0;
        size_t memory_usage = 0;
    };

    MultiLayerFilter();

    bool initialize(size_t l1_capacity = 20000, double l1_error_rate = 0.01,
                    size_t l2_capacity = 350000, double l2_error_rate = 0.001,
                    const std::vector<uint64_t>& l3_keys = {}, int numa_node = -1,
                    size_t l0_capacity = 4096, double l0_error_rate = 0.001);

    // Load L3 cold filter from a prebuilt zero-copy mmapped file
    bool load_l3_from_file(const std::string& path, int numa_node = -1);
    bool save_l3_to_file(const std::string& path) const;

    // L0 Allowlist management
    void build_allowlist(const std::vector<std::string>& safe_domains);
    void add_allowlist_domain(std::string_view domain);
    void revoke_allowlist_domain(std::string_view domain);

    // Threat blocklist management
    bool add_threat(std::string_view url, bool promote_to_l1 = true);
    bool add_threats_batch(const std::vector<std::string>& urls, bool promote_to_l1 = true);
    bool remove_threat(std::string_view url);

    // Rebuild/clear L1 hot cache (reclaims L1 revocations)
    void clear_l1_hot_cache();

    // Hot-path queries
    // 1. Pre-hashed lock-free lookup (zero normalization, zero stats contention)
    DecisionLayer query_hash_fast(const llamashield::URLHash& h) const noexcept;
    bool contains_hash_fast(const llamashield::URLHash& h) const noexcept;

    // 2. Full normalized URL lookup (checks canonical URL + host, optional stats & promotion)
    DecisionLayer check_url_layer(std::string_view url) const;
    bool contains(std::string_view url) const;
    std::string check_url(std::string_view url) const;

    // Configuration knobs
    void set_stats_enabled(bool enabled) noexcept { stats_enabled_ = enabled; }
    void set_promotion_enabled(bool enabled) noexcept { promotion_enabled_ = enabled; }
    void set_promotion_threshold(uint8_t threshold) noexcept { promotion_threshold_ = threshold; }

    FilterStats get_stats() const;
    void reset_stats();
    void print_stats() const;

    static const char* layer_to_string(DecisionLayer layer) noexcept;

private:
    static constexpr size_t CMS_WIDTH = 4096;
    static constexpr size_t CMS_MASK = CMS_WIDTH - 1;

    void initialize_l3_with_test_data(int numa_node);
    bool is_l0_revoked(uint64_t h1) const noexcept;
    bool is_l1_revoked(uint64_t h1) const noexcept;
    uint8_t record_hot_hit(const llamashield::URLHash& h) const noexcept;

    std::unique_ptr<BlockedBloomFilter> l0_allowlist_;
    std::unique_ptr<BlockedBloomFilter> l1_bloom_;
    std::unique_ptr<CuckooFilterWrapper> l2_cuckoo_;
    std::unique_ptr<BinaryFuseWrapper> l3_binary_fuse_;

    std::atomic<bool> l0_populated_{false};
    bool stats_enabled_ = true;
    bool promotion_enabled_ = true;
    uint8_t promotion_threshold_ = 3;

    // Tiny exact revoke sets (fast-path skipped when atomic count == 0)
    mutable std::shared_mutex l0_revoke_mutex_;
    std::unordered_set<uint64_t> l0_revoked_;
    std::atomic<size_t> l0_revoke_count_{0};

    mutable std::shared_mutex l1_revoke_mutex_;
    std::unordered_set<uint64_t> l1_revoked_;
    std::atomic<size_t> l1_revoke_count_{0};

    // Compact 2-row Count-Min Sketch (8 KB) for lock-free L2 -> L1 hit tracking
    mutable std::array<std::atomic<uint8_t>, CMS_WIDTH> cms_row0_{};
    mutable std::array<std::atomic<uint8_t>, CMS_WIDTH> cms_row1_{};

    // Optional stats counters
    mutable std::atomic<size_t> l0_checks_{0};
    mutable std::atomic<size_t> l0_hits_{0};
    mutable std::atomic<size_t> l1_checks_{0};
    mutable std::atomic<size_t> l1_hits_{0};
    mutable std::atomic<size_t> l2_checks_{0};
    mutable std::atomic<size_t> l2_hits_{0};
    mutable std::atomic<size_t> l3_checks_{0};
    mutable std::atomic<size_t> l3_hits_{0};
    mutable std::atomic<size_t> total_checks_{0};
    mutable std::atomic<size_t> l1_promotions_{0};
};
