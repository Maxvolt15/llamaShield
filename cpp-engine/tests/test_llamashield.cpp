#include <atomic>
#include <cassert>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include "BinaryFuseWrapper.hpp"
#include "BlockedBloomFilter.hpp"
#include "CuckooFilterWrapper.hpp"
#include "MultiLayerFilter.hpp"
#include "URLNormalizer.hpp"
#include "numa_optimized_filter.hpp"

#define CHECK(cond, msg)                                                                           \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " -> " << (msg) << std::endl; \
            std::exit(1);                                                                          \
        }                                                                                          \
    } while (0)

static void test_url_normalizer() {
    std::cout << "[TEST] URLNormalizer..." << std::endl;
    auto a = llamashield::URLNormalizer::normalize("HTTPS://MALICIOUS.COM:443/");
    auto b = llamashield::URLNormalizer::normalize("http://malicious.com:80");
    auto c = llamashield::URLNormalizer::normalize("  malicious.com.#frag  ");
    CHECK(a.host == "malicious.com", "host lowercase & default port strip");
    CHECK(a.canonical == "malicious.com", "canonical strip trailing slash");
    CHECK(a.canonical == b.canonical && b.canonical == c.canonical, "canonical equivalence");
    CHECK(a.url_hash.h1 == c.url_hash.h1 && a.url_hash.h2 == c.url_hash.h2, "hash equivalence");

    auto d = llamashield::URLNormalizer::normalize("https://Evil.Com/Phish/Login?id=42#top");
    CHECK(d.host == "evil.com", "host extracted");
    CHECK(d.canonical == "evil.com/Phish/Login?id=42", "path & query preserved, fragment stripped");
    CHECK(d.has_path, "has_path flag true");

    auto e = llamashield::URLNormalizer::normalize("http://evil.com:8080/login");
    CHECK(e.canonical == "evil.com:8080/login", "non-default port preserved");
    std::cout << "  PASS" << std::endl;
}

static void test_blocked_bloom_avx2_and_fpr() {
    std::cout << "[TEST] BlockedBloomFilter (AVX2 == Scalar, 0% FNR, FPR)..." << std::endl;
    constexpr size_t N = 50000;
    BlockedBloomFilter bf;
    CHECK(bf.initialize(N, 0.01), "BlockedBloom initialize");
    std::cout << "  AVX2 compiled: " << (BlockedBloomFilter::has_avx2() ? "YES" : "NO")
              << ", mem=" << (bf.get_memory_usage() / 1024.0) << " KB" << std::endl;

    std::vector<std::string> inserted;
    inserted.reserve(N);
    for (size_t i = 0; i < N; ++i) {
        inserted.push_back("https://bad-host-" + std::to_string(i) + ".example/path");
        bf.insert(inserted.back());
    }

    // Verify 0% false negatives AND bit-exact equivalence between SIMD and scalar
    for (const auto& s : inserted) {
        bool sc = bf.contains_scalar(s);
        bool si = bf.contains_simd(s);
        CHECK(sc, "scalar must find inserted key (0% FNR)");
        CHECK(si == sc, "SIMD and scalar must be bit-identical on positives");
    }

    // Measure empirical FPR on 100K unseen keys and verify SIMD == Scalar on every probe
    constexpr size_t PROBES = 100000;
    size_t fp = 0;
    for (size_t i = 0; i < PROBES; ++i) {
        std::string unseen = "https://safe-unseen-" + std::to_string(i) + ".org/page";
        bool sc = bf.contains_scalar(unseen);
        bool si = bf.contains_simd(unseen);
        CHECK(si == sc, "SIMD and scalar must be bit-identical on negatives");
        if (sc) ++fp;
    }
    double fpr = static_cast<double>(fp) / PROBES;
    std::cout << "  Empirical FPR: " << (fpr * 100.0) << "% (" << fp << "/" << PROBES << ")" << std::endl;
    CHECK(fpr < 0.03, "FPR within expected bound (<3%)");
    std::cout << "  PASS" << std::endl;
}

static void test_cuckoo_involution_delete_batch_persistence() {
    std::cout << "[TEST] CuckooFilterWrapper (200K kicks, 0% FNR, delete, batch, persistence)..." << std::endl;
    constexpr size_t N = 200000;
    CuckooFilterWrapper cf;
    CHECK(cf.initialize(N, 0.001), "Cuckoo initialize");

    std::vector<std::string> keys;
    keys.reserve(N);
    for (size_t i = 0; i < N; ++i) {
        keys.push_back("https://threat-" + std::to_string(i) + ".evil.net/payload");
    }

    // Batch insert (previously deadlocked!)
    CHECK(cf.insert_batch(keys), "insert_batch must succeed without deadlock");
    CHECK(cf.get_count() == N, "item count matches N");
    std::cout << "  Load factor: " << (cf.get_load_factor() * 100.0) << "%, kicks="
              << cf.get_kick_count() << ", stash=" << cf.get_stash_count() << std::endl;
    CHECK(cf.get_kick_count() > 0, "must have exercised cuckoo kicks");

    // Verify 0% false negatives across ALL 200K keys (proves involution works!)
    for (const auto& k : keys) {
        CHECK(cf.contains(k), "Cuckoo 0% FNR violated after kicks!");
    }

    // Measure empirical FPR on 100K unseen keys
    constexpr size_t PROBES = 100000;
    size_t fp = 0;
    for (size_t i = 0; i < PROBES; ++i) {
        if (cf.contains("https://benign-" + std::to_string(i) + ".good.com")) ++fp;
    }
    double fpr = static_cast<double>(fp) / PROBES;
    std::cout << "  Empirical FPR: " << (fpr * 100.0) << "% (" << fp << "/" << PROBES << ")" << std::endl;
    CHECK(fpr < 0.001, "16-bit Cuckoo FPR should be <0.1% (theoretical ~0.012%)");

    // Persistence round-trip
    const std::string tmp_path = "test_cuckoo_tmp.bin";
    CHECK(cf.save_to_file(tmp_path), "Cuckoo save_to_file");
    CuckooFilterWrapper cf2;
    CHECK(cf2.load_from_file(tmp_path), "Cuckoo load_from_file");
    CHECK(cf2.get_count() == N, "Loaded Cuckoo count matches");
    for (size_t i = 0; i < N; i += 10) {
        CHECK(cf2.contains(keys[i]), "Loaded Cuckoo must contain saved keys");
    }
    std::filesystem::remove(tmp_path);

    // True delete test: remove first 10,000 keys, verify removed AND remaining intact
    for (size_t i = 0; i < 10000; ++i) {
        CHECK(cf.remove(keys[i]), "Cuckoo remove must succeed");
    }
    CHECK(cf.get_count() == N - 10000, "Count decremented after remove");
    size_t still_fp = 0;
    for (size_t i = 0; i < 10000; ++i) {
        if (cf.contains(keys[i])) ++still_fp;
    }
    // Only tiny fingerprint collision chance (~0.012%) can still match
    CHECK(still_fp < 20, "Deleted keys must not remain present");
    for (size_t i = 10000; i < N; i += 5) {
        CHECK(cf.contains(keys[i]), "Non-deleted keys must remain present");
    }
    std::cout << "  PASS" << std::endl;
}

static void test_binary_fuse_and_mmap() {
    std::cout << "[TEST] BinaryFuseWrapper (200K keys, 0% FNR, mmapped save/load, FPR)..." << std::endl;
    constexpr size_t N = 200000;
    std::vector<uint64_t> keys;
    keys.reserve(N + 100);
    for (size_t i = 0; i < N; ++i) {
        keys.push_back(BinaryFuseWrapper::hash_url("cold-threat-" + std::to_string(i) + ".biz"));
    }
    // Inject deliberate duplicates to verify deduplication handles them
    for (size_t i = 0; i < 100; ++i) keys.push_back(keys[i]);

    BinaryFuseWrapper bf;
    CHECK(bf.build_from_keys(keys), "BinaryFuse build_from_keys");
    for (size_t i = 0; i < N; ++i) {
        CHECK(bf.contains(keys[i]), "BinaryFuse RAM 0% FNR");
    }

    const std::string tmp_path = "test_binfuse_tmp.bin";
    CHECK(bf.save_to_file(tmp_path), "BinaryFuse save_to_file");

    {
        BinaryFuseWrapper mmapped;
        CHECK(mmapped.load_from_file(tmp_path), "BinaryFuse mmapped load_from_file");
        CHECK(mmapped.is_mmapped(), "BinaryFuse must be mmapped");
        for (size_t i = 0; i < N; ++i) {
            CHECK(mmapped.contains(keys[i]), "BinaryFuse mmapped 0% FNR");
        }
        constexpr size_t PROBES = 100000;
        size_t fp = 0;
        for (size_t i = 0; i < PROBES; ++i) {
            uint64_t h = BinaryFuseWrapper::hash_url("benign-cold-" + std::to_string(i) + ".edu");
            if (mmapped.contains(h)) ++fp;
        }
        double fpr = static_cast<double>(fp) / PROBES;
        std::cout << "  BinaryFuse8 mem=" << (mmapped.get_memory_usage() / 1024.0)
                  << " KB, empirical FPR=" << (fpr * 100.0) << "%" << std::endl;
        CHECK(fpr < 0.01, "BinaryFuse8 FPR should be ~0.39% (<1%)");
    }
    std::filesystem::remove(tmp_path);
    std::cout << "  PASS" << std::endl;
}

static void test_multilayer_l0_promotion_delete_concurrency() {
    std::cout << "[TEST] MultiLayerFilter (L0 allowlist/revoke, L2->L1 promotion, delete, MT stress)..." << std::endl;
    MultiLayerFilter mlf;
    CHECK(mlf.initialize(5000, 0.01, 50000, 0.001), "MultiLayerFilter initialize");

    // L3 default data normalization check ("malicious.com" matches "HTTPS://MALICIOUS.COM/login")
    CHECK(mlf.contains("https://MALICIOUS.COM/login"), "L3 domain threat must match normalized full URL");
    CHECK(mlf.check_url("https://phishing.net/") == "L3_BinaryFuse", "check_url reports L3_BinaryFuse");

    // L0 Allowlist + emergency revoke
    mlf.build_allowlist({"google.com", "github.com", "https://wikipedia.org/"});
    CHECK(mlf.check_url("https://GOOGLE.COM/search?q=test") == "L0_Allowlist", "L0 allowlist hit");
    CHECK(!mlf.contains("https://github.com/org/repo"), "L0 allowlist is NOT blocked");

    // Add threat to L2 only (not L1), verify L2 hit and automatic promotion to L1 after 3 hits
    mlf.set_promotion_threshold(3);
    CHECK(mlf.add_threat("https://warm-threat.example/steal", false), "add_threat L2-only");
    CHECK(mlf.check_url("https://warm-threat.example/steal") == "L2_Cuckoo", "1st hit in L2");
    CHECK(mlf.check_url("https://warm-threat.example/steal") == "L2_Cuckoo", "2nd hit in L2");
    CHECK(mlf.check_url("https://warm-threat.example/steal") == "L2_Cuckoo", "3rd hit triggers promotion");
    CHECK(mlf.check_url("https://warm-threat.example/steal") == "L1_BlockedBloom", "4th hit served from L1");

    // True delete immediately unblocks even after L1 promotion!
    CHECK(mlf.remove_threat("https://warm-threat.example/steal"), "remove_threat returns true");
    CHECK(!mlf.contains("https://warm-threat.example/steal"), "Deleted threat must be unblocked immediately");

    // Emergency revoke on L0 allowlist
    CHECK(mlf.add_threat("github.com/malicious-drop", true), "add threat under allowlisted host");
    CHECK(mlf.check_url("https://github.com/malicious-drop") == "L0_Allowlist", "Still allowed before revoke");
    mlf.revoke_allowlist_domain("https://github.com/malicious-drop");
    CHECK(mlf.contains("https://github.com/malicious-drop"), "Blocked immediately after L0 revoke");
    CHECK(!mlf.contains("https://github.com/safe-repo"), "Other paths on host stay allowed");

    // Exact L0 allowlist mode check (zero false-allows)
    mlf.set_allowlist_mode(MultiLayerFilter::AllowlistMode::EXACT_HASH);
    CHECK(mlf.check_url("https://GOOGLE.COM/search") == "L0_Allowlist", "Exact L0 allows google.com");
    CHECK(mlf.contains("https://github.com/malicious-drop"), "Exact L0 still honors emergency revoke");
    CHECK(!mlf.contains("https://github.com/safe-repo"), "Exact L0 allows non-revoked path on host");
    mlf.set_allowlist_mode(MultiLayerFilter::AllowlistMode::PROBABILISTIC_BLOOM);

    // Linearizability stress test for CuckooFilterWrapper under heavy concurrent kicks + deletes:
    // Sized for ~12,000 items (16,384 slots) and pushed to ~80% load so thousands of eviction
    // kicks occur while 4 reader threads continuously verify ZERO false negatives on 2,000 pinned keys.
    {
        CuckooFilterWrapper cf_mt;
        CHECK(cf_mt.initialize(12000, 0.001), "MT Cuckoo init");
        std::vector<llamashield::URLHash> pinned;
        pinned.reserve(2000);
        for (size_t i = 0; i < 2000; ++i) {
            auto h = llamashield::URLNormalizer::hash_bytes("pinned-key-" + std::to_string(i));
            CHECK(cf_mt.insert_hash(h), "pinned insert");
            pinned.push_back(h);
        }

        std::atomic<bool> stop_cf{false};
        std::atomic<size_t> false_negatives{0};
        std::atomic<size_t> total_reads{0};
        std::vector<std::thread> cf_readers;
        for (int t = 0; t < 4; ++t) {
            cf_readers.emplace_back([&, t]() {
                size_t iter = 0;
                while (!stop_cf.load(std::memory_order_relaxed)) {
                    const auto& h = pinned[(iter + t * 131) % pinned.size()];
                    if (!cf_mt.contains_hash(h)) {
                        false_negatives.fetch_add(1, std::memory_order_relaxed);
                    }
                    ++iter;
                }
                total_reads.fetch_add(iter, std::memory_order_relaxed);
            });
        }

        for (size_t i = 0; i < 18000; ++i) {
            auto h = llamashield::URLNormalizer::hash_bytes("churn-key-" + std::to_string(i));
            cf_mt.insert_hash(h);
            if (i >= 10000) {
                auto old_h = llamashield::URLNormalizer::hash_bytes("churn-key-" + std::to_string(i - 10000));
                cf_mt.remove_hash(old_h);
            }
        }
        stop_cf.store(true, std::memory_order_relaxed);
        for (auto& th : cf_readers) th.join();

        std::cout << "  Cuckoo linearizability stress: " << total_reads.load()
                  << " concurrent reads, kicks=" << cf_mt.get_kick_count()
                  << ", false_negatives=" << false_negatives.load() << std::endl;
        CHECK(cf_mt.get_kick_count() > 500, "Stress test must exercise heavy cuckoo eviction kicks");
        CHECK(false_negatives.load() == 0, "Cuckoo seqlock reader observed a false negative during concurrent kicks!");
    }

    // Multi-threaded concurrent reader + writer stress test on full MultiLayerFilter
    std::atomic<bool> stop{false};
    std::atomic<size_t> reader_checks{0};
    std::vector<std::thread> readers;
    for (int t = 0; t < 4; ++t) {
        readers.emplace_back([&, t]() {
            size_t i = 0;
            while (!stop.load(std::memory_order_relaxed)) {
                mlf.contains("https://concurrent-" + std::to_string((i + t * 997) % 5000) + ".test/a");
                ++i;
            }
            reader_checks.fetch_add(i, std::memory_order_relaxed);
        });
    }

    for (size_t i = 0; i < 5000; ++i) {
        mlf.add_threat("https://concurrent-" + std::to_string(i) + ".test/a", (i % 2 == 0));
        if (i > 100 && (i % 10 == 0)) {
            mlf.remove_threat("https://concurrent-" + std::to_string(i - 100) + ".test/a");
        }
    }
    stop.store(true, std::memory_order_relaxed);
    for (auto& th : readers) th.join();
    std::cout << "  Concurrent stress OK (" << reader_checks.load() << " reader queries)" << std::endl;

    // NUMAOptimizedFilter smoke check
    NUMAOptimizedFilter numa;
    CHECK(numa.initialize(100000), "NUMAOptimizedFilter initialize");
    CHECK(numa.insert_sync("https://numa-evil.org/x"), "NUMA insert_sync");
    CHECK(numa.contains("http://NUMA-EVIL.ORG/x"), "NUMA normalized lookup");
    CHECK(numa.remove("https://numa-evil.org/x"), "NUMA remove");
    CHECK(!numa.contains("https://numa-evil.org/x"), "NUMA removed lookup");
    std::cout << "  PASS" << std::endl;
}

int main() {
    std::cout << "=== LlamaShield Full Correctness Test Suite ===" << std::endl;
    test_url_normalizer();
    test_blocked_bloom_avx2_and_fpr();
    test_cuckoo_involution_delete_batch_persistence();
    test_binary_fuse_and_mmap();
    test_multilayer_l0_promotion_delete_concurrency();
    std::cout << "\nALL TESTS PASSED!" << std::endl;
    return 0;
}
