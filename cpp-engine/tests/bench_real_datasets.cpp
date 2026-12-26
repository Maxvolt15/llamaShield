#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <random>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include "BinaryFuseWrapper.hpp"
#include "BlockedBloomFilter.hpp"
#include "CuckooFilterWrapper.hpp"
#include "MultiLayerFilter.hpp"
#include "URLNormalizer.hpp"

using Clock = std::chrono::steady_clock;
static volatile uint64_t g_sink = 0;

static std::vector<std::string> load_lines(const std::filesystem::path& path) {
    std::ifstream in(path);
    if (!in) {
        std::cerr << "ERROR: Failed to open dataset file: " << path << std::endl;
        std::exit(1);
    }
    std::vector<std::string> out;
    std::string line;
    while (std::getline(in, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (!line.empty()) out.push_back(std::move(line));
    }
    return out;
}

static std::string to_realistic_url(const std::string& entry, size_t idx) {
    if (entry.find("://") != std::string::npos) {
        return entry;
    }
    static const char* paths[] = {
        "/", "/index.html", "/login", "/search?q=info", "/assets/app.js", "/api/v1/status"
    };
    return "https://" + entry + paths[idx % 6];
}

template <typename Fn>
static double measure_ns_per_op(size_t ops, Fn&& fn) {
    uint64_t acc = 0;
    const size_t warm = std::min<size_t>(ops, 20000);
    for (size_t i = 0; i < warm; ++i) acc += fn(i);
    g_sink ^= acc;

    auto t0 = Clock::now();
    acc = 0;
    for (size_t i = 0; i < ops; ++i) acc += fn(i);
    auto t1 = Clock::now();
    g_sink ^= acc;

    return std::chrono::duration<double, std::nano>(t1 - t0).count() / static_cast<double>(ops);
}

int main(int argc, char** argv) {
    std::filesystem::path data_dir = (argc > 1) ? std::filesystem::path(argv[1])
                                                : std::filesystem::path("llamaShield/data");

    std::cout << "============================================================================================================\n"
              << "LlamaShield Real-World Dataset Benchmark (Tranco Top 1M + OpenPhish/URLhaus/PhishingArmy/StevenBlack/OISD)\n"
              << "Hardware concurrency: " << std::thread::hardware_concurrency()
              << " threads | AVX2: " << (BlockedBloomFilter::has_avx2() ? "ENABLED" : "DISABLED") << "\n"
              << "============================================================================================================\n";

    auto l0_allow = load_lines(data_dir / "prep_l0_allowlist.txt");
    auto benign_unseen = load_lines(data_dir / "prep_benign_unseen.txt");
    auto l1_threats = load_lines(data_dir / "prep_l1_threats.txt");
    auto l2_threats = load_lines(data_dir / "prep_l2_threats.txt");
    auto l3_threats = load_lines(data_dir / "prep_l3_threats.txt");

    std::vector<std::string> all_threats;
    all_threats.reserve(l1_threats.size() + l2_threats.size() + l3_threats.size());
    all_threats.insert(all_threats.end(), l1_threats.begin(), l1_threats.end());
    all_threats.insert(all_threats.end(), l2_threats.begin(), l2_threats.end());
    all_threats.insert(all_threats.end(), l3_threats.begin(), l3_threats.end());

    std::cout << "Loaded Real Datasets:\n"
              << "  L0 Allowlist (Top Tranco)     : " << l0_allow.size() << " domains\n"
              << "  Unseen Benign (Tranco 1M)     : " << benign_unseen.size() << " domains\n"
              << "  L1 Hot Threats (OpenPhish+UH) : " << l1_threats.size() << " entries\n"
              << "  L2 Warm Threats (UH+PhishArmy): " << l2_threats.size() << " entries\n"
              << "  L3 Cold Threats (PA+SB+OISD)  : " << l3_threats.size() << " entries\n"
              << "  Total Real Threats            : " << all_threats.size() << " entries\n";

    // Precompute normalized hashes for the single-layer filter comparison
    std::vector<llamashield::URLHash> threat_hashes;
    threat_hashes.reserve(all_threats.size());
    std::vector<uint64_t> threat_h1;
    threat_h1.reserve(all_threats.size());
    for (const auto& t : all_threats) {
        auto nh = llamashield::URLNormalizer::normalize_hashes(t);
        threat_hashes.push_back(nh.url_hash);
        threat_h1.push_back(nh.url_hash.h1);
    }

    std::vector<llamashield::URLHash> benign_hashes;
    benign_hashes.reserve(benign_unseen.size());
    for (const auto& b : benign_unseen) {
        benign_hashes.push_back(llamashield::URLNormalizer::normalize_hashes(b).url_hash);
    }

    // -------------------------------------------------------------------------
    // PART 1: Head-to-Head Filter Comparison on ALL 375,746 Real Threats vs 989,125 Real Benign
    // -------------------------------------------------------------------------
    std::cout << "\n============================================================================================================\n"
              << "PART 1: SINGLE-FILTER COMPARISON ON REAL DATASETS (N=" << all_threats.size()
              << " threats, Q=" << benign_unseen.size() << " unseen benign)\n"
              << "============================================================================================================\n"
              << "| Filter                       | Build ms | Mem MB | Bits/K | Recall   | Emp FPR (count)       | Pos ns | Neg ns |\n"
              << "|------------------------------|----------|--------|--------|----------|-----------------------|--------|--------|\n";

    auto print_row = [&](const std::string& name, double build_ms, size_t mem_bytes,
                         size_t tp, size_t total_pos, size_t fp, size_t total_neg,
                         double pos_ns, double neg_ns) {
        double recall = 100.0 * tp / total_pos;
        double fpr = 100.0 * fp / total_neg;
        std::ostringstream fpr_str;
        fpr_str << std::fixed << std::setprecision(4) << fpr << "% (" << fp << ")";
        std::cout << "| " << std::left << std::setw(28) << name
                  << " | " << std::right << std::fixed << std::setprecision(1) << std::setw(8) << build_ms
                  << " | " << std::setprecision(2) << std::setw(6) << (mem_bytes / (1024.0 * 1024.0))
                  << " | " << std::setprecision(1) << std::setw(6) << (mem_bytes * 8.0 / total_pos)
                  << " | " << std::setprecision(2) << std::setw(7) << recall << "%"
                  << " | " << std::left << std::setw(21) << fpr_str.str()
                  << " | " << std::right << std::setprecision(2) << std::setw(6) << pos_ns
                  << " | " << std::setprecision(2) << std::setw(6) << neg_ns << " |\n";
    };

    const size_t N = threat_hashes.size();
    const size_t B = benign_hashes.size();

    // 1. BlockedBloom (AVX2 & Scalar)
    {
        BlockedBloomFilter bf;
        auto t0 = Clock::now();
        bf.initialize(N, 0.01);
        for (const auto& h : threat_hashes) bf.insert_hash(h);
        double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();

        size_t tp = 0;
        for (const auto& h : threat_hashes) if (bf.contains_simd_hash(h)) ++tp;
        size_t fp = 0;
        for (const auto& h : benign_hashes) if (bf.contains_simd_hash(h)) ++fp;

        double pos_ns = measure_ns_per_op(1000000, [&](size_t i) { return bf.contains_simd_hash(threat_hashes[i % N]) ? 1ULL : 0ULL; });
        double neg_ns = measure_ns_per_op(B, [&](size_t i) { return bf.contains_simd_hash(benign_hashes[i]) ? 1ULL : 0ULL; });
        print_row("BlockedBloom (AVX2 256-bit)", build_ms, bf.get_memory_usage(), tp, N, fp, B, pos_ns, neg_ns);

        double sc_pos = measure_ns_per_op(1000000, [&](size_t i) { return bf.contains_scalar_hash(threat_hashes[i % N]) ? 1ULL : 0ULL; });
        double sc_neg = measure_ns_per_op(B, [&](size_t i) { return bf.contains_scalar_hash(benign_hashes[i]) ? 1ULL : 0ULL; });
        print_row("BlockedBloom (Scalar ref)", build_ms, bf.get_memory_usage(), tp, N, fp, B, sc_pos, sc_neg);
    }

    // 2. CuckooFilter (16-bit SWAR)
    {
        CuckooFilterWrapper cf;
        auto t0 = Clock::now();
        cf.initialize(N, 0.001);
        for (const auto& h : threat_hashes) cf.insert_hash(h);
        double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();

        size_t tp = 0;
        for (const auto& h : threat_hashes) if (cf.contains_hash(h)) ++tp;
        size_t fp = 0;
        for (const auto& h : benign_hashes) if (cf.contains_hash(h)) ++fp;

        double pos_ns = measure_ns_per_op(1000000, [&](size_t i) { return cf.contains_hash(threat_hashes[i % N]) ? 1ULL : 0ULL; });
        double neg_ns = measure_ns_per_op(B, [&](size_t i) { return cf.contains_hash(benign_hashes[i]) ? 1ULL : 0ULL; });
        print_row("CuckooFilter (16-bit SWAR)", build_ms, cf.get_memory_usage(), tp, N, fp, B, pos_ns, neg_ns);
    }

    // 3. BinaryFuse8 (RAM & mmapped)
    {
        BinaryFuseWrapper bfw;
        auto t0 = Clock::now();
        bfw.build_from_keys(threat_h1);
        double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();

        size_t tp = 0;
        for (uint64_t k : threat_h1) if (bfw.contains(k)) ++tp;
        size_t fp = 0;
        for (const auto& h : benign_hashes) if (bfw.contains(h.h1)) ++fp;

        double pos_ns = measure_ns_per_op(1000000, [&](size_t i) { return bfw.contains(threat_h1[i % N]) ? 1ULL : 0ULL; });
        double neg_ns = measure_ns_per_op(B, [&](size_t i) { return bfw.contains(benign_hashes[i].h1) ? 1ULL : 0ULL; });
        print_row("BinaryFuse8 (RAM)", build_ms, bfw.get_memory_usage(), tp, N, fp, B, pos_ns, neg_ns);

        const std::string mmap_path = (data_dir / "real_threats_bf8.bin").string();
        if (bfw.save_to_file(mmap_path)) {
            BinaryFuseWrapper mm;
            auto mt0 = Clock::now();
            mm.load_from_file(mmap_path);
            double load_ms = std::chrono::duration<double, std::milli>(Clock::now() - mt0).count();
            double mpos = measure_ns_per_op(1000000, [&](size_t i) { return mm.contains(threat_h1[i % N]) ? 1ULL : 0ULL; });
            double mneg = measure_ns_per_op(B, [&](size_t i) { return mm.contains(benign_hashes[i].h1) ? 1ULL : 0ULL; });
            print_row("BinaryFuse8 (mmapped)", load_ms, mm.get_memory_usage(), tp, N, fp, B, mpos, mneg);
        }
        std::filesystem::remove(mmap_path);
    }

    // 4. Baseline: std::unordered_set<uint64_t>
    {
        std::unordered_set<uint64_t> uset;
        auto t0 = Clock::now();
        uset.reserve(N);
        for (uint64_t k : threat_h1) uset.insert(k);
        double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();

        size_t tp = 0;
        for (uint64_t k : threat_h1) if (uset.count(k)) ++tp;
        size_t fp = 0;
        for (const auto& h : benign_hashes) if (uset.count(h.h1)) ++fp;

        double pos_ns = measure_ns_per_op(1000000, [&](size_t i) { return uset.count(threat_h1[i % N]); });
        double neg_ns = measure_ns_per_op(B, [&](size_t i) { return uset.count(benign_hashes[i].h1); });
        size_t est_bytes = uset.bucket_count() * sizeof(void*) + N * 32;
        print_row("std::unordered_set<u64>", build_ms, est_bytes, tp, N, fp, B, pos_ns, neg_ns);
    }

    // 5. Baseline: std::unordered_set<std::string>
    {
        std::unordered_set<std::string> sset;
        auto t0 = Clock::now();
        sset.reserve(N);
        size_t str_chars = 0;
        for (const auto& s : all_threats) {
            sset.insert(s);
            str_chars += s.size();
        }
        double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();

        double pos_ns = measure_ns_per_op(500000, [&](size_t i) { return sset.count(all_threats[i % N]); });
        double neg_ns = measure_ns_per_op(500000, [&](size_t i) { return sset.count(benign_unseen[i % B]); });
        size_t est_bytes = sset.bucket_count() * sizeof(void*) + N * (sizeof(std::string) + 16) + str_chars;
        print_row("std::unordered_set<string>", build_ms, est_bytes, N, N, 0, B, pos_ns, neg_ns);
    }

    // -------------------------------------------------------------------------
    // PART 2: Full 4-Layer Cascade Accuracy & FPR on Real Data (Compare L0 p=0.001 vs p=0.0001)
    // -------------------------------------------------------------------------
    std::cout << "\n============================================================================================================\n"
              << "PART 2: FULL 4-LAYER CASCADE EVALUATION ON REAL DATASETS (L0=4K, L1=20K, L2=100K, L3=255.7K)\n"
              << "============================================================================================================\n";

    std::vector<uint64_t> l3_keys;
    l3_keys.reserve(l3_threats.size());
    for (const auto& t : l3_threats) {
        l3_keys.push_back(llamashield::URLNormalizer::normalize_hashes(t).url_hash.h1);
    }

    for (double l0_fpr_target : {0.001, 0.0001}) {
        MultiLayerFilter mlf;
        mlf.initialize(l1_threats.size(), 0.01, l2_threats.size(), 0.001, l3_keys, -1, l0_allow.size(), l0_fpr_target);
        mlf.build_allowlist(l0_allow);
        mlf.add_threats_batch(l1_threats, true);
        mlf.add_threats_batch(l2_threats, false);
        mlf.set_promotion_enabled(false);
        mlf.set_stats_enabled(false);

        // Evaluate recall across all 375,746 real threats (with realistic https:// prefix!)
        size_t blocked_l1 = 0, blocked_l2 = 0, blocked_l3 = 0, l0_false_allow = 0, missed = 0;
        for (size_t i = 0; i < all_threats.size(); ++i) {
            auto layer = mlf.check_url_layer(to_realistic_url(all_threats[i], i));
            switch (layer) {
                case MultiLayerFilter::DecisionLayer::L1_BLOOM:       ++blocked_l1; break;
                case MultiLayerFilter::DecisionLayer::L2_CUCKOO:      ++blocked_l2; break;
                case MultiLayerFilter::DecisionLayer::L3_BINARY_FUSE: ++blocked_l3; break;
                case MultiLayerFilter::DecisionLayer::L0_ALLOWLIST:   ++l0_false_allow; break;
                case MultiLayerFilter::DecisionLayer::ALLOWED:        ++missed; break;
            }
        }
        size_t total_blocked = blocked_l1 + blocked_l2 + blocked_l3;

        // Evaluate L0 allowlist recall on 4,000 real top Tranco websites
        size_t l0_ok = 0;
        for (size_t i = 0; i < l0_allow.size(); ++i) {
            if (mlf.check_url_layer(to_realistic_url(l0_allow[i], i)) == MultiLayerFilter::DecisionLayer::L0_ALLOWLIST) {
                ++l0_ok;
            }
        }

        // Evaluate empirical FPR on all 989,125 real unseen Tranco benign domains
        size_t b_l0_fp = 0, b_l1_fp = 0, b_l2_fp = 0, b_l3_fp = 0, b_allowed = 0;
        for (const auto& b : benign_unseen) {
            auto layer = mlf.check_url_layer(b);
            switch (layer) {
                case MultiLayerFilter::DecisionLayer::L0_ALLOWLIST:   ++b_l0_fp; break;
                case MultiLayerFilter::DecisionLayer::L1_BLOOM:       ++b_l1_fp; break;
                case MultiLayerFilter::DecisionLayer::L2_CUCKOO:      ++b_l2_fp; break;
                case MultiLayerFilter::DecisionLayer::L3_BINARY_FUSE: ++b_l3_fp; break;
                case MultiLayerFilter::DecisionLayer::ALLOWED:        ++b_allowed; break;
            }
        }
        size_t total_false_blocks = b_l1_fp + b_l2_fp + b_l3_fp;

        auto st = mlf.get_stats();
        std::cout << "\n[Config: L0 target FPR=" << std::fixed << std::setprecision(4) << (l0_fpr_target * 100.0)
                  << "%, Total Cascade Memory=" << std::setprecision(2) << (st.memory_usage / 1024.0) << " KB ("
                  << (st.memory_usage / (1024.0 * 1024.0)) << " MB)]\n"
                  << "  Allowlist Accuracy (4,000 top Tranco) : " << l0_ok << "/" << l0_allow.size()
                  << " (" << std::setprecision(2) << (100.0 * l0_ok / l0_allow.size()) << "%)\n"
                  << "  Threat Recall (375,746 real threats)  : " << total_blocked << "/" << all_threats.size()
                  << " (" << std::setprecision(4) << (100.0 * total_blocked / all_threats.size()) << "%)"
                  << " [L1=" << blocked_l1 << ", L2=" << blocked_l2 << ", L3=" << blocked_l3
                  << ", L0_false_allow=" << l0_false_allow << ", miss=" << missed << "]\n"
                  << "  Benign Unseen (989,125 real Tranco)   : False Blocks=" << total_false_blocks
                  << " (" << std::setprecision(4) << (100.0 * total_false_blocks / benign_unseen.size()) << "%)"
                  << " [L1_fp=" << b_l1_fp << ", L2_fp=" << b_l2_fp << ", L3_fp=" << b_l3_fp
                  << ", L0_fp_allow=" << b_l0_fp << ", clean_miss=" << b_allowed << "]\n";
    }

    // -------------------------------------------------------------------------
    // PART 3: Realistic Zipfian Web Traffic Benchmark on Real URLs (1M Queries)
    // -------------------------------------------------------------------------
    std::cout << "\n============================================================================================================\n"
              << "PART 3: REALISTIC REAL-URL TRAFFIC BENCHMARK (1,000,000 queries, L0 p=0.0001, Zero HTTP Overhead)\n"
              << "============================================================================================================\n";

    MultiLayerFilter prod_filter;
    prod_filter.initialize(l1_threats.size(), 0.01, l2_threats.size(), 0.001, l3_keys, -1, l0_allow.size(), 0.0001);
    prod_filter.build_allowlist(l0_allow);
    prod_filter.add_threats_batch(l1_threats, true);
    prod_filter.add_threats_batch(l2_threats, false);
    prod_filter.set_promotion_enabled(false);
    prod_filter.set_stats_enabled(false);

    // Build realistic traffic trace: 60% top Tranco (L0), 20% unseen benign Tranco (Miss),
    // 10% L1 hot threats, 5% L2 warm threats, 5% L3 cold threats — all realistic https:// URLs
    constexpr size_t TRACE_N = 1000000;
    std::vector<std::string> trace_urls;
    trace_urls.reserve(TRACE_N);
    std::vector<llamashield::URLHash> trace_hashes;
    trace_hashes.reserve(TRACE_N);

    std::mt19937_64 rng(2026);
    for (size_t i = 0; i < TRACE_N; ++i) {
        uint64_t r = rng() % 100;
        std::string u;
        if (r < 60) {
            // Zipf-like skew within top 4000 Tranco (square bias toward top sites)
            double u01 = static_cast<double>(rng() & 0xFFFFFF) / static_cast<double>(0x1000000);
            size_t idx = static_cast<size_t>(u01 * u01 * l0_allow.size());
            u = to_realistic_url(l0_allow[idx], i);
        } else if (r < 80) {
            u = to_realistic_url(benign_unseen[rng() % benign_unseen.size()], i);
        } else if (r < 90) {
            u = to_realistic_url(l1_threats[rng() % l1_threats.size()], i);
        } else if (r < 95) {
            u = to_realistic_url(l2_threats[rng() % l2_threats.size()], i);
        } else {
            u = to_realistic_url(l3_threats[rng() % l3_threats.size()], i);
        }
        auto nh = llamashield::URLNormalizer::normalize_hashes(u);
        trace_hashes.push_back(nh.host_hash);
        trace_urls.push_back(std::move(u));
    }

    // Latency percentiles (batches of 64)
    constexpr size_t BATCH = 64;
    std::vector<double> str_lat_ns;
    str_lat_ns.reserve(TRACE_N / BATCH);
    for (size_t b = 0; b < TRACE_N / BATCH; ++b) {
        auto t0 = Clock::now();
        uint64_t acc = 0;
        for (size_t j = 0; j < BATCH; ++j) {
            acc += static_cast<uint64_t>(prod_filter.check_url_layer(trace_urls[b * BATCH + j]));
        }
        auto t1 = Clock::now();
        g_sink ^= acc;
        str_lat_ns.push_back(std::chrono::duration<double, std::nano>(t1 - t0).count() / BATCH);
    }
    std::sort(str_lat_ns.begin(), str_lat_ns.end());
    auto pct = [](const std::vector<double>& v, double p) {
        return v[std::min(v.size() - 1, static_cast<size_t>(v.size() * p))];
    };
    std::cout << "Full Real-URL + Zero-Alloc Normalization Latency (Single Thread):\n"
              << "  p50 = " << std::fixed << std::setprecision(2) << pct(str_lat_ns, 0.50)
              << " ns | p95 = " << pct(str_lat_ns, 0.95)
              << " ns | p99 = " << pct(str_lat_ns, 0.99)
              << " ns | p99.9 = " << pct(str_lat_ns, 0.999) << " ns\n\n";

    // Multi-threaded scaling on real URL trace
    std::cout << "| Threads | Pre-Hashed QPS (M/s) | Speedup | Full Real-URL QPS (M/s) | Speedup |\n"
              << "|---------|----------------------|---------|-------------------------|---------|\n";
    const unsigned hw = std::max(1u, std::thread::hardware_concurrency());
    double base_h = 0.0, base_s = 0.0;
    for (unsigned tc : {1u, 2u, 4u, 8u, 12u, 16u}) {
        if (tc > hw) continue;

        // Pre-hashed
        constexpr size_t OPS_H = 2000000;
        std::atomic<bool> go{false};
        std::vector<std::thread> ths;
        for (unsigned t = 0; t < tc; ++t) {
            ths.emplace_back([&, t]() {
                while (!go.load(std::memory_order_acquire)) {}
                uint64_t acc = 0;
                size_t off = (t * 65537) % TRACE_N;
                for (size_t i = 0; i < OPS_H; ++i) {
                    acc += static_cast<uint64_t>(prod_filter.query_hash_fast(trace_hashes[(off + i) % TRACE_N]));
                }
                g_sink ^= acc;
            });
        }
        auto t0 = Clock::now();
        go.store(true, std::memory_order_release);
        for (auto& th : ths) th.join();
        double h_mops = (static_cast<double>(tc) * OPS_H) /
                        (std::chrono::duration<double>(Clock::now() - t0).count() * 1e6);
        if (tc == 1) base_h = h_mops;

        // Full real URL string
        constexpr size_t OPS_S = 500000;
        go.store(false, std::memory_order_relaxed);
        ths.clear();
        for (unsigned t = 0; t < tc; ++t) {
            ths.emplace_back([&, t]() {
                while (!go.load(std::memory_order_acquire)) {}
                uint64_t acc = 0;
                size_t off = (t * 65537) % TRACE_N;
                for (size_t i = 0; i < OPS_S; ++i) {
                    acc += static_cast<uint64_t>(prod_filter.check_url_layer(trace_urls[(off + i) % TRACE_N]));
                }
                g_sink ^= acc;
            });
        }
        auto ts0 = Clock::now();
        go.store(true, std::memory_order_release);
        for (auto& th : ths) th.join();
        double s_mops = (static_cast<double>(tc) * OPS_S) /
                        (std::chrono::duration<double>(Clock::now() - ts0).count() * 1e6);
        if (tc == 1) base_s = s_mops;

        std::cout << "| " << std::right << std::setw(7) << tc
                  << " | " << std::fixed << std::setprecision(2) << std::setw(20) << h_mops
                  << " | " << std::setprecision(2) << std::setw(6) << (h_mops / base_h) << "x"
                  << " | " << std::setprecision(2) << std::setw(23) << s_mops
                  << " | " << std::setprecision(2) << std::setw(6) << (s_mops / base_s) << "x |\n";
    }

    return 0;
}
