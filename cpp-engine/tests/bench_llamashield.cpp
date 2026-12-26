#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <numeric>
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

struct BenchResult {
    std::string name;
    double build_ms = 0.0;
    double mem_mb = 0.0;
    double bits_per_key = 0.0;
    double pos_ns = 0.0;
    double neg_ns = 0.0;
    double pos_mops = 0.0;
    double neg_mops = 0.0;
    double fpr_pct = 0.0;
};

static std::vector<llamashield::URLHash> make_hashes(size_t count, uint64_t seed) {
    std::vector<llamashield::URLHash> out(count);
    for (size_t i = 0; i < count; ++i) {
        // SplitMix64 deterministic high-entropy synthetic hashes
        uint64_t z1 = (i + 1) * 0x9e3779b97f4a7c15ULL + seed;
        z1 = (z1 ^ (z1 >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z1 = (z1 ^ (z1 >> 27)) * 0x94d049bb133111ebULL;
        z1 = z1 ^ (z1 >> 31);

        uint64_t z2 = z1 ^ 0x517cc1b727220a95ULL;
        z2 = (z2 ^ (z2 >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z2 = (z2 ^ (z2 >> 27)) * 0x94d049bb133111ebULL;
        z2 = z2 ^ (z2 >> 31);

        out[i] = llamashield::URLHash{z1, z2};
    }
    return out;
}

static std::vector<std::string> make_urls(size_t count, const std::string& prefix) {
    std::vector<std::string> out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        out.push_back("https://" + prefix + "-" + std::to_string(i) + ".example-domain.com/path/to/resource?id=" + std::to_string(i));
    }
    return out;
}

template <typename Fn>
static double measure_ns_per_op(size_t ops, Fn&& fn) {
    // Warmup
    uint64_t acc = 0;
    const size_t warmup = std::min<size_t>(ops, 20000);
    for (size_t i = 0; i < warmup; ++i) {
        acc += fn(i);
    }
    g_sink ^= acc;

    auto t0 = Clock::now();
    acc = 0;
    for (size_t i = 0; i < ops; ++i) {
        acc += fn(i);
    }
    auto t1 = Clock::now();
    g_sink ^= acc;

    const double ns = std::chrono::duration<double, std::nano>(t1 - t0).count();
    return ns / static_cast<double>(ops);
}

static void print_table_row(const BenchResult& r) {
    std::cout << "| " << std::left << std::setw(28) << r.name
              << " | " << std::right << std::fixed << std::setprecision(1) << std::setw(8) << r.build_ms
              << " | " << std::setprecision(2) << std::setw(7) << r.mem_mb
              << " | " << std::setprecision(1) << std::setw(6) << r.bits_per_key
              << " | " << std::setprecision(2) << std::setw(7) << r.pos_ns
              << " | " << std::setprecision(2) << std::setw(7) << r.neg_ns
              << " | " << std::setprecision(1) << std::setw(8) << r.pos_mops
              << " | " << std::setprecision(4) << std::setw(7) << r.fpr_pct << "% |" << std::endl;
}

static void run_filter_shootout(size_t N, const std::string& tier_label) {
    std::cout << "\n========================================================================================================\n"
              << "PART 1: FILTER SHOOTOUT — " << tier_label << " (N = " << N << " keys, pre-hashed lookup, single thread)\n"
              << "========================================================================================================\n";
    std::cout << "| Filter                       | Build ms | Mem MB  | Bits/K | Pos ns  | Neg ns  | Pos M/s  | Emp FPR  |\n"
              << "|------------------------------|----------|---------|--------|---------|---------|----------|----------|\n";

    auto pos_hashes = make_hashes(N, 0x11111111ULL);
    const size_t PROBES = std::max<size_t>(N, 1000000);
    auto neg_hashes = make_hashes(PROBES, 0x99999999ULL);

    // 1. BlockedBloomFilter (AVX2)
    {
        BlockedBloomFilter bf;
        auto t0 = Clock::now();
        bf.initialize(N, 0.01);
        for (const auto& h : pos_hashes) bf.insert_hash(h);
        double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();

        double pos_ns = measure_ns_per_op(PROBES, [&](size_t i) {
            return bf.contains_simd_hash(pos_hashes[i % N]) ? 1ULL : 0ULL;
        });
        size_t fp = 0;
        auto nt0 = Clock::now();
        for (size_t i = 0; i < PROBES; ++i) {
            if (bf.contains_simd_hash(neg_hashes[i])) ++fp;
        }
        double neg_ns = std::chrono::duration<double, std::nano>(Clock::now() - nt0).count() / PROBES;

        BenchResult r;
        r.name = BlockedBloomFilter::has_avx2() ? "BlockedBloom (AVX2 256b)" : "BlockedBloom (Scalar)";
        r.build_ms = build_ms;
        r.mem_mb = bf.get_memory_usage() / (1024.0 * 1024.0);
        r.bits_per_key = (bf.get_memory_usage() * 8.0) / N;
        r.pos_ns = pos_ns;
        r.neg_ns = neg_ns;
        r.pos_mops = 1000.0 / pos_ns;
        r.neg_mops = 1000.0 / neg_ns;
        r.fpr_pct = (100.0 * fp) / PROBES;
        print_table_row(r);

        // 1b. BlockedBloomFilter (Scalar) for direct SIMD speedup comparison
        double sc_pos_ns = measure_ns_per_op(PROBES, [&](size_t i) {
            return bf.contains_scalar_hash(pos_hashes[i % N]) ? 1ULL : 0ULL;
        });
        double sc_neg_ns = measure_ns_per_op(PROBES, [&](size_t i) {
            return bf.contains_scalar_hash(neg_hashes[i]) ? 1ULL : 0ULL;
        });
        BenchResult rs = r;
        rs.name = "BlockedBloom (Scalar ref)";
        rs.pos_ns = sc_pos_ns;
        rs.neg_ns = sc_neg_ns;
        rs.pos_mops = 1000.0 / sc_pos_ns;
        rs.neg_mops = 1000.0 / sc_neg_ns;
        print_table_row(rs);
    }

    // 2. CuckooFilterWrapper (16-bit SWAR lock-free read)
    {
        CuckooFilterWrapper cf;
        auto t0 = Clock::now();
        cf.initialize(N, 0.001);
        for (const auto& h : pos_hashes) cf.insert_hash(h);
        double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();

        double pos_ns = measure_ns_per_op(PROBES, [&](size_t i) {
            return cf.contains_hash(pos_hashes[i % N]) ? 1ULL : 0ULL;
        });
        size_t fp = 0;
        auto nt0 = Clock::now();
        for (size_t i = 0; i < PROBES; ++i) {
            if (cf.contains_hash(neg_hashes[i])) ++fp;
        }
        double neg_ns = std::chrono::duration<double, std::nano>(Clock::now() - nt0).count() / PROBES;

        BenchResult r;
        r.name = "CuckooFilter (16-bit SWAR)";
        r.build_ms = build_ms;
        r.mem_mb = cf.get_memory_usage() / (1024.0 * 1024.0);
        r.bits_per_key = (cf.get_memory_usage() * 8.0) / N;
        r.pos_ns = pos_ns;
        r.neg_ns = neg_ns;
        r.pos_mops = 1000.0 / pos_ns;
        r.neg_mops = 1000.0 / neg_ns;
        r.fpr_pct = (100.0 * fp) / PROBES;
        print_table_row(r);
    }

    // 3. BinaryFuse8 (RAM) + (mmapped)
    {
        std::vector<uint64_t> u64_keys(N);
        for (size_t i = 0; i < N; ++i) u64_keys[i] = pos_hashes[i].h1;

        BinaryFuseWrapper bfw;
        auto t0 = Clock::now();
        bfw.build_from_keys(u64_keys);
        double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();

        double pos_ns = measure_ns_per_op(PROBES, [&](size_t i) {
            return bfw.contains(pos_hashes[i % N].h1) ? 1ULL : 0ULL;
        });
        size_t fp = 0;
        auto nt0 = Clock::now();
        for (size_t i = 0; i < PROBES; ++i) {
            if (bfw.contains(neg_hashes[i].h1)) ++fp;
        }
        double neg_ns = std::chrono::duration<double, std::nano>(Clock::now() - nt0).count() / PROBES;

        BenchResult r;
        r.name = "BinaryFuse8 (RAM)";
        r.build_ms = build_ms;
        r.mem_mb = bfw.get_memory_usage() / (1024.0 * 1024.0);
        r.bits_per_key = (bfw.get_memory_usage() * 8.0) / N;
        r.pos_ns = pos_ns;
        r.neg_ns = neg_ns;
        r.pos_mops = 1000.0 / pos_ns;
        r.neg_mops = 1000.0 / neg_ns;
        r.fpr_pct = (100.0 * fp) / PROBES;
        print_table_row(r);

        // mmapped load & query
        const std::string mmap_file = "bench_binfuse_tmp.bin";
        if (bfw.save_to_file(mmap_file)) {
            BinaryFuseWrapper mm;
            auto mt0 = Clock::now();
            mm.load_from_file(mmap_file);
            double load_ms = std::chrono::duration<double, std::milli>(Clock::now() - mt0).count();
            double mpos_ns = measure_ns_per_op(PROBES, [&](size_t i) {
                return mm.contains(pos_hashes[i % N].h1) ? 1ULL : 0ULL;
            });
            double mneg_ns = measure_ns_per_op(PROBES, [&](size_t i) {
                return mm.contains(neg_hashes[i].h1) ? 1ULL : 0ULL;
            });
            BenchResult rm = r;
            rm.name = "BinaryFuse8 (mmapped)";
            rm.build_ms = load_ms;
            rm.pos_ns = mpos_ns;
            rm.neg_ns = mneg_ns;
            rm.pos_mops = 1000.0 / mpos_ns;
            rm.neg_mops = 1000.0 / mneg_ns;
            print_table_row(rm);
        }
        std::filesystem::remove(mmap_file);
    }

    // 4. Baseline: std::unordered_set<uint64_t> (skip for huge N > 3M to keep bench crisp)
    if (N <= 2000000) {
        std::unordered_set<uint64_t> uset;
        auto t0 = Clock::now();
        uset.reserve(N);
        for (const auto& h : pos_hashes) uset.insert(h.h1);
        double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();

        double pos_ns = measure_ns_per_op(PROBES, [&](size_t i) {
            return uset.count(pos_hashes[i % N].h1);
        });
        double neg_ns = measure_ns_per_op(PROBES, [&](size_t i) {
            return uset.count(neg_hashes[i].h1);
        });

        // Estimate unordered_set memory: bucket array + ~32B node per entry
        size_t est_bytes = uset.bucket_count() * sizeof(void*) + N * 32;
        BenchResult r;
        r.name = "std::unordered_set<u64>";
        r.build_ms = build_ms;
        r.mem_mb = est_bytes / (1024.0 * 1024.0);
        r.bits_per_key = (est_bytes * 8.0) / N;
        r.pos_ns = pos_ns;
        r.neg_ns = neg_ns;
        r.pos_mops = 1000.0 / pos_ns;
        r.neg_mops = 1000.0 / neg_ns;
        r.fpr_pct = 0.0;
        print_table_row(r);
    }
}

static void run_cascade_and_scaling_benchmark() {
    std::cout << "\n========================================================================================================\n"
              << "PART 2: FULL MULTI-LAYER CASCADE (L0=4K, L1=20K, L2=350K, L3=10,000,000 URLs)\n"
              << "========================================================================================================\n";

    constexpr size_t L0_N = 4000;
    constexpr size_t L1_N = 20000;
    constexpr size_t L2_N = 350000;
    constexpr size_t L3_N = 10000000;

    auto t_build0 = Clock::now();
    std::vector<uint64_t> l3_keys(L3_N);
    auto l3_hashes = make_hashes(L3_N, 0x33333333ULL);
    for (size_t i = 0; i < L3_N; ++i) l3_keys[i] = l3_hashes[i].h1;

    MultiLayerFilter mlf;
    if (!mlf.initialize(L1_N, 0.01, L2_N, 0.001, l3_keys, -1, L0_N, 0.001)) {
        std::cerr << "Failed to initialize 10M MultiLayerFilter!" << std::endl;
        return;
    }

    auto l0_domains = make_urls(L0_N, "safe");
    auto l1_urls = make_urls(L1_N, "hot-evil");
    auto l2_urls = make_urls(L2_N, "warm-evil");
    auto miss_urls = make_urls(200000, "unknown-new");

    mlf.build_allowlist(l0_domains);
    for (const auto& u : l1_urls) mlf.add_threat(u, true);
    for (const auto& u : l2_urls) mlf.add_threat(u, false);

    double total_build_s = std::chrono::duration<double>(Clock::now() - t_build0).count();
    auto stats = mlf.get_stats();
    std::cout << "Initialized 10.37M-entry 4-layer cascade in " << std::fixed << std::setprecision(2)
              << total_build_s << " s | Total Memory: "
              << (stats.memory_usage / (1024.0 * 1024.0)) << " MB\n";

    // Precompute hashes for raw hash-path measurements
    std::vector<llamashield::URLHash> l0_h(L0_N), l1_h(L1_N), l2_h(L2_N), miss_h(200000);
    for (size_t i = 0; i < L0_N; ++i) l0_h[i] = llamashield::URLNormalizer::normalize(l0_domains[i]).host_hash;
    for (size_t i = 0; i < L1_N; ++i) l1_h[i] = llamashield::URLNormalizer::normalize(l1_urls[i]).url_hash;
    for (size_t i = 0; i < L2_N; ++i) l2_h[i] = llamashield::URLNormalizer::normalize(l2_urls[i]).url_hash;
    for (size_t i = 0; i < 200000; ++i) miss_h[i] = llamashield::URLNormalizer::normalize(miss_urls[i]).url_hash;

    // Disable per-query atomic stats & promotion for pure read-path timing
    mlf.set_stats_enabled(false);
    mlf.set_promotion_enabled(false);

    constexpr size_t Q = 2000000;
    double l0_hash_ns = measure_ns_per_op(Q, [&](size_t i) { return static_cast<uint64_t>(mlf.query_hash_fast(l0_h[i % L0_N])); });
    double l1_hash_ns = measure_ns_per_op(Q, [&](size_t i) { return static_cast<uint64_t>(mlf.query_hash_fast(l1_h[i % L1_N])); });
    double l2_hash_ns = measure_ns_per_op(Q, [&](size_t i) { return static_cast<uint64_t>(mlf.query_hash_fast(l2_h[i % L2_N])); });
    double l3_hash_ns = measure_ns_per_op(Q, [&](size_t i) { return static_cast<uint64_t>(mlf.query_hash_fast(l3_hashes[i % L3_N])); });
    double miss_hash_ns = measure_ns_per_op(Q, [&](size_t i) { return static_cast<uint64_t>(mlf.query_hash_fast(miss_h[i % miss_h.size()])); });

    constexpr size_t Q_STR = 500000;
    double l0_str_ns = measure_ns_per_op(Q_STR, [&](size_t i) { return static_cast<uint64_t>(mlf.check_url_layer(l0_domains[i % L0_N])); });
    double l1_str_ns = measure_ns_per_op(Q_STR, [&](size_t i) { return static_cast<uint64_t>(mlf.check_url_layer(l1_urls[i % L1_N])); });
    double l2_str_ns = measure_ns_per_op(Q_STR, [&](size_t i) { return static_cast<uint64_t>(mlf.check_url_layer(l2_urls[i % L2_N])); });
    double miss_str_ns = measure_ns_per_op(Q_STR, [&](size_t i) { return static_cast<uint64_t>(mlf.check_url_layer(miss_urls[i % miss_urls.size()])); });

    // Normalization + XXH3_128 overhead alone (zero-allocation stack fast path)
    double norm_only_ns = measure_ns_per_op(Q_STR, [&](size_t i) {
        auto n = llamashield::URLNormalizer::normalize_hashes(miss_urls[i % miss_urls.size()]);
        return n.url_hash.h1;
    });

    std::cout << "\nLayer-by-Layer Latency (Single Thread, Zero HTTP/API Overhead):\n"
              << "| Path / Layer                 | Pre-Hashed (ns) | Pre-Hashed (M/s) | Full String + Norm (ns) | Full String (M/s) |\n"
              << "|------------------------------|-----------------|------------------|-------------------------|-------------------|\n";
    auto row2 = [](const char* label, double h_ns, double s_ns) {
        std::cout << "| " << std::left << std::setw(28) << label
                  << " | " << std::right << std::fixed << std::setprecision(2) << std::setw(15) << h_ns
                  << " | " << std::setprecision(2) << std::setw(16) << (1000.0 / h_ns)
                  << " | ";
        if (s_ns > 0) {
            std::cout << std::setprecision(2) << std::setw(23) << s_ns
                      << " | " << std::setprecision(2) << std::setw(17) << (1000.0 / s_ns) << " |\n";
        } else {
            std::cout << std::setw(23) << "N/A (synthetic)" << " | " << std::setw(17) << "-" << " |\n";
        }
    };
    row2("L0 Allowlist Hit", l0_hash_ns, l0_str_ns);
    row2("L1 Hot Blocklist Hit", l1_hash_ns, l1_str_ns);
    row2("L2 Warm Blocklist Hit", l2_hash_ns, l2_str_ns);
    row2("L3 Cold Blocklist Hit (10M)", l3_hash_ns, -1.0);
    row2("Full Miss (L0->L1->L2->L3)", miss_hash_ns, miss_str_ns);
    std::cout << "URL Normalization + XXH3_128 hashing alone: " << std::setprecision(2) << norm_only_ns << " ns/URL\n";

    // Build Realistic Mixed Traffic Workload (60% L0, 20% L1, 10% L2, 5% L3, 5% Miss)
    constexpr size_t MIX_N = 1000000;
    std::vector<llamashield::URLHash> mix_hashes;
    mix_hashes.reserve(MIX_N);
    std::vector<std::string> mix_urls;
    mix_urls.reserve(MIX_N);
    std::mt19937_64 rng(42);
    for (size_t i = 0; i < MIX_N; ++i) {
        uint64_t r = rng() % 100;
        if (r < 60) {
            size_t idx = rng() % L0_N;
            mix_hashes.push_back(l0_h[idx]);
            mix_urls.push_back(l0_domains[idx]);
        } else if (r < 80) {
            size_t idx = rng() % L1_N;
            mix_hashes.push_back(l1_h[idx]);
            mix_urls.push_back(l1_urls[idx]);
        } else if (r < 90) {
            size_t idx = rng() % L2_N;
            mix_hashes.push_back(l2_h[idx]);
            mix_urls.push_back(l2_urls[idx]);
        } else if (r < 95) {
            size_t idx = rng() % L3_N;
            mix_hashes.push_back(l3_hashes[idx]);
            mix_urls.push_back(miss_urls[idx % miss_urls.size()]);
        } else {
            size_t idx = rng() % miss_h.size();
            mix_hashes.push_back(miss_h[idx]);
            mix_urls.push_back(miss_urls[idx]);
        }
    }

    // Batch-of-64 latency percentiles (eliminates steady_clock ~20ns call overhead)
    constexpr size_t BATCH = 64;
    const size_t num_batches = MIX_N / BATCH;
    std::vector<double> hash_lat_ns;
    hash_lat_ns.reserve(num_batches);
    for (size_t b = 0; b < num_batches; ++b) {
        auto t0 = Clock::now();
        uint64_t acc = 0;
        for (size_t j = 0; j < BATCH; ++j) {
            acc += static_cast<uint64_t>(mlf.query_hash_fast(mix_hashes[b * BATCH + j]));
        }
        auto t1 = Clock::now();
        g_sink ^= acc;
        hash_lat_ns.push_back(std::chrono::duration<double, std::nano>(t1 - t0).count() / BATCH);
    }
    std::sort(hash_lat_ns.begin(), hash_lat_ns.end());
    auto pct = [](const std::vector<double>& v, double p) {
        return v[std::min(v.size() - 1, static_cast<size_t>(v.size() * p))];
    };

    std::vector<double> str_lat_ns;
    const size_t str_batches = 200000 / BATCH;
    str_lat_ns.reserve(str_batches);
    for (size_t b = 0; b < str_batches; ++b) {
        auto t0 = Clock::now();
        uint64_t acc = 0;
        for (size_t j = 0; j < BATCH; ++j) {
            acc += static_cast<uint64_t>(mlf.check_url_layer(mix_urls[b * BATCH + j]));
        }
        auto t1 = Clock::now();
        g_sink ^= acc;
        str_lat_ns.push_back(std::chrono::duration<double, std::nano>(t1 - t0).count() / BATCH);
    }
    std::sort(str_lat_ns.begin(), str_lat_ns.end());

    std::cout << "\nRealistic Mixed Traffic Latency Percentiles (60% L0 / 20% L1 / 10% L2 / 5% L3 / 5% Miss):\n"
              << "  Pre-hashed C++ filter : p50=" << pct(hash_lat_ns, 0.50)
              << " ns | p95=" << pct(hash_lat_ns, 0.95)
              << " ns | p99=" << pct(hash_lat_ns, 0.99)
              << " ns | p99.9=" << pct(hash_lat_ns, 0.999) << " ns\n"
              << "  Full String + Norm C++: p50=" << pct(str_lat_ns, 0.50)
              << " ns | p95=" << pct(str_lat_ns, 0.95)
              << " ns | p99=" << pct(str_lat_ns, 0.99)
              << " ns | p99.9=" << pct(str_lat_ns, 0.999) << " ns\n";

    // Part 3: Multi-threaded scaling
    std::cout << "\n========================================================================================================\n"
              << "PART 3: MULTI-THREADED SCALING (Realistic Mixed Workload, Zero Lock Contention)\n"
              << "========================================================================================================\n"
              << "| Threads | Pre-Hashed QPS (M/s) | Speedup | Full-String QPS (M/s) | Speedup |\n"
              << "|---------|----------------------|---------|-----------------------|---------|\n";

    const unsigned hw = std::max(1u, std::thread::hardware_concurrency());
    std::vector<unsigned> thread_counts = {1, 2, 4, 8, 12, 16};
    double base_h_mops = 0.0;
    double base_s_mops = 0.0;

    for (unsigned tc : thread_counts) {
        if (tc > hw) continue;

        // Pre-hashed scaling
        constexpr size_t OPS_PER_THREAD_H = 3000000;
        std::atomic<bool> start_flag{false};
        std::vector<std::thread> threads;
        auto t0 = Clock::now();
        for (unsigned t = 0; t < tc; ++t) {
            threads.emplace_back([&, t]() {
                while (!start_flag.load(std::memory_order_acquire)) {}
                uint64_t acc = 0;
                const size_t offset = (t * 131071) % MIX_N;
                for (size_t i = 0; i < OPS_PER_THREAD_H; ++i) {
                    acc += static_cast<uint64_t>(mlf.query_hash_fast(mix_hashes[(offset + i) % MIX_N]));
                }
                g_sink ^= acc;
            });
        }
        t0 = Clock::now();
        start_flag.store(true, std::memory_order_release);
        for (auto& th : threads) th.join();
        double dt_h = std::chrono::duration<double>(Clock::now() - t0).count();
        double h_mops = (static_cast<double>(tc) * OPS_PER_THREAD_H) / (dt_h * 1e6);
        if (tc == 1) base_h_mops = h_mops;

        // Full-string scaling
        constexpr size_t OPS_PER_THREAD_S = 500000;
        start_flag.store(false, std::memory_order_relaxed);
        threads.clear();
        for (unsigned t = 0; t < tc; ++t) {
            threads.emplace_back([&, t]() {
                while (!start_flag.load(std::memory_order_acquire)) {}
                uint64_t acc = 0;
                const size_t offset = (t * 65537) % MIX_N;
                for (size_t i = 0; i < OPS_PER_THREAD_S; ++i) {
                    acc += static_cast<uint64_t>(mlf.check_url_layer(mix_urls[(offset + i) % MIX_N]));
                }
                g_sink ^= acc;
            });
        }
        auto ts0 = Clock::now();
        start_flag.store(true, std::memory_order_release);
        for (auto& th : threads) th.join();
        double dt_s = std::chrono::duration<double>(Clock::now() - ts0).count();
        double s_mops = (static_cast<double>(tc) * OPS_PER_THREAD_S) / (dt_s * 1e6);
        if (tc == 1) base_s_mops = s_mops;

        std::cout << "| " << std::right << std::setw(7) << tc
                  << " | " << std::fixed << std::setprecision(2) << std::setw(20) << h_mops
                  << " | " << std::setprecision(2) << std::setw(6) << (h_mops / base_h_mops) << "x"
                  << " | " << std::setprecision(2) << std::setw(21) << s_mops
                  << " | " << std::setprecision(2) << std::setw(6) << (s_mops / base_s_mops) << "x |\n";
    }
}

int main() {
    std::cout << "LlamaShield Native C++ Benchmark Suite (No HTTP/API Overhead)\n"
              << "Hardware concurrency: " << std::thread::hardware_concurrency() << " threads | "
              << "AVX2: " << (BlockedBloomFilter::has_avx2() ? "ENABLED" : "DISABLED") << "\n";

    run_filter_shootout(20000, "L1 Hot Tier");
    run_filter_shootout(350000, "L2 Warm Tier");
    run_filter_shootout(2000000, "L3 Cold Tier (2M)");
    run_cascade_and_scaling_benchmark();

    return 0;
}
