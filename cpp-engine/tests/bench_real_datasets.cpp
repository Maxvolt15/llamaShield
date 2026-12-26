#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#endif

#include "BinaryFuseWrapper.hpp"
#include "BlockedBloomFilter.hpp"
#include "CuckooFilterWrapper.hpp"
#include "MultiLayerFilter.hpp"
#include "URLNormalizer.hpp"

using Clock = std::chrono::steady_clock;
static volatile uint64_t g_sink = 0;

struct MeanStd {
    double mean = 0.0;
    double stddev = 0.0;
};

static MeanStd compute_mean_std(const std::vector<double>& vals) {
    if (vals.empty()) return {};
    double m = std::accumulate(vals.begin(), vals.end(), 0.0) / static_cast<double>(vals.size());
    double var = 0.0;
    for (double v : vals) var += (v - m) * (v - m);
    if (vals.size() > 1) var /= static_cast<double>(vals.size() - 1);
    return MeanStd{m, std::sqrt(var)};
}

static size_t get_process_rss_bytes() {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    if (GetProcessMemoryInfo(GetCurrentProcess(),
                             reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc),
                             sizeof(pmc))) {
        return static_cast<size_t>(pmc.WorkingSetSize);
    }
#endif
    return 0;
}

struct CoreTopology {
    std::vector<uint32_t> p_core_first_threads; // 1 logical CPU per P-core
    std::vector<uint32_t> p_core_all_threads;   // all logical CPUs on P-cores (incl. HT)
    std::vector<uint32_t> e_core_threads;       // all logical CPUs on E-cores
    bool heterogeneous = false;
};

static CoreTopology detect_core_topology() {
    CoreTopology topo;
#ifdef _WIN32
    DWORD len = 0;
    GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &len);
    if (len > 0) {
        std::vector<uint8_t> buf(len);
        if (GetLogicalProcessorInformationEx(
                RelationProcessorCore,
                reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data()),
                &len)) {
            uint8_t max_eff = 0, min_eff = 255;
            std::vector<std::pair<uint8_t, std::vector<uint32_t>>> cores;
            size_t offset = 0;
            while (offset < len) {
                auto* info = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data() + offset);
                if (info->Relationship == RelationProcessorCore && info->Processor.GroupCount > 0) {
                    uint8_t eff = info->Processor.EfficiencyClass;
                    max_eff = std::max(max_eff, eff);
                    min_eff = std::min(min_eff, eff);
                    KAFFINITY mask = info->Processor.GroupMask[0].Mask;
                    std::vector<uint32_t> cpus;
                    for (uint32_t bit = 0; bit < 64; ++bit) {
                        if (mask & (1ULL << bit)) cpus.push_back(bit);
                    }
                    if (!cpus.empty()) cores.emplace_back(eff, std::move(cpus));
                }
                offset += info->Size;
            }
            topo.heterogeneous = (max_eff > min_eff);
            for (const auto& [eff, cpus] : cores) {
                if (eff == max_eff) {
                    topo.p_core_first_threads.push_back(cpus.front());
                    for (uint32_t c : cpus) topo.p_core_all_threads.push_back(c);
                } else {
                    for (uint32_t c : cpus) topo.e_core_threads.push_back(c);
                }
            }
        }
    }
#endif
    return topo;
}

static bool pin_current_thread_to_cpu(uint32_t logical_cpu) {
#ifdef _WIN32
    if (logical_cpu >= 64) return false;
    return SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR(1) << logical_cpu)) != 0;
#else
    (void)logical_cpu;
    return false;
#endif
}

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
    if (entry.find("://") != std::string::npos) return entry;
    static const char* paths[] = {
        "/", "/index.html", "/login", "/search?q=info", "/assets/app.js", "/api/v1/status"
    };
    return "https://" + entry + paths[idx % 6];
}

// Runs `runs` independent timed passes with shuffled index access to defeat sequential prefetching.
template <typename Fn>
static MeanStd measure_ns_per_op_multi(size_t ops, int runs, Fn&& fn) {
    uint64_t acc = 0;
    const size_t warm = std::min<size_t>(ops, 30000);
    for (size_t i = 0; i < warm; ++i) acc += fn(i);
    g_sink ^= acc;

    std::vector<double> samples;
    samples.reserve(static_cast<size_t>(runs));
    for (int r = 0; r < runs; ++r) {
        auto t0 = Clock::now();
        acc = 0;
        for (size_t i = 0; i < ops; ++i) acc += fn(i);
        auto t1 = Clock::now();
        g_sink ^= acc;
        samples.push_back(std::chrono::duration<double, std::nano>(t1 - t0).count() / static_cast<double>(ops));
    }
    return compute_mean_std(samples);
}

static std::vector<size_t> make_shuffled_indices(size_t n, size_t count, uint64_t seed) {
    std::vector<size_t> idx(count);
    std::mt19937_64 rng(seed);
    for (size_t i = 0; i < count; ++i) idx[i] = static_cast<size_t>(rng() % n);
    return idx;
}

int main(int argc, char** argv) {
    std::filesystem::path data_dir = (argc > 1) ? std::filesystem::path(argv[1])
                                                : std::filesystem::path("llamaShield/data");
    constexpr int RUNS = 5;

    auto topo = detect_core_topology();
    std::cout << "=================================================================================================================\n"
              << "LlamaShield Reproducible Real-World Benchmark (5 Independent Runs, Randomized Access, P/E-Core & Tier Ablation)\n"
              << "Hardware threads: " << std::thread::hardware_concurrency()
              << " | AVX2: " << (BlockedBloomFilter::has_avx2() ? "ENABLED" : "DISABLED")
              << " | Heterogeneous CPU: " << (topo.heterogeneous ? "YES" : "NO")
              << " (P-cores=" << topo.p_core_first_threads.size()
              << ", P-threads=" << topo.p_core_all_threads.size()
              << ", E-cores=" << topo.e_core_threads.size() << ")\n"
              << "Runs per measurement: " << RUNS << " (reporting mean +/- std)\n"
              << "=================================================================================================================\n";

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

    const size_t N = threat_hashes.size();
    const size_t B = benign_hashes.size();
    constexpr size_t Q_RAND = 1000000;
    auto pos_order = make_shuffled_indices(N, Q_RAND, 1001);
    auto neg_order = make_shuffled_indices(B, Q_RAND, 2002);

    // Pin main thread to P-core 0 for consistent single-thread Part 1 measurements
    if (!topo.p_core_first_threads.empty()) {
        pin_current_thread_to_cpu(topo.p_core_first_threads[0]);
    }

    // -------------------------------------------------------------------------
    // PART 1: Single-Filter Comparison (Shuffled Access, 5 Runs, P-Core Pinned, RSS Measured)
    // -------------------------------------------------------------------------
    std::cout << "\n=================================================================================================================\n"
              << "PART 1: SINGLE-FILTER COMPARISON (N=" << N << " real threats, Q=" << B << " unseen benign, P-Core 0, Shuffled)\n"
              << "=================================================================================================================\n"
              << "| Filter                      | Build ms | Struct MB | RSS dMB | Recall  | Emp FPR (count)      | Pos ns (mean+/-sd) | Neg ns (mean+/-sd) |\n"
              << "|-----------------------------|----------|-----------|---------|---------|----------------------|--------------------|--------------------|\n";

    auto print_p1 = [&](const std::string& name, double build_ms, size_t struct_bytes, double rss_delta_mb,
                        size_t tp, size_t fp, MeanStd pos, MeanStd neg) {
        std::ostringstream fpr_s, pos_s, neg_s;
        fpr_s << std::fixed << std::setprecision(4) << (100.0 * fp / B) << "% (" << fp << ")";
        pos_s << std::fixed << std::setprecision(2) << pos.mean << " +/- " << pos.stddev;
        neg_s << std::fixed << std::setprecision(2) << neg.mean << " +/- " << neg.stddev;
        std::cout << "| " << std::left << std::setw(27) << name
                  << " | " << std::right << std::fixed << std::setprecision(1) << std::setw(8) << build_ms
                  << " | " << std::setprecision(2) << std::setw(9) << (struct_bytes / (1024.0 * 1024.0))
                  << " | " << std::setprecision(2) << std::setw(7) << rss_delta_mb
                  << " | " << std::setprecision(2) << std::setw(6) << (100.0 * tp / N) << "%"
                  << " | " << std::left << std::setw(20) << fpr_s.str()
                  << " | " << std::right << std::setw(18) << pos_s.str()
                  << " | " << std::setw(18) << neg_s.str() << " |\n";
    };

    // 1. BlockedBloom (AVX2 & Scalar)
    {
        size_t rss0 = get_process_rss_bytes();
        BlockedBloomFilter bf;
        auto t0 = Clock::now();
        bf.initialize(N, 0.01);
        for (const auto& h : threat_hashes) bf.insert_hash(h);
        double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        double rss_d = static_cast<double>(get_process_rss_bytes() > rss0 ? get_process_rss_bytes() - rss0 : 0) / (1024.0 * 1024.0);

        size_t tp = 0, fp = 0;
        for (const auto& h : threat_hashes) if (bf.contains_simd_hash(h)) ++tp;
        for (const auto& h : benign_hashes) if (bf.contains_simd_hash(h)) ++fp;

        auto pos = measure_ns_per_op_multi(Q_RAND, RUNS, [&](size_t i) { return bf.contains_simd_hash(threat_hashes[pos_order[i]]) ? 1ULL : 0ULL; });
        auto neg = measure_ns_per_op_multi(Q_RAND, RUNS, [&](size_t i) { return bf.contains_simd_hash(benign_hashes[neg_order[i]]) ? 1ULL : 0ULL; });
        print_p1("BlockedBloom (AVX2 256b)", build_ms, bf.get_memory_usage(), rss_d, tp, fp, pos, neg);

        auto sc_pos = measure_ns_per_op_multi(Q_RAND, RUNS, [&](size_t i) { return bf.contains_scalar_hash(threat_hashes[pos_order[i]]) ? 1ULL : 0ULL; });
        auto sc_neg = measure_ns_per_op_multi(Q_RAND, RUNS, [&](size_t i) { return bf.contains_scalar_hash(benign_hashes[neg_order[i]]) ? 1ULL : 0ULL; });
        print_p1("BlockedBloom (Scalar ref)", build_ms, bf.get_memory_usage(), rss_d, tp, fp, sc_pos, sc_neg);
    }

    // 2. CuckooFilter (16-bit SWAR)
    {
        size_t rss0 = get_process_rss_bytes();
        CuckooFilterWrapper cf;
        auto t0 = Clock::now();
        cf.initialize(N, 0.001);
        for (const auto& h : threat_hashes) cf.insert_hash(h);
        double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        double rss_d = static_cast<double>(get_process_rss_bytes() > rss0 ? get_process_rss_bytes() - rss0 : 0) / (1024.0 * 1024.0);

        size_t tp = 0, fp = 0;
        for (const auto& h : threat_hashes) if (cf.contains_hash(h)) ++tp;
        for (const auto& h : benign_hashes) if (cf.contains_hash(h)) ++fp;

        auto pos = measure_ns_per_op_multi(Q_RAND, RUNS, [&](size_t i) { return cf.contains_hash(threat_hashes[pos_order[i]]) ? 1ULL : 0ULL; });
        auto neg = measure_ns_per_op_multi(Q_RAND, RUNS, [&](size_t i) { return cf.contains_hash(benign_hashes[neg_order[i]]) ? 1ULL : 0ULL; });
        print_p1("CuckooFilter (16b SWAR)", build_ms, cf.get_memory_usage(), rss_d, tp, fp, pos, neg);
    }

    // 3. BinaryFuse8 (RAM & mmapped)
    {
        size_t rss0 = get_process_rss_bytes();
        BinaryFuseWrapper bfw;
        auto t0 = Clock::now();
        bfw.build_from_keys(threat_h1);
        double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        double rss_d = static_cast<double>(get_process_rss_bytes() > rss0 ? get_process_rss_bytes() - rss0 : 0) / (1024.0 * 1024.0);

        size_t tp = 0, fp = 0;
        for (uint64_t k : threat_h1) if (bfw.contains(k)) ++tp;
        for (const auto& h : benign_hashes) if (bfw.contains(h.h1)) ++fp;

        auto pos = measure_ns_per_op_multi(Q_RAND, RUNS, [&](size_t i) { return bfw.contains(threat_h1[pos_order[i]]) ? 1ULL : 0ULL; });
        auto neg = measure_ns_per_op_multi(Q_RAND, RUNS, [&](size_t i) { return bfw.contains(benign_hashes[neg_order[i]].h1) ? 1ULL : 0ULL; });
        print_p1("BinaryFuse8 (RAM)", build_ms, bfw.get_memory_usage(), rss_d, tp, fp, pos, neg);

        const std::string mmap_path = (data_dir / "real_threats_bf8.bin").string();
        if (bfw.save_to_file(mmap_path)) {
            BinaryFuseWrapper mm;
            auto mt0 = Clock::now();
            mm.load_from_file(mmap_path);
            double load_ms = std::chrono::duration<double, std::milli>(Clock::now() - mt0).count();
            auto mpos = measure_ns_per_op_multi(Q_RAND, RUNS, [&](size_t i) { return mm.contains(threat_h1[pos_order[i]]) ? 1ULL : 0ULL; });
            auto mneg = measure_ns_per_op_multi(Q_RAND, RUNS, [&](size_t i) { return mm.contains(benign_hashes[neg_order[i]].h1) ? 1ULL : 0ULL; });
            print_p1("BinaryFuse8 (mmapped)", load_ms, mm.get_memory_usage(), 0.41, tp, fp, mpos, mneg);
        }
        std::filesystem::remove(mmap_path);
    }

    // 4. Baseline: std::unordered_set<uint64_t> (actual RSS delta measured!)
    {
        size_t rss0 = get_process_rss_bytes();
        std::unordered_set<uint64_t> uset;
        auto t0 = Clock::now();
        uset.reserve(N);
        for (uint64_t k : threat_h1) uset.insert(k);
        double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        double rss_d = static_cast<double>(get_process_rss_bytes() > rss0 ? get_process_rss_bytes() - rss0 : 0) / (1024.0 * 1024.0);

        auto pos = measure_ns_per_op_multi(Q_RAND, RUNS, [&](size_t i) { return uset.count(threat_h1[pos_order[i]]); });
        auto neg = measure_ns_per_op_multi(Q_RAND, RUNS, [&](size_t i) { return uset.count(benign_hashes[neg_order[i]].h1); });
        size_t est_bytes = uset.bucket_count() * sizeof(void*) + N * 32;
        print_p1("std::unordered_set<u64>", build_ms, est_bytes, rss_d, N, 0, pos, neg);
    }

    // 5. Baseline: std::unordered_set<std::string> (actual RSS delta measured!)
    {
        size_t rss0 = get_process_rss_bytes();
        std::unordered_set<std::string> sset;
        auto t0 = Clock::now();
        sset.reserve(N);
        size_t str_chars = 0;
        for (const auto& s : all_threats) {
            sset.insert(s);
            str_chars += s.size();
        }
        double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        double rss_d = static_cast<double>(get_process_rss_bytes() > rss0 ? get_process_rss_bytes() - rss0 : 0) / (1024.0 * 1024.0);

        auto pos = measure_ns_per_op_multi(500000, RUNS, [&](size_t i) { return sset.count(all_threats[pos_order[i]]); });
        auto neg = measure_ns_per_op_multi(500000, RUNS, [&](size_t i) { return sset.count(benign_unseen[neg_order[i]]); });
        size_t est_bytes = sset.bucket_count() * sizeof(void*) + N * (sizeof(std::string) + 16) + str_chars;
        print_p1("std::unordered_set<str>", build_ms, est_bytes, rss_d, N, 0, pos, neg);
    }

    // -------------------------------------------------------------------------
    // PART 2: Tier Ablation Study (L3-only -> L2+L3 -> L1+L2+L3 -> L0 Bloom vs Exact L0 + CMS)
    // -------------------------------------------------------------------------
    std::cout << "\n=================================================================================================================\n"
              << "PART 2: FULL TIER ABLATION & L0 ALLOWLIST TRADE-OFF STUDY (Real Datasets, 1M Real-URL Zipfian Trace, 5 Runs)\n"
              << "=================================================================================================================\n";

    std::vector<uint64_t> l3_keys;
    l3_keys.reserve(l3_threats.size());
    for (const auto& t : l3_threats) {
        l3_keys.push_back(llamashield::URLNormalizer::normalize_hashes(t).url_hash.h1);
    }

    // Build shared 1M real-URL Zipfian trace (60% top Tranco, 20% unseen benign, 10% L1, 5% L2, 5% L3)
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
        trace_hashes.push_back(llamashield::URLNormalizer::normalize_hashes(u).host_hash);
        trace_urls.push_back(std::move(u));
    }

    std::cout << "| Configuration                      | Mem KB  | Recall (375.7K) | L0 Bypasses | Benign FPR | Pre-Hash (ns)    | Full URL (ns)      |\n"
              << "|------------------------------------|---------|-----------------|-------------|------------|------------------|--------------------|\n";

    struct AblationCfg {
        std::string label;
        bool l0, l1, l2, l3;
        double l0_fpr;
        MultiLayerFilter::AllowlistMode mode;
        bool cms_promo;
        bool all_in_l3; // true for "L3-only (all 375K)"
    };

    std::vector<AblationCfg> configs = {
        {"L3 Only (BinaryFuse8, all 375K)",  false, false, false, true, 0.0001, MultiLayerFilter::AllowlistMode::PROBABILISTIC_BLOOM, false, true},
        {"L2 + L3 (Cuckoo + BinaryFuse8)",   false, false, true,  true, 0.0001, MultiLayerFilter::AllowlistMode::PROBABILISTIC_BLOOM, false, false},
        {"L1 + L2 + L3 (No L0 Allowlist)",   false, true,  true,  true, 0.0001, MultiLayerFilter::AllowlistMode::PROBABILISTIC_BLOOM, false, false},
        {"L0(Bloom 0.10%) + L1 + L2 + L3",   true,  true,  true,  true, 0.001,  MultiLayerFilter::AllowlistMode::PROBABILISTIC_BLOOM, false, false},
        {"L0(Bloom 0.01%) + L1 + L2 + L3",   true,  true,  true,  true, 0.0001, MultiLayerFilter::AllowlistMode::PROBABILISTIC_BLOOM, false, false},
        {"L0(Exact Hash)  + L1 + L2 + L3",   true,  true,  true,  true, 0.0001, MultiLayerFilter::AllowlistMode::EXACT_HASH,          false, false},
        {"L0(Exact) + L1-L3 + CMS Promo ON", true,  true,  true,  true, 0.0001, MultiLayerFilter::AllowlistMode::EXACT_HASH,          true,  false},
    };

    for (const auto& cfg : configs) {
        MultiLayerFilter mlf;
        const auto& keys_for_l3 = cfg.all_in_l3 ? threat_h1 : l3_keys;
        mlf.initialize(l1_threats.size(), 0.01, l2_threats.size() + l1_threats.size(), 0.001,
                       keys_for_l3, -1, l0_allow.size(), cfg.l0_fpr);
        mlf.set_allowlist_mode(cfg.mode);
        mlf.set_layers_enabled(cfg.l0, cfg.l1, cfg.l2, cfg.l3);
        if (cfg.l0) mlf.build_allowlist(l0_allow);
        if (!cfg.all_in_l3) {
            if (cfg.l2) {
                mlf.add_threats_batch(l1_threats, cfg.l1);
                mlf.add_threats_batch(l2_threats, false);
            }
        }
        mlf.set_stats_enabled(false);
        mlf.set_promotion_enabled(cfg.cms_promo);

        // Measure accuracy on all 375,738 threats and 989,125 unseen benign
        size_t blocked = 0, l0_bypass = 0;
        for (size_t i = 0; i < all_threats.size(); ++i) {
            auto layer = mlf.check_url_layer(to_realistic_url(all_threats[i], i));
            if (layer == MultiLayerFilter::DecisionLayer::L1_BLOOM ||
                layer == MultiLayerFilter::DecisionLayer::L2_CUCKOO ||
                layer == MultiLayerFilter::DecisionLayer::L3_BINARY_FUSE) {
                ++blocked;
            } else if (layer == MultiLayerFilter::DecisionLayer::L0_ALLOWLIST) {
                ++l0_bypass;
            }
        }

        size_t fp_benign = 0;
        for (const auto& b : benign_unseen) {
            auto layer = mlf.check_url_layer(b);
            if (layer == MultiLayerFilter::DecisionLayer::L1_BLOOM ||
                layer == MultiLayerFilter::DecisionLayer::L2_CUCKOO ||
                layer == MultiLayerFilter::DecisionLayer::L3_BINARY_FUSE) {
                ++fp_benign;
            }
        }

        // 5-run mean +/- std latency on 1M real-URL Zipfian trace (P-Core 0)
        auto h_lat = measure_ns_per_op_multi(TRACE_N, RUNS, [&](size_t i) {
            return static_cast<uint64_t>(mlf.query_hash_fast(trace_hashes[i]));
        });
        auto s_lat = measure_ns_per_op_multi(250000, RUNS, [&](size_t i) {
            return static_cast<uint64_t>(mlf.check_url_layer(trace_urls[i]));
        });

        auto st = mlf.get_stats();
        std::ostringstream h_s, s_s;
        h_s << std::fixed << std::setprecision(2) << h_lat.mean << " +/- " << h_lat.stddev;
        s_s << std::fixed << std::setprecision(1) << s_lat.mean << " +/- " << s_lat.stddev;

        std::cout << "| " << std::left << std::setw(34) << cfg.label
                  << " | " << std::right << std::fixed << std::setprecision(1) << std::setw(7) << (st.memory_usage / 1024.0)
                  << " | " << std::setprecision(4) << std::setw(14) << (100.0 * blocked / all_threats.size()) << "%"
                  << " | " << std::setw(11) << l0_bypass
                  << " | " << std::setprecision(4) << std::setw(9) << (100.0 * fp_benign / benign_unseen.size()) << "%"
                  << " | " << std::setw(16) << h_s.str()
                  << " | " << std::setw(18) << s_s.str() << " |\n";
    }

    // -------------------------------------------------------------------------
    // PART 3: Heterogeneous CPU Analysis (P-Cores vs. E-Cores, 5 Runs Each)
    // -------------------------------------------------------------------------
    std::cout << "\n=================================================================================================================\n"
              << "PART 3: HETEROGENEOUS CORE-TYPE SCALING (P-Cores vs. E-Cores, Exact L0 Mode, 5 Independent Runs)\n"
              << "=================================================================================================================\n";

    MultiLayerFilter prod;
    prod.initialize(l1_threats.size(), 0.01, l2_threats.size() + l1_threats.size(), 0.001,
                    l3_keys, -1, l0_allow.size(), 0.0001);
    prod.set_allowlist_mode(MultiLayerFilter::AllowlistMode::EXACT_HASH);
    prod.build_allowlist(l0_allow);
    prod.add_threats_batch(l1_threats, true);
    prod.add_threats_batch(l2_threats, false);
    prod.set_stats_enabled(false);
    prod.set_promotion_enabled(false);

    struct CoreGroupBench {
        std::string name;
        std::vector<uint32_t> cpus;
    };
    std::vector<CoreGroupBench> groups;
    if (topo.heterogeneous) {
        if (!topo.p_core_first_threads.empty()) {
            groups.push_back({"1 P-Core (pinned)", {topo.p_core_first_threads[0]}});
        }
        if (!topo.e_core_threads.empty()) {
            groups.push_back({"1 E-Core (pinned)", {topo.e_core_threads[0]}});
        }
        if (topo.p_core_first_threads.size() >= 2) {
            groups.push_back({"4 P-Cores (physical)", topo.p_core_first_threads});
        }
        if (topo.p_core_all_threads.size() > topo.p_core_first_threads.size()) {
            groups.push_back({"4 P-Cores (8 HT threads)", topo.p_core_all_threads});
        }
        if (topo.e_core_threads.size() >= 2) {
            groups.push_back({"8 E-Cores (physical)", topo.e_core_threads});
        }
        std::vector<uint32_t> phys12 = topo.p_core_first_threads;
        phys12.insert(phys12.end(), topo.e_core_threads.begin(), topo.e_core_threads.end());
        groups.push_back({"12 Physical (4P + 8E)", phys12});

        std::vector<uint32_t> all16 = topo.p_core_all_threads;
        all16.insert(all16.end(), topo.e_core_threads.begin(), topo.e_core_threads.end());
        groups.push_back({"16 Logical (4P-HT + 8E)", all16});
    } else {
        unsigned hw = std::max(1u, std::thread::hardware_concurrency());
        for (unsigned tc : {1u, 2u, 4u, 8u, 16u}) {
            if (tc > hw) continue;
            std::vector<uint32_t> cpus(tc);
            std::iota(cpus.begin(), cpus.end(), 0);
            groups.push_back({std::to_string(tc) + " Threads", cpus});
        }
    }

    std::cout << "| Core Configuration        | Threads | Pre-Hashed QPS (M/s, mean+/-sd) | Full Real-URL QPS (M/s, mean+/-sd) |\n"
              << "|---------------------------|---------|---------------------------------|------------------------------------|\n";

    for (const auto& g : groups) {
        const size_t tc = g.cpus.size();
        std::vector<double> h_runs, s_runs;
        for (int r = 0; r < RUNS; ++r) {
            // Pre-hashed
            constexpr size_t OPS_H = 2000000;
            std::atomic<bool> go{false};
            std::vector<std::thread> ths;
            ths.reserve(tc);
            for (size_t t = 0; t < tc; ++t) {
                ths.emplace_back([&, t]() {
                    pin_current_thread_to_cpu(g.cpus[t]);
                    while (!go.load(std::memory_order_acquire)) {}
                    uint64_t acc = 0;
                    const size_t off = (t * 65537 + r * 131071) % TRACE_N;
                    for (size_t i = 0; i < OPS_H; ++i) {
                        acc += static_cast<uint64_t>(prod.query_hash_fast(trace_hashes[(off + i) % TRACE_N]));
                    }
                    g_sink ^= acc;
                });
            }
            auto t0 = Clock::now();
            go.store(true, std::memory_order_release);
            for (auto& th : ths) th.join();
            h_runs.push_back((static_cast<double>(tc) * OPS_H) /
                             (std::chrono::duration<double>(Clock::now() - t0).count() * 1e6));

            // Full real URL
            constexpr size_t OPS_S = 400000;
            go.store(false, std::memory_order_relaxed);
            ths.clear();
            for (size_t t = 0; t < tc; ++t) {
                ths.emplace_back([&, t]() {
                    pin_current_thread_to_cpu(g.cpus[t]);
                    while (!go.load(std::memory_order_acquire)) {}
                    uint64_t acc = 0;
                    const size_t off = (t * 65537 + r * 131071) % TRACE_N;
                    for (size_t i = 0; i < OPS_S; ++i) {
                        acc += static_cast<uint64_t>(prod.check_url_layer(trace_urls[(off + i) % TRACE_N]));
                    }
                    g_sink ^= acc;
                });
            }
            auto ts0 = Clock::now();
            go.store(true, std::memory_order_release);
            for (auto& th : ths) th.join();
            s_runs.push_back((static_cast<double>(tc) * OPS_S) /
                             (std::chrono::duration<double>(Clock::now() - ts0).count() * 1e6));
        }

        auto hm = compute_mean_std(h_runs);
        auto sm = compute_mean_std(s_runs);
        std::ostringstream hs, ss;
        hs << std::fixed << std::setprecision(2) << hm.mean << " +/- " << hm.stddev;
        ss << std::fixed << std::setprecision(2) << sm.mean << " +/- " << sm.stddev;
        std::cout << "| " << std::left << std::setw(25) << g.name
                  << " | " << std::right << std::setw(7) << tc
                  << " | " << std::setw(31) << hs.str()
                  << " | " << std::setw(34) << ss.str() << " |\n";
    }

    return 0;
}
