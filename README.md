# LlamaShield

[![LlamaShield CI](https://github.com/Maxvolt15/llamaShield/actions/workflows/ci.yml/badge.svg)](https://github.com/Maxvolt15/llamaShield/actions/workflows/ci.yml)

**A Cache-Aware Multi-Layer Probabilistic URL Filtering Engine in C++20**

An introductory Algorithm Engineering project evaluating how probabilistic data structures behave across CPU cache hierarchies, heterogeneous cores, and real internet URL datasets, with an optional off-path LLM fallback.

---

## At a Glance

* **Data Structures Used:** AVX2 Register-Split Blocked Bloom Filter (L0/L1), Exact 64-bit Open-Addressed Hash Table (zero-bypass L0 mode), 16-bit SWAR Cuckoo Filter with seqlock concurrency and true delete (L2), Zero-Copy `mmap` Binary Fuse 8-bit Filter (L3), Capacity-Bounded CAS Count-Min Sketch (promotion), and `XXH3_128bits` with stack-buffer URL normalization.
* **Real-World Dataset (`1.37M` entries):** `993,125` clean benign domains from **Tranco Top 1M** (`4,000` allowlist + `989,125` unseen test sites) and `375,738` real threats from **OpenPhish**, **URLhaus**, **Phishing Army**, **StevenBlack**, and **OISD Big** ([SHA-256 manifest](results/dataset_manifest_sha256.txt)).
* **Synthetic Scale-Up Test:** `10,374,000` URLs stored in **`11.79 MB`** RAM (~9.5 bits/key).
* **Headline Result:** **`100.0000%` threat recall** (`375,738 / 375,738`, `0` allowlist bypasses) in **`0.88 MB`** total filter memory (`102x` smaller real OS RSS than `std::unordered_set<std::string>`), reaching **`46.19 ± 1.87M` full real URLs/sec** (`356.7M` pre-hashed QPS) across 16 cores.
* **Verified & Reproducible:** Automated GitHub Actions CI (Linux **ASan/UBSan + ThreadSanitizer** and Windows MSVC AVX2), Cuckoo linearizability stress test (`487,238` concurrent reads across `2,919` kicks, `0` false negatives), and raw 5-run logs archived in [`results/`](results/).

---

## Why I Built This

I started LlamaShield to turn classroom algorithms into working systems code. My professors first introduced **Cuckoo Hashing** and **Bloom Filters**, which led me to study modern approximate membership structures—**Blocked Bloom**, **Cuckoo**, **Vector Quotient (VQF)**, **Prefix**, and **Binary Fuse Filters**—to find the exact fit for each tier of a URL filter rather than forcing one structure to do everything.

Benchmarking the engine on real public URL feeds and heterogeneous hardware (`Intel Core i5-12500H`: 4 P-cores + 8 E-cores, AVX2, no AVX-512) drove every final design decision.

---

## Architecture

![LlamaShield 4-Layer Architecture](docs/figures/fig1_architecture.png)

Each layer matches a different operational constraint:

| Layer | Data Structure | Role & Why It Fits |
| :--- | :--- | :--- |
| **L0 Allowlist** | Exact 64-bit Hash Table (`64 KB`) or AVX2 Bloom (`16 KB`) + Revoke Set | Fast exit for popular safe domains; exact mode eliminates probabilistic allowlist bypasses. |
| **L1 Hot Cache** | AVX2 Blocked Bloom (`32 KB`) + Revoke Set + Capacity Cap | Single 32-byte aligned SIMD load (`~3 ns`); avoids AVX-512 (Prefix) and 2-cache-line reads (VQF). |
| **L2 Warm Dynamic** | 16-bit SWAR Cuckoo Filter + RAII Seqlock + Stash | Dynamic inserts, true O(1) deletion, linearizable reads, and `0.0090%` empirical FPR. |
| **L3 Cold Archive** | Binary Fuse 8-bit (`mio` zero-copy `mmap`) | Compact static storage (`9.0–9.2` bits/key); loads from disk in `~9 ms`. |
| **L4 Fallback** | Optional Async Cerebras LLM (off hot path) | Batched background analysis for unknown misses; fail-open on API errors. |

---

## Benchmark Highlights

All timings report **`mean ± std` across 5 independent runs** on **Intel Core i5-12500H** (MSVC 2022 Release, C++20, `/arch:AVX2`). Full tables and methodology are in [`BENCHMARK_REPORT.md`](BENCHMARK_REPORT.md) and raw logs in [`results/`](results/).

### 1. Single-Filter Shootout on Real Data (P-Core 0, Shuffled Order)

![Real-World Filter Comparison](docs/figures/fig2_filter_comparison.png)

* **102x Memory Reduction:** Measured real OS RSS delta for `375,738` threats is **`0.41 MB`** for mmapped `BinaryFuse8` vs. **`41.98 MB`** for `std::unordered_set<std::string>` (`18.38 MB` for `std::unordered_set<uint64_t>`).
* **Theory Matches Practice:** Across `989,125` unseen Tranco benign websites, `BinaryFuse8` measured **`0.3906%` FPR** (`1/256` to four decimal places) and 16-bit SWAR Cuckoo measured **`0.0090%` FPR** (only `89` false positives).
* **AVX2 Speedup:** Under shuffled random access, 256-bit AVX2 Blocked Bloom runs at **`2.97 ± 0.43 ns`** positive / **`6.83 ± 1.59 ns`** negative—**3.2x–4.7x faster** than scalar and **~72x faster** than `std::unordered_set<std::string>` (`215.8 ns`).

### 2. Tier Ablation & The Probabilistic Allowlist Trade-Off

A false positive on a blocklist causes a false alarm, whereas a false positive on an allowlist **silently bypasses downstream security checks**:

| Configuration | Memory | Threat Recall (`375.7K`) | L0 Bypasses | Benign FPR (`989K`) | Full URL Latency |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `L3 Only` (static BinaryFuse8) | 420 KB | 100.0000% | 0 | 0.3906% | 140.5 ± 5.6 ns |
| `L0(Bloom 0.10%) + L1–L3` | 840 KB | 99.9114% | 333 | 0.7514% | 148.5 ± 4.3 ns |
| `L0(Bloom 0.01%) + L1–L3` | 848 KB | 99.9979% | 8 | 0.7516% | 153.3 ± 8.3 ns |
| **`L0(Exact Hash) + L1–L3`** | **896 KB** | **100.0000%** | **0** | **0.7516%** | **148.0 ± 1.1 ns** |
| `L0(Exact) + L1–L3 + CMS Promo` | 896 KB | 100.0000% | 0 | 0.7516% | 152.4 ± 5.6 ns |

* **Zero-Bypass L0:** Spending `+56 KB` for a flat 64-bit Exact L0 table eliminates all `333` threat bypasses at identical full-URL latency (`148 ns`).
* **Cache-Scale Trade-Off:** At `375K` entries (`420 KB` < `9 MB` L2 cache), static `L3 Only` is fastest (`4.8 ns` pre-hashed); multi-tiering adds dynamic L2 updates immediately and shields DRAM misses at `10M+` scale (`56.6 ns` L3 vs. `3.0–3.5 ns` L0/L1).
* **Lesson from Ablation:** Unbounded Count-Min Sketch promotion overfilled L1 during full-set scans (`95.1%` FPR). Adding a lock-free capacity cap (`l1_count_ < l1_capacity_`) kept FPR locked at `0.7516%`.

### 3. Heterogeneous Core Scaling & End-to-End Latency

![Heterogeneous Core Scaling and End-to-End Latency Breakdown](docs/figures/fig3_scaling_and_latency.png)

* **E-Cores vs. Hyper-Threaded P-Cores:** On Alder Lake, **8 physical E-cores (`33.42 ± 0.61 M URLs/s`) beat 4 Hyper-Threaded P-cores (`26.57 ± 0.22 M URLs/s`) by +25.8%** by avoiding SMT pipeline contention, scaling to **`46.19 ± 1.87 M full URLs/s`** across all 16 threads.
* **Why API Benchmarks Hide Engine Speed:** Native C++ takes **`148 ns/URL`** (and batched `pybind11` takes **`351 ns/URL`**), whereas single-URL FastAPI HTTP takes **`2.48 ms`**—meaning **99.99% of single-URL REST latency is HTTP/ASGI overhead**. Embed `llamaShield_core` in-process or batch calls (`check_urls_batch`) in production.

---

## Scope & Threat Model

* **Canonicalization:** Zero-allocation 512B stack normalization strips scheme, default ports (`:80`/`:443`), fragments, and bare trailing `/`, lowercasing hosts while preserving path/query case (`~136.5 ns` including `XXH3_128bits`).
* **Matching Policy:** L0 matches canonical **host** (with host/URL revocation); L1–L3 match canonical **full URL** and **host** (so domain entries block all paths on that host).
* **Explicit Boundaries:** Does not perform wildcard DNS expansion, Punycode/IDN conversion, redirect following, or payload inspection. The optional L4 LLM fallback is a supporting integration component, not an evaluated AI security classifier.

---

## Quick Start & Reproduction

```powershell
# 1. Build Release binaries with AVX2 (C++20)
cmake -S cpp-engine -B cpp-engine/build -G "Visual Studio 17 2022" -A x64
cmake --build cpp-engine/build --config Release --parallel

# 2. Run C++ correctness & linearizability tests + Python binding tests
ctest --test-dir cpp-engine/build -C Release --output-on-failure
python test_bindings.py
python python/test_integration.py

# 3. Prepare real datasets & run 5-run ablation, P/E-core, 10M scale, and E2E benchmarks
python scripts/prepare_datasets.py
.\cpp-engine\build\Release\bench_real_datasets.exe data
.\cpp-engine\build\Release\bench_llamashield.exe
python python/bench_real_e2e.py
```

Detailed tables, raw benchmark logs, and environment metadata are available in [`BENCHMARK_REPORT.md`](BENCHMARK_REPORT.md) and [`results/`](results/).

---

## Real-World Efficiency Summary

> **LlamaShield filters 375,738 real threats at 100.0000% recall in 0.88 MB of RAM (and 10.37M URLs in 11.79 MB) at 148 ns per real URL (46.2M URLs/sec across 16 cores)—up to 102x smaller real OS memory footprint than exact string hash tables when embedded in-process.**

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
