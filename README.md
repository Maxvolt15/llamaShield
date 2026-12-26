# LlamaShield

**A Cache-Aware Multi-Layer Probabilistic URL Filtering Engine in C++20**

*An introductory Algorithm Engineering and Algorithm Design project evaluating modern approximate membership data structures on real-world internet traffic.*

---

## Project Highlights at a Glance

| Dimension | Summary |
| :--- | :--- |
| **Core Data Structures Used** | **AVX2 Register-Split Blocked Bloom Filter** (L0 Allowlist & L1 Hot Cache), **16-bit SWAR Cuckoo Filter** (L2 Dynamic Authoritative Layer with true O(1) delete), **Zero-Copy `mmap` Binary Fuse 8-bit Filter** (L3 Static Cold Archive), **Count-Min Sketch** (lock-free L2/L3-to-L1 hot promotion), and **Single `XXH3_128bits` Hash** with zero-allocation stack URL normalization. |
| **Real-World Datasets Tested** | **1,368,863 unique real internet entries**: **993,125** clean benign domains from **Tranco Top 1M** (`4,000` L0 allowlist + `989,125` unseen benign evaluation sites) and **375,738** real threats combined from **OpenPhish**, **URLhaus (abuse.ch)**, **Phishing Army**, **StevenBlack Hosts**, and **OISD Big**. |
| **Synthetic Scale-Up Stress Test** | **10,374,000 URLs** (`10M` L3 + `350K` L2 + `20K` L1 + `4K` L0) fitting in **11.79 MB of RAM** (~9.5 bits/key overall). |
| **Headline URL Filtering Result** | Blocked **375,730 / 375,738 real threats (99.9979% recall, 0 genuine misses in L1–L3)** while testing **989,125 unseen benign websites** (`0.7577%` cascade false-block rate; `0.0090%` on Cuckoo L2; `0.3906%` on BinaryFuse8) in **0.58 MB RAM** (**48x smaller** than `std::unordered_set<std::string>`), reaching **59.78M real URLs/sec** (**452.56M pre-hashed QPS**) across 16 threads. |

---

## 1. Motivation and Research Story

I built LlamaShield as an introductory project to put my coursework in **Algorithm Engineering and Algorithm Design** into practice on a concrete systems problem: filtering millions of URLs with minimal memory and nanosecond-scale CPU lookups.

My design evolved directly from how I studied the literature:

1. **Coursework Foundations:** My professors first introduced **Cuckoo Hashing** and **Bloom Filters**. Both stood out as strong alternatives to standard hash sets (`std::unordered_set<std::string>`), which consume tens of megabytes in string pointers and suffer from poor CPU cache locality.
2. **Exploring Modern Probabilistic Filters:** Instead of forcing one filter to handle every workload, I surveyed modern approximate membership structures—**Blocked Bloom Filters** (Putze et al.), **Cuckoo Filters** (Fan et al.), **Vector Quotient Filters (VQF)** (Pandey et al.), **Prefix Filters** (Even et al.), and **Binary Fuse Filters** (Graf & Lemire)—to identify the exact structural fit for each tier.
3. **Matching Structures to Traffic Skew:** Real internet traffic is heavily skewed. A small set of popular benign domains dominates queries, a medium set of active threats changes dynamically (requiring insertions and true deletions), and a large archive of older threats is mostly static. This led me to design a **four-layer cache-aware cascade (L0 -> L1 -> L2 -> L3)** with an optional asynchronous LLM layer (L4) off the hot path.
4. **Building and Testing Honestly:** Implementing the full C++20 engine and benchmarking it on real public datasets exposed real-world bottlenecks—such as heap allocations during URL parsing, false-allow collisions in probabilistic allowlists, and Python/HTTP overhead dominating nanosecond filter lookups.

---

## 2. Architecture and Methodology

![LlamaShield 4-Layer Architecture](docs/figures/fig1_architecture.png)

### 2.1 How Each Data Structure Was Selected

Rather than picking filters from paper claims alone, I selected each layer based on **hardware SIMD support** (Intel Core i5-12500H with AVX2, no AVX-512), **deletion requirements**, and **measured memory vs. false-positive trade-offs**:

| Layer | Role | Alternatives Studied | Selected Structure | Rationale |
| :--- | :--- | :--- | :--- | :--- |
| **L0** | Domain Allowlist (`4,000` top safe sites) | Standard Bloom, Ribbon | **AVX2 Blocked Bloom + Exact Revoke Set** | Fits in L1D cache (`16 KB`); exits benign traffic in `2.9 ns` via a single 256-bit SIMD load; exact revoke set supports instant emergency overrides. |
| **L1** | Hot Threat Cache (`20,000` active URLs) | Prefix Filter, VQF, Blocked Bloom | **AVX2 Blocked Bloom + Exact Revoke Set** | Prefix Filters require AVX-512 (absent on consumer Intel 12th–14th Gen CPUs); VQF requires 2 cache-line reads and GCC-specific intrinsics. Register-split AVX2 Blocked Bloom reads 1 aligned 32-byte block (`3.5 ns`) and is 3–4x faster than scalar. |
| **L2** | Warm Dynamic Blocklist (`100K–350K` URLs) | VQF, Cuckoo Filter | **16-bit SWAR Cuckoo Filter** | Supports dynamic inserts and true O(1) deletion, uses lock-free 64-bit bucket reads with seqlock consistency across kicks, and achieves `0.0090%` FPR—over 40x lower than 8-bit filters. |
| **L3** | Cold Static Archive (`255K–10M+` URLs) | Xor Filter, Ribbon, Binary Fuse | **Binary Fuse 8-bit (`mio` mmap)** | Minimal memory (`9.0–9.2` bits/key; 68x smaller than a string hash set) and zero-copy disk loading in `~10–17 ms`. |

### 2.2 Real-World Dataset Curation

To avoid synthetic bias, I constructed a strictly disjoint ground-truth dataset from six public sources (`llamaShield/scripts/prepare_datasets.py`):

* **Benign Ground Truth (Tranco Top 1M):** `993,125` clean domains (`6,875` domains overlapping with blocklists were removed). Split into `4,000` L0 allowlist domains and `989,125` unseen benign evaluation domains.
* **Malicious Ground Truth (`375,738` unique threats):** Deduplicated union of **OpenPhish** (`300` active phishing URLs), **URLhaus** (`21,741` malware hosts), **Phishing Army Extended** (`147,518`), **StevenBlack Unified Hosts** (`68,328`, with `/etc/hosts` IPv6 boilerplate filtered out), and **OISD Big** (`137,851`). Split into `L1 = 20,000`, `L2 = 100,000`, and `L3 = 255,738`.

### 2.3 Measuring Without API Distortion

Because putting a nanosecond C++ data structure behind a REST server hides the algorithm's true speed, I benchmarked every software boundary independently on **Intel Core i5-12500H (12C/16T, AVX2, MSVC 2022 Release, C++20)**:
1. **Pure C++ Filter Core (pre-hashed):** Isolates raw data structure speed and empirical FPR.
2. **In-Process C++ Full Engine:** Includes zero-allocation URL canonicalization (`https://HOST:443/path` -> normalized host + URL) and `XXH3_128bits` hashing.
3. **Python (`pybind11`) and FastAPI Local HTTP:** Quantifies the exact total end-to-end latency added by FFI and web serialization.

---

## 3. Real-World Evaluation Results

### 3.1 Head-to-Head Filter Comparison (`375,738` Threats vs. `989,125` Unseen Benign Sites)

![Real-World Filter Comparison](docs/figures/fig2_filter_comparison.png)

| Filter | Build / Load (ms) | Memory (MB) | Bits / Key | Recall | Empirical FPR (989,125 Benign) | Pos (ns) | Neg (ns) |
| :--- | ---: | ---: | ---: | ---: | :--- | ---: | ---: |
| **BlockedBloom (AVX2 256-bit)** | 12.8 | 0.50 | 11.2 | 100.00% | 0.7636% (7,553) | **2.79** | **1.27** |
| BlockedBloom (Scalar ref) | 12.8 | 0.50 | 11.2 | 100.00% | 0.7636% (7,553) | 6.60 | 12.38 |
| **CuckooFilter (16-bit SWAR)** | 9.9 | 1.00 | 22.3 | 100.00% | **0.0090% (89)** | 6.44 | 4.40 |
| **BinaryFuse8 (RAM)** | 36.1 | **0.41** | **9.2** | 100.00% | 0.3906% (3,864) | 4.39 | 3.36 |
| **BinaryFuse8 (mmapped)** | 17.4 | **0.41** | **9.2** | 100.00% | 0.3906% (3,864) | 4.33 | 3.29 |
| `std::unordered_set<uint64_t>` | 35.5 | 15.47 | 345.3 | 100.00% | 0.0000% (0) | 29.58 | 29.68 |
| `std::unordered_set<std::string>` | 75.1 | 28.08 | 626.8 | 100.00% | 0.0000% (0) | 89.46 | 93.27 |

* **Theory matches real traffic:** BinaryFuse8's empirical FPR across nearly one million real websites is **0.3906%**, matching its exact theoretical bound (`1 / 256 = 0.3906%`) to four decimal places while using **68x less memory** than `std::unordered_set<std::string>`.
* **Every layer justifies its place:** AVX2 Blocked Bloom delivers the fastest negative/positive exits (`1.27–2.79 ns`), 16-bit SWAR Cuckoo delivers the lowest dynamic FPR (`89` false positives in `989,125` benign sites) with true delete, and BinaryFuse8 compresses the cold archive to `0.41 MB`.

### 3.2 Full 4-Layer Cascade Accuracy and the L0 Allowlist Trade-Off

Testing all `375,738` threats wrapped as full `https://` URLs revealed an important systems insight: because L0 sits in front of the blocklists, any false positive in L0 becomes a false allow (bypass).

| L0 Target FPR | Total Cascade RAM | Allowlist Accuracy (4,000 Tranco) | Threat Recall (375,738 Real Threats) | L0 False Allows | Genuine Misses | Benign False-Block Rate (989,125 Sites) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.10% (initial) | 584 KB (0.57 MB) | 100.00% | 99.9114% | 333 | **0** | 0.7575% (7,493) |
| **0.01% (+8 KB)** | **592 KB (0.58 MB)** | **100.00%** | **99.9979%** | **8** | **0** | **0.7577% (7,495)** |

Spending **8 KB** more in L1 cache cut threat bypasses **41x** (333 -> 8) while maintaining **0 genuine filter misses** across all `375,738` threats.

### 3.3 Multi-Core Scaling and Total End-to-End Latency Breakdown

![Multi-Core Scaling and Total End-to-End Latency Breakdown](docs/figures/fig3_scaling_and_latency.png)

Evaluated on a **1,000,000-query Zipfian trace of real internet URLs** (60% top Tranco safe sites, 20% unseen benign Tranco, 20% real threats across L1/L2/L3):

* **Full Real-URL + Zero-Alloc Normalization (1 thread):** `p50 = 135.94 ns`, `p95 = 168.75 ns`, `p99 = 209.38 ns`, scaling to **59.78M URLs/sec** across 16 threads (**8.62x speedup**).
* **Pre-Hashed Core Cascade (1 -> 16 threads):** Scales from **77.21M QPS** to **452.56M QPS**.
* **10.37M Synthetic Scale-Up Verification (`bench_llamashield.exe`):** At **10.37M URLs**, total memory stays **11.79 MB**, single-thread pre-hashed L0/L1/L2/L3 latencies measure **2.93 ns / 3.53 ns / 9.98 ns / 56.56 ns**, and 12-thread throughput reaches **354.4M pre-hashed QPS** (**38.1M full-URL QPS**).
* **Total Latency Across Boundaries:** Adding Python `pybind11` batching (`1,000 URLs/call`) costs only `216.6 ns/URL` (`4.62M URLs/s`), whereas a single-URL FastAPI HTTP request takes **`1.47 ms` (`1,466,300 ns`)**—proving that **99.99% of single-URL REST latency is HTTP/ASGI overhead**, not the C++ engine.

---

## 4. Key Engineering Lessons Learned

1. **Heap allocation dominates fast algorithms:** My first `URLNormalizer` allocated two `std::string` temporaries per lookup (`437 ns/URL`). Moving canonicalization to a 512-byte stack buffer reduced normalization + `XXH3_128bits` hashing to `136 ns/URL` (**3.2x faster**).
2. **Small math bugs silently break probabilistic filters:** Cuckoo hashing requires an exact involution (`alt(alt(i, fp), fp) == i`) via a power-of-2 bucket count and a seed independent of the bucket index; otherwise, the first eviction kick creates silent false negatives.
3. **Deployment model determines whether nanosecond speed matters:** To preserve the C++ engine's speed in production, embed `llamaShield_core` directly in-process (proxy, DNS resolver, or edge worker) or batch requests via `check_urls_batch()`.

---

## 5. Build and Reproduce

```powershell
# 1. Configure and build in Release mode with AVX2 (Visual Studio 2022 / C++20)
cmake -S cpp-engine -B cpp-engine/build -G "Visual Studio 17 2022" -A x64
cmake --build cpp-engine/build --config Release --parallel

# 2. Run C++ unit, mmap persistence, delete, and concurrency stress tests
ctest --test-dir cpp-engine/build -C Release --output-on-failure

# 3. Prepare real-world datasets (Tranco Top 1M + OpenPhish + URLhaus + Phishing Army + StevenBlack + OISD)
python scripts/prepare_datasets.py

# 4. Run zero-API native C++ benchmarks (real dataset + 10.37M scale-up)
.\cpp-engine\build\Release\bench_real_datasets.exe data
.\cpp-engine\build\Release\bench_llamashield.exe

# 5. Run Python integration and end-to-end pybind11 / FastAPI latency breakdown
python python/test_integration.py
python python/bench_real_e2e.py

# 6. Regenerate README figures
python scripts/generate_figures.py
```

For the full detailed methodology and raw tables, see [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md).

---

## Real-World Efficiency Summary

> **LlamaShield filters 375,738 real-world threats at 99.9979% recall in 0.58 MB of RAM (and scales to 10.37M URLs in 11.79 MB) at 136 ns per real URL (59.8M URLs/sec across 16 threads)—48x smaller and 20x faster than exact hash tables when embedded in-process.**

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
