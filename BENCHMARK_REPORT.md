# LlamaShield: Methodology, Filter Selection, and Real-World Benchmark Report

## 1. Motivation and Research Story

I built LlamaShield as an introductory project in **Algorithm Engineering and Algorithm Design**. My main goal was simple: take the probabilistic and hash-based data structures I learned in class and put them to work on a concrete, realistic systems problem—fast URL filtering—while measuring how theory behaves on real hardware and real internet data.

My exploration followed a step-by-step path through the literature:

1. **Starting from coursework fundamentals:** My professors first introduced **Cuckoo Hashing** and **Bloom Filters**. Both immediately stood out as natural candidates for membership testing over large URL blocklists, where exact hash tables (`std::unordered_set<std::string>`) waste tens of megabytes on string pointers and suffer from poor CPU cache locality.
2. **Studying modern approximate membership filters:** To find the exact fit for each part of a URL filter rather than forcing one structure to do everything, I surveyed recent algorithm engineering literature, including **Blocked Bloom Filters** (Putze et al.), **Cuckoo Filters** (Fan et al.), **Vector Quotient Filters (VQF)** (Pandey et al.), **Prefix Filters** (Even et al.), and **Binary Fuse Filters** (Graf & Lemire).
3. **Matching each data structure to a real workload tier:** Web traffic is heavily skewed—a small set of popular safe websites accounts for most queries, a medium set of active threats changes dynamically (requiring insertions and deletions), and a very large archive of older threats is mostly static. That observation led me to design a **four-layer cache-aware cascade (L0 -> L1 -> L2 -> L3)**, backed by an optional asynchronous LLM layer (L4) for unknown misses.
4. **Building, breaking, and benchmarking honestly:** Implementing the engine in C++20 and testing it against real public URL feeds exposed practical bottlenecks that do not appear in textbook complexity analysis—such as memory allocations during URL parsing, false-allow collisions in probabilistic allowlists, and Python/HTTP overhead completely dwarfing nanosecond filter lookups. This report documents the methodology and measured results of that process.

---

## 2. Methodology

To keep the evaluation fair, reproducible, and easy to verify, I separated the methodology into four clear stages.

### 2.1 How Each Filter Was Chosen for Its Layer

Rather than relying on theoretical numbers from papers, I evaluated candidate structures against three practical constraints: **CPU instruction support**, **mutation requirements (insert/delete)**, and **memory vs. false-positive rate (FPR)**.

| Layer | Role in System | Candidate Considered | Final Choice | Why It Fits |
| :--- | :--- | :--- | :--- | :--- |
| **L0** | Hot domain allowlist (~4K safe sites) | Standard Bloom, Blocked Bloom | **AVX2 Blocked Bloom + small exact revoke set** | Fits in L1 CPU cache; a single 256-bit SIMD load exits safe traffic immediately; exact revoke set allows instant emergency un-allowing. |
| **L1** | Hot threat cache (~20K active URLs) | Prefix Filter, VQF, Blocked Bloom | **AVX2 Blocked Bloom + small exact revoke set** | Prefix Filters require AVX-512 (absent on my Intel 12th Gen CPU); VQF performs two cache-line reads and had GCC-specific intrinsics. Register-split AVX2 Blocked Bloom uses one 32-byte load and is 3–4x faster than scalar. |
| **L2** | Warm dynamic blocklist (100K–350K URLs) | VQF, Cuckoo Filter | **16-bit SWAR Cuckoo Filter** | Supports true O(1) deletion and dynamic inserts, uses lock-free 64-bit bucket reads (with seqlock safety during kicks), and achieves ~0.009% FPR—over 40x lower than 8-bit filters. |
| **L3** | Cold static blocklist (255K–10M+ URLs) | Xor Filter, Ribbon, Binary Fuse | **Binary Fuse 8-bit (`mmap`)** | Best space efficiency (~9.0–9.2 bits/key, >35x smaller than an exact hash table) and loads from disk via zero-copy `mmap` in ~10–17 ms. |

### 2.2 Real-World Dataset Construction

Synthetic random strings can hide normalization bugs and unrealistic distributions. I therefore assembled a benchmark directly from six public, real-world datasets (1,368,863 unique entries total):

* **Benign Domains (Ground-Truth Safe Traffic):** **Tranco Top 1M** (`top-1m.csv`), a standard academic ranking of popular internet domains.
  * Any domain also appearing in the threat feeds (`6,875` overlaps) was removed so benign and malicious ground truth are strictly disjoint.
  * **L0 Allowlist:** Top `4,000` clean Tranco domains.
  * **Unseen Benign Evaluation Set:** Remaining `989,125` clean Tranco domains (never inserted into any filter; used to measure true empirical FPR).
* **Malicious / Blocked URLs & Domains (Ground-Truth Threats):** Combined and deduplicated across five public security feeds (`375,738` unique entries after stripping `/etc/hosts` IPv6 localhost boilerplate):
  * **OpenPhish** (`300` active full phishing URLs with paths)
  * **URLhaus by abuse.ch** (`21,741` active malware distribution domains)
  * **Phishing Army Extended** (`147,518` phishing domains)
  * **StevenBlack Unified Hosts** (`68,328` malware/adware hosts)
  * **OISD Big** (`137,851` large-scale internet blocklist domains)
  * Split across tiers to mirror operational freshness: **L1 = 20,000** (OpenPhish + URLhaus), **L2 = 100,000** (URLhaus + Phishing Army), **L3 = 255,738** (Phishing Army + StevenBlack + OISD Big).

### 2.3 Isolation of Measurement Layers (Why Not Benchmark Only Behind an API?)

A key methodological decision in this project was **measuring each software boundary separately**:

1. **Pure Filter Core (Pre-Hashed C++):** Measures only the data structures themselves (`query_hash_fast`), removing string parsing and network noise.
2. **In-Process Engine (Full Real URL + Normalization + Hashing in C++):** Measures realistic embedded usage where raw URLs (e.g., `https://EXAMPLE.COM/login`) are canonicalized, hashed once with `XXH3_128bits`, and routed through L0 -> L1 -> L2 -> L3.
3. **Python Binding (`pybind11`):** Measures FFI overhead for single-URL calls vs. batched calls (64 and 1,000 URLs).
4. **Local Web API (FastAPI ASGI):** Measures total end-to-end HTTP request latency on the same real URLs so reviewers can see exactly how much time is spent in the filter vs. the web stack.

### 2.4 Hardware and Software Environment

* **CPU:** 12th Gen Intel Core i5-12500H (12 physical cores: 4 P-cores + 8 E-cores, 16 logical threads; 9 MB L2, 18 MB L3; **AVX2**, no AVX-512)
* **Compiler & Build:** MSVC 2022 (`19.38`), C++20, Release (`/O2 /Oi /Ot /arch:AVX2`)
* **Python Stack:** Python 3.12.10, `pybind11` 3.0.2, FastAPI 0.104.1
* **Correctness Verification:** All unit, persistence (`mmap`), deletion, AVX2-vs-scalar equivalence, and multi-threaded stress tests pass (`ctest`: 100% pass).

---

## 3. Experimental Results on Real Datasets

### 3.1 Single-Filter Head-to-Head Comparison

Every filter was built on the exact same **`375,738` real threat entries** and queried against all **`989,125` unseen real Tranco benign domains** (single thread, pre-hashed lookup):

| Filter | Build / Load (ms) | Memory (MB) | Bits / Key | Recall (375,738 threats) | Empirical FPR on 989,125 Real Benign Sites | Pos Lookup (ns) | Neg Lookup (ns) |
| :--- | ---: | ---: | ---: | ---: | :--- | ---: | ---: |
| **BlockedBloom (AVX2 256-bit)** | 12.8 | 0.50 | 11.2 | 100.00% | 0.7636% (7,553) | **2.79** | **1.27** |
| BlockedBloom (Scalar ref) | 12.8 | 0.50 | 11.2 | 100.00% | 0.7636% (7,553) | 6.60 | 12.38 |
| **CuckooFilter (16-bit SWAR)** | 9.9 | 1.00 | 22.3 | 100.00% | **0.0090% (89)** | 6.44 | 4.40 |
| **BinaryFuse8 (RAM)** | 36.1 | **0.41** | **9.2** | 100.00% | 0.3906% (3,864) | 4.39 | 3.36 |
| **BinaryFuse8 (mmapped)** | 17.4 | **0.41** | **9.2** | 100.00% | 0.3906% (3,864) | 4.33 | 3.29 |
| `std::unordered_set<uint64_t>` | 35.5 | 15.47 | 345.3 | 100.00% | 0.0000% (0) | 29.58 | 29.68 |
| `std::unordered_set<std::string>` | 75.1 | 28.08 | 626.8 | 100.00% | 0.0000% (0) | 89.46 | 93.27 |

**What this shows clearly:**
* **Theory matches reality:** BinaryFuse8's measured FPR across nearly 1 million real websites is **0.3906%**, matching its theoretical bound (`1 / 256 = 0.3906%`) to four decimal places.
* **Memory advantage:** Compared to a standard `std::unordered_set<std::string>` (`28.08 MB`), BinaryFuse8 uses **`0.41 MB` (68x less memory)** and is **over 20x faster**.
* **Clear division of roles:** AVX2 Blocked Bloom is the fastest (**1.27–2.79 ns**), 16-bit Cuckoo has the lowest error rate among probabilistic filters (**only 89 false positives out of 989,125 benign sites**) plus true deletion, and BinaryFuse8 is the most compact for static storage.

---

### 3.2 Full 4-Layer Cascade Accuracy and the L0 Allowlist Trade-Off

Next, I populated the complete 4-layer engine (`L0 = 4,000` top Tranco, `L1 = 20,000`, `L2 = 100,000`, `L3 = 255,738`) and wrapped every threat in realistic `https://<domain>/<path>` URLs to verify URL normalization and domain-level matching end-to-end.

Testing on real data immediately revealed an important algorithmic trade-off: **because L0 is a probabilistic allowlist sitting in front of the blocklists, any false positive in L0 causes a threat to be falsely allowed.**

| L0 Target FPR Setting | Total Cascade Memory | Allowlist Accuracy (4,000 top Tranco) | Threat Recall (375,738 real threats) | L0 False Allows (Threats Bypassed) | Genuine Filter Misses | Benign False-Block Rate (989,125 unseen Tranco) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **0.10% (initial)** | 584 KB (0.57 MB) | 100.00% (4,000/4,000) | 99.9114% | 333 | **0** | 0.7575% (7,493) |
| **0.01% (tuned, +8 KB)** | **592 KB (0.58 MB)** | **100.00% (4,000/4,000)** | **99.9979%** | **8** | **0** | 0.7577% (7,495) |

**Takeaway:** Spending just **8 KB of extra L1-cache memory** on L0 cut threat bypasses by **41x** (from 333 down to 8 out of 375,738 real threats), with **zero genuine misses** in L1/L2/L3. The entire 4-layer engine holding ~380K real domains fits in **0.58 MB** (compared to 28+ MB for a string hash set).

---

### 3.3 Realistic Real-URL Traffic Performance and Multi-Core Scaling

To evaluate throughput without HTTP overhead, I generated a **1,000,000-query trace of real internet URLs** (60% Zipf-skewed top Tranco safe sites, 20% unseen benign Tranco sites, 10% L1 threats, 5% L2 threats, 5% L3 threats):

* **Full Real-URL + Zero-Allocation Normalization Latency (1 thread):**
  * **p50:** `135.94 ns` | **p95:** `168.75 ns` | **p99:** `209.38 ns` | **p99.9:** `896.88 ns`
* **Multi-Threaded Scaling (Lock-Free Read Path):**

| Threads | Pre-Hashed Lookup (M QPS) | Speedup | Full Real-URL + Normalization (M QPS) | Speedup |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 77.21 | 1.00x | 6.93 | 1.00x |
| 2 | 129.46 | 1.68x | 11.62 | 1.68x |
| 4 | 196.97 | 2.55x | 20.69 | 2.98x |
| 8 | 351.43 | 4.55x | 33.90 | 4.89x |
| 12 | 436.52 | 5.65x | 46.60 | 6.72x |
| **16** | **452.56** | **5.86x** | **59.78** | **8.62x** |

*(Note: I also stress-tested the same 4-layer cascade at **10.37M URLs** via `bench_llamashield.exe`, where total memory remained **11.79 MB**, single-thread pre-hashed L1/L2/L3 hits measured **3.53 ns / 9.98 ns / 56.56 ns**, and 12-thread throughput reached **354.4M pre-hashed QPS** and **38.1M full-URL QPS**.)*

---

### 3.4 Total End-to-End Latency Breakdown (Core Filter to Web API)

Finally, I measured the **exact total latency** added as a real URL travels from the C++ engine up through Python (`pybind11`) and into the FastAPI HTTP service:

| Integration Boundary | Measured Latency per URL | Single-Thread Throughput | Share of Total Request Time (vs. 1-URL HTTP) |
| :--- | ---: | ---: | :--- |
| **1. C++ Filter Only (pre-hashed, real trace)** | **~13 ns** (77.2 M/s) | 77.21 M URLs/s | 0.0009% |
| **2. C++ Full Engine (Real URL + Zero-Alloc Norm + XXH3)** | **135.9 ns** (p50) | 6.93 M URLs/s (59.8 M/s @ 16T) | 0.009% |
| **3. Python `pybind11` Batched (1,000 URLs/call)** | **216.6 ns** | 4.62 M URLs/s | 0.015% |
| **4. Python `pybind11` Batched (64 URLs/call)** | **236.9 ns** | 4.22 M URLs/s | 0.016% |
| **5. Python `pybind11` Single Call (`check_url`)** | **434.5 ns** | 2.30 M URLs/s | 0.030% |
| **6. FastAPI Local HTTP (64 URLs/req, ASGI)** | **26,320 ns** (1.69 ms/req) | 0.038 M URLs/s | 1.8% per URL (amortized) |
| **7. FastAPI Local HTTP (1 URL/req, ASGI)** | **1,466,300 ns** (1.47 ms/req) | 0.00068 M URLs/s | **100%** (99.99% is HTTP/Python overhead) |
| **8. L4 Async AI (Cerebras LLM, background miss path)** | **50–200 ms** (async) | Batch-limited | Off hot path (never blocks lookups) |

**What this total latency breakdown proves:**
Putting a 136-nanosecond C++ filter behind a single-URL Python REST endpoint spends **99.99% of the request time in HTTP/JSON/ASGI overhead** (`1.47 ms`). For real deployment, the engine should either be **embedded directly in-process** (inside a proxy, DNS filter, or edge service) or called in **batches** (`check_urls_batch` cuts per-URL Python cost to `217 ns`).

---

## 4. Key Engineering Lessons Learned

Working through this project from textbook theory to real benchmarks produced four concrete algorithm-engineering lessons:

1. **Memory allocation can dominate the algorithm:** My initial URL normalizer allocated two `std::string` objects on the heap per query, costing `437 ns`—more than 20x slower than the entire 4-layer filter cascade. Switching to a 512-byte stack buffer cut normalization + hashing to `136 ns` and tripled end-to-end throughput.
2. **Small math details break probabilistic filters silently:** A Cuckoo filter's alternate bucket function must be an exact involution (`alt(alt(i, fp), fp) == i`) with a power-of-2 table size and a seed independent of the bucket index. Breaking either condition causes silent false negatives the moment an eviction kick occurs.
3. **Probabilistic allowlists need tighter FPR than blocklists:** While a 0.4% FPR on a blocklist causes minor false alarms, even a 0.1% FPR on a front-end allowlist leaks real threats past every downstream layer. Testing on 375K real threats made this trade-off visible immediately.
4. **Always benchmark at the right abstraction boundary:** Measuring pure C++, normalized C++, `pybind11`, and FastAPI side-by-side keeps performance claims honest and makes the real bottleneck obvious.

---

## 5. How to Reproduce These Results

```powershell
# 1. Build Release binaries with AVX2
cmake -S llamaShield/cpp-engine -B llamaShield/cpp-engine/build -G "Visual Studio 17 2022" -A x64
cmake --build llamaShield/cpp-engine/build --config Release --parallel

# 2. Verify all unit and concurrency tests
ctest --test-dir llamaShield/cpp-engine/build -C Release --output-on-failure

# 3. Prepare clean real-world datasets (Tranco Top 1M + OpenPhish + URLhaus + Phishing Army + StevenBlack + OISD)
python llamaShield/scripts/prepare_datasets.py

# 4. Run real-dataset C++ benchmark (zero API overhead)
.\llamaShield\cpp-engine\build\Release\bench_real_datasets.exe llamaShield\data

# 5. Run real-dataset Python (pybind11) & FastAPI end-to-end latency breakdown
python llamaShield/python/bench_real_e2e.py

# 6. Optional: Run 10.37M synthetic scale-up benchmark
.\llamaShield\cpp-engine\build\Release\bench_llamashield.exe
```
