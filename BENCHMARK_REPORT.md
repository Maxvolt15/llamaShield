# LlamaShield: Methodology, Threat Model, Ablation Study, and Reproducible Benchmark Report

## 1. Motivation and Research Story

I built LlamaShield as an introductory project in **Algorithm Engineering and Algorithm Design** to apply probabilistic and cache-conscious data structures from coursework to a concrete systems problem: fast, compact URL filtering. It serves as a supporting systems-engineering foundation alongside my broader focus on **computer architecture, memory hierarchies, cache-efficient algorithms, and parallel systems**.

My research progression through the literature was straightforward:

1. **Coursework Foundations:** My professors first introduced **Cuckoo Hashing** and **Bloom Filters**. Both offered a compelling alternative to exact string hash sets (`std::unordered_set<std::string>`), which consume tens of megabytes of process RSS in string allocations and suffer from pointer-chasing cache misses.
2. **Modern Approximate Membership Literature:** Rather than relying on one filter for every operational need, I studied **Blocked Bloom Filters** (Putze et al.), **Cuckoo Filters** (Fan et al.), **Vector Quotient Filters (VQF)** (Pandey et al.), **Prefix Filters** (Even et al.), and **Binary Fuse Filters** (Graf & Lemire) to match each structure to a specific layer.
3. **Workload-Aware Cache Hierarchy:** Web traffic exhibits strong skew—frequent safe domains exit early, dynamic threats require O(1) insertion and deletion, and large static threat archives prioritize bits-per-key compression. This motivated a four-layer cascade (`L0 -> L1 -> L2 -> L3`) with an optional off-path LLM fallback (`L4`).
4. **Empirical Auditing:** Building the engine in C++20 and subjecting it to multi-run ablations, shuffled queries, heterogeneous P-core/E-core pinning, and concurrent linearizability stress tests surfaced practical systems issues that asymptotic theory hides—including heap allocations in URL normalization, Bloom saturation under unbounded promotion, probabilistic allowlist bypasses, and HTTP overhead dwarfing nanosecond lookups.

---

## 2. Methodology, Threat Model, and Concurrency Guarantees

### 2.1 Filter Selection Across Layers

| Layer | Role | Alternatives Considered | Selected Structure | Design Justification |
| :--- | :--- | :--- | :--- | :--- |
| **L0** | Domain Allowlist (`4,000` safe sites) | Standard Bloom, Ribbon | **Exact 64-bit Open-Addressed Hash Table (`64 KB`)** or **AVX2 Blocked Bloom (`16 KB`)** + Exact Revoke Set | Exact L0 trades `+48 KB` for **zero false-allow bypasses** (`100.0000%` recall), eliminating the security risk inherent in probabilistic allowlists. |
| **L1** | Hot Threat Cache (`20,000` URLs) | Prefix Filter, VQF, Blocked Bloom | **AVX2 Register-Split Blocked Bloom (`32 KB`) + Revoke Set + Capacity Cap** | Prefix Filter requires AVX-512 (absent on Alder Lake / Zen 3); VQF reads 2 cache lines and used GCC-only intrinsics. 256-bit AVX2 Blocked Bloom reads 1 aligned 32-byte block (`2.97 ± 0.43 ns`) and is 3–4.7x faster than scalar. |
| **L2** | Warm Dynamic Blocklist (`100K–350K`) | VQF, Cuckoo Filter | **16-bit SWAR Cuckoo Filter + RAII Seqlock + Atomic Stash** | Dynamic inserts and true O(1) delete; power-of-2 buckets with fixed-seed XOR involution (`alt(alt(i, fp), fp) == i`); `0.0090%` FPR. |
| **L3** | Cold Static Archive (`255K–10M+`) | Xor, Ribbon, Binary Fuse | **Binary Fuse 8-bit (`mio` zero-copy `mmap`)** | `9.0–9.2` bits/key (`102x` smaller real RSS than `std::unordered_set<std::string>`), loading in `~9–17 ms`. |

### 2.2 Threat Model and Matching Semantics

* **URL Canonicalization (`URLNormalizer.hpp`):** Trims ASCII whitespace, strips `#fragment`, strips `http://`/`https://` and default ports (`:80`/`:443`), strips trailing FQDN `.` and bare trailing `/`, lowercases host, and preserves path/query case—using a zero-allocation 512-byte stack buffer (heap fallback only above 512 bytes).
* **Hostname vs. Full-URL Policy:** L0 matches the canonical **host** (with both host-level and URL-level revocation). L1–L3 match the canonical **full URL**, and when a path/query is present, also check the **host** so domain-level blocklist entries block all URLs under that hostname.
* **Explicit Scope Boundaries:** The hot path does **not** perform DNS wildcard expansion, Punycode/IDN conversion, HTTP redirect following, or body inspection. Tranco popularity is an operational proxy for benign traffic rather than a formal guarantee, and threat-feed entries can become stale. Disjointness between benign and malicious sets is enforced *after* canonical host extraction in `scripts/prepare_datasets.py` (`6,875` overlapping domains and `/etc/hosts` IPv6 boilerplate lines removed).
* **Optional L4 LLM Fallback:** `python/llm_orchestrator.py` provides an asynchronous, fail-open Cerebras Chat Completions fallback outside the hot path. It is a supporting integration component and is **not** evaluated or claimed as an AI security contribution.

### 2.3 Concurrency Design and Verification

* **Cuckoo Filter Linearizability:** Every mutation (`insert_unlocked`, `remove_unlocked`, `clear`, `load_from_file`) is bracketed by an RAII `SeqlockWriteGuard` transitioning `version_` odd -> even, with an explicit guard against kicking empty (`0`) slots and atomic stash fields. Lock-free readers verify matching even versions around an acquire fence. Verified under a 4-reader + 1-writer linearizability stress test (`487,238` concurrent reads across `2,919` active eviction kicks -> **`0` false negatives**; raw log: [`results/test_llamashield_raw.txt`](results/test_llamashield_raw.txt)).
* **Count-Min Sketch & Capacity Guard:** Replaced separate load/store increments with a lock-free saturating `compare_exchange_weak` CAS loop (`saturating_inc`) plus an atomic `l1_count_ < l1_capacity_` CAS cap to prevent L1 Bloom saturation.
* **Automated CI:** [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs Windows MSVC 2022 Release (AVX2) and Linux GCC Release + **AddressSanitizer/UBSan + ThreadSanitizer** on every push and PR.

### 2.4 Reproducibility Artifacts

All raw outputs and provenance records are committed in [`results/`](results/):
* [`results/system_environment.txt`](results/system_environment.txt) — Exact CPU (`i5-12500H`, 4P-HT + 8E), OS, MSVC `19.38` flags, CMake, and Python versions.
* [`results/dataset_manifest_sha256.txt`](results/dataset_manifest_sha256.txt) — SHA-256 checksums, entry counts, and byte sizes for all five prepared real-world dataset splits.
* [`results/test_llamashield_raw.txt`](results/test_llamashield_raw.txt) — Full unit, `mmap`, delete, and Cuckoo linearizability stress output.
* [`results/bench_real_datasets_raw.txt`](results/bench_real_datasets_raw.txt) — Raw 5-run `mean ± std` single-filter, ablation, and P/E-core output.
* [`results/bench_real_e2e_raw.txt`](results/bench_real_e2e_raw.txt) — Raw Python `pybind11` and FastAPI ASGI end-to-end latency breakdown.

---

## 3. Experimental Results (5 Independent Runs, `mean ± std`)

### 3.1 Single-Filter Comparison (`375,738` Real Threats vs. `989,125` Unseen Benign Domains)

*Pinned to P-Core 0, shuffled random lookup order, real OS Process RSS delta measured via `GetProcessMemoryInfo`.*

| Filter | Build / Load (ms) | Struct (MB) | Real RSS Delta (MB) | Recall | Empirical FPR (989,125 Benign) | Pos Lookup (ns) | Neg Lookup (ns) |
| :--- | ---: | ---: | ---: | ---: | :--- | ---: | ---: |
| **BlockedBloom (AVX2 256-bit)** | 15.8 | 0.50 | 0.53 | 100.00% | 0.7636% (7,553) | **2.97 ± 0.43** | **6.83 ± 1.59** |
| BlockedBloom (Scalar ref) | 15.8 | 0.50 | 0.53 | 100.00% | 0.7636% (7,553) | 14.02 ± 7.33 | 22.18 ± 0.76 |
| **CuckooFilter (16-bit SWAR)** | 13.3 | 1.00 | 1.01 | 100.00% | **0.0090% (89)** | 10.69 ± 0.82 | 30.65 ± 6.60 |
| **BinaryFuse8 (RAM)** | 46.3 | **0.41** | 1.20 | 100.00% | 0.3906% (3,864) | 10.34 ± 1.99 | 26.99 ± 2.87 |
| **BinaryFuse8 (mmapped)** | **9.2** | **0.41** | **0.41** | 100.00% | 0.3906% (3,864) | 14.05 ± 2.61 | 42.29 ± 16.13 |
| `std::unordered_set<uint64_t>` | 52.3 | 15.47 | 18.38 | 100.00% | 0.0000% (0) | 55.07 ± 5.30 | 50.83 ± 0.71 |
| `std::unordered_set<std::string>` | 79.6 | 28.08 | 41.98 | 100.00% | 0.0000% (0) | 215.82 ± 3.63 | 119.54 ± 3.45 |

### 3.2 Full Tier Ablation and Exact vs. Probabilistic L0 Study

*Evaluated on all `375,738` threats (wrapped as `https://` URLs), all `989,125` unseen Tranco domains, and a 1M real-URL Zipfian trace (P-Core 0, 5 runs).*

| Configuration | Active Mem (KB) | Threat Recall (375,738) | L0 Bypasses | Benign FPR (989,125) | Pre-Hashed (ns) | Full Real URL (ns) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `L3 Only` (BinaryFuse8, all 375K) | 420.0 | 100.0000% | 0 | 0.3906% | 4.80 ± 0.19 | 140.5 ± 5.6 |
| `L2 + L3` (Cuckoo + BinaryFuse8) | 800.0 | 100.0000% | 0 | 0.3927% | 10.33 ± 0.43 | 147.4 ± 3.0 |
| `L1 + L2 + L3` (No L0 Allowlist) | 832.0 | 100.0000% | 0 | 0.7516% | 10.97 ± 0.11 | 166.2 ± 26.7 |
| `L0(Bloom 0.10%) + L1 + L2 + L3` | 840.0 | 99.9114% | 333 | 0.7514% | 13.45 ± 0.35 | 148.5 ± 4.3 |
| `L0(Bloom 0.01%) + L1 + L2 + L3` | 848.0 | 99.9979% | 8 | 0.7516% | 13.14 ± 0.13 | 153.3 ± 8.3 |
| **`L0(Exact Hash) + L1 + L2 + L3`** | **896.0** | **100.0000%** | **0** | **0.7516%** | **17.99 ± 1.02** | **148.0 ± 1.1** |
| `L0(Exact) + L1-L3 + CMS Promo ON` | 896.0 | 100.0000% | 0 | 0.7516% | 18.88 ± 1.67 | 152.4 ± 5.6 |

**Key Ablation Insights:**
* **Exact L0 eliminates false-allow risk at negligible cost:** Switching L0 from `0.10%` Bloom to a `64 KB` flat open-addressed 64-bit hash table eliminates all `333` threat bypasses (`100.0000%` recall) while keeping full-URL latency flat (`148.0 ± 1.1 ns`).
* **Cache-capacity crossover (`375K` vs. `10.37M`):** At `375K` entries (`420 KB` < `9 MB` L2 cache), a single static `BinaryFuse8` (`4.80 ns`) has no DRAM misses to hide. The 4-layer hierarchy provides dynamic L2 mutability immediately, and outperforms `L3` on raw latency once the cold archive exceeds L2/L3 cache (`10.37M` entries in `bench_llamashield.exe`: `11.79 MB` total, L0 `2.93 ns` / L1 `3.53 ns` vs. L3 `56.56 ns`).
* **Capacity-bounded CMS promotion prevents Bloom saturation:** Before adding the atomic `l1_count_ < l1_capacity_` cap, scanning 355K threats saturated the 4,096-wide Count-Min Sketch and overfilled the 20K L1 Bloom filter (`95.1%` benign FPR). With the cap in place, benign FPR stays fixed at `0.7516%` with only `+4.4 ns` overhead.

### 3.3 Heterogeneous Core-Type Scaling (Alder Lake P-Cores vs. E-Cores)

*Exact L0 mode (`100.0000%` recall), 1M real-URL Zipfian trace, 5 independent runs per configuration:*

| Core Configuration (Pinned Affinity) | Threads | Pre-Hashed QPS (M/s) | Full Real-URL QPS (M/s) |
| :--- | ---: | ---: | ---: |
| 1 E-Core (pinned) | 1 | 33.49 ± 0.25 | 4.67 ± 0.18 |
| 1 P-Core (pinned) | 1 | 51.50 ± 1.16 | 6.55 ± 0.16 |
| 4 P-Cores (physical, no HT) | 4 | 146.84 ± 18.66 | 19.58 ± 0.86 |
| 4 P-Cores (8 HT logical threads) | 8 | 220.76 ± 2.61 | 26.57 ± 0.22 |
| **8 E-Cores (physical)** | **8** | **236.99 ± 3.13** | **33.42 ± 0.61** |
| 12 Physical Cores (`4P + 8E`) | 12 | 298.65 ± 8.74 | 42.56 ± 1.24 |
| **16 Logical Threads (`4P-HT + 8E`)** | **16** | **356.70 ± 10.05** | **46.19 ± 1.87** |

On this heterogeneous CPU, **8 physical E-cores outperform 4 Hyper-Threaded P-cores (8 threads) by +25.8% on full-URL throughput** (`33.42` vs. `26.57 M URLs/s`) because independent physical cores avoid SMT pipeline and L1 cache contention.

### 3.4 Total End-to-End Latency Breakdown (Core Engine to HTTP API)

*Measured on the same real-world datasets (`results/bench_real_e2e_raw.txt`):*

| Integration Boundary | Measured Latency / URL | Single-Thread Throughput | Notes |
| :--- | ---: | ---: | :--- |
| 1. C++ Filter Core (Exact L0, pre-hashed) | **18.0 ns** | 51.50 M/s (P-Core 0) | Lock-free L0 -> L1 -> L2 -> L3 |
| 2. C++ Full Engine (Real URL + Zero-Alloc Norm + `XXH3_128`) | **148.0 ns** | 6.55 M/s (46.2 M/s @ 16T) | Zero heap allocation for URLs <= 512 B |
| 3. Python `pybind11` Batched (`64 URLs/call`) | **351.1 ns** | 2.85 M/s | Amortizes GIL release + list marshaling |
| 4. Python `pybind11` Single Call (`check_url`) | **580.0 ns** | 1.72 M/s | Per-call Python FFI overhead |
| 5. FastAPI Local HTTP (`64 URLs/req`, ASGI) | **42,116 ns** (2.70 ms/req) | 0.024 M/s | JSON + Pydantic + ASGI routing |
| 6. FastAPI Local HTTP (`1 URL/req`, ASGI) | **2,482,700 ns** (2.48 ms/req) | 0.00040 M/s | **99.99% HTTP/ASGI overhead** |
| 7. L4 Async AI (Cerebras LLM, optional) | 50–200 ms (async) | Off hot path | Background miss enrichment only |

---

## 4. Future Research Directions

To extend LlamaShield from an algorithm-engineering implementation into a standalone research contribution, the most promising next steps are:
1. **Hardware Performance Counter Attribution (`perf`):** Measure L1D/L2/LLC and dTLB miss breakdowns per tier on Linux across both homogeneous server CPUs and heterogeneous desktop CPUs.
2. **Analytical Tier Sizing Model:** Formulate a closed-form optimization model mapping workload skew (Zipf exponent), memory budget, and target false-positive / false-allow bounds to optimal `(L0, L1, L2, L3)` capacities.
3. **Homogeneous Server Evaluation:** Reproduce the P/E-core and scaling benchmarks on a multi-socket NUMA server to validate true cross-socket memory locality.
