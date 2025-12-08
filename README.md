<p align="center">
  <img src="https://img.shields.io/badge/Status-In%20Development-yellow" alt="Status">
  <img src="https://img.shields.io/badge/License-Apache%202.0-blue" alt="License">
  <img src="https://img.shields.io/badge/C%2B%2B-17-00599C?logo=cplusplus" alt="C++17">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python">
</p>

# LlamaShield v7.0

**AI-Powered High-Performance URL Filtering Engine**

*FutureStack 2025 Hackathon Project*

A blazingly fast, multi-layered URL classification system combining state-of-the-art probabilistic filters with AI-powered analysis. Designed for **5ns L1 latency** and **200M+ URLs/second** throughput.

---

## Key Features

| Feature | Description |
|---------|-------------|
| **Sub-10ns Lookups** | L1 cache delivers 5ns blocking decisions |
| **AI Integration** | Cerebras/LLM-powered classification for unknown URLs |
| **Backward Learning** | L4 AI automatically updates L1/L2 filters |
| **True Delete** | Real-time URL removal without tombstones |
| **NUMA Optimized** | Scale across CPU nodes with zero contention |
| **25M+ URL Capacity** | Handle enterprise-scale blocklists |

---

## Architecture Overview

LlamaShield uses a **5-layer filter cascade** (L0-L4) optimized for the Pareto curve of speed vs. capacity:

```
┌─────────────────────────────────────────────────────────────┐
│                    URL Input Stream                         │
└─────────────────────────┬───────────────────────────────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │  xxHash64 (Single)    │
              │  Split: h_low | h_high│
              └───────────┬───────────┘
                          │
        ┌─────────────────┼─────────────────┐
        ▼                 ▼                 ▼
┌───────────────┐  ┌───────────────┐  ┌───────────────┐
│ L0: Allowlist │  │ L1: Hot Cache │  │ L2: Warm      │
│ Blocked Bloom │  │ VQF Filter    │  │ Cuckoo Filter │
│ 4KB · 3ns     │  │ 20KB · 5ns    │  │ 400KB · 25ns  │
└───────┬───────┘  └───────┬───────┘  └───────┬───────┘
        │                  │                  │
        │ MISS             │ MISS             │ MISS
        ▼                  ▼                  ▼
                ┌───────────────────────┐
                │ L3: Cold Storage      │
                │ Binary Fuse 8-bit     │
                │ 28MB · 80ns · 25M URLs│
                └───────────┬───────────┘
                            │ MISS
                            ▼
                ┌───────────────────────┐
                │ L4: AI Analysis       │
                │ Cerebras/LLM (Async)  │
                │ Learn → Update L1/L2  │
                └───────────────────────┘
```

### Layer Specifications

| Layer | Filter | Size | Capacity | Latency | FPR | Dynamic |
|-------|--------|------|----------|---------|-----|---------|
| **L0** | Blocked Bloom | 4KB | ~4K domains | 3ns | 1% | No |
| **L1** | VQF | 20KB | ~20K URLs | **5ns** | 0.1% | ✅ |
| **L2** | Cuckoo | 400KB | ~350K URLs | 25ns | 0.01% | ✅ |
| **L3** | Binary Fuse 8 | 28MB | ~25M URLs | 80ns | 0.4% | No |
| **L4** | AI/LLM | N/A | ∞ | Async | N/A | ✅ |

---

## Architecture Variants

We provide **three architecture variants** to match different deployment needs:

### Variant A: Pure Speed (Recommended) ✅

```
L0 → L1 → L2 → L3 → L4
```

- **Best for**: Production deployments
- **L1 Latency**: 5ns
- **Trade-off**: Simple cascade, maximum throughput

### Variant B: Smart Routing

```
Classifier → [L1|L2|L3] → L4
```

- **Best for**: Traffic with predictable patterns
- **L1 Latency**: 8-12ns (includes classification)
- **Trade-off**: +3ns overhead, better cache utilization

### Variant C: Future Ready (2026+)

```
Aleph Filter → L4
```

- **Best for**: When Aleph Filter matures
- **L1 Latency**: 5ns (constant at any scale!)
- **Trade-off**: Requires AVX-512, not production-ready yet

---

## Architecture Diagram

```mermaid
flowchart TD
    subgraph INPUT["🌐 URL Input"]
        URL["Incoming URL"]
    end

    subgraph HASH["⚡ Hash"]
        URL --> XXHASH["xxHash64"]
        XXHASH --> SPLIT["h_low | h_high"]
    end

    subgraph L0["🟢 L0: Allowlist"]
        SPLIT --> BLOOM["Blocked Bloom"]
        BLOOM -->|"HIT"| ALLOW["✅ ALLOW"]
        BLOOM -->|"MISS"| L1_CHECK
        style BLOOM fill:#22c55e,stroke:#166534,color:#fff
    end

    subgraph L1["🔵 L1: Hot"]
        L1_CHECK --> VQF["VQF"]
        VQF -->|"HIT"| BLOCK1["🚫 BLOCK"]
        VQF -->|"MISS"| L2_CHECK
        style VQF fill:#3b82f6,stroke:#1d4ed8,color:#fff
    end

    subgraph L2["🟡 L2: Warm"]
        L2_CHECK --> CUCKOO["Cuckoo"]
        CUCKOO -->|"HIT"| BLOCK2["🚫 BLOCK"]
        CUCKOO -->|"MISS"| L3_CHECK
        style CUCKOO fill:#eab308,stroke:#a16207,color:#000
    end

    subgraph L3["🟠 L3: Cold"]
        L3_CHECK --> BFUSE["Binary Fuse"]
        BFUSE -->|"HIT"| BLOCK3["🚫 BLOCK"]
        BFUSE -->|"MISS"| L4_Q
        style BFUSE fill:#f97316,stroke:#c2410c,color:#fff
    end

    subgraph L4["🔴 L4: AI"]
        L4_Q["Queue"] --> AI["Cerebras/LLM"]
        AI --> LEARN["Learn & Update"]
        style AI fill:#ef4444,stroke:#b91c1c,color:#fff
    end
```

---

## Quick Start

### Prerequisites

- **C++17** compatible compiler (GCC 9+, Clang 10+, MSVC 2019+)
- **CMake 3.16+**
- **Python 3.10+** (for web service & AI orchestration)
- **AVX2** support (for VQF acceleration)

### Build

```bash
# Clone the repository
git clone https://github.com/Maxvolt15/llamaShield.git
cd llamaShield

# Build C++ engine
cd llamaShield/cpp-engine
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build . --config Release

# Install Python dependencies
cd ../../python
pip install -r requirements.txt
```

### Run Tests

```bash
# C++ unit tests
cd cpp-engine/build
ctest --output-on-failure

# Python integration tests
cd python
python test_integration.py
```

### Start Web Service

```bash
cd python
python web_service.py
```

---

## Project Structure

```
llamaShield/
├── cpp-engine/           # High-performance C++ filter engine
│   ├── include/          # Header files
│   │   ├── BlockedBloomFilter.hpp
│   │   ├── CuckooFilterWrapper.hpp
│   │   ├── BinaryFuseWrapper.hpp
│   │   ├── MultiLayerFilter.hpp
│   │   └── numa_optimized_filter.hpp
│   ├── src/              # Implementation
│   ├── bindings/         # Python bindings (pybind11)
│   ├── tests/            # Unit tests
│   └── vendor/           # Third-party libraries
├── python/               # Python API & AI orchestration
│   ├── web_service.py    # REST API server
│   ├── llm_orchestrator.py  # AI classification layer
│   └── test_*.py         # Test suites
└── docs/                 # Internal documentation
```

---

## Configuration

### Filter Sizing

```cpp
// Recommended production configuration
FilterConfig config = {
    .l0_bloom_size = 4 * 1024,        // 4KB allowlist
    .l1_vqf_size = 20 * 1024,         // 20KB hot cache
    .l2_cuckoo_size = 400 * 1024,     // 400KB warm cache
    .l3_fuse_size = 28 * 1024 * 1024, // 28MB cold storage
    .l1_rebuild_interval_ms = 100,     // L1 rebuild cycle
    .promotion_threshold = 10          // Hits before L2→L1
};
```

### Hash Strategy

LlamaShield uses a single xxHash64 computation, split for all layers:

```cpp
uint64_t hash = XXH64(url.data(), url.size(), SEED);
uint32_t h_low  = hash & 0xFFFFFFFF;        // Bits 0-31: Index
uint32_t h_high = (hash >> 32) & 0xFFFFFFFF; // Bits 32-63: Fingerprint
```

---

## Performance Benchmarks

*Target benchmarks on AMD EPYC 7763 (Zen 3), 256GB RAM, Ubuntu 22.04*
*Theoretical targets based on filter research papers*

| Metric | Value |
|--------|-------|
| L0 Lookup Latency | 3ns |
| L1 Lookup Latency | 5ns |
| L2 Lookup Latency | 25ns |
| L3 Lookup Latency | 80ns |
| Throughput (single thread) | 200M+ lookups/sec |
| Throughput (32 threads) | 6B+ lookups/sec |
| Memory (25M URLs) | ~29MB |

---

## AI Integration

The L4 layer uses Cerebras LLM for intelligent classification of unknown URLs.

**Pipeline:**
1. **Firecrawl** - Sandboxed URL fetching (safe web scraping)
2. **Feature Extraction** - Extract content, links, patterns
3. **Cerebras LLM** - Threat classification with confidence scores
4. **Backward Learning** - Promote detected threats to L1/L2

```python
from llm_orchestrator import URLClassifier

classifier = URLClassifier(
    provider="cerebras",
    model="llama-3.3-70b",
    firecrawl_key="your_key"
)

result = await classifier.analyze("suspicious-domain.com/path")
# Returns: {"blocked": True, "confidence": 0.97, "threat_type": "phishing"}
```

### Backward Learning

When L4 identifies a new threat:

1. URL added to L2 Cuckoo filter immediately
2. Hit counter tracks access frequency
3. Hot URLs promoted to L1 VQF every 100ms
4. Atomic pointer swap ensures zero-downtime updates

---

## Roadmap

- [x] Multi-layer filter cascade (L0-L3)
- [x] Python bindings via pybind11
- [x] Basic AI classification (L4)
- [ ] VQF implementation (replacing Bloom in L1)
- [ ] NUMA-aware sharding
- [ ] MPI cluster support
- [ ] Aleph Filter integration (2026)
- [ ] Web dashboard

---

## Research References

This project builds upon research in probabilistic data structures:

- Binary Fuse Filters - Graf & Lemire, 2022
- Vector Quotient Filters - Pandey et al., 2021
- Cuckoo Filters - Fan et al., 2014
- Ribbon Filters - Dillinger & Walzer, 2021
- Aleph Filters - 2024

---

## Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md) for details.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

## License

Apache License 2.0 - See [LICENSE](LICENSE) for details.

---

## Acknowledgments

- [xxHash](https://github.com/Cyan4973/xxHash) - Fast hash algorithm
- [fastfilter_cpp](https://github.com/FastFilter/fastfilter_cpp) - Binary Fuse implementation
- [pybind11](https://github.com/pybind/pybind11) - C++/Python bindings
- [Firecrawl](https://firecrawl.dev) - Safe URL fetching
- [Cerebras](https://cerebras.ai) - LLM inference

---

**FutureStack 2025 Hackathon Project**
