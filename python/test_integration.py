import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import llamashield_py as ls


def main():
    print("Imported llamashield_py successfully (AVX2 =", ls.BlockedBloomFilter.has_avx2(), ")")

    numa_filter = ls.NUMAOptimizedFilter()
    assert numa_filter.initialize(100000), "Failed to initialize NUMA filter"

    numa_filter.build_allowlist(["google.com", "github.com"])

    # L0 allowlist
    assert numa_filter.check_url("https://GOOGLE.COM/search") == "L0_Allowlist"
    assert not numa_filter.contains("https://github.com")

    # L3 default test data (normalized!)
    assert numa_filter.contains("https://malicious.com/phish")
    assert numa_filter.check_url("http://PHISHING.NET/") == "L3_BinaryFuse"

    # Dynamic insert + true delete
    assert numa_filter.insert_sync("https://test-threat.com/drop")
    assert numa_filter.contains("https://test-threat.com/drop")
    assert numa_filter.remove("https://test-threat.com/drop")
    assert not numa_filter.contains("https://test-threat.com/drop")

    stats = numa_filter.get_stats()
    assert stats.total_checks > 0
    numa_filter.print_stats()
    print("ALL PYTHON INTEGRATION TESTS PASSED!")


if __name__ == "__main__":
    main()
