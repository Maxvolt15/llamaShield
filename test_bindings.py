"""End-to-end verification of all llamashield_py C++ bindings."""

import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "python"))
sys.path.insert(0, os.path.join(ROOT, "cpp-engine", "build", "Release"))

import llamashield_py as ls


def main():
    print("Imported llamashield_py successfully (AVX2 =", ls.BlockedBloomFilter.has_avx2(), ")")

    # 1. BlockedBloomFilter (L0 / L1)
    bb = ls.BlockedBloomFilter()
    assert bb.initialize(4096, 0.01)
    bb.insert("example.com")
    assert bb.contains("example.com")
    assert not bb.contains("definitely-not-inserted-xyz.example")

    # 2. CuckooFilterWrapper (L2)
    cf = ls.CuckooFilterWrapper()
    assert cf.initialize(4096, 0.001)
    assert cf.insert("threat.example.com")
    assert cf.contains("threat.example.com")
    assert cf.insert_batch(["batch1.com", "batch2.net", "batch3.org"])
    assert cf.contains_batch(["batch1.com", "batch2.net", "batch3.org"]) == [True, True, True]
    assert cf.remove("threat.example.com")
    assert not cf.contains("threat.example.com")
    assert cf.get_count() == 3

    # 3. BinaryFuseWrapper (L3)
    bf = ls.BinaryFuseWrapper()
    keys = [ls.BinaryFuseWrapper.hash_url(u) for u in ["malicious.com", "phishing.net", "malware.org"]]
    assert bf.build_from_keys(keys)
    assert bf.contains(ls.BinaryFuseWrapper.hash_url("malicious.com"))
    assert bf.get_memory_usage() > 0

    # 4. MultiLayerFilter (L0 -> L1 -> L2 -> L3) + Exact L0 mode + FilterStats
    mlf = ls.MultiLayerFilter()
    assert mlf.initialize(2000, 0.01, 10000, 0.001, keys, -1, 1024, 0.0001)
    mlf.build_allowlist(["google.com", "github.com"])
    assert mlf.check_url("https://GOOGLE.COM/search") == "L0_Allowlist"
    assert mlf.check_url("https://malicious.com/login") == "L3_BinaryFuse"
    assert mlf.add_threat("https://zero-day.evil/drop", True)
    assert mlf.check_url("https://zero-day.evil/drop") == "L1_BlockedBloom"
    assert mlf.remove_threat("https://zero-day.evil/drop")
    assert not mlf.contains("https://zero-day.evil/drop")

    mlf.set_allowlist_mode(ls.AllowlistMode.EXACT_HASH)
    assert mlf.check_url("https://github.com/Maxvolt15/llamaShield") == "L0_Allowlist"

    stats = mlf.get_stats()
    assert stats.total_checks > 0 and stats.memory_usage > 0

    # 5. NUMAOptimizedFilter
    nf = ls.NUMAOptimizedFilter()
    assert nf.initialize(50000)
    assert nf.insert_sync("https://numa-threat.org/a")
    assert nf.contains("http://NUMA-THREAT.ORG/a")
    assert nf.remove("https://numa-threat.org/a")
    assert not nf.contains("https://numa-threat.org/a")

    print("ALL BINDING TESTS PASSED!")


if __name__ == "__main__":
    main()
