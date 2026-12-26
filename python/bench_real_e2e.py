"""End-to-end Python (pybind11) and FastAPI latency benchmark on real-world URL datasets."""

import os
import sys
import time
import random

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.abspath(os.path.join(THIS_DIR, "..", "data"))
sys.path.insert(0, THIS_DIR)

import llamashield_py as ls


def load_lines(fname):
    with open(os.path.join(DATA_DIR, fname), "r", encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]


def pct(vals, p):
    return vals[min(len(vals) - 1, int(len(vals) * p))]


def main():
    l0 = load_lines("prep_l0_allowlist.txt")
    unseen = load_lines("prep_benign_unseen.txt")
    l1 = load_lines("prep_l1_threats.txt")
    l2 = load_lines("prep_l2_threats.txt")
    l3 = load_lines("prep_l3_threats.txt")

    l3_keys = [ls.BinaryFuseWrapper.hash_url(u) for u in l3]
    mlf = ls.MultiLayerFilter()
    mlf.initialize(len(l1), 0.01, len(l2), 0.001, l3_keys, -1, len(l0), 0.0001)
    mlf.build_allowlist(l0)
    mlf.add_threats_batch(l1, True)
    mlf.add_threats_batch(l2, False)
    mlf.set_stats_enabled(False)
    mlf.set_promotion_enabled(False)

    rng = random.Random(2026)
    real_trace = []
    for i in range(20000):
        r = rng.randrange(100)
        if r < 60:
            dom = l0[rng.randrange(len(l0))]
        elif r < 80:
            dom = unseen[rng.randrange(len(unseen))]
        elif r < 90:
            dom = l1[rng.randrange(len(l1))]
        elif r < 95:
            dom = l2[rng.randrange(len(l2))]
        else:
            dom = l3[rng.randrange(len(l3))]
        real_trace.append(dom if "://" in dom else f"https://{dom}/index")

    # Warmup
    for u in real_trace[:500]:
        mlf.check_url(u)

    t0 = time.perf_counter_ns()
    for u in real_trace:
        mlf.check_url(u)
    single_ns = (time.perf_counter_ns() - t0) / len(real_trace)

    batches_64 = [real_trace[i : i + 64] for i in range(0, len(real_trace), 64)]
    t0 = time.perf_counter_ns()
    for b in batches_64:
        mlf.check_urls_batch(b)
    batch64_ns = (time.perf_counter_ns() - t0) / len(real_trace)

    batches_1k = [real_trace[i : i + 1000] for i in range(0, len(real_trace), 1000)]
    t0 = time.perf_counter_ns()
    for b in batches_1k:
        mlf.check_urls_batch(b)
    batch1k_ns = (time.perf_counter_ns() - t0) / len(real_trace)

    print("=== Real-Dataset Python (pybind11) Latency ===")
    print(f"pybind11 single check_url()     : {single_ns:.1f} ns/URL ({1e9 / single_ns / 1e6:.2f} M URLs/s)")
    print(f"pybind11 check_urls_batch(64)   : {batch64_ns:.1f} ns/URL ({1e9 / batch64_ns / 1e6:.2f} M URLs/s)")
    print(f"pybind11 check_urls_batch(1000) : {batch1k_ns:.1f} ns/URL ({1e9 / batch1k_ns / 1e6:.2f} M URLs/s)")

    from fastapi.testclient import TestClient
    import web_service

    # Load real datasets into the FastAPI service's filter
    web_service.service.numa_filter.initialize(len(l1) + len(l2) + len(l3), l3_keys, l0)
    for u in l1[:2000]:
        web_service.service.numa_filter.insert_sync(u)

    client = TestClient(web_service.app)
    for _ in range(10):
        client.post("/check-urls", json={"urls": [real_trace[0]], "use_ai_analysis": False})

    lat_1 = []
    for i in range(200):
        t0 = time.perf_counter_ns()
        r = client.post("/check-urls", json={"urls": [real_trace[i]], "use_ai_analysis": False})
        lat_1.append((time.perf_counter_ns() - t0) / 1e6)
        assert r.status_code == 200
    lat_1.sort()

    lat_64 = []
    for i in range(100):
        payload = real_trace[i * 64 : (i + 1) * 64]
        t0 = time.perf_counter_ns()
        r = client.post("/check-urls", json={"urls": payload, "use_ai_analysis": False})
        lat_64.append((time.perf_counter_ns() - t0) / 1e6)
        assert r.status_code == 200
    lat_64.sort()

    print("\n=== Real-Dataset FastAPI /check-urls (Local ASGI, AI=False) ===")
    print(f"HTTP 1 URL/req   : p50={pct(lat_1, 0.50):.3f} ms ({pct(lat_1, 0.50)*1e6:.0f} ns/URL) | p95={pct(lat_1, 0.95):.3f} ms")
    print(f"HTTP 64 URLs/req : p50={pct(lat_64, 0.50):.3f} ms/req ({pct(lat_64, 0.50)*1e6/64:.0f} ns/URL) | p95={pct(lat_64, 0.95):.3f} ms/req")


if __name__ == "__main__":
    main()
