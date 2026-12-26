import os
import sys
import time
import statistics

sys.path.insert(0, os.path.dirname(__file__))
import llamashield_py as ls


def pct(sorted_vals, p):
    idx = min(len(sorted_vals) - 1, int(len(sorted_vals) * p))
    return sorted_vals[idx]


def bench_pybind():
    print("=== Python (pybind11) Binding Latency Breakdown ===")
    mlf = ls.MultiLayerFilter()
    l3_keys = [ls.BinaryFuseWrapper.hash_url(f"cold-{i}.evil.com") for i in range(100000)]
    mlf.initialize(20000, 0.01, 350000, 0.001, l3_keys, -1, 4096, 0.001)
    mlf.build_allowlist([f"safe-{i}.example.com" for i in range(4000)])
    mlf.add_threats_batch([f"https://hot-{i}.evil.com/login" for i in range(2000)], True)
    mlf.set_stats_enabled(False)
    mlf.set_promotion_enabled(False)

    urls_mix = (
        [f"https://safe-{i % 4000}.example.com/index" for i in range(6000)]
        + [f"https://hot-{i % 2000}.evil.com/login" for i in range(2000)]
        + [f"https://unknown-{i}.test.org/page" for i in range(2000)]
    )

    # 1. Single-call Python -> C++ pybind11
    for u in urls_mix[:500]:
        mlf.check_url(u)
    t0 = time.perf_counter_ns()
    for u in urls_mix:
        mlf.check_url(u)
    dt = time.perf_counter_ns() - t0
    single_ns = dt / len(urls_mix)
    print(f"pybind11 single check_url()       : {single_ns:.1f} ns/URL ({1e9 / single_ns / 1e6:.2f} M URLs/s)")

    # 2. Batched Python -> C++ pybind11 (batch=64)
    batch_size = 64
    batches = [urls_mix[i : i + batch_size] for i in range(0, len(urls_mix), batch_size)]
    t0 = time.perf_counter_ns()
    for b in batches:
        mlf.check_urls_batch(b)
    dt = time.perf_counter_ns() - t0
    batch64_ns = dt / len(urls_mix)
    print(f"pybind11 check_urls_batch(64)     : {batch64_ns:.1f} ns/URL ({1e9 / batch64_ns / 1e6:.2f} M URLs/s)")

    # 3. Batched Python -> C++ pybind11 (batch=1000)
    batches_1k = [urls_mix[i : i + 1000] for i in range(0, len(urls_mix), 1000)]
    t0 = time.perf_counter_ns()
    for b in batches_1k:
        mlf.check_urls_batch(b)
    dt = time.perf_counter_ns() - t0
    batch1k_ns = dt / len(urls_mix)
    print(f"pybind11 check_urls_batch(1000)   : {batch1k_ns:.1f} ns/URL ({1e9 / batch1k_ns / 1e6:.2f} M URLs/s)")

    # 4. FastAPI in-process ASGI HTTP TestClient overhead (if fastapi/httpx installed)
    try:
        from fastapi.testclient import TestClient
        import web_service

        client = TestClient(web_service.app)
        # Warmup (note: after 3 hits on L3, adaptive promotion moves it to L1_BlockedBloom)
        for _ in range(10):
            r = client.post("/check-urls", json={"urls": ["https://malicious.com"], "use_ai_analysis": False})
            assert r.status_code == 200
            assert r.json()[0]["is_blocked"] is True
            assert r.json()[0]["reason"] in ("L3_BinaryFuse", "L1_BlockedBloom")

        # Single URL HTTP request latency
        lat_1 = []
        for i in range(200):
            t0 = time.perf_counter_ns()
            r = client.post(
                "/check-urls",
                json={"urls": [f"https://safe-{i}.example.com"], "use_ai_analysis": False},
            )
            lat_1.append((time.perf_counter_ns() - t0) / 1e6)  # ms
            assert r.status_code == 200
        lat_1.sort()

        # Batch of 64 URLs HTTP request latency
        batch_payload = [f"https://safe-{i}.example.com" for i in range(64)]
        lat_64 = []
        for _ in range(100):
            t0 = time.perf_counter_ns()
            r = client.post(
                "/check-urls",
                json={"urls": batch_payload, "use_ai_analysis": False},
            )
            lat_64.append((time.perf_counter_ns() - t0) / 1e6)  # ms
            assert r.status_code == 200
        lat_64.sort()

        print("\n=== FastAPI /check-urls (Local ASGI, use_ai_analysis=False) ===")
        print(
            f"HTTP 1 URL/req    : p50={pct(lat_1, 0.50):.3f} ms ({pct(lat_1, 0.50)*1e6:.0f} ns) | "
            f"p95={pct(lat_1, 0.95):.3f} ms | p99={pct(lat_1, 0.99):.3f} ms"
        )
        print(
            f"HTTP 64 URLs/req  : p50={pct(lat_64, 0.50):.3f} ms/req ({pct(lat_64, 0.50)*1e6/64:.0f} ns/URL) | "
            f"p95={pct(lat_64, 0.95):.3f} ms/req"
        )

        # Verify /stats endpoint works
        rs = client.get("/stats")
        assert rs.status_code == 200
        print(f"/stats response   : {rs.json()}")
    except Exception as e:
        print(f"\n[Info] FastAPI TestClient benchmark skipped ({type(e).__name__}: {e})")


if __name__ == "__main__":
    bench_pybind()
