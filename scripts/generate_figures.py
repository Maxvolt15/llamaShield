"""Generate clean, publication-grade figures for the LlamaShield GitHub README.

All numbers are taken directly from verified runs of:
  - bench_real_datasets.exe (375,738 real threats + 993,125 Tranco benign domains)
  - bench_real_e2e.py (Python pybind11 + FastAPI ASGI end-to-end breakdown)
  - bench_llamashield.exe (10.37M synthetic scale-up benchmark)
"""

import os
import numpy as np
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "docs", "figures"))
os.makedirs(OUT_DIR, exist_ok=True)

# Clean, modern academic/engineering styling
plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "axes.edgecolor": "#cbd5e1",
    "axes.linewidth": 0.9,
    "axes.grid": True,
    "grid.color": "#e2e8f0",
    "grid.linestyle": "--",
    "grid.linewidth": 0.7,
    "figure.facecolor": "white",
    "axes.facecolor": "white",
})


def make_fig1_architecture():
    fig, ax = plt.subplots(figsize=(13.5, 7.6), dpi=220)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 62)
    ax.axis("off")

    # Title
    ax.text(50, 59.5, "LlamaShield: 4-Layer Cache-Aware Probabilistic URL Filter Architecture",
            ha="center", va="center", fontsize=15, fontweight="bold", color="#0f172a")
    ax.text(50, 56.8, "Single XXH3_128bits Hash  |  Zero-Allocation Stack Normalization  |  Real-Dataset & 10.37M-Scale Verified",
            ha="center", va="center", fontsize=10, color="#475569")

    def draw_box(x, y, w, h, title, lines, fc, ec, title_color="#0f172a", body_color="#1e293b", lw=1.6):
        box = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.4,rounding_size=1.2",
                             facecolor=fc, edgecolor=ec, linewidth=lw, zorder=3)
        ax.add_patch(box)
        ax.text(x + w / 2, y + h - 2.1, title, ha="center", va="center",
                fontsize=10.5, fontweight="bold", color=title_color, zorder=4)
        body = "\n".join(lines)
        ax.text(x + w / 2, y + (h - 3.6) / 2 + 0.3, body, ha="center", va="center",
                fontsize=8.6, color=body_color, linespacing=1.35, zorder=4)

    def arrow(x1, y1, x2, y2, label="", color="#334155", rad=0.0, lx_off=0, ly_off=0, ls="-", lw=1.6):
        arr = FancyArrowPatch((x1, y1), (x2, y2),
                              connectionstyle=f"arc3,rad={rad}",
                              arrowstyle="-|>,head_length=6.5,head_width=3.8",
                              color=color, linewidth=lw, linestyle=ls, zorder=5)
        ax.add_patch(arr)
        if label:
            mx, my = (x1 + x2) / 2 + lx_off, (y1 + y2) / 2 + ly_off
            ax.text(mx, my, label, ha="center", va="center", fontsize=8.3, fontweight="bold",
                    color=color,
                    bbox=dict(boxstyle="round,pad=0.22", facecolor="white", edgecolor="none", alpha=0.92),
                    zorder=6)

    # Top: Input + Normalizer
    draw_box(3, 44.5, 21, 9.2, "1. Incoming URL",
             ["Raw HTTP/HTTPS URL", "e.g. https://Site.com:443/a", "Real trace: 1.37M entries"],
             fc="#f8fafc", ec="#64748b")

    draw_box(28.5, 44.5, 43, 9.2, "2. Zero-Allocation Normalizer + Single Hash",
             ["512B stack buffer: lowercase host, strip scheme/default port/fragment",
              "Single XXH3_128bits(canonical) + XXH3_128bits(host)  ->  (h1, h2)",
              "Measured cost: 136.5 ns/URL (3.2x faster than heap strings)"],
             fc="#eff6ff", ec="#2563eb", title_color="#1d4ed8")

    arrow(24.5, 49.1, 28.0, 49.1, color="#334155")

    # CPU Cache Tier Container
    tier_bg = FancyBboxPatch((2.2, 16.5), 95.6, 24.5, boxstyle="round,pad=0.3,rounding_size=1.4",
                             facecolor="#f8fafc", edgecolor="#cbd5e1", linewidth=1.2, linestyle="--", zorder=1)
    ax.add_patch(tier_bg)
    ax.text(96.2, 39.6, "HOT-PATH IN-PROCESS C++ FILTER CASCADE (Lock-Free Reads, Zero HTTP Overhead)",
            ha="right", va="center", fontsize=8.8, fontweight="bold", color="#334155", zorder=2)

    # Four Filter Layers side-by-side
    draw_box(3.8, 22.8, 20.5, 14.8, "L0: Allowlist",
             ["AVX2 Blocked Bloom", "+ Exact Revoke Set", "4K safe domains", "FPR: 0.01% (16 KB)", "L1D Cache | 2.9 ns"],
             fc="#ecfdf5", ec="#16a34a", title_color="#15803d")

    draw_box(27.5, 22.8, 20.5, 14.8, "L1: Hot Blocklist",
             ["AVX2 Blocked Bloom", "+ Exact Revoke Set", "20K active threats", "FPR: ~0.34% (32 KB)", "L1D Cache | 3.5 ns"],
             fc="#eff6ff", ec="#2563eb", title_color="#1d4ed8")

    draw_box(51.2, 22.8, 21.0, 14.8, "L2: Warm Dynamic",
             ["16-bit SWAR Cuckoo", "True O(1) Delete + Stash", "100K-350K threats", "FPR: 0.009% (1.0 MB)", "L2 Cache | 10.0 ns"],
             fc="#fefce8", ec="#ca8a04", title_color="#a16207")

    draw_box(75.4, 22.8, 20.8, 14.8, "L3: Cold Archive",
             ["Binary Fuse 8-bit", "Zero-Copy mio mmap", "255K-10M+ threats", "FPR: 0.391% (9.0 b/key)", "L3/DRAM | 56.6 ns"],
             fc="#fff7ed", ec="#ea580c", title_color="#c2410c")

    # Entry arrow from normalizer to L0 (routes cleanly to the left of the tier title)
    arrow(34.0, 44.1, 14.0, 38.2, label="h1, h2", color="#1d4ed8", rad=0.05, lx_off=-2.0, ly_off=0.9)

    # Miss cascade arrows L0 -> L1 -> L2 -> L3
    arrow(24.7, 30.2, 27.1, 30.2, label="MISS", color="#475569", ly_off=1.9)
    arrow(48.4, 30.2, 50.8, 30.2, label="MISS", color="#475569", ly_off=1.9)
    arrow(72.6, 30.2, 75.0, 30.2, label="MISS", color="#475569", ly_off=1.9)

    # Decision pills inside bottom of cascade box
    def pill(cx, cy, text, fc, ec, tc):
        w, h = 13.5, 3.2
        p = FancyBboxPatch((cx - w / 2, cy - h / 2), w, h, boxstyle="round,pad=0.2,rounding_size=1.1",
                           facecolor=fc, edgecolor=ec, linewidth=1.3, zorder=4)
        ax.add_patch(p)
        ax.text(cx, cy, text, ha="center", va="center", fontsize=8.6, fontweight="bold", color=tc, zorder=5)

    pill(14.0, 18.8, "ALLOW (Exit)", "#dcfce7", "#16a34a", "#166534")
    pill(37.7, 18.8, "BLOCK (L1)", "#fee2e2", "#dc2626", "#991b1b")
    pill(59.5, 18.8, "BLOCK (L2)", "#fee2e2", "#dc2626", "#991b1b")
    pill(83.2, 18.8, "BLOCK (L3)", "#fee2e2", "#dc2626", "#991b1b")

    arrow(14.0, 22.4, 14.0, 20.6, label="HIT", color="#16a34a", lx_off=2.4)
    arrow(37.7, 22.4, 37.7, 20.6, label="HIT", color="#dc2626", lx_off=2.4)
    arrow(59.5, 22.4, 59.5, 20.6, label="HIT", color="#dc2626", lx_off=2.4)
    arrow(83.2, 22.4, 83.2, 20.6, label="HIT", color="#dc2626", lx_off=2.4)

    # Bottom: Promotion (Count-Min Sketch) + L4 Async LLM
    draw_box(27.5, 3.0, 34.5, 9.6, "Adaptive Promotion (Count-Min Sketch, 8 KB)",
             ["Lock-free hit counter tracks repeated L2 / L3 hits",
              "Hot threats (>= threshold) auto-promote to L1 Bloom",
              "Deletes remove from L2 + suppress in L1 Revoke Set"],
             fc="#f5f3ff", ec="#7c3aed", title_color="#6d28d9")

    draw_box(66.5, 3.0, 29.7, 9.6, "L4: Async AI Analysis (Off Hot Path)",
             ["Batched unknown misses -> Cerebras LLM",
              "Fail-open on API errors (never poisons filter)",
              "Confirmed threats feed back into L2 Cuckoo"],
             fc="#fef2f2", ec="#e11d48", title_color="#be123c")

    # Promotion arrows
    arrow(58.0, 16.9, 50.0, 13.0, label="hit count", color="#7c3aed", rad=-0.05, lx_off=-1.0, ly_off=0.3)
    arrow(37.7, 13.0, 37.7, 16.9, label="promote", color="#7c3aed", lx_off=-4.2)

    # L3 Miss -> L4 Async -> L2 Feedback (cleanly routed outside BLOCK pills)
    arrow(94.2, 22.4, 94.2, 13.0, label="MISS\n(async)", color="#e11d48", lx_off=-0.2, ly_off=-2.6, ls="--")
    arrow(71.5, 13.0, 70.2, 22.4, label="learn -> L2", color="#be123c", rad=0.04, lx_off=-0.6, ly_off=-2.4, ls="--")

    # Left bottom summary callout
    draw_box(3.8, 3.0, 20.5, 9.6, "Verified Footprint",
             ["Real data (380K): 0.58 MB",
              "Scale test (10.37M): 11.79 MB",
              "48x-68x smaller than hash set"],
             fc="#f1f5f9", ec="#475569", title_color="#0f172a")

    out_path = os.path.join(OUT_DIR, "fig1_architecture.png")
    plt.tight_layout(pad=0.4)
    plt.savefig(out_path, dpi=220, bbox_inches="tight")
    plt.close(fig)
    print(f"Wrote {out_path}")


def make_fig2_filter_comparison():
    filters = [
        "BlockedBloom\n(AVX2 256b)",
        "BlockedBloom\n(Scalar)",
        "CuckooFilter\n(16b SWAR)",
        "BinaryFuse8\n(RAM)",
        "BinaryFuse8\n(mmapped)",
        "unordered_set\n<uint64_t>",
        "unordered_set\n<std::string>",
    ]
    mem_mb = [0.50, 0.50, 1.00, 0.41, 0.41, 15.47, 28.08]
    pos_ns = [2.79, 6.60, 6.44, 4.39, 4.33, 29.58, 89.46]
    neg_ns = [1.27, 12.38, 4.40, 3.36, 3.29, 29.68, 93.27]
    fpr_pct = [0.7636, 0.7636, 0.0090, 0.3906, 0.3906, 0.0, 0.0]

    colors = ["#2563eb", "#93c5fd", "#ca8a04", "#ea580c", "#fb923c", "#64748b", "#334155"]
    x = np.arange(len(filters))

    fig, axes = plt.subplots(1, 3, figsize=(15.5, 5.2), dpi=220)
    fig.suptitle(
        "Real-World Filter Comparison (375,738 Real Threats vs. 989,125 Unseen Tranco Benign Domains)",
        fontsize=13.5, fontweight="bold", color="#0f172a", y=1.01
    )

    # Panel A: Memory Footprint (log scale so both 0.41 MB and 28.08 MB are crystal clear)
    ax = axes[0]
    bars = ax.bar(x, mem_mb, color=colors, width=0.62, edgecolor="#1e293b", linewidth=0.6, zorder=3)
    ax.set_yscale("log")
    ax.set_ylim(0.2, 65)
    ax.set_ylabel("Memory Footprint (MB, log scale)", fontsize=9.5, fontweight="bold", color="#1e293b")
    ax.set_title("A. Memory Usage (Lower is Better)", fontsize=10.5, fontweight="bold", color="#0f172a", pad=10)
    ax.set_xticks(x)
    ax.set_xticklabels(filters, fontsize=7.6, rotation=24, ha="right")
    for b, val in zip(bars, mem_mb):
        ax.text(b.get_x() + b.get_width() / 2, val * 1.15, f"{val:.2f}",
                ha="center", va="bottom", fontsize=7.8, fontweight="bold", color="#0f172a")
    ax.annotate("68x smaller\nthan string set", xy=(3, 0.41), xytext=(2.5, 5.2),
                ha="center", fontsize=8.2, fontweight="bold", color="#c2410c",
                arrowprops=dict(arrowstyle="->", color="#c2410c", lw=1.3),
                bbox=dict(boxstyle="round,pad=0.25", facecolor="#fff7ed", edgecolor="#ea580c"))

    # Panel B: Positive & Negative Lookup Latency (log scale)
    ax = axes[1]
    w = 0.36
    b1 = ax.bar(x - w / 2, pos_ns, width=w, label="Positive (Threat Hit)", color="#0284c7", edgecolor="#0f172a", linewidth=0.5, zorder=3)
    b2 = ax.bar(x + w / 2, neg_ns, width=w, label="Negative (Benign Miss)", color="#10b981", edgecolor="#0f172a", linewidth=0.5, zorder=3)
    ax.set_yscale("log")
    ax.set_ylim(0.7, 210)
    ax.set_ylabel("Lookup Latency (ns/op, log scale)", fontsize=9.5, fontweight="bold", color="#1e293b")
    ax.set_title("B. Single-Thread Lookup Speed (Lower is Better)", fontsize=10.5, fontweight="bold", color="#0f172a", pad=10)
    ax.set_xticks(x)
    ax.set_xticklabels(filters, fontsize=7.6, rotation=24, ha="right")
    ax.legend(fontsize=8.0, loc="upper left", frameon=True)
    for b, val in zip(b1, pos_ns):
        ax.text(b.get_x() + b.get_width() / 2 - 0.04, val * 1.15, f"{val:.1f}",
                ha="center", va="bottom", fontsize=6.6, color="#0369a1", fontweight="bold")
    for b, val in zip(b2, neg_ns):
        ax.text(b.get_x() + b.get_width() / 2 + 0.04, val * 1.15, f"{val:.1f}",
                ha="center", va="bottom", fontsize=6.6, color="#047857", fontweight="bold")

    # Panel C: Empirical FPR on 989,125 real unseen Tranco domains
    ax = axes[2]
    bars = ax.bar(x, fpr_pct, color=colors, width=0.62, edgecolor="#1e293b", linewidth=0.6, zorder=3)
    ax.set_ylim(0, 0.98)
    ax.set_ylabel("Empirical False Positive Rate (%)", fontsize=9.5, fontweight="bold", color="#1e293b")
    ax.set_title("C. Empirical FPR on 989,125 Real Benign Sites", fontsize=10.5, fontweight="bold", color="#0f172a", pad=10)
    ax.set_xticks(x)
    ax.set_xticklabels(filters, fontsize=7.6, rotation=24, ha="right")
    for b, val in zip(bars, fpr_pct):
        lbl = f"{val:.4f}%" if val > 0 else "0%"
        ax.text(b.get_x() + b.get_width() / 2, val + 0.025, lbl,
                ha="center", va="bottom", fontsize=7.3, fontweight="bold", color="#0f172a")
    ax.annotate("Only 89 FPs in\n989,125 real sites\n(+ true delete)", xy=(2, 0.009), xytext=(2.4, 0.45),
                ha="center", fontsize=8.0, fontweight="bold", color="#a16207",
                arrowprops=dict(arrowstyle="->", color="#ca8a04", lw=1.3),
                bbox=dict(boxstyle="round,pad=0.25", facecolor="#fefce8", edgecolor="#ca8a04"))

    for ax in axes:
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    out_path = os.path.join(OUT_DIR, "fig2_filter_comparison.png")
    plt.tight_layout()
    plt.savefig(out_path, dpi=220, bbox_inches="tight")
    plt.close(fig)
    print(f"Wrote {out_path}")


def make_fig3_scaling_and_latency():
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.0, 5.4), dpi=220, gridspec_kw={"width_ratios": [1.0, 1.25]})
    fig.suptitle(
        "LlamaShield Performance: Multi-Core Scaling and Total End-to-End Latency Breakdown (Real-URL Trace)",
        fontsize=13.5, fontweight="bold", color="#0f172a", y=1.01
    )

    # Panel A: Multi-threaded scaling (dual y-axis for pre-hashed vs full real URL)
    threads = np.array([1, 2, 4, 8, 12, 16])
    full_qps = np.array([6.93, 11.62, 20.69, 33.90, 46.60, 59.78])
    hash_qps = np.array([77.21, 129.46, 196.97, 351.43, 436.52, 452.56])

    c_full = "#2563eb"
    c_hash = "#ea580c"

    l1 = ax1.plot(threads, full_qps, marker="o", linewidth=2.4, markersize=7, color=c_full,
                  label="Full Real URL + Norm (M URLs/s)", zorder=4)
    ax1.set_xlabel("Worker Threads (Intel Core i5-12500H, 12C/16T)", fontsize=9.5, fontweight="bold", color="#1e293b")
    ax1.set_ylabel("Full Real-URL Throughput (M URLs/sec)", fontsize=9.5, fontweight="bold", color=c_full)
    ax1.tick_params(axis="y", labelcolor=c_full)
    ax1.set_xticks(threads)
    ax1.set_ylim(0, 72)
    ax1.set_title("A. Multi-Core Throughput Scaling (1M Real-URL Trace)", fontsize=10.5, fontweight="bold", color="#0f172a", pad=10)
    for t, q in zip(threads, full_qps):
        yoff = -13 if t == 1 else 8
        xoff = 6 if t == 1 else 0
        ax1.annotate(f"{q:.1f}M", (t, q), textcoords="offset points", xytext=(xoff, yoff),
                     ha="center", fontsize=8.0, fontweight="bold", color=c_full)

    ax1b = ax1.twinx()
    l2 = ax1b.plot(threads, hash_qps, marker="s", linestyle="--", linewidth=2.2, markersize=6.5, color=c_hash,
                   label="Pre-Hashed Core Only (M QPS)", zorder=3)
    ax1b.set_ylabel("Pre-Hashed Core Throughput (M QPS)", fontsize=9.5, fontweight="bold", color=c_hash)
    ax1b.tick_params(axis="y", labelcolor=c_hash)
    ax1b.set_ylim(0, 540)
    ax1b.grid(False)
    for t, q in zip([1, 8, 16], [77.21, 351.43, 452.56]):
        yoff = 9 if t == 1 else -14
        xoff = 8 if t == 1 else 0
        ax1b.annotate(f"{q:.0f}M", (t, q), textcoords="offset points", xytext=(xoff, yoff),
                      ha="center", fontsize=8.0, fontweight="bold", color=c_hash)

    lines = l1 + l2
    labels = [ln.get_label() for ln in lines]
    ax1.legend(lines, labels, loc="upper left", fontsize=8.2, frameon=True)
    ax1.spines["top"].set_visible(False)
    ax1b.spines["top"].set_visible(False)

    # Panel B: End-to-End Latency Breakdown (Log-scale horizontal bars)
    stages = [
        "1. C++ Filter Core\n(pre-hashed)",
        "2. C++ Full Engine\n(Real URL + Norm)",
        "3. Python pybind11\n(batch = 1,000)",
        "4. Python pybind11\n(batch = 64)",
        "5. Python pybind11\n(single call)",
        "6. FastAPI HTTP\n(batch = 64 / req)",
        "7. FastAPI HTTP\n(1 URL / req)",
    ]
    lat_ns = [13.0, 135.9, 216.6, 236.9, 434.5, 26320.0, 1466300.0]
    bar_colors = ["#16a34a", "#2563eb", "#0284c7", "#38bdf8", "#818cf8", "#f59e0b", "#dc2626"]
    y = np.arange(len(stages))

    bars = ax2.barh(y, lat_ns, color=bar_colors, height=0.62, edgecolor="#1e293b", linewidth=0.6, zorder=3)
    ax2.set_xscale("log")
    ax2.set_xlim(5, 2.2e7)
    ax2.set_yticks(y)
    ax2.set_yticklabels(stages, fontsize=8.5, fontweight="bold", color="#1e293b")
    ax2.invert_yaxis()
    ax2.set_xlabel("Latency per URL (nanoseconds, log scale)", fontsize=9.5, fontweight="bold", color="#1e293b")
    ax2.set_title("B. Total End-to-End Latency Across Software Boundaries", fontsize=10.5, fontweight="bold", color="#0f172a", pad=10)

    def fmt_lat(ns):
        if ns >= 1e6:
            return f"{ns/1e6:.2f} ms ({ns/1e3:.0f} us)"
        if ns >= 1e4:
            return f"{ns/1e3:.1f} us/URL"
        return f"{ns:.1f} ns"

    for b, val in zip(bars, lat_ns):
        ax2.text(val * 1.22, b.get_y() + b.get_height() / 2, fmt_lat(val),
                 va="center", ha="left", fontsize=8.3, fontweight="bold", color="#0f172a")

    ax2.annotate("99.99% of single-URL HTTP\ntime is FastAPI/ASGI overhead,\nnot the C++ filter!",
                 xy=(650000, 5.75), xytext=(6000, 2.0),
                 ha="left", fontsize=8.2, fontweight="bold", color="#991b1b",
                 arrowprops=dict(arrowstyle="->", color="#dc2626", lw=1.4, connectionstyle="arc3,rad=-0.12"),
                 bbox=dict(boxstyle="round,pad=0.32", facecolor="#fef2f2", edgecolor="#dc2626"))

    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    out_path = os.path.join(OUT_DIR, "fig3_scaling_and_latency.png")
    plt.tight_layout()
    plt.savefig(out_path, dpi=220, bbox_inches="tight")
    plt.close(fig)
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    make_fig1_architecture()
    make_fig2_filter_comparison()
    make_fig3_scaling_and_latency()
