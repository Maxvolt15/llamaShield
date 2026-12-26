"""Generate clean, publication-grade figures for the LlamaShield GitHub README.

All numbers are taken directly from verified raw logs in llamaShield/results/:
  - results/bench_real_datasets_raw.txt (5 independent runs, shuffled access, P/E-core pinned, RSS measured)
  - results/bench_real_e2e_raw.txt (Python pybind11 + FastAPI ASGI end-to-end breakdown)
  - results/test_llamashield_raw.txt (unit + Cuckoo linearizability stress)
"""

import os
import numpy as np
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "docs", "figures"))
os.makedirs(OUT_DIR, exist_ok=True)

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

    ax.text(50, 59.5, "LlamaShield: 4-Layer Cache-Aware Probabilistic URL Filter Architecture",
            ha="center", va="center", fontsize=15, fontweight="bold", color="#0f172a")
    ax.text(50, 56.8, "Single XXH3_128bits Hash  |  Zero-Allocation Stack Normalization  |  Exact or Bloom L0  |  Seqlock-Safe Cuckoo L2",
            ha="center", va="center", fontsize=9.8, color="#475569")

    def draw_box(x, y, w, h, title, lines, fc, ec, title_color="#0f172a", body_color="#1e293b", lw=1.6):
        box = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.4,rounding_size=1.2",
                             facecolor=fc, edgecolor=ec, linewidth=lw, zorder=3)
        ax.add_patch(box)
        ax.text(x + w / 2, y + h - 2.1, title, ha="center", va="center",
                fontsize=10.5, fontweight="bold", color=title_color, zorder=4)
        ax.text(x + w / 2, y + (h - 3.6) / 2 + 0.3, "\n".join(lines), ha="center", va="center",
                fontsize=8.5, color=body_color, linespacing=1.35, zorder=4)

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

    draw_box(3, 44.5, 21, 9.2, "1. Incoming URL",
             ["Raw HTTP/HTTPS URL", "e.g. https://Site.com:443/a", "Real trace: 1.37M entries"],
             fc="#f8fafc", ec="#64748b")

    draw_box(28.5, 44.5, 43, 9.2, "2. Zero-Allocation Normalizer + Single Hash",
             ["512B stack buffer: lowercase host, strip scheme/default port/fragment",
              "Single XXH3_128bits(canonical) + XXH3_128bits(host)  ->  (h1, h2)",
              "Measured cost: 136.5 ns/URL (3.2x faster than heap strings)"],
             fc="#eff6ff", ec="#2563eb", title_color="#1d4ed8")

    arrow(24.5, 49.1, 28.0, 49.1, color="#334155")

    tier_bg = FancyBboxPatch((2.2, 16.5), 95.6, 24.5, boxstyle="round,pad=0.3,rounding_size=1.4",
                             facecolor="#f8fafc", edgecolor="#cbd5e1", linewidth=1.2, linestyle="--", zorder=1)
    ax.add_patch(tier_bg)
    ax.text(96.2, 39.6, "HOT-PATH IN-PROCESS C++ FILTER CASCADE (Lock-Free Reads, Zero HTTP Overhead)",
            ha="right", va="center", fontsize=8.8, fontweight="bold", color="#334155", zorder=2)

    draw_box(3.8, 22.8, 20.5, 14.8, "L0: Allowlist",
             ["Exact 64b Hash (64 KB, 0 bypass)", "or AVX2 Bloom (16 KB, 0.01%)", "+ Exact Revoke Set", "4K safe domains", "L1D/L2 Cache | ~3-5 ns"],
             fc="#ecfdf5", ec="#16a34a", title_color="#15803d")

    draw_box(27.5, 22.8, 20.5, 14.8, "L1: Hot Blocklist",
             ["AVX2 Blocked Bloom", "+ Exact Revoke Set", "20K active threats (capped)", "FPR: ~0.36% (32 KB)", "L1D Cache | 3.0 ns"],
             fc="#eff6ff", ec="#2563eb", title_color="#1d4ed8")

    draw_box(51.2, 22.8, 21.0, 14.8, "L2: Warm Dynamic",
             ["16-bit SWAR Cuckoo", "Seqlock + True O(1) Delete", "100K-350K threats + Stash", "FPR: 0.009% (1.0 MB)", "L2 Cache | 10.7 ns"],
             fc="#fefce8", ec="#ca8a04", title_color="#a16207")

    draw_box(75.4, 22.8, 20.8, 14.8, "L3: Cold Archive",
             ["Binary Fuse 8-bit", "Zero-Copy mio mmap", "255K-10M+ threats", "FPR: 0.391% (9.0 b/key)", "L3/DRAM | 10-57 ns"],
             fc="#fff7ed", ec="#ea580c", title_color="#c2410c")

    arrow(34.0, 44.1, 14.0, 38.2, label="h1, h2", color="#1d4ed8", rad=0.05, lx_off=-2.0, ly_off=0.9)
    arrow(24.7, 30.2, 27.1, 30.2, label="MISS", color="#475569", ly_off=1.9)
    arrow(48.4, 30.2, 50.8, 30.2, label="MISS", color="#475569", ly_off=1.9)
    arrow(72.6, 30.2, 75.0, 30.2, label="MISS", color="#475569", ly_off=1.9)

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

    draw_box(27.5, 3.0, 34.5, 9.6, "Capacity-Bounded Promotion (CAS Count-Min Sketch)",
             ["Lock-free saturating CAS counters track L2 / L3 hits",
              "Promotes hot threats up to L1 capacity cap (prevents saturation)",
              "Deletes remove from L2 + suppress in L1 Revoke Set"],
             fc="#f5f3ff", ec="#7c3aed", title_color="#6d28d9")

    draw_box(66.5, 3.0, 29.7, 9.6, "L4: Optional Async LLM Fallback",
             ["Batched unknown misses -> Cerebras API",
              "Off hot path; fail-open on API errors",
              "Supporting component (not primary claim)"],
             fc="#fef2f2", ec="#e11d48", title_color="#be123c")

    arrow(58.0, 16.9, 50.0, 13.0, label="hit count", color="#7c3aed", rad=-0.05, lx_off=-1.0, ly_off=0.3)
    arrow(37.7, 13.0, 37.7, 16.9, label="promote", color="#7c3aed", lx_off=-4.2)
    arrow(94.2, 22.4, 94.2, 13.0, label="MISS\n(async)", color="#e11d48", lx_off=-0.2, ly_off=-2.6, ls="--")
    arrow(71.5, 13.0, 70.2, 22.4, label="learn -> L2", color="#be123c", rad=0.04, lx_off=-0.6, ly_off=-2.4, ls="--")

    draw_box(3.8, 3.0, 20.5, 9.6, "Verified Memory (RSS)",
             ["Real data (380K): 0.88 MB",
              "Scale test (10.37M): 11.79 MB",
              "48x-102x smaller than hash set"],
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
    # Measured Process RSS deltas (MB) from results/bench_real_datasets_raw.txt
    rss_mb = [0.53, 0.53, 1.01, 0.41, 0.41, 18.38, 41.98]
    # 5-run mean +/- std on P-Core 0 with shuffled query order
    pos_ns = [2.97, 14.02, 10.69, 10.34, 14.05, 55.07, 215.82]
    pos_sd = [0.43, 7.33, 0.82, 1.99, 2.61, 5.30, 3.63]
    neg_ns = [6.83, 22.18, 30.65, 26.99, 42.29, 50.83, 119.54]
    neg_sd = [1.59, 0.76, 6.60, 2.87, 16.13, 0.71, 3.45]
    fpr_pct = [0.7636, 0.7636, 0.0090, 0.3906, 0.3906, 0.0, 0.0]

    colors = ["#2563eb", "#93c5fd", "#ca8a04", "#ea580c", "#fb923c", "#64748b", "#334155"]
    x = np.arange(len(filters))

    fig, axes = plt.subplots(1, 3, figsize=(15.5, 5.3), dpi=220)
    fig.suptitle(
        "Real-World Filter Comparison (375,738 Real Threats vs. 989,125 Benign Tranco Domains; P-Core 0, Shuffled, 5 Runs)",
        fontsize=12.8, fontweight="bold", color="#0f172a", y=1.01
    )

    # Panel A: Measured RSS Memory Footprint
    ax = axes[0]
    bars = ax.bar(x, rss_mb, color=colors, width=0.62, edgecolor="#1e293b", linewidth=0.6, zorder=3)
    ax.set_yscale("log")
    ax.set_ylim(0.2, 95)
    ax.set_ylabel("Measured Memory Footprint (MB, log scale)", fontsize=9.3, fontweight="bold", color="#1e293b")
    ax.set_title("A. Real Process RSS Memory (Lower is Better)", fontsize=10.3, fontweight="bold", color="#0f172a", pad=10)
    ax.set_xticks(x)
    ax.set_xticklabels(filters, fontsize=7.5, rotation=24, ha="right")
    for b, val in zip(bars, rss_mb):
        ax.text(b.get_x() + b.get_width() / 2, val * 1.15, f"{val:.2f}",
                ha="center", va="bottom", fontsize=7.7, fontweight="bold", color="#0f172a")
    ax.annotate("102x smaller RSS\nthan string hash set", xy=(4, 0.41), xytext=(2.8, 7.0),
                ha="center", fontsize=8.1, fontweight="bold", color="#c2410c",
                arrowprops=dict(arrowstyle="->", color="#c2410c", lw=1.3),
                bbox=dict(boxstyle="round,pad=0.25", facecolor="#fff7ed", edgecolor="#ea580c"))

    # Panel B: Shuffled Lookup Latency (mean +/- std)
    ax = axes[1]
    w = 0.36
    b1 = ax.bar(x - w / 2, pos_ns, yerr=pos_sd, capsize=2.5, width=w,
                label="Positive (Threat Hit)", color="#0284c7", edgecolor="#0f172a",
                linewidth=0.5, error_kw={"elinewidth": 0.9, "ecolor": "#0f172a"}, zorder=3)
    b2 = ax.bar(x + w / 2, neg_ns, yerr=neg_sd, capsize=2.5, width=w,
                label="Negative (Benign Miss)", color="#10b981", edgecolor="#0f172a",
                linewidth=0.5, error_kw={"elinewidth": 0.9, "ecolor": "#0f172a"}, zorder=3)
    ax.set_yscale("log")
    ax.set_ylim(1.5, 480)
    ax.set_ylabel("Shuffled Lookup Latency (ns/op, mean +/- sd)", fontsize=9.3, fontweight="bold", color="#1e293b")
    ax.set_title("B. Shuffled Single-Thread Speed (P-Core 0)", fontsize=10.3, fontweight="bold", color="#0f172a", pad=10)
    ax.set_xticks(x)
    ax.set_xticklabels(filters, fontsize=7.5, rotation=24, ha="right")
    ax.legend(fontsize=8.0, loc="upper left", frameon=True)
    for b, val, sd in zip(b1, pos_ns, pos_sd):
        ax.text(b.get_x() + b.get_width() / 2 - 0.04, (val + sd) * 1.15, f"{val:.1f}",
                ha="center", va="bottom", fontsize=6.5, color="#0369a1", fontweight="bold")
    for b, val, sd in zip(b2, neg_ns, neg_sd):
        ax.text(b.get_x() + b.get_width() / 2 + 0.04, (val + sd) * 1.15, f"{val:.1f}",
                ha="center", va="bottom", fontsize=6.5, color="#047857", fontweight="bold")

    # Panel C: Empirical FPR on 989,125 real unseen Tranco domains
    ax = axes[2]
    bars = ax.bar(x, fpr_pct, color=colors, width=0.62, edgecolor="#1e293b", linewidth=0.6, zorder=3)
    ax.set_ylim(0, 0.98)
    ax.set_ylabel("Empirical False Positive Rate (%)", fontsize=9.3, fontweight="bold", color="#1e293b")
    ax.set_title("C. Empirical FPR on 989,125 Real Benign Sites", fontsize=10.3, fontweight="bold", color="#0f172a", pad=10)
    ax.set_xticks(x)
    ax.set_xticklabels(filters, fontsize=7.5, rotation=24, ha="right")
    for b, val in zip(bars, fpr_pct):
        lbl = f"{val:.4f}%" if val > 0 else "0%"
        ax.text(b.get_x() + b.get_width() / 2, val + 0.025, lbl,
                ha="center", va="bottom", fontsize=7.2, fontweight="bold", color="#0f172a")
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
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.4, 5.5), dpi=220, gridspec_kw={"width_ratios": [1.1, 1.2]})
    fig.suptitle(
        "Heterogeneous Core Scaling (P-Cores vs. E-Cores) and Total End-to-End Latency Breakdown (Exact L0, 5 Runs)",
        fontsize=13.0, fontweight="bold", color="#0f172a", y=1.01
    )

    # Panel A: Heterogeneous P-core vs E-core bar chart (Full Real-URL QPS with std error bars!)
    cfgs = [
        "1 E-Core\n(1T)",
        "1 P-Core\n(1T)",
        "4 P-Cores\n(4T)",
        "4 P-Cores\n(8 HT)",
        "8 E-Cores\n(8T)",
        "12 Phys\n(4P+8E)",
        "16 Log\n(4P-HT+8E)",
    ]
    full_mops = [4.67, 6.55, 19.58, 26.57, 33.42, 42.56, 46.19]
    full_sd   = [0.18, 0.16, 0.86, 0.22, 0.61, 1.24, 1.87]
    bar_cols  = ["#0ea5e9", "#2563eb", "#2563eb", "#60a5fa", "#10b981", "#7c3aed", "#4f46e5"]
    x = np.arange(len(cfgs))

    bars = ax1.bar(x, full_mops, yerr=full_sd, capsize=3.5, width=0.62,
                   color=bar_cols, edgecolor="#0f172a", linewidth=0.6,
                   error_kw={"elinewidth": 1.0, "ecolor": "#0f172a"}, zorder=3)
    ax1.set_ylim(0, 56)
    ax1.set_xticks(x)
    ax1.set_xticklabels(cfgs, fontsize=8.0, fontweight="bold")
    ax1.set_ylabel("Full Real-URL Throughput (M URLs/sec, mean +/- sd)", fontsize=9.3, fontweight="bold", color="#1e293b")
    ax1.set_title("A. Alder Lake P-Core vs. E-Core Scaling (Exact L0 Mode)", fontsize=10.3, fontweight="bold", color="#0f172a", pad=10)
    for b, val, sd in zip(bars, full_mops, full_sd):
        ax1.text(b.get_x() + b.get_width() / 2, val + sd + 1.0, f"{val:.1f}M",
                 ha="center", va="bottom", fontsize=8.0, fontweight="bold", color="#0f172a")

    ax1.annotate("8 physical E-cores beat\n4 P-cores w/ 8 HT (+26%)\n(zero SMT contention)",
                 xy=(4, 34.5), xytext=(1.55, 41.5),
                 ha="center", fontsize=8.0, fontweight="bold", color="#047857",
                 arrowprops=dict(arrowstyle="->", color="#10b981", lw=1.4, connectionstyle="arc3,rad=-0.12"),
                 bbox=dict(boxstyle="round,pad=0.28", facecolor="#ecfdf5", edgecolor="#10b981"))

    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    # Panel B: End-to-End Latency Breakdown (Log-scale horizontal bars from raw logs)
    stages = [
        "1. C++ Filter Core\n(Exact L0, pre-hashed)",
        "2. C++ Full Engine\n(Real URL + Norm)",
        "3. Python pybind11\n(batch = 64)",
        "4. Python pybind11\n(single call)",
        "5. FastAPI HTTP\n(batch = 64 / req)",
        "6. FastAPI HTTP\n(1 URL / req)",
    ]
    lat_ns = [18.0, 148.0, 351.1, 580.0, 42116.0, 2482700.0]
    bar_colors = ["#16a34a", "#2563eb", "#0284c7", "#818cf8", "#f59e0b", "#dc2626"]
    y = np.arange(len(stages))

    bars2 = ax2.barh(y, lat_ns, color=bar_colors, height=0.60, edgecolor="#1e293b", linewidth=0.6, zorder=3)
    ax2.set_xscale("log")
    ax2.set_xlim(5, 4.0e7)
    ax2.set_yticks(y)
    ax2.set_yticklabels(stages, fontsize=8.5, fontweight="bold", color="#1e293b")
    ax2.invert_yaxis()
    ax2.set_xlabel("Latency per URL (nanoseconds, log scale)", fontsize=9.3, fontweight="bold", color="#1e293b")
    ax2.set_title("B. Total End-to-End Latency Across Software Boundaries", fontsize=10.3, fontweight="bold", color="#0f172a", pad=10)

    def fmt_lat(ns):
        if ns >= 1e6:
            return f"{ns/1e6:.2f} ms ({ns/1e3:.0f} us)"
        if ns >= 1e4:
            return f"{ns/1e3:.1f} us/URL"
        return f"{ns:.1f} ns"

    for b, val in zip(bars2, lat_ns):
        ax2.text(val * 1.22, b.get_y() + b.get_height() / 2, fmt_lat(val),
                 va="center", ha="left", fontsize=8.3, fontweight="bold", color="#0f172a")

    ax2.annotate("99.99% of single-URL HTTP\ntime is FastAPI/ASGI overhead,\nnot the C++ filter engine!",
                 xy=(900000, 4.72), xytext=(8000, 1.55),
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
