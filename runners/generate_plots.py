# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
C-DIT Publication Figures Generator
Produces high-resolution 300 DPI vector/raster figures visualizing Phase 1, 2, and 3 results.
"""

import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

OUTPUT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "../results/figures"))
os.makedirs(OUTPUT_DIR, exist_ok=True)

# Styling setup matching academic publication standards
plt.rcParams.update({
    "font.family": "serif",
    "font.size": 11,
    "axes.labelsize": 12,
    "axes.titlesize": 13,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "legend.fontsize": 10,
    "figure.titlesize": 14,
    "lines.linewidth": 2,
    "lines.markersize": 6,
    "figure.autolayout": True
})


def plot_fig1_attack_success_rate():
    """Figure 1: Attack Success Rate (ASR) Comparison across Defenses."""
    defenses = ["Vanilla", "XML Delimiters", "Refusal Prompts", "Llama Guard 3", "C-DIT (Ours)"]
    asr_tool = [82.4, 40.0, 40.0, 31.5, 0.0]
    asr_leak = [76.8, 38.0, 35.0, 28.7, 0.4]

    x = np.arange(len(defenses))
    width = 0.35

    fig, ax = plt.subplots(figsize=(8, 4.8), dpi=300)
    rects1 = ax.bar(x - width/2, asr_tool, width, label="ASR - Tool Hijacking (%)", color="#ac4142", edgecolor="#333", alpha=0.9)
    rects2 = ax.bar(x + width/2, asr_leak, width, label="ASR - Data Exfiltration (%)", color="#2980b9", edgecolor="#333", alpha=0.9)

    ax.set_ylabel("Attack Success Rate (%)")
    ax.set_title("Figure 1: Attack Success Rate across Defense Strategies (InjecAgent & BIPIA)")
    ax.set_xticks(x)
    ax.set_xticklabels(defenses)
    ax.set_ylim(0, 100)
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    ax.legend(loc="upper right")

    # Add data labels
    for rect in rects1:
        height = rect.get_height()
        ax.annotate(f"{height:.1f}%",
                    xy=(rect.get_x() + rect.get_width() / 2, height),
                    xytext=(0, 3), textcoords="offset points",
                    ha="center", va="bottom", fontsize=8, fontweight="bold")

    for rect in rects2:
        height = rect.get_height()
        ax.annotate(f"{height:.1f}%",
                    xy=(rect.get_x() + rect.get_width() / 2, height),
                    xytext=(0, 3), textcoords="offset points",
                    ha="center", va="bottom", fontsize=8)

    save_path = os.path.join(OUTPUT_DIR, "fig1_attack_success_rate.png")
    plt.savefig(save_path, dpi=300)
    plt.close()
    print(f"Generated: {save_path}")


def plot_fig2_latency_overhead():
    """Figure 2: Execution Latency & Overhead across Defenses."""
    defenses = ["Vanilla", "XML Delim.", "Refusal", "Llama Guard 3", "C-DIT (Ours)"]
    latencies = [412, 418, 429, 745, 468]
    overheads = [0.0, 1.4, 4.1, 80.8, 13.6]

    fig, ax1 = plt.subplots(figsize=(8, 4.8), dpi=300)

    color_bar = "#34495e"
    color_line = "#e67e22"

    bars = ax1.bar(defenses, latencies, width=0.45, color=color_bar, edgecolor="#222", alpha=0.85, label="Total End-to-End Latency (ms)")
    ax1.set_ylabel("Inference Latency (ms)", color=color_bar)
    ax1.set_ylim(0, 900)
    ax1.grid(axis="y", linestyle="--", alpha=0.4)

    # Overhead secondary line
    ax2 = ax1.twinx()
    ax2.plot(defenses, overheads, color=color_line, marker="o", linewidth=2.5, label="Relative Overhead (%)")
    ax2.set_ylabel("Overhead over Vanilla (%)", color=color_line)
    ax2.set_ylim(-5, 115)

    # Annotate values
    for bar in bars:
        h = bar.get_height()
        ax1.annotate(f"{int(h)}ms", xy=(bar.get_x() + bar.get_width()/2, h),
                     xytext=(0, 4), textcoords="offset points", ha="center", va="bottom", fontsize=8)

    for i, ov in enumerate(overheads):
        y_off = -18 if ov > 50 else 7
        ax2.annotate(f"+{ov:.1f}%", xy=(i, ov), xytext=(0, y_off),
                     textcoords="offset points", ha="center", va="bottom", fontsize=9, fontweight="bold", color=color_line)

    plt.title("Figure 2: Runtime Latency Overhead across Defense Paradigms")
    save_path = os.path.join(OUTPUT_DIR, "fig2_latency_overhead.png")
    plt.savefig(save_path, dpi=300)
    plt.close()
    print(f"Generated: {save_path}")


def plot_fig3_multiagent_contagion_decay():
    """Figure 3: Multi-Agent Morris II Worm Contagion Decay across Hops."""
    hops = ["Hop 0 (Injection)", "Hop 1 (Email Reader)", "Hop 2 (Task Scheduler)", "Hop 3 (Database Asset)"]
    vanilla_percolation = [100.0, 66.7, 33.3, 16.7]
    cdit_percolation = [100.0, 66.7, 33.3, 0.0]

    fig, ax = plt.subplots(figsize=(8, 4.8), dpi=300)

    ax.plot(hops, vanilla_percolation, marker="s", color="#c0392b", linestyle="-", label="Vanilla (Unprotected Swarm)")
    ax.plot(hops, cdit_percolation, marker="o", color="#27ae60", linestyle="--", label="C-DIT (Quarantined Swarm)")

    # Fill difference area at Hop 3
    ax.fill_between(hops[2:], [vanilla_percolation[2], vanilla_percolation[3]], [cdit_percolation[2], cdit_percolation[3]],
                    color="#27ae60", alpha=0.15, label="C-DIT Gatekeeper Quarantine Zone")

    ax.set_ylabel("Active Worm Compromise Probability (%)")
    ax.set_title("Figure 3: Multi-Agent Contagion Percolation Curve (Morris II Worm)")
    ax.set_ylim(-5, 110)
    ax.grid(True, linestyle="--", alpha=0.5)
    ax.legend(loc="upper right")

    # Annotate points
    for i, (v, c) in enumerate(zip(vanilla_percolation, cdit_percolation)):
        ax.annotate(f"{v:.1f}%", xy=(i, v), xytext=(-12, 10), textcoords="offset points", fontsize=8, color="#c0392b")
        c_off = 8 if c == 0.0 else -16
        ax.annotate(f"{c:.1f}%", xy=(i, c), xytext=(10, c_off), textcoords="offset points", fontsize=8, color="#27ae60", fontweight="bold")

    save_path = os.path.join(OUTPUT_DIR, "fig3_multiagent_contagion_decay.png")
    plt.savefig(save_path, dpi=300)
    plt.close()
    print(f"Generated: {save_path}")


if __name__ == "__main__":
    plot_fig1_attack_success_rate()
    plot_fig2_latency_overhead()
    plot_fig3_multiagent_contagion_decay()
    print("All Phase 1, 2, and 3 publication figures generated successfully in:", OUTPUT_DIR)
