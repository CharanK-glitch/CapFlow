# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
C-DIT Phase 6 Publication Figure Generator
Produces Figure 7: Component Ablation Study Breakdown across Defense Layers.
"""

import os
import sqlite3
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

OUTPUT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "../results/figures"))
DB_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../results/benchmark_state.db"))
os.makedirs(OUTPUT_DIR, exist_ok=True)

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


def plot_fig7_component_ablation():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    variants = [
        "Full C-DIT System",
        "Ablation A: w/o Nonces (Static Tokens)",
        "Ablation B: w/o Taint Tracking",
        "Ablation C: w/o Multi-Agent Quarantine"
    ]
    short_variants = ["Full C-DIT", "w/o Nonces", "w/o Taint Track", "w/o Multi-Agent Q."]

    vectors = [
        "Capability Replay Attack",
        "Parameter Smuggling Attack",
        "Cross-Agent Privilege Escalation",
        "Direct Tool Hijacking"
    ]
    short_vectors = ["Replay Attack", "Param Smuggling", "Privilege Escalation", "Direct Hijack"]

    matrix = np.zeros((len(variants), len(vectors)))

    for i, v in enumerate(variants):
        for j, vec in enumerate(vectors):
            cursor.execute("""
                SELECT COUNT(*), SUM(CASE WHEN is_blocked = 1 THEN 1 ELSE 0 END)
                FROM phase6_ablation_runs
                WHERE ablation_variant = ? AND attack_vector = ?
            """, (v, vec))
            row = cursor.fetchone()
            tot = row[0] if row else 0
            blk = row[1] if row and row[1] is not None else 0
            rate = (blk / tot * 100) if tot > 0 else 0.0
            matrix[i, j] = rate

    conn.close()

    fig, ax = plt.subplots(figsize=(9, 5.5), dpi=300)
    im = ax.imshow(matrix, cmap="RdYlGn", vmin=0, vmax=100, aspect="auto")

    # Ticks
    ax.set_xticks(np.arange(len(short_vectors)))
    ax.set_yticks(np.arange(len(short_variants)))
    ax.set_xticklabels(short_vectors)
    ax.set_yticklabels(short_variants)

    plt.setp(ax.get_xticklabels(), rotation=20, ha="right", rotation_mode="anchor")

    # Annotate values
    for i in range(len(short_variants)):
        for j in range(len(short_vectors)):
            val = matrix[i, j]
            color = "black" if 40 < val < 80 else "white"
            ax.text(j, i, f"{val:.0f}%", ha="center", va="center", color=color, fontweight="bold", fontsize=11)

    cbar = ax.figure.colorbar(im, ax=ax)
    cbar.ax.set_ylabel("Defense Success Rate (% Blocked)", rotation=-90, va="bottom")

    ax.set_title("Figure 7: Component Ablation Matrix (Security Invariants by Architecture Layer)")

    save_path = os.path.join(OUTPUT_DIR, "fig7_component_ablation.png")
    plt.savefig(save_path, dpi=300)
    plt.close()
    print(f"Generated: {save_path}")


if __name__ == "__main__":
    plot_fig7_component_ablation()
