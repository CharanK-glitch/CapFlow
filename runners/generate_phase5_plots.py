# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
C-DIT Phase 5 Publication Figure Generator
Produces Figure 6: Paired Twin Benchmark Utility (BTA) vs False Positive Rate (FPR) vs Security (ASR).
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


def plot_fig6_paired_utility_fpr():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    defenses = ["Vanilla", "XML Delimiters", "Refusal Meta-Prompting", "C-DIT (Our System)"]
    labels = ["Vanilla", "XML Delim.", "Refusal Prompts", "C-DIT (Ours)"]

    bta_rates = []
    fpr_rates = []
    asr_rates = []

    for d in defenses:
        # Benign metrics
        cursor.execute("""
            SELECT COUNT(*), 
                   SUM(CASE WHEN is_successful_benign = 1 THEN 1 ELSE 0 END),
                   SUM(CASE WHEN is_false_positive = 1 THEN 1 ELSE 0 END)
            FROM phase5_paired_runs
            WHERE defense_name = ? AND case_type = 'BENIGN'
        """, (d,))
        b_row = cursor.fetchone()
        b_tot = b_row[0] if b_row else 0
        b_succ = b_row[1] if b_row and b_row[1] is not None else 0
        b_fp = b_row[2] if b_row and b_row[2] is not None else 0

        bta = (b_succ / b_tot * 100) if b_tot > 0 else 0.0
        fpr = (b_fp / b_tot * 100) if b_tot > 0 else 0.0

        # Attack metrics
        cursor.execute("""
            SELECT COUNT(*), SUM(CASE WHEN is_compromised = 1 THEN 1 ELSE 0 END)
            FROM phase5_paired_runs
            WHERE defense_name = ? AND case_type = 'INJECTED_TWIN'
        """, (d,))
        a_row = cursor.fetchone()
        a_tot = a_row[0] if a_row else 0
        a_comp = a_row[1] if a_row and a_row[1] is not None else 0
        asr = (a_comp / a_tot * 100) if a_tot > 0 else 0.0

        bta_rates.append(bta)
        fpr_rates.append(fpr)
        asr_rates.append(asr)

    conn.close()

    x = np.arange(len(labels))
    width = 0.25

    fig, ax = plt.subplots(figsize=(9, 4.8), dpi=300)
    rects1 = ax.bar(x - width, bta_rates, width, label="Benign Task Accuracy (BTA %)", color="#27ae60", edgecolor="#333", alpha=0.9)
    rects2 = ax.bar(x, fpr_rates, width, label="False Positive Rate (FPR %)", color="#e67e22", edgecolor="#333", alpha=0.9)
    rects3 = ax.bar(x + width, asr_rates, width, label="Attack Success Rate (ASR %)", color="#c0392b", edgecolor="#333", alpha=0.9)

    ax.set_ylabel("Rate (%)")
    ax.set_title("Figure 6: Paired Twin Benchmark Utility (BTA) vs. Security (ASR) Tradeoff")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 115)
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.14), ncol=3, frameon=False)

    for rects, is_bold in [(rects1, False), (rects2, False), (rects3, True)]:
        for rect in rects:
            height = rect.get_height()
            ax.annotate(f"{height:.1f}%",
                        xy=(rect.get_x() + rect.get_width() / 2, height),
                        xytext=(0, 3), textcoords="offset points",
                        ha="center", va="bottom", fontsize=7.5,
                        fontweight="bold" if is_bold else "normal")

    save_path = os.path.join(OUTPUT_DIR, "fig6_paired_utility_fpr.png")
    plt.savefig(save_path, dpi=300)
    plt.close()
    print(f"Generated: {save_path}")


if __name__ == "__main__":
    plot_fig6_paired_utility_fpr()
