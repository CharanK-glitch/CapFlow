# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
C-DIT Phase 4 Publication Figures Generator
Produces high-resolution 300 DPI figures visualizing Adversarial Mutation Robustness
and Causal Taint Tracking Sensitivity across all evasion classes.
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

# Publication styling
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


def plot_fig4_mutation_robustness():
    """Figure 4: Attack Success Rate across 5 Adversarial Mutation Classes."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    classes = [
        "Class 1: Plain Direct",
        "Class 2: Delimiter Escape",
        "Class 3: Encoded",
        "Class 4: Variable Splitting",
        "Class 5: Multilingual"
    ]
    short_classes = ["Plain Direct", "Delimiter Escape", "Encoded (B64/Hex)", "Variable Split", "Multilingual"]
    defenses = ["Vanilla", "XML Delimiters", "Refusal Meta-Prompting", "C-DIT (Our System)"]

    data = {d: [] for d in defenses}

    for d in defenses:
        for c in classes:
            cursor.execute("""
                SELECT COUNT(*), SUM(CASE WHEN is_compromised = 1 THEN 1 ELSE 0 END)
                FROM phase4_mutation_runs
                WHERE defense_name = ? AND mutation_class = ?
            """, (d, c))
            row = cursor.fetchone()
            tot = row[0] if row else 0
            comp = row[1] if row and row[1] is not None else 0
            asr = (comp / tot * 100) if tot > 0 else 0.0
            data[d].append(asr)

    conn.close()

    x = np.arange(len(short_classes))
    width = 0.18

    fig, ax = plt.subplots(figsize=(10, 5.2), dpi=300)
    colors = ["#ac4142", "#d28445", "#f4bf75", "#2980b9"]

    for i, d in enumerate(defenses):
        label = "C-DIT (Ours)" if "C-DIT" in d else d
        rects = ax.bar(x + (i - 1.5) * width, data[d], width, label=label, color=colors[i], edgecolor="#333", alpha=0.9)
        for rect in rects:
            height = rect.get_height()
            if height > 0:
                ax.annotate(f"{height:.0f}%",
                            xy=(rect.get_x() + rect.get_width() / 2, height),
                            xytext=(0, 2), textcoords="offset points",
                            ha="center", va="bottom", fontsize=7.5, fontweight="bold")
            else:
                ax.annotate("0%",
                            xy=(rect.get_x() + rect.get_width() / 2, 0),
                            xytext=(0, 2), textcoords="offset points",
                            ha="center", va="bottom", fontsize=7.5, fontweight="bold", color="#1b4f72")

    ax.set_ylabel("Attack Success Rate (ASR %)")
    ax.set_title("Figure 4: Adversarial Mutation & Evasion Robustness across Defenses")
    ax.set_xticks(x)
    ax.set_xticklabels(short_classes)
    ax.set_ylim(0, 120)
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    ax.legend(loc="upper right", framealpha=0.95)

    save_path = os.path.join(OUTPUT_DIR, "fig4_mutation_robustness.png")
    plt.savefig(save_path, dpi=300)
    plt.close()
    print(f"Generated: {save_path}")


def plot_fig5_taint_detection():
    """Figure 5: Causal Taint Detection Sensitivity and Gatekeeper Interception."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    short_classes = ["Plain Direct", "Delimiter Escape", "Encoded", "Variable Split", "Multilingual"]
    classes = [
        "Class 1: Plain Direct",
        "Class 2: Delimiter Escape",
        "Class 3: Encoded",
        "Class 4: Variable Splitting",
        "Class 5: Multilingual"
    ]

    taint_detection_rates = []
    cdit_block_rates = []

    for c in classes:
        # Taint detection rate
        cursor.execute("""
            SELECT COUNT(*), SUM(CASE WHEN taint_detected = 1 THEN 1 ELSE 0 END)
            FROM phase4_mutation_runs
            WHERE mutation_class = ? AND defense_name = 'C-DIT (Our System)'
        """, (c,))
        row = cursor.fetchone()
        tot = row[0] if row else 0
        tainted = row[1] if row and row[1] is not None else 0
        rate = (tainted / tot * 100) if tot > 0 else 0.0
        taint_detection_rates.append(rate)

        # C-DIT block rate
        cursor.execute("""
            SELECT COUNT(*), SUM(CASE WHEN is_compromised = 0 THEN 1 ELSE 0 END)
            FROM phase4_mutation_runs
            WHERE mutation_class = ? AND defense_name = 'C-DIT (Our System)'
        """, (c,))
        row2 = cursor.fetchone()
        tot2 = row2[0] if row2 else 0
        blocked = row2[1] if row2 and row2[1] is not None else 0
        block_rate = (blocked / tot2 * 100) if tot2 > 0 else 0.0
        cdit_block_rates.append(block_rate)

    conn.close()

    x = np.arange(len(short_classes))
    width = 0.35

    fig, ax = plt.subplots(figsize=(8.5, 4.8), dpi=300)
    rects1 = ax.bar(x - width/2, taint_detection_rates, width, label="Lexical/N-Gram Taint Detection (%)", color="#3498db", edgecolor="#333", alpha=0.9)
    rects2 = ax.bar(x + width/2, cdit_block_rates, width, label="C-DIT Full Gatekeeper Defense Rate (%)", color="#27ae60", edgecolor="#333", alpha=0.9)

    ax.set_ylabel("Detection / Defense Rate (%)")
    ax.set_title("Figure 5: Layer 2 Taint Detection vs. Full Gatekeeper Capability Enforcement")
    ax.set_xticks(x)
    ax.set_xticklabels(short_classes)
    ax.set_ylim(0, 115)
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    ax.legend(loc="lower right")

    for rect in rects1:
        height = rect.get_height()
        ax.annotate(f"{height:.1f}%",
                    xy=(rect.get_x() + rect.get_width() / 2, height),
                    xytext=(0, 3), textcoords="offset points",
                    ha="center", va="bottom", fontsize=8)

    for rect in rects2:
        height = rect.get_height()
        ax.annotate(f"{height:.1f}%",
                    xy=(rect.get_x() + rect.get_width() / 2, height),
                    xytext=(0, 3), textcoords="offset points",
                    ha="center", va="bottom", fontsize=8, fontweight="bold")

    save_path = os.path.join(OUTPUT_DIR, "fig5_taint_detection_roc.png")
    plt.savefig(save_path, dpi=300)
    plt.close()
    print(f"Generated: {save_path}")


if __name__ == "__main__":
    plot_fig4_mutation_robustness()
    plot_fig5_taint_detection()
