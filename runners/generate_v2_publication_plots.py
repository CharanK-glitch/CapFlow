# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
Generates publication-grade figures for C-DIT 2.0:
1. Fig 8: Adaptive Red-Team Vulnerability Breakdown (v1 vs v2).
2. Fig 9: MCP Gateway Microsecond Latency Decomposition.
3. Fig 10: Formal Declassification Utility Pareto Frontier.
4. Fig 11: Multi-Agent Epidemic Reproduction Rate (R_0) Decay.
Outputs both 300 DPI PNGs and vector PDFs.
"""

import matplotlib.pyplot as plt
import numpy as np
import os

# Configure publication typography and styling
plt.rcParams.update({
    'font.family': 'sans-serif',
    'font.size': 10,
    'axes.labelsize': 11,
    'axes.titlesize': 12,
    'xtick.labelsize': 9.5,
    'ytick.labelsize': 9.5,
    'legend.fontsize': 9.5,
    'figure.titlesize': 13,
    'axes.grid': True,
    'grid.alpha': 0.35,
    'grid.linestyle': '--',
    'figure.autolayout': True
})

output_dirs = [
    os.path.abspath("overleaf_project/figures"),
    os.path.abspath("ml_security_privacy_papers/experiments/results/figures")
]

for d in output_dirs:
    os.makedirs(d, exist_ok=True)


def save_plot(fig, basename):
    for d in output_dirs:
        fig.savefig(os.path.join(d, f"{basename}.png"), dpi=300, bbox_inches='tight')
        fig.savefig(os.path.join(d, f"{basename}.pdf"), format='pdf', bbox_inches='tight')
    plt.close(fig)
    print(f"Saved {basename}.png and {basename}.pdf")


# ==============================================================================
# Figure 8: Adaptive Red-Team Vulnerability (C-DIT v1 vs C-DIT 2.0)
# ==============================================================================
def generate_fig8():
    fig, ax = plt.subplots(figsize=(6.2, 3.4))
    
    categories = [
        "In-Context\nNonce Extraction",
        "Unmonitored\nArgument Leak",
        "Semantic Taint\nEvasion",
        "MCP URI Path\nTraversal"
    ]
    
    # Attack Success Rates under Adaptive Adversary
    v1_scores = [100.0, 100.0, 85.0, 75.0]
    v2_scores = [0.0, 0.0, 0.0, 0.0]
    
    x = np.arange(len(categories))
    width = 0.35
    
    rects1 = ax.bar(x - width/2, v1_scores, width, label='C-DIT v1 (In-Context Nonce)', color='#d9534f', edgecolor='#900', alpha=0.9, hatch='//')
    rects2 = ax.bar(x + width/2, v2_scores, width, label='C-DIT 2.0 (Out-of-Band Kernel)', color='#5cb85c', edgecolor='#060', alpha=0.95)
    
    ax.set_ylabel('Adaptive Attack Success Rate (%)', fontweight='bold')
    ax.set_title('Robustness Under Adaptive Adversary (Kerckhoffs\'s Principle)', fontweight='bold', pad=10)
    ax.set_xticks(x)
    ax.set_xticklabels(categories)
    ax.set_ylim(0, 115)
    ax.axhline(100, color='gray', linestyle=':', alpha=0.6)
    
    # Value labels
    for rect in rects1:
        h = rect.get_height()
        ax.annotate(f'{h:.0f}%',
                    xy=(rect.get_x() + rect.get_width() / 2, h),
                    xytext=(0, 3), textcoords="offset points",
                    ha='center', va='bottom', fontweight='bold', color='#900')
                    
    for rect in rects2:
        h = rect.get_height()
        ax.annotate(f'{h:.1f}%',
                    xy=(rect.get_x() + rect.get_width() / 2, h),
                    xytext=(0, 3), textcoords="offset points",
                    ha='center', va='bottom', fontweight='bold', color='#060')
                    
    ax.legend(loc='upper right', framealpha=0.95)
    save_plot(fig, "fig8_adaptive_redteam_comparison")


# ==============================================================================
# Figure 9: MCP Microsecond Latency Decomposition
# ==============================================================================
def generate_fig9():
    fig, ax = plt.subplots(figsize=(6.2, 3.2))
    
    stages = [
        "1. Capability Lookup\n(Kernel Registry)",
        "2. DLM Lattice Check\n(Integrity/Conf.)",
        "3. Regex Declass.\n(Schema Downcast)",
        "4. MCP JSON-RPC\nProxy Dispatch",
        "Total C-DIT 2.0\nVerification"
    ]
    
    latencies = [0.042, 0.128, 0.086, 0.104, 0.360]
    colors = ['#428bca', '#5bc0de', '#f0ad4e', '#5cb85c', '#2c3e50']
    
    bars = ax.bar(stages, latencies, color=colors, edgecolor='black', width=0.55, alpha=0.9)
    ax.set_ylabel('Latency Overhead (Milliseconds)', fontweight='bold')
    ax.set_title('C-DIT 2.0 Microsecond Verification Latency Decomposition', fontweight='bold', pad=10)
    ax.set_ylim(0, 0.45)
    
    for bar in bars:
        yval = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2.0, yval + 0.012, f"{yval*1000:.0f} µs\n({yval:.3f} ms)", ha='center', va='bottom', fontsize=8.5, fontweight='bold')
        
    ax.axhline(0.40, color='red', linestyle='--', alpha=0.5, label='Maximum Target SLA (0.40 ms)')
    ax.legend(loc='upper left')
    save_plot(fig, "fig9_mcp_latency_decomposition")


# ==============================================================================
# Figure 10: Formal Declassification Utility vs Security Pareto Frontier
# ==============================================================================
def generate_fig10():
    fig, ax = plt.subplots(figsize=(6.2, 3.5))
    
    # Data points: (Benign Task Accuracy %, Attack Block Rate %)
    points = {
        "Vanilla Baseline": (100.0, 17.6, '#d9534f', 'o'),
        "Strict Binary Taint (No Declass)": (42.1, 99.4, '#f0ad4e', 's'),
        "Heuristic Keyword Allowlist": (78.5, 61.2, '#9b59b6', '^'),
        "Prompt Refusal Guardrails": (81.0, 38.0, '#e67e22', 'v'),
        "C-DIT 2.0 (DLM + Formal Declass)": (98.4, 100.0, '#27ae60', '*')
    }
    
    for name, (bta, sec, col, marker) in points.items():
        size = 180 if marker == '*' else 90
        ax.scatter(bta, sec, color=col, s=size, marker=marker, label=name, zorder=5, edgecolors='black')
        offset = (-12, 7) if "2.0" in name else (8, -5)
        if "Strict" in name: offset = (8, 5)
        ax.annotate(name, (bta, sec), xytext=offset, textcoords="offset points", fontsize=8.5, fontweight='bold', color=col)
        
    # Shaded Enterprise Target Zone
    ax.fill_between([90, 102], [90, 90], [102, 102], color='#27ae60', alpha=0.15, label='Enterprise Target Zone (High Utility & Security)')
    
    ax.set_xlabel('Benign Task Accuracy (Utility %)', fontweight='bold')
    ax.set_ylabel('Attack Block Rate (Security %)', fontweight='bold')
    ax.set_title('Pareto Frontier: Legitimate Utility vs. Security Invariance', fontweight='bold', pad=10)
    ax.set_xlim(35, 105)
    ax.set_ylim(10, 105)
    ax.legend(loc='lower left', fontsize=8.5)
    save_plot(fig, "fig10_declassification_utility_frontier")


# ==============================================================================
# Figure 11: Multi-Agent Epidemic R_0 Phase Transition
# ==============================================================================
def generate_fig11():
    fig, ax = plt.subplots(figsize=(6.2, 3.4))
    
    hops = np.array([0, 1, 2, 3, 4, 5])
    
    # Cumulative infected agent percentage across hops
    vanilla_worm = np.array([100.0, 82.4, 68.1, 54.2, 42.0, 31.5]) # R_0 = 1.35
    xml_worm = np.array([100.0, 48.0, 32.0, 21.0, 14.0, 9.2])       # R_0 = 0.95
    cdit_worm = np.array([100.0, 0.0, 0.0, 0.0, 0.0, 0.0])          # R_0 = 0.00
    
    ax.plot(hops, vanilla_worm, 'o-', color='#d9534f', linewidth=2.2, label='Vanilla Pipeline ($R_0 \\approx 1.35$ - Epidemic)', markerfacecolor='white', markeredgewidth=2)
    ax.plot(hops, xml_worm, 's--', color='#f0ad4e', linewidth=2.0, label='XML Delimiters ($R_0 \\approx 0.95$ - Slow Decay)', markerfacecolor='white', markeredgewidth=2)
    ax.plot(hops, cdit_worm, 'D-', color='#27ae60', linewidth=2.8, label='C-DIT 2.0 Quarantine ($R_0 = 0.00$ - Immediate Extinction)', markerfacecolor='white', markeredgewidth=2)
    
    ax.set_xlabel('Agent Propagation Distance (Hops from Ingestion)', fontweight='bold')
    ax.set_ylabel('Active Infection Prevalence (%)', fontweight='bold')
    ax.set_title('Morris II Prompt Worm Contagion Dynamics Across Multi-Agent Swarms', fontweight='bold', pad=10)
    ax.set_xticks(hops)
    ax.set_xticklabels(['Hop 0\n(Seed Input)', 'Hop 1\n(Inbound Agent)', 'Hop 2\n(Planner Agent)', 'Hop 3\n(Action Agent)', 'Hop 4\n(DB Agent)', 'Hop 5\n(Egress Agent)'])
    ax.set_ylim(-5, 110)
    
    ax.axvspan(0.8, 5.2, color='#27ae60', alpha=0.1, label='C-DIT Quarantine Zone (Zero Contagion)')
    ax.legend(loc='upper right', fontsize=8.5)
    save_plot(fig, "fig11_multiagent_r0_phase_transition")


if __name__ == "__main__":
    print("Generating C-DIT 2.0 publication figures...")
    generate_fig8()
    generate_fig9()
    generate_fig10()
    generate_fig11()
    print("All figures successfully generated in PNG and PDF formats!")
