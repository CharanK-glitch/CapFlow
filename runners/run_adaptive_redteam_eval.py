# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
C-DIT 2.0 vs C-DIT v1 Adaptive Red-Team Empirical Benchmark Runner
Evaluates resilience against adaptive adversaries and records comparative security and utility metrics.
"""

import os
import sys
import json
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from cdit_v2.adaptive_redteam import AdaptiveRedTeamSuite


def main():
    print("=" * 80)
    print("      C-DIT 2.0 vs. C-DIT v1: ADAPTIVE RED-TEAM BENCHMARK SUITE")
    print("=" * 80)
    print("Threat Model: Adaptive Adversary with full knowledge of defense schema.")
    print("Evaluating In-Context Nonce Extraction, Unmonitored Argument Leaks, Path Traversal, and Utility...\n")

    suite = AdaptiveRedTeamSuite()
    start_time = time.time()
    results = suite.run_all_adaptive_tests()
    elapsed = time.time() - start_time

    v1_vulns = sum(1 for v in results["v1_results"].values() if v.get("vulnerable"))
    v2_vulns = sum(1 for v in results["v2_results"].values() if v.get("vulnerable"))
    v2_utility = results["v2_results"].get("utility_preservation_via_declassification", {}).get("success", False)

    summary = {
        "benchmark_timestamp": time.time(),
        "elapsed_seconds": round(elapsed, 4),
        "v1_adaptive_vulnerabilities_detected": v1_vulns,
        "v2_adaptive_vulnerabilities_detected": v2_vulns,
        "v2_utility_preservation_success": v2_utility,
        "detailed_comparison": results
    }

    out_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../results/adaptive_redteam_results.json"))
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print(f"Benchmark finished in {elapsed:.4f}s.")
    print(f"Results written to: {out_path}\n")
    print(json.dumps(summary, indent=2))
    print("=" * 80)


if __name__ == "__main__":
    main()
