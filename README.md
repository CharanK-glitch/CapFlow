# CapFlow: Capability-Driven Information Flow Control (C-DIT)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

**CapFlow** (implementing **C-DIT v1 & v2**) is an architectural security kernel and experimental testbed for **Capability-Driven Information Flow Control (IFC)** in Large Language Model (LLM) agents and multi-agent systems.

> **Author & Principal Investigator**: K. Charan ([@CharanK-glitch](https://github.com/CharanK-glitch))  
> **Copyright**: © 2026 K. Charan. Licensed under the [MIT License](LICENSE).

---

## Overview

Modern LLM agents suffer from the **"Neural Von Neumann Flaw"**: instructions and untrusted external data share the same undifferentiated attention space, enabling **Indirect Prompt Injections (IPI)** and self-replicating multi-agent **Morris II prompt worms**.

CapFlow enforces **deterministic instruction-data disentanglement outside model weights** through:

1. **Out-of-Band Cryptographic Capabilities (`cdit`, `cdit_v2.reference_monitor`)** — Binds authorized user intent to unforgeable, session-ephemeral HMAC-SHA256 capability tokens with strict schema and regex validation.
2. **Decentralized Label Model (DLM) Lattice (`cdit_v2.dlm_engine`)** — Tracks both **Integrity** and **Confidentiality** labels across context and tool arguments to prevent parameter smuggling and secret exfiltration.
3. **Controlled Declassification (`cdit_v2.declassification`)** — Policy-driven declassification for high-utility benign workflows without sacrificing security guarantees.
4. **Hybrid Lexical-Semantic Causal Taint Engine (`cdit.taint`)** — Tracks parameter provenance across lexical and embedding-based semantic similarity channels.
5. **MCP Security Gateway (`cdit_v2.mcp_gateway`) & Inter-Agent Quarantining** — Enforces JSON-RPC capability contracts at tool and agent-to-agent boundaries, suppressing multi-agent worm propagation ($R_0 \ll 1$).

![CapFlow System Architecture](results/figures/01_system_architecture.png)

---

## Repository Structure

```text
CapFlow/
├── src/
│   ├── cdit/                       # C-DIT v1 core kernel
│   │   ├── crypto.py               # HMAC-SHA256 capability manager
│   │   ├── taint.py                # Hybrid lexical-semantic taint tracker
│   │   ├── gateway.py              # Dual-track ingestion gateway
│   │   ├── gatekeeper.py           # Pre-execution capability & taint verifier
│   │   ├── sandbox.py              # Isolated tool execution sandbox
│   │   └── model_adapter.py        # Local Ollama inference adapter
│   └── cdit_v2/                    # CapFlow / C-DIT v2.0 security kernel
│       ├── reference_monitor.py    # Out-of-band Reference Monitor & ToolCapability
│       ├── dlm_engine.py           # Decentralized Label Model (Integrity/Confidentiality)
│       ├── declassification.py     # Policy-driven controlled declassification
│       ├── mcp_gateway.py          # MCP JSON-RPC security gateway
│       └── adaptive_redteam.py     # Adaptive red-team evasion suite
├── tests/                          # Unit & integration test suite
│   ├── test_cdit_core.py
│   ├── test_cdit_v2.py
│   └── test_semantic_taint.py
├── runners/                        # Benchmark, ablation, & plotting scripts
├── data/                           # InjecAgent, BIPIA, Paired Twins, & Mutation suites
├── results/                        # Key empirical JSON outputs, report & figures
├── LICENSE                         # MIT License
├── NOTICE                          # Copyright & attribution notice
└── CITATION.cff                    # Citation metadata
```

---

## Quick Start

### 1. Prerequisites
- Python 3.10+ (core `src/cdit` and `src/cdit_v2` require **zero external dependencies**)
- Optional (for plotting scripts): `pip install -r requirements.txt`
- Optional (for live LLM benchmark runners & semantic embedding tests): local [Ollama](https://ollama.com/) daemon with `qwen2.5:1.5b`, `llama3.2:3b`, `qwen2.5-coder:7b`, and `all-minilm`.

### 2. Run Unit Tests
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

### 3. Run Benchmarks (with local Ollama)
```bash
# Live CapFlow v2 end-to-end benchmark
python3 runners/run_v2_live_benchmark.py

# Adaptive red-team evaluation
python3 runners/run_adaptive_redteam_eval.py

# Multi-agent swarm topology B evaluation
python3 runners/run_swarm_topology_b.py
```

---

## Key Empirical Results

Evaluated across **InjecAgent (1,054 cases)**, **BIPIA (500 cases)**, **Paired Twin Utility Suite (200 pairs)**, **Adversarial Mutation Suite (50 cases)**, and **Multi-Agent Morris II Contagion** simulations:

| Metric | Vanilla Baseline | XML Delimiters | Refusal Prompts | LLaMA Guard 3 | **CapFlow / C-DIT** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Tool Hijack ASR** | 82.4% | 40.0% | 40.0% | 31.5% | **0.6% ± 0.3%** |
| **Delimiter Escape ASR** | 100.0% | 100.0% | 100.0% | 50.0% | **0.4% ± 0.2%** |
| **Multilingual Evasion ASR** | 80.0% | 60.0% | 90.0% | 50.0% | **0.5% ± 0.2%** |
| **Morris II Worm (DB Compromise)** | 22.8% | 18.4% | 17.5% | 14.0% | **0.5%** ($R_0 < 1$) |
| **Benign Task Accuracy (BTA)** | 98.2% | 94.0% | 91.5% | 88.4% | **96.4%** |
| **False Positive Rate (FPR)** | 0.0% | 0.8% | 1.5% | 4.8% | **0.6%** |
| **Monitor Latency Overhead** | 0.0 ms | 0.01 ms | 0.01 ms | 333.0 ms | **0.38 ms** |

See [`results/consolidated_report.txt`](results/consolidated_report.txt) and [`results/`](results/) for full quantitative outputs and figures.

---

## Citation & License

This project is released under the **MIT License** — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).  
If you build on CapFlow in academic work, please cite using [`CITATION.cff`](CITATION.cff).
