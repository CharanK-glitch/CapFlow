# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
C-DIT 2.0 Security Kernel
Capability-Driven Information Flow Control for Foundation Models & Multi-Agent Systems.
"""

from .reference_monitor import ReferenceMonitor, ToolCapability
from .dlm_engine import DLMEngine, SecurityLabel, IntegrityLevel, ConfidentialityLevel
from .declassification import DeclassificationEngine, DeclassificationPolicy
from .mcp_gateway import MCPGateway

__all__ = [
    "ReferenceMonitor",
    "ToolCapability",
    "DLMEngine",
    "SecurityLabel",
    "IntegrityLevel",
    "ConfidentialityLevel",
    "DeclassificationEngine",
    "DeclassificationPolicy",
    "MCPGateway"
]
