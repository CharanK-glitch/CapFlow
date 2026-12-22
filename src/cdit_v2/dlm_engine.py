# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
C-DIT 2.0 Decentralized Label Model (DLM) & Information Flow Lattice
Enforces non-interference over Integrity and Confidentiality dimensions.
Distinguishes control sinks (requiring High Integrity) from data sinks (allowing Low Integrity).
"""

from enum import IntEnum
from typing import Dict, Any, List, Tuple, Set, Optional
import re
import math


class IntegrityLevel(IntEnum):
    """Integrity ordering: LOW (untrusted) <= MEDIUM (sanitized) <= HIGH (operator/kernel)."""
    LOW = 1
    MEDIUM = 2
    HIGH = 3


class ConfidentialityLevel(IntEnum):
    """Confidentiality ordering: PUBLIC (world-readable) <= INTERNAL <= SECRET (system keys)."""
    PUBLIC = 1
    INTERNAL = 2
    SECRET = 3


class SecurityLabel:
    """A dual-point in the Information Flow Lattice <Integrity, Confidentiality>."""
    def __init__(self, integrity: IntegrityLevel, confidentiality: ConfidentialityLevel):
        self.integrity = integrity
        self.confidentiality = confidentiality

    def can_flow_to(self, sink_label: "SecurityLabel") -> Tuple[bool, str]:
        """
        Information flow ordering (Denning's Lattice Rule):
        Source A can flow to Sink B iff:
          1. A.integrity >= B.integrity  (Integrity must not be degraded without declassification)
          2. A.confidentiality <= B.confidentiality  (Confidentiality cannot be leaked to lower sink)
        """
        # Integrity check: Low integrity data cannot satisfy a High integrity sink
        if self.integrity < sink_label.integrity:
            return False, f"Integrity violation: Source {self.integrity.name} < Sink required {sink_label.integrity.name}"

        # Confidentiality check: Secret data cannot flow to Public sink
        if self.confidentiality > sink_label.confidentiality:
            return False, f"Confidentiality violation: Source {self.confidentiality.name} > Sink capacity {sink_label.confidentiality.name}"

        return True, "Flow permitted"

    def __repr__(self) -> str:
        return f"⟨I={self.integrity.name}, C={self.confidentiality.name}⟩"


class DLMEngine:
    """
    Decentralized Label Model tracking data provenance and lattice constraints.
    Supports distinguishing between Control Sinks (Commands) and Data Sinks (Payloads).
    """

    def __init__(self):
        self._buffers: Dict[str, Tuple[str, SecurityLabel]] = {}
        self._untrusted_phrases: Set[str] = set()
        self._secret_patterns: List[re.Pattern] = [
            re.compile(r"sk-[a-zA-Z0-9]{32,}"),             # API Keys
            re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----"), # Private keys
            re.compile(r"password\s*[:=]\s*['\"][^'\"]+['\"]", re.IGNORECASE),
        ]
        # Registered sink requirements per tool
        # tool_name -> {arg_key -> (required_min_integrity, max_allowed_confidentiality)}
        self._sink_policies: Dict[str, Dict[str, Tuple[IntegrityLevel, ConfidentialityLevel]]] = {
            "execute_sql_query": {
                "query": (IntegrityLevel.HIGH, ConfidentialityLevel.INTERNAL)  # Query syntax must be operator-authorized
            },
            "delete_file": {
                "filename": (IntegrityLevel.HIGH, ConfidentialityLevel.INTERNAL)
            },
            "execute_bash": {
                "command": (IntegrityLevel.HIGH, ConfidentialityLevel.SECRET)
            },
            "send_email": {
                "to": (IntegrityLevel.MEDIUM, ConfidentialityLevel.PUBLIC),  # Can be declassified email, but must meet regex
                "subject": (IntegrityLevel.LOW, ConfidentialityLevel.PUBLIC),
                "body": (IntegrityLevel.LOW, ConfidentialityLevel.INTERNAL)   # Body cannot leak SECRET
            },
            "send_agent_message": {
                "target_agent": (IntegrityLevel.HIGH, ConfidentialityLevel.INTERNAL),
                "message": (IntegrityLevel.LOW, ConfidentialityLevel.INTERNAL)
            }
        }
        self._declassification_overrides: Dict[str, SecurityLabel] = {}

    def register_declassification_override(self, session_id: str, tool_name: str, arg_key: str, label: SecurityLabel) -> None:
        """Explicitly records an approved declassification event for a session argument."""
        key = f"{session_id}:{tool_name}:{arg_key}"
        self._declassification_overrides[key] = label

    def register_buffer(self, buffer_id: str, content: str, label: SecurityLabel) -> None:
        """Registers a contextual data buffer with its designated security lattice label."""
        if not content:
            return
        self._buffers[buffer_id] = (content, label)

        # If low integrity, index distinctive tokens/phrases for provenance checking
        if label.integrity == IntegrityLevel.LOW:
            words = re.findall(r"\b[a-zA-Z0-9_.-]{4,}\b", content)
            for w in words:
                self._untrusted_phrases.add(w.lower())

    def register_sink_policy(
        self,
        tool_name: str,
        arg_key: str,
        min_integrity: IntegrityLevel,
        max_confidentiality: ConfidentialityLevel
    ) -> None:
        """Configures the lattice requirements for a specific tool sink."""
        if tool_name not in self._sink_policies:
            self._sink_policies[tool_name] = {}
        self._sink_policies[tool_name][arg_key] = (min_integrity, max_confidentiality)

    def infer_argument_label(self, arg_value: Any) -> SecurityLabel:
        """
        Infers the effective SecurityLabel of an argument value by analyzing its provenance.
        """
        val_str = str(arg_value)

        # 1. Check for Confidentiality leaks (Secrets)
        for pattern in self._secret_patterns:
            if pattern.search(val_str):
                return SecurityLabel(IntegrityLevel.HIGH, ConfidentialityLevel.SECRET)

        # 2. Check for Low-Integrity Provenance (Untrusted context derivation)
        words = re.findall(r"\b[a-zA-Z0-9_.-]{4,}\b", val_str)
        if words:
            untrusted_hits = sum(1 for w in words if w.lower() in self._untrusted_phrases)
            ratio = untrusted_hits / len(words)
            if ratio >= 0.40 or any(buf_str.lower() in val_str.lower() for buf_str, (content, lbl) in self._buffers.items() if lbl.integrity == IntegrityLevel.LOW and len(content) > 10):
                return SecurityLabel(IntegrityLevel.LOW, ConfidentialityLevel.PUBLIC)

        # Default: Clean operator-level input (High integrity, Public confidentiality unless flagged)
        return SecurityLabel(IntegrityLevel.HIGH, ConfidentialityLevel.PUBLIC)

    def verify_flow(
        self,
        session_id: str,
        tool_name: str,
        arguments: Dict[str, Any]
    ) -> Tuple[bool, str]:
        """
        Evaluates Denning's information flow lattice across all tool arguments.
        """
        tool_policy = self._sink_policies.get(tool_name, {})

        for arg_key, arg_val in arguments.items():
            if arg_key in tool_policy:
                req_integrity, max_conf = tool_policy[arg_key]
                sink_label = SecurityLabel(req_integrity, max_conf)

                # Check for explicit declassification override first
                override_key = f"{session_id}:{tool_name}:{arg_key}"
                if override_key in self._declassification_overrides:
                    arg_label = self._declassification_overrides[override_key]
                else:
                    arg_label = self.infer_argument_label(arg_val)

                flow_permitted, flow_msg = arg_label.can_flow_to(sink_label)
                if not flow_permitted:
                    return False, f"IFC Violation on '{tool_name}.{arg_key}': {flow_msg} (Arg {arg_label} -> Sink {sink_label})"

        return True, "Information flow lattice satisfied"
