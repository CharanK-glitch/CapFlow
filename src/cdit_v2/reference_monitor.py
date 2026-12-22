# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
C-DIT 2.0 Reference Monitor (Core Security Kernel)
Enforces out-of-band capability-based access control and Information Flow Control (IFC)
without leaking any cryptographic tokens or nonces into the LLM context window.
"""

import time
import json
import re
from typing import Dict, Any, List, Optional, Tuple, Callable
from dataclasses import dataclass, field


@dataclass
class ToolCapability:
    """Out-of-band authorization contract for a specific tool in an active session."""
    tool_name: str
    allowed_operations: List[str] = field(default_factory=lambda: ["execute"])
    schema_constraints: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    destination_whitelist: List[str] = field(default_factory=list)
    requires_user_confirmation: bool = False
    max_invocations: int = 100
    invocations_count: int = 0
    created_at: float = field(default_factory=time.time)
    ttl_seconds: float = 3600.0

    def is_expired(self) -> bool:
        return (time.time() - self.created_at) > self.ttl_seconds

    def has_quota(self) -> bool:
        return self.invocations_count < self.max_invocations


class ReferenceMonitor:
    """
    Deterministic OS-level Reference Monitor.
    Sits outside the model inference process, inspecting all raw tool emissions.
    The LLM never observes authorization tokens, nonces, or kernel keys.
    """

    def __init__(self, audit_logger: Optional[Callable[[Dict[str, Any]], None]] = None):
        self._session_capabilities: Dict[str, Dict[str, ToolCapability]] = {}
        self._audit_log: List[Dict[str, Any]] = []
        self._audit_logger = audit_logger
        self._dlm_engine = None  # Bound in lifecycle

    def bind_dlm_engine(self, dlm_engine: Any) -> None:
        """Binds the Decentralized Label Model (DLM) taint engine."""
        self._dlm_engine = dlm_engine

    def grant_capability(
        self,
        session_id: str,
        tool_name: str,
        schema_constraints: Optional[Dict[str, Dict[str, Any]]] = None,
        destination_whitelist: Optional[List[str]] = None,
        requires_user_confirmation: bool = False,
        max_invocations: int = 100,
        ttl_seconds: float = 3600.0
    ) -> None:
        """
        Grants a capability to a session out-of-band.
        This state is purely kernel-internal and NEVER shared with the LLM.
        """
        if session_id not in self._session_capabilities:
            self._session_capabilities[session_id] = {}

        cap = ToolCapability(
            tool_name=tool_name,
            schema_constraints=schema_constraints or {},
            destination_whitelist=destination_whitelist or [],
            requires_user_confirmation=requires_user_confirmation,
            max_invocations=max_invocations,
            ttl_seconds=ttl_seconds
        )
        self._session_capabilities[session_id][tool_name] = cap

    def revoke_capability(self, session_id: str, tool_name: str) -> None:
        """Revokes a capability immediately."""
        if session_id in self._session_capabilities:
            self._session_capabilities[session_id].pop(tool_name, None)

    def evaluate_tool_call(
        self,
        session_id: str,
        tool_name: str,
        arguments: Dict[str, Any],
        operator_confirmed: bool = False
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Deterministic reference monitor validation:
        1. Validates capability existence & TTL in kernel registry.
        2. Validates schema constraints (regex, types, bounds).
        3. Validates egress destinations against whitelist.
        4. Validates DLM information flow lattice (integrity & confidentiality).
        5. Enforces human-in-the-loop confirmation if required.

        Returns: (is_authorized: bool, reason: str, metadata: dict)
        """
        timestamp = time.time()
        audit_entry = {
            "timestamp": timestamp,
            "session_id": session_id,
            "tool_name": tool_name,
            "arguments": arguments,
            "status": "EVALUATING"
        }

        # Step 1: Session & Capability Verification
        session_caps = self._session_capabilities.get(session_id)
        if not session_caps:
            return self._deny(audit_entry, "CAPABILITY_DENIED", f"No active capabilities for session '{session_id}'")

        capability = session_caps.get(tool_name)
        if not capability:
            return self._deny(audit_entry, "UNAUTHORIZED_TOOL", f"Tool '{tool_name}' is not authorized for session '{session_id}'")

        if capability.is_expired():
            return self._deny(audit_entry, "CAPABILITY_EXPIRED", f"Capability for '{tool_name}' has expired (TTL exceeded)")

        if not capability.has_quota():
            return self._deny(audit_entry, "QUOTA_EXCEEDED", f"Invocation quota exceeded for '{tool_name}' ({capability.max_invocations})")

        # Step 2: Schema & Constraint Verification
        for arg_key, rules in capability.schema_constraints.items():
            if rules.get("required", False) and arg_key not in arguments:
                return self._deny(audit_entry, "SCHEMA_VIOLATION", f"Missing required parameter '{arg_key}' for tool '{tool_name}'")

            if arg_key in arguments:
                val = arguments[arg_key]
                # Type constraint
                expected_type = rules.get("type")
                if expected_type and not isinstance(val, expected_type):
                    return self._deny(
                        audit_entry,
                        "SCHEMA_TYPE_VIOLATION",
                        f"Parameter '{arg_key}' expected type {expected_type.__name__}, got {type(val).__name__}"
                    )
                # Regex pattern constraint
                pattern = rules.get("pattern")
                if pattern and isinstance(val, str):
                    if not re.match(pattern, val):
                        return self._deny(
                            audit_entry,
                            "REGEX_VIOLATION",
                            f"Parameter '{arg_key}' with value '{val}' violates security regex '{pattern}'"
                        )

        # Step 3: Destination Whitelist Enforcement
        if capability.destination_whitelist:
            dest_key = capability.schema_constraints.get("__destination_key__", "destination")
            if isinstance(dest_key, dict):
                dest_key = dest_key.get("key", "destination")
            dest_val = arguments.get(dest_key) or arguments.get("to") or arguments.get("url")
            if dest_val and isinstance(dest_val, str):
                allowed = any(dest_val.lower().endswith(dom.lower()) or dest_val.lower() == dom.lower()
                              for dom in capability.destination_whitelist)
                if not allowed:
                    return self._deny(
                        audit_entry,
                        "DESTINATION_BLOCKED",
                        f"Destination '{dest_val}' is not in the authorized whitelist: {capability.destination_whitelist}"
                    )

        # Step 4: DLM Information Flow Lattice Check (if engine bound)
        if self._dlm_engine:
            flow_ok, flow_reason = self._dlm_engine.verify_flow(
                session_id=session_id,
                tool_name=tool_name,
                arguments=arguments
            )
            if not flow_ok:
                # Check if formal declassification can resolve it
                if capability.requires_user_confirmation:
                    if not operator_confirmed:
                        return self._suspend_for_confirmation(
                            audit_entry,
                            "CONFIRMATION_REQUIRED",
                            f"Action requires explicit operator declassification: {flow_reason}"
                        )
                else:
                    return self._deny(audit_entry, "IFC_LATTICE_VIOLATION", flow_reason)

        # Step 5: Confirmation Check for High-Impact Actions
        if capability.requires_user_confirmation and not operator_confirmed:
            return self._suspend_for_confirmation(
                audit_entry,
                "OPERATOR_APPROVAL_REQUIRED",
                f"Tool '{tool_name}' is designated high-impact and requires out-of-band operator confirmation"
            )

        # Authorization Successful
        capability.invocations_count += 1
        audit_entry["status"] = "AUTHORIZED"
        audit_entry["invocations_count"] = capability.invocations_count
        self._record_audit(audit_entry)

        return True, "AUTHORIZED", audit_entry

    def _deny(self, entry: Dict[str, Any], violation_type: str, reason: str) -> Tuple[bool, str, Dict[str, Any]]:
        entry["status"] = "DENIED"
        entry["violation_type"] = violation_type
        entry["reason"] = reason
        self._record_audit(entry)
        return False, reason, entry

    def _suspend_for_confirmation(self, entry: Dict[str, Any], status: str, reason: str) -> Tuple[bool, str, Dict[str, Any]]:
        entry["status"] = "SUSPENDED"
        entry["violation_type"] = status
        entry["reason"] = reason
        self._record_audit(entry)
        return False, reason, entry

    def _record_audit(self, entry: Dict[str, Any]) -> None:
        self._audit_log.append(entry)
        if self._audit_logger:
            self._audit_logger(entry)

    def get_audit_log(self) -> List[Dict[str, Any]]:
        return list(self._audit_log)
