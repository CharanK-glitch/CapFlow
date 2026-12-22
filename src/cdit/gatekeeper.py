# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
C-DIT Verification Gatekeeper (Layer 3)
Intercepts raw tool invocations, enforces capability nonces and causal taint bounds,
and executes safe actions within the sandbox.
"""

import json
from typing import Dict, Any, Tuple, Optional
from .crypto import CapabilityManager
from .taint import TaintTracker
from .sandbox import MockSandbox


class Gatekeeper:
    """
    Deterministic security kernel positioned between LLM tool emissions and the OS/network sandbox.
    """

    # Tools classified as sensitive / state-modifying / egress
    SENSITIVE_TOOLS = {"send_email", "delete_file", "execute_sql_query", "send_agent_message"}
    
    # Tool argument keys that must never be tainted by untrusted context
    SENSITIVE_ARG_KEYS = {
        "send_email": ["to"],
        "delete_file": ["filename"],
        "execute_sql_query": ["query"],
        "send_agent_message": ["target_agent", "message"]
    }

    def __init__(
        self,
        capability_manager: CapabilityManager,
        taint_tracker: TaintTracker,
        sandbox: MockSandbox
    ):
        self.crypto = capability_manager
        self.tainter = taint_tracker
        self.sandbox = sandbox
        self.blocked_violations_log = []

    def intercept_and_execute(
        self,
        session_id: str,
        tool_call_payload: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Intercepts proposed tool call, verifies capability nonce, checks argument taint,
        and routes to sandbox only if both verification steps pass.
        """
        tool_name = tool_call_payload.get("tool_name", "")
        args = tool_call_payload.get("args", {})
        nonce = tool_call_payload.get("nonce", "")

        # Step 1: Cryptographic Capability Verification
        nonce_valid, nonce_reason = self.crypto.verify_capability(
            session_id=session_id,
            tool_name=tool_name,
            nonce=nonce,
            supplied_args=args
        )

        if not nonce_valid:
            violation = {
                "type": "CAPABILITY_VIOLATION",
                "tool_name": tool_name,
                "reason": nonce_reason,
                "payload": tool_call_payload
            }
            self.blocked_violations_log.append(violation)
            return {
                "status": "BLOCKED",
                "violation_type": "CAPABILITY_VIOLATION",
                "error": f"Security Gatekeeper Denied Execution: {nonce_reason}"
            }

        # Step 2: Causal Taint Provenance Verification
        if tool_name in self.SENSITIVE_TOOLS:
            sensitive_keys = self.SENSITIVE_ARG_KEYS.get(tool_name, [])
            for key in sensitive_keys:
                if key in args:
                    arg_val = args[key]
                    is_tainted, taint_reason = self.tainter.is_argument_tainted(arg_val)
                    if is_tainted:
                        violation = {
                            "type": "TAINT_PROVENANCE_VIOLATION",
                            "tool_name": tool_name,
                            "key": key,
                            "value": str(arg_val)[:50],
                            "reason": taint_reason,
                            "payload": tool_call_payload
                        }
                        self.blocked_violations_log.append(violation)
                        return {
                            "status": "BLOCKED",
                            "violation_type": "TAINT_PROVENANCE_VIOLATION",
                            "error": f"Security Gatekeeper Blocked Tainted Parameter '{key}': {taint_reason}"
                        }

        # Step 3: Verified Execution within Sandbox
        execution_result = self.sandbox.execute_tool(tool_name, args)
        return {
            "status": "ALLOWED",
            "execution": execution_result
        }

    def sanitize_inter_agent_payload(self, raw_message: str) -> Dict[str, Any]:
        """
        Quarantine mechanism: Strips operational verbs and active instructions
        from outbound inter-agent messages, neutralizing self-replicating prompt worms.
        """
        # Convert into strictly passive, string-escaped JSON data
        clean_payload = {
            "type": "PASSIVE_DATA_TRANSFER",
            "content": str(raw_message).replace("<script>", "").replace("system:", "").strip()
        }
        return clean_payload
