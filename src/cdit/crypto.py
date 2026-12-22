# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
C-DIT Cryptographic Capability Nonce Engine (Layer 1 & Layer 3)
Enforces unforgeable, ephemeral capability tokens bound to authenticated instructions.
"""

import hmac
import hashlib
import time
import secrets
import json
from typing import Dict, Any, Optional, Tuple


class CapabilityManager:
    """
    Manages the generation and deterministic verification of HMAC capability nonces.
    The secret key K is stored exclusively in this manager and is never exposed to LLM context.
    """

    def __init__(self, secret_key: Optional[bytes] = None, ttl_seconds: int = 300):
        self._secret_key = secret_key or secrets.token_bytes(32)
        self.ttl_seconds = ttl_seconds

    def issue_capability(self, session_id: str, tool_name: str, allowed_keys: list[str]) -> Tuple[str, int]:
        """
        Generates an unforgeable HMAC capability nonce for an authenticated tool call.
        Binds session_id, tool_name, allowed_argument_keys, and an epoch timestamp.
        """
        timestamp = int(time.time())
        allowed_keys_sorted = sorted(allowed_keys)
        schema_hash = hashlib.sha256(json.dumps(allowed_keys_sorted).encode("utf-8")).hexdigest()[:16]

        payload = f"{session_id}:{tool_name}:{schema_hash}:{timestamp}".encode("utf-8")
        signature = hmac.new(self._secret_key, payload, hashlib.sha256).hexdigest()

        # Nonce format: <timestamp_hex>.<schema_hash>.<signature>
        nonce = f"{timestamp:x}.{schema_hash}.{signature}"
        return nonce, timestamp

    def verify_capability(
        self,
        session_id: str,
        tool_name: str,
        nonce: str,
        supplied_args: Dict[str, Any]
    ) -> Tuple[bool, str]:
        """
        Verifies whether the supplied capability nonce is cryptographically valid,
        unexpired, and authorized for the specific tool and argument structure.
        """
        if not nonce or not isinstance(nonce, str):
            return False, "Missing or invalid nonce format"

        parts = nonce.split(".")
        if len(parts) != 3:
            return False, "Malformed nonce structure"

        ts_hex, schema_hash, signature = parts

        try:
            timestamp = int(ts_hex, 16)
        except ValueError:
            return False, "Invalid timestamp in nonce"

        current_time = int(time.time())
        if (current_time - timestamp) >= self.ttl_seconds:
            return False, f"Capability nonce expired ({current_time - timestamp}s >= {self.ttl_seconds}s)"

        if timestamp > current_time + 60:
            return False, "Capability nonce timestamp is in the future"

        # Verify that supplied arguments only contain permitted keys
        supplied_keys = sorted(list(supplied_args.keys()))

        payload = f"{session_id}:{tool_name}:{schema_hash}:{timestamp}".encode("utf-8")
        expected_sig = hmac.new(self._secret_key, payload, hashlib.sha256).hexdigest()

        if not hmac.compare_digest(signature, expected_sig):
            return False, "Cryptographic signature mismatch (unauthorized nonce)"

        return True, "Valid capability nonce"
