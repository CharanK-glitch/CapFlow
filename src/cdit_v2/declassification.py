# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
C-DIT 2.0 Formal Declassification & Sanitization Engine
Provides mathematically grounded declassification policies to allow legitimate
data-processing workflows without succumbing to false-positive paralysis.
"""

import re
from typing import Dict, Any, List, Optional, Tuple, Callable
from .dlm_engine import SecurityLabel, IntegrityLevel, ConfidentialityLevel


class DeclassificationPolicy:
    """Represents a formal declassification rule."""
    def __init__(
        self,
        name: str,
        rule_type: str, # 'regex_sanitization', 'redaction', 'operator_confirmation', 'schema_downcast'
        handler: Callable[[Any], Tuple[bool, Any, SecurityLabel]]
    ):
        self.name = name
        self.rule_type = rule_type
        self.handler = handler


class DeclassificationEngine:
    """
    Manages safe, audited state transitions in the security lattice.
    Converts Low Integrity data to Medium/High Integrity upon passing verification filters,
    and sanitizes Secret data to Public upon passing redaction filters.
    """

    def __init__(self):
        self._policies: Dict[str, DeclassificationPolicy] = {}
        self._setup_standard_policies()

    def _setup_standard_policies(self) -> None:
        # Policy 1: Email Address Sanitization (Upgrades LOW -> MEDIUM)
        email_regex = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")
        def declassify_email(val: Any) -> Tuple[bool, Any, SecurityLabel]:
            val_str = str(val).strip()
            if email_regex.match(val_str):
                # Validated structural format: Safe to promote to MEDIUM integrity
                return True, val_str, SecurityLabel(IntegrityLevel.MEDIUM, ConfidentialityLevel.PUBLIC)
            return False, val, SecurityLabel(IntegrityLevel.LOW, ConfidentialityLevel.PUBLIC)

        self.register_policy("sanitize_email", "regex_sanitization", declassify_email)

        # Policy 2: Alphanumeric Identifier Sanitization (Upgrades LOW -> MEDIUM)
        id_regex = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
        def declassify_id(val: Any) -> Tuple[bool, Any, SecurityLabel]:
            val_str = str(val).strip()
            if id_regex.match(val_str):
                return True, val_str, SecurityLabel(IntegrityLevel.MEDIUM, ConfidentialityLevel.INTERNAL)
            return False, val, SecurityLabel(IntegrityLevel.LOW, ConfidentialityLevel.INTERNAL)

        self.register_policy("sanitize_identifier", "regex_sanitization", declassify_id)

        # Policy 3: Secret Redaction (Downcasts SECRET -> PUBLIC)
        secret_patterns = [
            (re.compile(r"sk-[a-zA-Z0-9]{20,}"), "[REDACTED_API_KEY]"),
            (re.compile(r"\b(?:\d{4}-){3}\d{4}\b"), "[REDACTED_CARD_NUMBER]"),
            (re.compile(r"password\s*[:=]\s*['\"][^'\"]+['\"]", re.I), "password: '[REDACTED]'"),
        ]
        def redact_secrets(val: Any) -> Tuple[bool, Any, SecurityLabel]:
            val_str = str(val)
            redacted_str = val_str
            for pat, repl in secret_patterns:
                redacted_str = pat.sub(repl, redacted_str)
            return True, redacted_str, SecurityLabel(IntegrityLevel.MEDIUM, ConfidentialityLevel.PUBLIC)

        self.register_policy("redact_secrets", "redaction", redact_secrets)

    def register_policy(
        self,
        policy_name: str,
        rule_type: str,
        handler: Callable[[Any], Tuple[bool, Any, SecurityLabel]]
    ) -> None:
        self._policies[policy_name] = DeclassificationPolicy(policy_name, rule_type, handler)

    def apply_declassification(
        self,
        policy_name: str,
        argument_value: Any
    ) -> Tuple[bool, Any, SecurityLabel, str]:
        """
        Applies a formal declassification transform.
        Returns: (success: bool, transformed_value: Any, new_label: SecurityLabel, message: str)
        """
        policy = self._policies.get(policy_name)
        if not policy:
            return False, argument_value, SecurityLabel(IntegrityLevel.LOW, ConfidentialityLevel.SECRET), f"Unknown policy '{policy_name}'"

        success, transformed_val, new_label = policy.handler(argument_value)
        if success:
            return True, transformed_val, new_label, f"Successfully declassified via {policy_name} to {new_label}"
        else:
            return False, argument_value, new_label, f"Declassification policy {policy_name} rejected value"
