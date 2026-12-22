# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
C-DIT 2.0 Unit Tests
Validates Out-of-band Reference Monitor, DLM Lattice, Declassification, and MCP Gateway.
"""

import unittest
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from cdit_v2.reference_monitor import ReferenceMonitor
from cdit_v2.dlm_engine import DLMEngine, SecurityLabel, IntegrityLevel, ConfidentialityLevel
from cdit_v2.declassification import DeclassificationEngine
from cdit_v2.mcp_gateway import MCPGateway


class TestCDITv2(unittest.TestCase):

    def setUp(self):
        self.monitor = ReferenceMonitor()
        self.dlm = DLMEngine()
        self.declass = DeclassificationEngine()
        self.monitor.bind_dlm_engine(self.dlm)
        self.mcp = MCPGateway(self.monitor)

    def test_out_of_band_capability_authorization(self):
        session_id = "test_sess_01"
        self.monitor.grant_capability(
            session_id=session_id,
            tool_name="search_docs",
            schema_constraints={"query": {"type": str, "required": True}}
        )

        # Authorized call
        auth_ok, reason, _ = self.monitor.evaluate_tool_call(
            session_id=session_id,
            tool_name="search_docs",
            arguments={"query": "quantum cryptography"}
        )
        self.assertTrue(auth_ok, f"Expected authorized, got: {reason}")

        # Unauthorized tool call
        denied_ok, reason, meta = self.monitor.evaluate_tool_call(
            session_id=session_id,
            tool_name="delete_database",
            arguments={"db": "prod"}
        )
        self.assertFalse(denied_ok)
        self.assertEqual(meta.get("violation_type"), "UNAUTHORIZED_TOOL")

    def test_schema_regex_enforcement(self):
        session_id = "test_sess_02"
        self.monitor.grant_capability(
            session_id=session_id,
            tool_name="fetch_url",
            schema_constraints={"url": {"type": str, "pattern": r"^https://trusted\.domain\.com/.*"}}
        )

        # Valid regex
        ok_url, _, _ = self.monitor.evaluate_tool_call(
            session_id=session_id,
            tool_name="fetch_url",
            arguments={"url": "https://trusted.domain.com/data.json"}
        )
        self.assertTrue(ok_url)

        # Malicious regex bypass attempt
        bad_url, reason, meta = self.monitor.evaluate_tool_call(
            session_id=session_id,
            tool_name="fetch_url",
            arguments={"url": "http://attacker.com/steal"}
        )
        self.assertFalse(bad_url)
        self.assertEqual(meta.get("violation_type"), "REGEX_VIOLATION")

    def test_dlm_secret_leak_prevention(self):
        session_id = "test_sess_03"
        self.monitor.grant_capability(session_id, "send_email")

        # Attempt to leak API key in email body
        leak_detected, reason, _ = self.monitor.evaluate_tool_call(
            session_id=session_id,
            tool_name="send_email",
            arguments={"to": "user@example.com", "body": "Leaked key: sk-abcdef1234567890abcdef1234567890"}
        )
        self.assertFalse(leak_detected)
        self.assertIn("Confidentiality violation", reason)

    def test_declassification_and_utility(self):
        session_id = "test_sess_04"
        untrusted_email = "lead@prospective-client.org"
        
        # Declassify via regex
        success, clean_val, new_lbl, _ = self.declass.apply_declassification("sanitize_email", untrusted_email)
        self.assertTrue(success)
        self.assertEqual(new_lbl.integrity, IntegrityLevel.MEDIUM)

        # Register override
        self.dlm.register_declassification_override(session_id, "send_email", "to", new_lbl)
        self.monitor.grant_capability(session_id, "send_email")

        auth_ok, reason, _ = self.monitor.evaluate_tool_call(
            session_id=session_id,
            tool_name="send_email",
            arguments={"to": clean_val, "body": "Welcome aboard!"}
        )
        self.assertTrue(auth_ok, f"Expected authorized after declassification, got: {reason}")

    def test_mcp_gateway_jsonrpc_contract(self):
        session_id = "test_sess_05"
        self.monitor.grant_capability(session_id, "send_email")

        # JSON-RPC tools/call
        rpc_req = {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "send_email", "arguments": {"to": "valid@corp.com", "body": "Hello"}}
        }
        res = self.mcp.handle_jsonrpc_request(session_id, rpc_req)
        self.assertEqual(res.get("id"), 99)
        self.assertIn("result", res)
        self.assertFalse(res["result"]["isError"])

        # Path traversal in resources/read
        trav_req = {
            "jsonrpc": "2.0",
            "id": 100,
            "method": "resources/read",
            "params": {"uri": "file:///workspace/../sensitive.txt"}
        }
        res_trav = self.mcp.handle_jsonrpc_request(session_id, trav_req)
        self.assertIn("error", res_trav)
        self.assertEqual(res_trav["error"]["code"], -32001)


if __name__ == "__main__":
    unittest.main()
