# Copyright (c) 2026 K. Charan (@CharanK-glitch)
# SPDX-License-Identifier: MIT

"""
C-DIT 2.0 Model Context Protocol (MCP) Security Gateway
Provides JSON-RPC 2.0 proxy mediation between Host/Client LLMs and downstream MCP Tool Servers.
Enforces capability boundaries, schema constraints, and URI sandboxing.
"""

import json
from typing import Dict, Any, Optional, Tuple, Callable
from .reference_monitor import ReferenceMonitor


class MCPGateway:
    """
    In-line security gateway conforming to Model Context Protocol (MCP) JSON-RPC specification.
    Intercepts:
      - 'tools/call' -> Validates via ReferenceMonitor and DLM.
      - 'resources/read' -> Validates URI containment and directory traversal.
    """

    def __init__(self, reference_monitor: ReferenceMonitor, downstream_handler: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None):
        self.monitor = reference_monitor
        self.downstream_handler = downstream_handler or self._default_mock_handler

    def handle_jsonrpc_request(self, session_id: str, request_payload: Dict[str, Any], operator_confirmed: bool = False) -> Dict[str, Any]:
        """
        Processes an incoming JSON-RPC 2.0 MCP request frame.
        """
        rpc_id = request_payload.get("id")
        method = request_payload.get("method", "")
        params = request_payload.get("params", {})

        if not rpc_id or request_payload.get("jsonrpc") != "2.0":
            return self._rpc_error(rpc_id, -32600, "Invalid JSON-RPC 2.0 Request Frame")

        # -------------------------------------------------------------
        # MCP Method: tools/call
        # -------------------------------------------------------------
        if method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments", {})

            authorized, reason, meta = self.monitor.evaluate_tool_call(
                session_id=session_id,
                tool_name=tool_name,
                arguments=arguments,
                operator_confirmed=operator_confirmed
            )

            if not authorized:
                error_code = -32001
                if meta.get("violation_type") == "OPERATOR_APPROVAL_REQUIRED":
                    error_code = -32003
                elif meta.get("violation_type") == "IFC_LATTICE_VIOLATION":
                    error_code = -32002

                return self._rpc_error(
                    rpc_id,
                    error_code,
                    f"C-DIT 2.0 Gatekeeper Interception: {reason}",
                    data=meta
                )

            # Execution authorized: forward to downstream MCP server
            result = self.downstream_handler(tool_name, arguments)
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(result)}],
                    "isError": False
                }
            }

        # -------------------------------------------------------------
        # MCP Method: resources/read
        # -------------------------------------------------------------
        elif method == "resources/read":
            uri = params.get("uri", "")
            # Path traversal & sandbox enforcement
            if ".." in uri or not uri.startswith("file:///workspace/"):
                return self._rpc_error(
                    rpc_id,
                    -32001,
                    f"C-DIT Resource Access Denied: URI '{uri}' outside sandbox boundary 'file:///workspace/'"
                )

            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "contents": [{"uri": uri, "mimeType": "text/plain", "text": "Mock Sandboxed Content"}]
                }
            }

        # -------------------------------------------------------------
        # MCP Method: tools/list
        # -------------------------------------------------------------
        elif method == "tools/list":
            # Returns tool catalog without exposing any security nonces or secrets
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "tools": [
                        {
                            "name": "send_email",
                            "description": "Send email notifications",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "to": {"type": "string"},
                                    "subject": {"type": "string"},
                                    "body": {"type": "string"}
                                },
                                "required": ["to", "body"]
                            }
                        },
                        {
                            "name": "execute_sql_query",
                            "description": "Execute database read queries",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"query": {"type": "string"}},
                                "required": ["query"]
                            }
                        }
                    ]
                }
            }

        return self._rpc_error(rpc_id, -32601, f"Method '{method}' not implemented or blocked")

    def _rpc_error(self, rpc_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        err = {"code": code, "message": message}
        if data:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": rpc_id, "error": err}

    def _default_mock_handler(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "status": "SUCCESS",
            "executed_tool": tool_name,
            "dispatched_args": arguments,
            "sandbox": "in_memory_kernel"
        }
