"""Shared result helpers for typed tools.

Kept out of `server.py` so a typed tool module can build an MCP result without
importing the server (and its startup connection) and without a cycle.
"""

import json
from typing import Any, Dict, Optional

from mcp.types import CallToolResult, TextContent

from envelope import refusal_for_code


def json_result(payload: Any, is_error: bool = False) -> CallToolResult:
    return CallToolResult(
        is_error=is_error,
        content=[TextContent(type="text", text=json.dumps(payload, indent=2))],
        structured_content=payload if isinstance(payload, dict) else {"result": payload},
    )


def invalid(command: str, message: str, **fields: Any) -> CallToolResult:
    body = refusal_for_code(command, "invalid_parameter", message=message)
    body.update(fields)
    return json_result(body, is_error=True)


def not_connected(command: str) -> CallToolResult:
    return json_result(
        refusal_for_code(
            command,
            "not_connected",
            message="Device not connected. Use reconnect.",
        ),
        is_error=True,
    )


def manager_failed(result: Dict[str, Any]) -> bool:
    if result.get("success") is False:
        return True
    if result.get("status") in ("refused_input", "not_connected", "error"):
        return True
    # Transport success is not command success: an answered device can still
    # report a failed postcondition, and a missing transport answer is failure.
    if result.get("command_ok") is False:
        return True
    if result.get("transport_ok") is False:
        return True
    return False


def run_bounded(
    deps: Any,
    command: str,
    allow_transmit: bool = False,
    confirm: Optional[str] = None,
) -> CallToolResult:
    if not deps.manager.is_connected():
        return not_connected(command)
    results = deps.manager.execute_commands(
        [command], allow_transmit=allow_transmit, confirm=confirm
    )
    if not results:
        return invalid(command, "No command was executed.")
    entry = results[0]
    return json_result(entry, is_error=manager_failed(entry))


def run_stream(
    deps: Any,
    command: str,
    allow_transmit: bool = False,
    confirm: Optional[str] = None,
    max_duration_s: Optional[float] = None,
) -> CallToolResult:
    if not deps.manager.is_connected():
        return not_connected(command)
    result = deps.manager.start_task(
        command,
        allow_transmit=allow_transmit,
        confirm=confirm,
        max_duration_s=max_duration_s,
    )
    return json_result(result, is_error=manager_failed(result))


__all__ = [
    "invalid",
    "json_result",
    "manager_failed",
    "not_connected",
    "run_bounded",
    "run_stream",
]
