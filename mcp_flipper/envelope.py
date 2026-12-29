"""The single §14.5 refusal envelope and the single confirm-phrase grammar.

Every refusal in the server is built here so the shape cannot drift between
`safety`, `flipper_manager`, and `server` (hardcoding-audit F5). The status of
a refusal is derived from its code via `CODE_TO_STATUS` (§14.6) wherever the
caller only knows the code, so the two stay in lockstep by construction.
"""

from typing import Any, Dict, Mapping, Optional

CONFIRM_PHRASE = "TRANSMIT"


# §14.6 code -> coarse status. `status` and `code` are separate fields: the
# code is precise, the status is the host-facing category.
CODE_TO_STATUS: Mapping[str, str] = {
    "safety_approval_required": "approval_required",
    "safety_blocked_band": "blocked_band",
    "safety_refused_input": "refused_input",
    "safety_read_only": "read_only_mode",
    "not_connected": "not_connected",
    "device_unresponsive": "not_connected",
    "timeout": "timeout",
    "invalid_parameter": "refused_input",
    "invalid_mode": "refused_input",
    "task_already_running": "refused_input",
    "internal_error": "refused_input",
    "daemon_unavailable": "daemon_unavailable",
    "daemon_protocol_mismatch": "daemon_protocol_mismatch",
    "daemon_disconnected": "daemon_disconnected",
    "device_busy": "device_busy",
    "device_unavailable": "device_unavailable",
    "task_busy": "device_busy",
}


def refusal(
    command: str,
    status: str,
    code: str,
    tier: Optional[str] = None,
    frequency_hz: Optional[int] = None,
    message: str = "",
    how_to_approve: Optional[str] = None,
) -> Dict[str, Any]:
    """The ONE builder of the §14.5 refusal envelope.

    `command` may be None when the refusal belongs to a batch rather than one
    command (§14.9); the key is still present, so callers can rely on the shape.
    """
    envelope: Dict[str, Any] = {
        "success": False,
        "status": status,
        "code": code,
        "tier": tier,
        "command": command,
        "frequency_hz": frequency_hz,
        "message": message,
    }
    if how_to_approve is not None:
        envelope["how_to_approve"] = how_to_approve
    return envelope


def refusal_for_code(
    command: str,
    code: str,
    tier: Optional[str] = None,
    frequency_hz: Optional[int] = None,
    message: str = "",
    how_to_approve: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a refusal, deriving `status` from `code` via §14.6."""
    return refusal(
        command,
        CODE_TO_STATUS[code],
        code,
        tier=tier,
        frequency_hz=frequency_hz,
        message=message,
        how_to_approve=how_to_approve,
    )


def confirm_phrase_ok(value: Optional[str], required: str = CONFIRM_PHRASE) -> bool:
    """Exact, case-sensitive match. `true`/`yes`/`transmit` are NOT the phrase."""
    return value == required
