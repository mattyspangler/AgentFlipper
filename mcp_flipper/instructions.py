"""Model-facing server instructions, derived from one config read (D4-19/D5-28).

A pure function of `config`, called once at startup, never re-read at call
time. The text states the rules and the modes that actually hold for this
deployment; the live values (grants, bands, flags) stay authoritative in
`flipper://safety-policy`, so nothing here duplicates state that could drift.
"""

from typing import Any, Dict, List

from envelope import CONFIRM_PHRASE
from safety import GATED_TIERS
from tiers import TIER_ORDER

# Rule text is static: it describes invariants of the gate, not this process's
# state. Mode lines below are the only deployment-varying sentences.
_PREAMBLE = (
    "Flipper Zero CLI control. Full command reference: flipper://cli-docs. "
    "Current safety policy, grants and modes: flipper://safety-policy. "
    "Use reconnect if not connected."
)


def _safety(config: Dict[str, Any]) -> Dict[str, Any]:
    return config.get("safety") or {}


def instructions_for(config: Dict[str, Any]) -> str:
    """Return static rule text plus only the mode lines true for this config."""
    safety = _safety(config)
    approval = safety.get("approval") or {}
    mode = approval.get("mode", "manual")
    read_only = bool(safety.get("read_only"))

    gated = " / ".join(t for t in TIER_ORDER if t in GATED_TIERS)
    ungated = " / ".join(t for t in TIER_ORDER if t not in GATED_TIERS)

    lines: List[str] = [_PREAMBLE]
    lines.append(f"{ungated} commands run without approval; {gated} commands are gated.")

    if read_only:
        lines.append(
            "Read-only mode is ON: every gated command is refused regardless of "
            "approval, and only read-tier commands are allowed; mutate is refused too."
        )
    else:
        lines.append("Read-only mode is OFF: gated commands can be approved.")

    if mode == "auto":
        lines.append(
            "Approval mode: auto. A batch may contain any number of gated "
            "commands under one allow_transmit + confirm approval."
        )
    else:
        lines.append(
            "Approval mode: manual. A batch may contain at most one gated "
            "command; split the batch or switch to auto to bundle."
        )

    # Only describe the one-time path when the gate can actually take it: in
    # read-only mode every gated tier is refused before approval is read.
    if not read_only:
        if approval.get("one_time_allowed", True) is False:
            lines.append(
                "One-time approval is disabled: gated commands need a config.yaml "
                "grant (human_authorized or blocked_band_overrides)."
            )
        elif approval.get("require_confirm_phrase", True):
            lines.append(
                f"One-time approval needs allow_transmit=true and confirm='{CONFIRM_PHRASE}'."
            )
        else:
            lines.append("One-time approval needs only allow_transmit=true.")

    lines.append(
        "Typed tools are primary (subghz_tx, ir_tx, rfid_read, storage_list, ...); "
        "raw_command is the passthrough for the long tail and new firmware. "
        "capture runs one raw command for a bounded window; scan_start starts a "
        "streaming command and returns a task_id."
    )
    if not read_only:
        lines.append(
            "Streaming duration: a one-time human-approved start has no standing default. "
            "A standing_tx-authorized stream uses gated_stream_standing_max_s as a "
            "default; pass max_duration_s to extend it — only an operator ceiling is a "
            "hard limit."
        )
    lines.append(
        "validate reports what a call would do; pass the same "
        "allow_transmit/confirm you intend to use."
    )
    return " ".join(lines)
