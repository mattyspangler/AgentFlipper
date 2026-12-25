"""Model-facing server instructions, derived from one config read (D4-19/D5-28).

A pure function of `config`, called once at startup, never re-read at call
time. The text states the rules and modes that actually hold for this
deployment; live grants and bands stay authoritative in
`flipper://safety-policy`.
"""

from typing import Any, Dict, List

from envelope import CONFIRM_PHRASE
from safety import GATED_TIERS
from tiers import TIER_ORDER

_PREAMBLE = (
    "Flipper Zero CLI control. Typed tools first; raw_command for the long tail. "
    "Safety policy: flipper://safety-policy. Runtime capabilities: "
    "flipper://capabilities/current. CLI prose: flipper://cli-docs "
    "(firmware-dependent; runtime usage wins)."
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
    if read_only:
        lines.append("Read commands run without approval; mutate and gated effects are refused.")
    else:
        lines.append(f"{ungated} commands run without approval; {gated} are gated.")
    lines.append("One device call at a time; poll scan tasks and stop them before another call.")
    lines.append("Debug-off usage is incomplete; never infer a command is absent from it.")
    lines.append(
        'Usage:, illegal option, Cmd list:, and command_ok:false are failures; '
        "success alone is not proof."
    )
    lines.append("Use exact firmware spelling; multi-word verbs use underscores.")
    lines.append("Debug-gated commands require sysctl_debug(on=True); never enable debug automatically.")
    lines.append("Use validate for a dry run; it never executes. Use capabilities for current debug-off usage.")
    lines.append(
        "Observe commands (subghz rx, rx_raw, rx_carrier) are passive. Restricted "
        "receive is refused; sensitive receive is allowed and flagged. Emit, "
        "spoof, and destroy are gated."
    )
    lines.append(
        "Never transmit without human approval; do not auto-approve or retry a "
        "gated refusal with different flags. A concrete emit frequency outside "
        "allowed_tx_bands or human_authorized is hard-refused; one-time approval "
        "cannot override it. Do not reboot or power off unless the operator asks."
    )
    lines.append("Reconnect when the device reports not_connected.")

    if read_only:
        lines.append(
            "Read-only mode is ON: observe is allowed; emit/spoof/destroy and "
            "mutate are refused regardless of approval."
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
            "command; split the batch or switch to auto."
        )

    if not read_only:
        if approval.get("one_time_allowed", True) is False:
            lines.append(
                "One-time approval is disabled: gated commands need a config.yaml "
                "grant."
            )
        elif approval.get("require_confirm_phrase", True):
            lines.append(
                f"One-time approval needs allow_transmit=true and confirm='{CONFIRM_PHRASE}'."
            )
        else:
            lines.append("One-time approval needs only allow_transmit=true.")
    return "\n".join(lines)
