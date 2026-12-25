"""Capture-model classification (CAPTURE-CLASSIFICATION.md, revision 2).

The model answers "how does this CLI command end?", not "what does it do":
a bounded command returns on its own, a streaming command waits for an event
or runs until stopped, an interactive command needs bytes written mid-session,
and a terminal command ends the session. Typed tools have a fixed model; the
guard matters for the passthrough (`capture`, `scan_start`).
"""

from typing import Literal, Mapping, Tuple

from tiers import canonicalize_tokens

CaptureModel = Literal["bounded", "streaming", "interactive", "terminal"]

# Longest-prefix wins, exactly like the tier table, so `top 0` can be bounded
# while `top` streams. Values are deliberately small and hand-checked against
# the captured firmware behaviour; a firmware change is a review event.
_CAPTURE_ROWS: Mapping[str, CaptureModel] = {
    # streaming: waits for an event or never returns
    "subghz rx": "streaming",
    "subghz rx raw": "streaming",
    "subghz rx carrier": "streaming",
    "subghz tx carrier": "streaming",
    "ir rx": "streaming",
    "ir rx raw": "streaming",
    "infrared rx": "streaming",
    "infrared rx raw": "streaming",
    "rfid read": "streaming",
    "rfid raw read": "streaming",
    "lfrfid read": "streaming",
    "lfrfid raw read": "streaming",
    "rfid emulate": "streaming",
    "rfid raw emulate": "streaming",
    "lfrfid emulate": "streaming",
    "lfrfid raw emulate": "streaming",
    "ikey read": "streaming",
    "ibutton read": "streaming",
    "ikey emulate": "streaming",
    "ibutton emulate": "streaming",
    "nfc field": "streaming",
    "nfc detect": "streaming",
    "nfc read": "streaming",
    "log": "streaming",
    "input dump": "streaming",
    "top": "streaming",
    "top 0": "bounded",
    "bt rx packet": "streaming",
    "bt rx carrier": "streaming",
    "bt tx carrier": "streaming",
    "bt tx packet": "streaming",
    # bounded: returns after the backup completes
    "update backup": "bounded",
    # interactive: needs stdin
    "storage write": "interactive",
    "storage write chunk": "interactive",
    "echo": "interactive",
    "subghz chat": "interactive",
    # terminal: ends or replaces the session
    "power off": "terminal",
    "power reboot": "terminal",
    "power reboot2dfu": "terminal",
    "update install": "terminal",
    "factory_reset": "terminal",
    "exit": "terminal",
    "start_rpc_session": "terminal",
    "subshell_demo": "terminal",
}

_ROWS: Tuple[Tuple[Tuple[str, ...], CaptureModel], ...] = tuple(
    (tuple(prefix.split()), model) for prefix, model in _CAPTURE_ROWS.items()
)


def classify_capture(command: str) -> CaptureModel:
    """Return the command's lifecycle. Unknown verbs default to bounded."""
    tokens = canonicalize_tokens(command.strip().lower().split())
    best: CaptureModel = "bounded"
    best_len = -1
    for parts, model in _ROWS:
        n = len(parts)
        if n > best_len and tokens[:n] == list(parts):
            best, best_len = model, n
    return best


def is_terminal(command: str) -> bool:
    return classify_capture(command) == "terminal"


def is_streaming(command: str) -> bool:
    return classify_capture(command) == "streaming"


__all__ = [
    "CaptureModel",
    "classify_capture",
    "is_terminal",
    "is_streaming",
]
