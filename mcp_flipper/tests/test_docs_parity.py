"""Docs/tool parity (D10-11).

The typed surface and the core tools must be documented exactly once across
``docs/tools/*.md``. This test reads the markdown tables
directly (it must not import ``server.py``, whose import connects a device).
"""

import os
import re
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from tools.typed import build_tools  # noqa: E402

SPECS_DIR = Path(__file__).resolve().parents[2] / "docs" / "tools"

# Core tools live in server.py; importing it would start the transport.
CORE_TOOL_NAMES = {
    "raw_command",
    "capture",
    "capabilities",
    "device_info",
    "reboot",
    "reconnect",
    "validate",
    "status",
    "scan_start",
    "scan_status",
    "scan_stop",
}

_BACKTICKED = re.compile(r"`([^`]+)`")


def _names_in_file(path: Path) -> list[str]:
    names: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.lstrip().startswith("|"):
            continue
        # Only the first cell: the remaining cells hold tiers, models, inputs.
        cell = line.split("|", 2)[1] if line.count("|") >= 2 else ""
        for token in _BACKTICKED.findall(cell):
            # `power_5v` / `power_3v3` may arrive as one cell or one token.
            for part in token.split("/"):
                name = part.strip()
                if name:
                    names.append(name)
    return names


def test_typed_and_core_tools_are_documented_exactly_once():
    typed = {name for _, name, _ in build_tools(None)}
    expected = typed | CORE_TOOL_NAMES

    seen: dict[str, str] = {}
    per_file: dict[str, list[str]] = {}

    for path in sorted(SPECS_DIR.glob("*.md")):
        names = _names_in_file(path)
        assert names, f"{path.name} documents no tool rows"
        per_file[path.name] = names
        for name in names:
            assert name not in seen, (
                f"{name} documented twice: {seen[name]} and {path.name}"
            )
            seen[name] = path.name

    documented = set(seen)
    missing = sorted(expected - documented)
    extra = sorted(documented - expected)
    assert not missing, f"tool rows missing from specs/tools: {missing}"
    assert not extra, f"table rows that are not typed/core tools: {extra}"
