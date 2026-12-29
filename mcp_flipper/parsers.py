"""Pure parsers for the Flipper Zero CLI's text replies.

The reader thread owns the transport; `send_command` hands these parsers the
decoded reply (command echo and prompt included). Keeping them pure and
I/O-free makes the real captured transcripts in `tests/fixtures/raw/` the
contract, not a hand-written mock.

Formats differ by command: `info device` / `info power` are dotted
`key : value`; `storage info /ext` is a positional block with only three
labelled lines. See `tests/fixtures/README.md`.
"""

import re
from typing import Any, Dict, List, Optional

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_INT = re.compile(r"^-?\d+$")
_BOOL = {"true": True, "false": False}

_STORAGE_LABEL = re.compile(r"^Label:\s*(.+)$")
_STORAGE_TYPE = re.compile(r"^Type:\s*(.+)$")
_STORAGE_SERIAL = re.compile(r"^SN:\s*(.+)$")
_STORAGE_TOTAL = re.compile(r"^(\d+)KiB total$")
_STORAGE_FREE = re.compile(r"^(\d+)KiB free$")


def _lines(text: str) -> List[str]:
    """Split real device framing, dropping colour codes and the `>:` prompt."""
    out: List[str] = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = _ANSI.sub("", raw).strip()
        if not line or line == ">:":
            continue
        # A prompt can share a line with the last value on a partial read.
        if line.endswith(">:"):
            line = line[:-2].strip()
            if not line:
                continue
        out.append(line)
    return out


def _coerce(value: str) -> Any:
    """Only whole integers and booleans become non-strings.

    Versions (`1.3.4`), hex UIDs (`AABBCCDDEEFF0011`) and sizes (`16K`) must
    stay verbatim; `str()` of a coerced int would silently lose the shape.
    """
    lowered = value.lower()
    if lowered in _BOOL:
        return _BOOL[lowered]
    if _INT.match(value):
        return int(value)
    return value


def _parse_dotted(text: str) -> Dict[str, Any]:
    parsed: Dict[str, Any] = {}
    for line in _lines(text):
        key, sep, value = line.partition(":")
        key = key.strip()
        # Device keys are dotted; the echoed command line has no colon at all.
        if not sep or "." not in key:
            continue
        parsed[key] = _coerce(value.strip())
    return parsed


def parse_device_info(text: str) -> Dict[str, Any]:
    """`info device` -> flat dict keyed by the dotted key verbatim."""
    return _parse_dotted(text)


def normalize_device_info(parsed: Dict[str, Any]) -> Dict[str, Any]:
    """Map the raw dotted keys onto the fields `device_info()` exposes."""
    firmware = parsed.get("firmware.version", "unknown")
    radio_parts = [
        parsed.get("radio.stack.major"),
        parsed.get("radio.stack.minor"),
        parsed.get("radio.stack.sub"),
    ]
    radio = ".".join(str(part) for part in radio_parts if part is not None)
    return {
        "name": parsed.get("hardware.name") or parsed.get("hardware.model")
        or "Flipper Zero",
        "firmware_version": firmware,
        "radio_stack_version": radio or "unknown",
        "system_debug": bool(parsed.get("system.debug", 0)),
        "hardware_region": parsed.get("hardware.region.provisioned", "unknown"),
    }


def parse_power_info(text: str) -> Dict[str, Any]:
    """`info power` -> raw dotted keys plus the two normalized battery fields."""
    parsed = _parse_dotted(text)
    level: Optional[int] = None
    raw_level = parsed.get("charge.level")
    if raw_level is not None:
        try:
            level = int(raw_level)
        except (TypeError, ValueError):
            level = None
    parsed["battery_level_pct"] = level
    parsed["battery_charging"] = str(parsed.get("charge.state", "")).lower() == "charging"
    return parsed


def parse_storage_info(text: str) -> Dict[str, Any]:
    """`storage info /ext` -> positional block (sizes are not key:value)."""
    parsed: Dict[str, Any] = {}
    for line in _lines(text):
        match = _STORAGE_LABEL.match(line)
        if match:
            parsed["label"] = match.group(1).strip()
            continue
        match = _STORAGE_TYPE.match(line)
        if match:
            parsed["type"] = match.group(1).strip()
            continue
        match = _STORAGE_TOTAL.match(line)
        if match:
            parsed["total_kb"] = int(match.group(1))
            continue
        match = _STORAGE_FREE.match(line)
        if match:
            parsed["free_kb"] = int(match.group(1))
            continue
        match = _STORAGE_SERIAL.match(line)
        if match:
            parsed["serial"] = match.group(1).strip()
    return parsed


_UPTIME_TOKEN = re.compile(r"(\d+)\s*([dhms])", re.IGNORECASE)
_UPTIME_UNITS = {"d": 86_400, "h": 3_600, "m": 60, "s": 1}
_STAT_NOT_FOUND = re.compile(r"not found|no such|does not exist|not exist", re.IGNORECASE)
_STAT_FILE = re.compile(r"File,\s*size:\s*(\d+)", re.IGNORECASE)
_STAT_DIRECTORY = re.compile(r"\bDirectory\b", re.IGNORECASE)
_STAT_STORAGE = re.compile(r"Storage,\s*(\d+)KiB total,\s*(\d+)KiB free", re.IGNORECASE)


def parse_uptime(text: str) -> Optional[int]:
    """`uptime` -> seconds, unit-aware (`Uptime: 12h34m56s`, bare `123s`).

    Lenient on the label and separators, strict on the units: an unparseable
    reply returns None so a reboot cannot claim a reset it did not prove.
    """
    if not text:
        return None
    total = 0
    matched = False
    for amount, unit in _UPTIME_TOKEN.findall(text):
        total += int(amount) * _UPTIME_UNITS[unit.lower()]
        matched = True
    if matched:
        return total
    # Some firmware prints a bare second count (`123` or `123s`).
    bare = re.search(r"\A\s*(\d+)\s*s?\s*\Z", text)
    if bare is not None:
        return int(bare.group(1))
    return None


def parse_storage_stat(text: str) -> Dict[str, Any]:
    """`storage stat` -> existence/kind/size, best-effort.

    Only the shapes the CLI emits are recognized. Anything else is `{}`
    (unknown) rather than a guessed "exists"; callers use that to decide
    between a proven postcondition and `command_ok: null`.
    """
    if not text:
        return {}
    if _STAT_NOT_FOUND.search(text):
        return {"exists": False}
    match = _STAT_FILE.search(text)
    if match is not None:
        return {"exists": True, "kind": "file", "size": int(match.group(1))}
    if _STAT_DIRECTORY.search(text):
        return {"exists": True, "kind": "directory"}
    match = _STAT_STORAGE.search(text)
    if match is not None:
        return {
            "exists": True,
            "kind": "storage",
            "total_kb": int(match.group(1)),
            "free_kb": int(match.group(2)),
        }
    return {}


def firmware_error(text: str, command: Optional[str] = None) -> Optional[str]:
    """Return a known firmware failure line, or None.

    Inspect only the first meaningful response line after the command echo.
    This keeps ordinary free-text output (notably `log`) from failing merely
    because a later line contains "Error". The corpus is deliberately narrow:
    usage, illegal option, Error/Absent prefixes, and the bare-namespace
    ``Cmd list:`` tail.
    """
    lines = _lines(text)
    if command:
        echoed = command.strip()
        while lines and lines[0].strip() == echoed:
            lines.pop(0)
    if not lines:
        return None
    line = lines[0]
    lowered = line.lower()
    if (
        lowered.startswith("usage:")
        or lowered.startswith("error:")
        or lowered.startswith("error ")
        or lowered.startswith("absent")
        or "illegal option" in lowered
        or lowered == "cmd list:"
    ):
        return line
    return None


_RSSI = re.compile(r"\bRSSI\s*:\s*(-?\d+(?:\.\d+)?)\s*dbm\b", re.IGNORECASE)
_TUNED = re.compile(r"\b(?:freq(?:uency)?|tuned)\s*[:=]?\s*(\d{7,10})\b", re.IGNORECASE)


def parse_rssi_report(text: str) -> Dict[str, Any]:
    """Parse `rx_carrier` RSSI lines into structured samples.

    The 1.3.4 CLI prints text such as `RSSI: -86.5dbm`. A tuned frequency is
    included only when the firmware prints one; never infer it from the
    requested command.
    """
    samples = [float(value) for value in _RSSI.findall(text)]
    result: Dict[str, Any] = {}
    if samples:
        result.update(
            {
                "rssi_samples_db": samples,
                "rssi_min_db": min(samples),
                "rssi_max_db": max(samples),
                "rssi_mean_db": round(sum(samples) / len(samples), 3),
            }
        )
    tuned = _TUNED.search(text)
    if tuned is not None:
        result["tuned_hz"] = int(tuned.group(1))
    return result
