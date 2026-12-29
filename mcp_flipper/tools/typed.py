"""Typed tools (D7-34): named fields in, a validated command out.

Every tool builds the CLI string internally and sends it through the same
`execute_commands`/`start_task` gate as the passthrough, so a schema can never
bypass the tier table. Streaming tools return a task id; bounded tools return
the command result.
"""

import posixpath
import re
import time
from typing import Literal, Optional

from mcp.types import CallToolResult, ToolAnnotations

from envelope import refusal, refusal_for_code
from tools.common import (
    invalid,
    json_result,
    manager_failed,
    not_connected,
    run_bounded,
    run_stream,
)

READ_ONLY = ToolAnnotations(read_only_hint=True)
WRITES = ToolAnnotations(read_only_hint=False)
DESTRUCTIVE = ToolAnnotations(read_only_hint=False, destructive_hint=True)

_HEX = re.compile(r"\A[0-9A-Fa-f]+\Z")
_PIN = re.compile(r"\AP[A-Z][0-9]{1,2}\Z")

# Firmware protocol names are case-sensitive; accept case-insensitive input.
_IR_PROTOCOLS = {
    "nec": "NEC",
    "necext": "NECext",
    "nec42": "NEC42",
    "nec42ext": "NEC42ext",
    "samsung32": "Samsung32",
    "rc6": "RC6",
    "rc5": "RC5",
    "rc5x": "RC5X",
    "sirc": "SIRC",
    "sirc15": "SIRC15",
    "sirc20": "SIRC20",
    "kaseikyo": "Kaseikyo",
    "rca": "RCA",
    "pioneer": "Pioneer",
}
_RFID_KEY_TYPES = {
    "em4100": "EM4100",
    "em4100/32": "EM4100/32",
    "em4100/16": "EM4100/16",
    "electra": "Electra",
    "h10301": "H10301",
    "idteck": "Idteck",
    "indala26": "Indala26",
    "ioproxxsf": "IoProxXSF",
    "awid": "AWID",
    "fdx-a": "FDX-A",
    "fdx-b": "FDX-B",
    "hidprox": "HIDProx",
    "hidext": "HIDExt",
    "pyramid": "Pyramid",
    "viking": "Viking",
    "jablotron": "Jablotron",
    "paradox": "Paradox",
    "pac/stanley": "PAC/Stanley",
    "keri": "Keri",
    "gallagher": "Gallagher",
    "nexwatch": "Nexwatch",
    "radio key": "Radio Key",
    "gproxii": "GProxII",
    "noralsy": "Noralsy",
}
_IR_BUTTONS = {
    "power": "Power",
    "vol_up": "Vol_up",
    "vol_dn": "Vol_dn",
    "ch_next": "Ch_next",
    "ch_prev": "Ch_prev",
    "mute": "Mute",
}
_GPIO_PROMPT = re.compile(r"\(\s*y\s*/\s*n\s*\)", re.IGNORECASE)


def _key(value: str) -> Optional[str]:
    token = (value or "").strip()
    if token.lower().startswith("0x"):
        token = token[2:]
    return token if _HEX.fullmatch(token) else None


def _path(value: str) -> Optional[str]:
    token = (value or "").strip()
    if not token.startswith("/"):
        return None
    # Control bytes/spaces would let a path terminate or extend the command.
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c in "\\ " for c in token):
        return None
    # `..`/`//` must not hide `/int` behind an `/ext` prefix.
    normalized = posixpath.normpath(token)
    normalized = "/" + normalized.lstrip("/")
    if normalized == "/" or ".." in normalized.split("/"):
        return None
    return normalized


def _hex_token(value: str) -> Optional[str]:
    """Hex argument without the optional 0x prefix; None if not hex."""
    token = (value or "").strip()
    if token.lower().startswith("0x"):
        token = token[2:]
    return token if _HEX.fullmatch(token) else None


def _token(value: str) -> Optional[str]:
    """One argument with no whitespace/control bytes (injection guard)."""
    token = (value or "").strip()
    if not token:
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in token):
        return None
    return token


def _content(value: str) -> Optional[str]:
    token = value or ""
    # Newlines/tabs are legitimate file bytes; NUL and Ctrl-C are not.
    if any(
        (ord(c) < 0x20 and c not in "\n\r\t") or ord(c) == 0x7F
        for c in token
    ):
        return None
    return token


def _frequency(value: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value <= 1_000_000_000


def _pin(value: str) -> Optional[str]:
    """Canonical firmware spelling (uppercase) or None for a bad shape."""
    token = (value or "").strip().upper()
    return token if _PIN.fullmatch(token) else None


def _gpio_prompted(result: dict) -> bool:
    parts = [str(result.get(key) or "") for key in ("response", "message")]
    data = result.get("data")
    if isinstance(data, (list, tuple)):
        parts.append(" ".join(str(item) for item in data))
    return bool(_GPIO_PROMPT.search(" ".join(parts)))


def _run_gpio(deps, command: str) -> CallToolResult:
    """Run a GPIO command, declining a debug-pin `(y/n)` confirmation.

    The generic manager round-trip cannot answer an interactive prompt, so a
    surfaced `(y/n)` means the pin is protected. Send a definite `n` (the
    manager drains back to the CLI prompt) and refuse; never leave the prompt
    waiting for input.
    """
    if not deps.manager.is_connected():
        return not_connected(command)
    results = deps.manager.execute_commands([command])
    if not results:
        return invalid(command, "No command was executed.")
    entry = results[0]
    if _gpio_prompted(entry):
        try:
            deps.manager.execute_commands(["n"])
        except Exception:
            pass
        return json_result(
            refusal(
                command,
                "refused_input",
                "gpio_confirmation_declined",
                message=(
                    "GPIO asked for (y/n) confirmation (debug/reserved pin); "
                    "answered 'n' and left it unchanged."
                ),
            ),
            is_error=True,
        )
    return json_result(entry, is_error=manager_failed(entry))


def _debug_preflight(deps, command: str, frequency: Optional[int] = None):
    """Return a refusal when debug mode is required and not enabled."""
    if not deps.manager.is_connected():
        return not_connected(command)
    active_fn = getattr(deps.manager, "active_task_id", None)
    if callable(active_fn):
        try:
            active = active_fn()
        except Exception:
            active = None
        if isinstance(active, str) and active:
            body = refusal_for_code(
                command,
                "task_already_running",
                message=f"Task {active} is running; stop it before {command}.",
            )
            body["frequency_hz"] = frequency
            return json_result(body, is_error=True)
    info = deps.manager.device_info()
    if not isinstance(info, dict):
        return invalid(command, "device_info returned no usable data.")
    if manager_failed(info):
        return json_result(info, is_error=True)
    debug = info.get("system_debug")
    if debug is None:
        system = info.get("system")
        if isinstance(system, dict):
            debug = system.get("debug")
    if debug is None or debug == 0:
        return invalid(
            command,
            "system debug mode is off (system_debug is missing/None/0); "
            "call sysctl_debug(on=True) before this command.",
            frequency_hz=frequency,
        )
    return None


def _rssi_stats(status: dict) -> dict:
    samples = status.get("rssi_samples_db") or []
    if not samples:
        return {}
    values = sorted(float(value) for value in samples)
    count = len(values)
    median = values[count // 2] if count % 2 else (
        values[count // 2 - 1] + values[count // 2]
    ) / 2
    p95_index = max(0, min(count - 1, int(0.95 * count - 0.5)))
    return {
        "rssi_samples_db": values,
        "rssi_min_db": min(values),
        "rssi_max_db": max(values),
        "rssi_mean_db": round(sum(values) / count, 3),
        "rssi_median_db": round(median, 3),
        "rssi_p95_db": values[p95_index],
        "samples_count": count,
    }


def build_tools(deps) -> list:
    """Build the typed surface as [(callable, name, annotations)].

    Split from registration so tests can call a tool directly with a fake
    Deps without standing up an MCP server.
    """

    # --- sub-GHz ---------------------------------------------------------

    def subghz_tx(
        key: str,
        frequency: int,
        te: int = 403,
        repeat: int = 100,
        device: int = 0,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> CallToolResult:
        """Transmit a raw sub-GHz key (bounded). Sends `subghz tx <key> <freq> <te> <repeat> <device>`.

        Does not read .sub files (use subghz_tx_from_file) or hold a carrier
        (use scan_start with 'subghz tx_carrier'). Transmit tier: gated.
        """
        hex_key = _key(key)
        if hex_key is None:
            return invalid("subghz tx", "key must be hexadecimal (e.g. 00 or 11AA22BB).")
        if not _frequency(frequency):
            return invalid("subghz tx", "frequency must be a positive integer in Hz.")
        if (
            isinstance(te, bool)
            or not isinstance(te, int)
            or not (0 <= te <= 65535)
            or isinstance(repeat, bool)
            or not isinstance(repeat, int)
            or not (1 <= repeat <= 100_000)
            or isinstance(device, bool)
            or device not in (0, 1)
        ):
            return invalid("subghz tx", "te/repeat/device must be integers in range.")
        command = f"subghz tx {hex_key} {frequency} {te} {repeat} {device}"
        return run_bounded(deps, command, allow_transmit, confirm)

    def subghz_tx_from_file(
        path: str,
        repeat: int = 1,
        device: int = 0,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> CallToolResult:
        """Replay a .sub file (bounded). The frequency lives inside the file,
        so the band cannot be pre-checked; the call still requires approval."""
        file_path = _path(path)
        if file_path is None:
            return invalid("subghz tx from file", "path must be an absolute /ext path.")
        if (
            isinstance(repeat, bool)
            or not isinstance(repeat, int)
            or not (1 <= repeat <= 100_000)
            or isinstance(device, bool)
            or device not in (0, 1)
        ):
            return invalid("subghz tx from file", "repeat/device must be integers in range.")
        command = f"subghz tx_from_file {file_path} {repeat} {device}"
        return run_bounded(deps, command, allow_transmit, confirm)

    def subghz_rx(
        frequency: int,
        device: int = 0,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> CallToolResult:
        """Listen on a frequency until stopped (streaming; returns task_id).

        Pass max_duration_s to bound the run yourself; a human-approved start
        has no standing default; a standing_tx-authorized start gets the config default.
        """
        if not _frequency(frequency):
            return invalid("subghz rx", "frequency must be a positive integer in Hz.")
        if device not in (0, 1):
            return invalid("subghz rx", "device must be 0 or 1.")
        command = f"subghz rx {frequency} {device}"
        return run_stream(deps, command, allow_transmit, confirm, max_duration_s)

    def subghz_decode_raw(path: str) -> CallToolResult:
        """Decode a raw sub-GHz capture file (bounded)."""
        file_path = _path(path)
        if file_path is None:
            return invalid("subghz decode raw", "path must be an absolute /ext path.")
        return run_bounded(deps, f"subghz decode_raw {file_path}")

    # --- infrared --------------------------------------------------------

    def ir_tx(
        protocol: str,
        address: str,
        command: str,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> CallToolResult:
        """Transmit one IR command (bounded): `ir tx <protocol> <address> <command>`.

        Does not decode captures (use ir_decode). Transmit tier: gated.
        """
        proto_raw = _token(protocol)
        addr = _hex_token(address)
        cmd = _hex_token(command)
        if proto_raw is None or addr is None or cmd is None:
            return invalid(
                "ir tx",
                "protocol/address/command must be single tokens; address and "
                "command must be hexadecimal (0x optional).",
            )
        if proto_raw.casefold() == "raw":
            return invalid(
                "ir tx",
                "raw IR has a different syntax (F:/DC:/samples); use raw_command.",
            )
        proto = _IR_PROTOCOLS.get(proto_raw.casefold())
        if proto is None:
            return invalid(
                "ir tx",
                "unknown protocol; use one of: "
                + ", ".join(sorted(set(_IR_PROTOCOLS.values()))),
            )
        return run_bounded(deps, f"ir tx {proto} {addr} {cmd}", allow_transmit, confirm)

    def ir_rx(
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> CallToolResult:
        """Capture one IR signal (streaming; returns task_id). Never returns
        on its own after a decoded code, so it must be stopped or capped."""
        return run_stream(deps, "ir rx", allow_transmit, confirm, max_duration_s)

    def ir_decode(input_path: str, output_path: str) -> CallToolResult:
        """Transform a raw IR capture into a .ir file (bounded, mutate: refused
        in read-only mode because it writes output)."""
        src, dst = _path(input_path), _path(output_path)
        if src is None or dst is None:
            return invalid("ir decode", "both paths must be absolute /ext paths.")
        return run_bounded(deps, f"ir decode {src} {dst}")

    # --- RFID / iButton --------------------------------------------------

    def rfid_read(
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> CallToolResult:
        """Read a 125 kHz card (streaming; returns task_id). It returns after
        the first card, but the wait is unbounded, so it is a stream."""
        return run_stream(deps, "rfid read", allow_transmit, confirm, max_duration_s)

    def rfid_emulate(
        key_type: str,
        key_data: str,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> CallToolResult:
        """Present a 125 kHz credential until stopped (spoof tier, streaming).

        Requires allow_transmit + the confirm phrase. A human-approved start is
        not capped; pass max_duration_s to set your own limit.
        """
        ktype, kdata = _token(key_type), _token(key_data)
        if ktype is None or kdata is None:
            return invalid("rfid emulate", "key_type/key_data must be single tokens.")
        ktype = _RFID_KEY_TYPES.get(ktype.casefold(), ktype)
        command = f"rfid emulate {ktype} {kdata}"
        return run_stream(deps, command, allow_transmit, confirm, max_duration_s)

    def rfid_write(
        key_type: str,
        key_data: str,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> CallToolResult:
        """Write a 125 kHz credential (bounded, mutate)."""
        ktype, kdata = _token(key_type), _token(key_data)
        if ktype is None or kdata is None:
            return invalid("rfid write", "key_type/key_data must be single tokens.")
        ktype = _RFID_KEY_TYPES.get(ktype.casefold(), ktype)
        command = f"rfid write {ktype} {kdata}"
        return run_bounded(deps, command, allow_transmit, confirm)

    def ikey_read(
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> CallToolResult:
        """Read an iButton key (streaming: blocks until the key event)."""
        return run_stream(deps, "ikey read", allow_transmit, confirm, max_duration_s)

    def ikey_emulate(
        key_type: str,
        key_data: str,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> CallToolResult:
        """Present an iButton identity until stopped (spoof tier, streaming)."""
        ktype, kdata = _token(key_type), _token(key_data)
        if ktype is None or kdata is None:
            return invalid("ikey emulate", "key_type/key_data must be single tokens.")
        command = f"ikey emulate {ktype} {kdata}"
        return run_stream(deps, command, allow_transmit, confirm, max_duration_s)

    # --- storage ---------------------------------------------------------

    def storage_list(path: str = "/ext") -> CallToolResult:
        """List a directory (bounded)."""
        dir_path = _path(path)
        if dir_path is None:
            return invalid("storage list", "path must be an absolute /ext path.")
        return run_bounded(deps, f"storage list {dir_path}")

    def storage_read(path: str) -> CallToolResult:
        """Read a text file (bounded). No stdin; use storage_write to write."""
        file_path = _path(path)
        if file_path is None:
            return invalid("storage read", "path must be an absolute /ext path.")
        return run_bounded(deps, f"storage read {file_path}")

    def storage_stat(path: str) -> CallToolResult:
        """Stat a path (bounded)."""
        file_path = _path(path)
        if file_path is None:
            return invalid("storage stat", "path must be an absolute /ext path.")
        return run_bounded(deps, f"storage stat {file_path}")

    def storage_md5(path: str) -> CallToolResult:
        """Hash a file (bounded, may take up to 30 s on a large file)."""
        file_path = _path(path)
        if file_path is None:
            return invalid("storage md5", "path must be an absolute /ext path.")
        return run_bounded(deps, f"storage md5 {file_path}")

    def storage_mkdir(path: str) -> CallToolResult:
        """Create a directory (bounded, mutate)."""
        dir_path = _path(path)
        if dir_path is None:
            return invalid("storage mkdir", "path must be an absolute /ext path.")
        return run_bounded(deps, f"storage mkdir {dir_path}")

    def storage_remove(
        path: str,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> CallToolResult:
        """Delete a file or directory (bounded, destroy tier: gated)."""
        file_path = _path(path)
        if file_path is None:
            return invalid("storage remove", "path must be an absolute /ext path.")
        return run_bounded(
            deps, f"storage remove {file_path}", allow_transmit, confirm
        )

    def storage_rename(source: str, destination: str) -> CallToolResult:
        """Rename/move a path (bounded, mutate)."""
        src, dst = _path(source), _path(destination)
        if src is None or dst is None:
            return invalid("storage rename", "both paths must be absolute /ext paths.")
        return run_bounded(deps, f"storage rename {src} {dst}")

    def storage_copy(source: str, destination: str) -> CallToolResult:
        """Copy a path (bounded, mutate)."""
        src, dst = _path(source), _path(destination)
        if src is None or dst is None:
            return invalid("storage copy", "both paths must be absolute /ext paths.")
        return run_bounded(deps, f"storage copy {src} {dst}")

    def storage_write(path: str, content: str) -> CallToolResult:
        """Write a file through the CLI listener (interactive: command, bytes,
        Ctrl-C). Rejects NUL/Ctrl-C in content so a payload cannot end early."""
        file_path = _path(path)
        if file_path is None:
            return invalid("storage write", "path must be an absolute /ext path.")
        if file_path == "/int" or file_path.startswith("/int/"):
            return invalid(
                "storage write",
                "writing to /int is destroy-tier; use raw_command with approval.",
            )
        payload = _content(content)
        if payload is not None and len(payload.encode("utf-8")) > 1024 * 1024:
            return invalid("storage write", "content exceeds the 1 MiB limit.")
        if payload is None:
            return invalid(
                "storage write",
                "content contains a control character (NUL/Ctrl-C); "
                "newlines and tabs are allowed.",
            )
        if not deps.manager.is_connected():
            return not_connected("storage write")
        result = deps.manager.storage_write(file_path, payload)
        return json_result(result, is_error=not result.get("success", False))

    # --- system ----------------------------------------------------------

    def led(channel: Literal["r", "g", "b", "bl"], value: int) -> CallToolResult:
        """Set an LED channel or the backlight (0-255). Bounded, mutate."""
        if not (0 <= value <= 255):
            return invalid("led", "value must be 0-255.")
        return run_bounded(deps, f"led {channel} {value}")

    def vibro(on: bool) -> CallToolResult:
        """Turn the vibration motor on/off. Bounded, mutate."""
        return run_bounded(deps, f"vibro {1 if on else 0}")

    def power_5v(on: bool) -> CallToolResult:
        """Enable/disable the 5 V GPIO rail. Bounded, mutate."""
        return run_bounded(deps, f"power 5v {1 if on else 0}")

    def power_3v3(on: bool) -> CallToolResult:
        """Enable/disable the 3.3 V GPIO rail. Bounded, mutate."""
        return run_bounded(deps, f"power 3v3 {1 if on else 0}")

    def loader_list() -> CallToolResult:
        """List installed apps (bounded)."""
        return run_bounded(deps, "loader list")

    def loader_open(
        app: str,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> CallToolResult:
        """Open an app by name (bounded, but the app keeps running). The tier
        follows the app's capability; an unvetted app is gated as destroy."""
        name = (app or "").strip()
        if not name or any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
            return invalid("loader open", "app must be a non-empty name.")
        return run_bounded(
            deps, f"loader open {name}", allow_transmit, confirm
        )

    def loader_close() -> CallToolResult:
        """Close the running app (bounded)."""
        return run_bounded(deps, "loader close")

    def subghz_rx_carrier(
        frequency: int,
        max_duration_s: Optional[float] = None,
    ) -> CallToolResult:
        """Hold a receive carrier and stream RSSI (debug-gated, observe).

        This is passive: no emit approval. Debug mode must be enabled first;
        this tool never enables it automatically.
        """
        if not _frequency(frequency):
            return invalid("subghz rx_carrier", "frequency must be a positive integer in Hz.")
        refusal = _debug_preflight(deps, "subghz rx_carrier", frequency)
        if refusal is not None:
            return refusal
        return run_stream(
            deps,
            f"subghz rx_carrier {frequency}",
            False,
            None,
            max_duration_s,
        )

    def _wait_task(deps, task_id: str, window_s: float):
        """Wait for a short observe task; stop it if the window expires."""
        deadline = time.monotonic() + max(window_s + 2.0, 2.0)
        status = deps.manager.task_status(task_id)
        while status.get("status") == "running" and time.monotonic() < deadline:
            time.sleep(0.05)
            status = deps.manager.task_status(task_id)
        if status.get("status") == "running":
            deps.manager.stop_task(task_id)
            status = deps.manager.task_status(task_id)
        return status

    def subghz_listen(
        frequency: int,
        duration_s: float = 5.0,
    ) -> CallToolResult:
        """Observe RSSI on one frequency for a bounded window (debug-gated)."""
        if not _frequency(frequency):
            return invalid("subghz listen", "frequency must be a positive integer in Hz.")
        if (
            isinstance(duration_s, bool)
            or not isinstance(duration_s, (int, float))
            or duration_s <= 0
            or duration_s > 60
        ):
            return invalid("subghz listen", "duration_s must be 0 < seconds <= 60.")
        refusal = _debug_preflight(deps, "subghz listen", frequency)
        if refusal is not None:
            return refusal
        started = deps.manager.start_task(
            f"subghz rx_carrier {frequency}", max_duration_s=float(duration_s)
        )
        if started.get("success") is False or started.get("status") != "running":
            return json_result(started, is_error=manager_failed(started))
        status = _wait_task(deps, started["task_id"], float(duration_s))
        status.update(_rssi_stats(status))
        return json_result(status, is_error=manager_failed(status))

    def subghz_sweep(
        frequencies: list[int],
        dwell_s: float = 2.0,
        repeat: int = 1,
    ) -> CallToolResult:
        """Observe RSSI across up to 64 frequencies (debug-gated)."""
        if not isinstance(frequencies, list) or not frequencies or len(frequencies) > 64:
            return invalid("subghz sweep", "frequencies must be a non-empty list of <= 64 values.")
        if any(not _frequency(freq) for freq in frequencies):
            return invalid("subghz sweep", "every frequency must be a positive integer in Hz.")
        if (
            isinstance(dwell_s, bool)
            or not isinstance(dwell_s, (int, float))
            or dwell_s < 2
            or dwell_s > 30
        ):
            return invalid("subghz sweep", "dwell_s must be 2 <= seconds <= 30.")
        if isinstance(repeat, bool) or not isinstance(repeat, int) or not 1 <= repeat <= 5:
            return invalid("subghz sweep", "repeat must be an integer from 1 to 5.")
        if len(frequencies) * float(dwell_s) * repeat > 120:
            return invalid(
                "subghz sweep",
                "total sweep window exceeds 120 s; use fewer frequencies, shorter dwell, or less repeat.",
            )
        for frequency in frequencies:
            authorization = deps.manager.authorize(f"subghz rx_carrier {frequency}")
            if not authorization.get("allowed"):
                refusal = authorization.get("refusal")
                if isinstance(refusal, dict):
                    refusal = dict(refusal)
                    refusal["frequency_hz"] = frequency
                return json_result(refusal or refusal_for_code(
                    "subghz sweep", "refused_input", message="frequency refused by policy."
                ), is_error=True)
        refusal = _debug_preflight(deps, "subghz sweep")
        if refusal is not None:
            return refusal
        results = []
        for frequency in frequencies:
            samples = []
            task_ids = []
            errors = []
            tuned = None
            for _ in range(repeat):
                started = deps.manager.start_task(
                    f"subghz rx_carrier {frequency}", max_duration_s=float(dwell_s)
                )
                if started.get("success") is False or started.get("status") != "running":
                    errors.append(started)
                    continue
                status = _wait_task(deps, started["task_id"], float(dwell_s))
                task_ids.append(status.get("task_id"))
                tuned = status.get("tuned_hz", tuned)
                samples.extend(status.get("rssi_samples_db") or [])
                if status.get("status") == "error" or status.get("error"):
                    errors.append({
                        "task_id": status.get("task_id"),
                        "error": status.get("error"),
                        "firmware_error": status.get("firmware_error"),
                    })
            stats = _rssi_stats({"rssi_samples_db": samples})
            row = {
                "requested_hz": frequency,
                "task_ids": task_ids,
                "tuned_hz": tuned,
                "status": "error" if errors and not stats else "complete",
                "errors": errors,
                **stats,
            }
            results.append(row)
        return json_result({"dwell_s": dwell_s, "repeat": repeat, "results": results})

    def subghz_tx_carrier(
        frequency: int,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> CallToolResult:
        """Hold an emit carrier (debug-gated, transmit)."""
        if not _frequency(frequency):
            return invalid("subghz tx_carrier", "frequency must be a positive integer in Hz.")
        refusal = _debug_preflight(deps, "subghz tx_carrier", frequency)
        if refusal is not None:
            return refusal
        return run_bounded(
            deps,
            f"subghz tx_carrier {frequency}",
            allow_transmit,
            confirm,
        )

    def subghz_rx_raw(
        frequency: int,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> CallToolResult:
        """Listen with the raw sub-GHz decoder until stopped (streaming).

        The device streams samples; it does not write a `.sub` file. Persist
        host-side or use a dedicated raw-to-file tool when available.
        """
        if not _frequency(frequency):
            return invalid("subghz rx raw", "frequency must be a positive integer in Hz.")
        return run_stream(
            deps, f"subghz rx_raw {frequency}", allow_transmit, confirm, max_duration_s
        )

    def ir_universal_list(remote: str) -> CallToolResult:
        """List a universal remote's buttons (bounded, read)."""
        name = _token(remote)
        if name is None:
            return invalid("ir universal list", "remote must be a single token.")
        return run_bounded(deps, f"ir universal list {name}")

    def ir_universal_send(
        remote: str,
        button: str,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> CallToolResult:
        """Send one button from a universal remote (bounded, transmit).

        Hardware note: on 1.3.4 over this USB setup, `ir universal` reset the
        Flipper (twice, with Power and Vol_up). Prefer ir_tx, or use a powered
        hub; reconnect after a reset.
        """
        rname, bname = _token(remote), _token(button)
        if rname is None or bname is None:
            return invalid("ir universal", "remote/button must be single tokens.")
        # Firmware signal names are case-sensitive (Power, Vol_up, ...).
        bname = _IR_BUTTONS.get(bname.casefold(), bname)
        command = f"ir universal {rname} {bname}"
        return run_bounded(deps, command, allow_transmit, confirm)

    def rfid_raw_read(
        key_type: Literal["ask", "psk"],
        path: str,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> CallToolResult:
        """Read a card into a raw file until stopped or the first card arrives
        (mutate tier, streaming: writes the file, so read-only refuses it)."""
        if key_type not in ("ask", "psk"):
            return invalid("rfid raw read", "key_type must be 'ask' or 'psk'.")
        file_path = _path(path)
        if file_path is None:
            return invalid("rfid raw read", "path must be an absolute /ext path.")
        command = f"rfid raw_read {key_type} {file_path}"
        return run_stream(deps, command, allow_transmit, confirm, max_duration_s)

    def rfid_raw_emulate(
        path: str,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> CallToolResult:
        """Emulate a saved raw dump until stopped (spoof tier, streaming)."""
        file_path = _path(path)
        if file_path is None:
            return invalid("rfid raw emulate", "path must be an absolute /ext path.")
        return run_stream(
            deps,
            f"rfid raw_emulate {file_path}",
            allow_transmit,
            confirm,
            max_duration_s,
        )

    def rfid_raw_analyze(path: str) -> CallToolResult:
        """Analyze a raw RFID dump file (bounded, read)."""
        file_path = _path(path)
        if file_path is None:
            return invalid("rfid raw analyze", "path must be an absolute /ext path.")
        return run_bounded(deps, f"rfid raw_analyze {file_path}")

    def ikey_write(
        key_type: str,
        key_data: str,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> CallToolResult:
        """Write an iButton identity (bounded; spoof tier, gated)."""
        ktype, kdata = _token(key_type), _token(key_data)
        if ktype is None or kdata is None:
            return invalid("ikey write", "key_type/key_data must be single tokens.")
        command = f"ikey write {ktype} {kdata}"
        return run_bounded(deps, command, allow_transmit, confirm)

    def nfc_field(
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> CallToolResult:
        """Hold a 13.56 MHz NFC field until stopped (transmit, streaming).

        The firmware requires debug mode first: call sysctl_debug(on=True)
        before this tool. This preflight never enables it automatically.
        """
        active_fn = getattr(deps.manager, "active_task_id", None)
        if callable(active_fn):
            try:
                active = active_fn()
            except Exception:
                active = None
            if isinstance(active, str) and active:
                return json_result(
                    refusal_for_code(
                        "nfc field",
                        "task_already_running",
                        message=(
                            f"Task {active} is running; stop it before nfc field."
                        ),
                    ),
                    is_error=True,
                )
        info = deps.manager.device_info()
        if not isinstance(info, dict):
            return invalid("nfc field", "device_info returned no usable data.")
        if manager_failed(info):
            return json_result(info, is_error=True)
        debug = info.get("system_debug")
        if debug is None:
            system = info.get("system")
            if isinstance(system, dict):
                debug = system.get("debug")
        if debug is None or debug == 0:
            return invalid(
                "nfc field",
                "system debug mode is off (system_debug is missing/None/0); "
                "call sysctl_debug(on=True) before nfc_field.",
            )
        return run_stream(deps, "nfc field", allow_transmit, confirm, max_duration_s)

    def input_send(
        key: Literal["up", "down", "left", "right", "back", "ok"],
        event: Literal["press", "release", "short", "long"],
    ) -> CallToolResult:
        """Inject one input event (bounded, mutate)."""
        return run_bounded(deps, f"input send {key} {event}")

    def sysctl_debug(on: bool) -> CallToolResult:
        """Enable/disable system debug mode (bounded, mutate)."""
        result = run_bounded(deps, f"sysctl debug {1 if on else 0}")
        if result.is_error:
            return result
        # The cached info still says debug is off; invalidate it so the next
        # nfc_field preflight sees the change without a refresh round-trip.
        invalidate = getattr(deps.manager, "invalidate_info_cache", None)
        if callable(invalidate):
            try:
                invalidate()
            except Exception:
                pass
        else:
            try:
                deps.manager._info_cache = None
                deps.manager._info_cached_at = 0.0
            except Exception:
                pass
        return result

    def gpio_mode(pin: str, output: bool) -> CallToolResult:
        """Set a GPIO pin direction (bounded, mutate)."""
        canonical = _pin(pin)
        if canonical is None:
            return invalid("gpio mode", "pin must look like PA7.")
        return _run_gpio(deps, f"gpio mode {canonical} {1 if output else 0}")

    def gpio_set(pin: str, value: bool) -> CallToolResult:
        """Drive a GPIO output (bounded, mutate)."""
        canonical = _pin(pin)
        if canonical is None:
            return invalid("gpio set", "pin must look like PA7.")
        return _run_gpio(deps, f"gpio set {canonical} {1 if value else 0}")

    def gpio_read(pin: str) -> CallToolResult:
        """Read a GPIO pin (bounded, read)."""
        canonical = _pin(pin)
        if canonical is None:
            return invalid("gpio read", "pin must look like PA7.")
        return _run_gpio(deps, f"gpio read {canonical}")

    def power_off(
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> CallToolResult:
        """Power the device down (terminal, destroy: gated by
        allow_transmit/confirm). No reconnect."""
        if not deps.manager.is_connected():
            return not_connected("power off")
        result = deps.manager.power_off(
            allow_transmit=allow_transmit, confirm=confirm
        )
        return json_result(result, is_error=not result.get("success", False))

    def loader_info() -> CallToolResult:
        """Show the running app's info (bounded)."""
        return run_bounded(deps, "loader info")

    def log(
        level: Literal["error", "warn", "info", "default", "debug", "trace"] = "info",
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> CallToolResult:
        """Stream the device log at the named level (streaming)."""
        return run_stream(
            deps, f"log {level}", allow_transmit, confirm, max_duration_s
        )

    def input_dump(
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> CallToolResult:
        """Stream button events (streaming, read)."""
        return run_stream(deps, "input dump", allow_transmit, confirm, max_duration_s)

    def top(
        snapshot: bool = False,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> CallToolResult:
        """Stream the task monitor (streaming), or one snapshot with snapshot=true."""
        if snapshot:
            return run_bounded(deps, "top 0")
        return run_stream(deps, "top", allow_transmit, confirm, max_duration_s)

    def onewire_search() -> CallToolResult:
        """Scan the 1-Wire bus (bounded, read)."""
        return run_bounded(deps, "onewire search")

    def i2c() -> CallToolResult:
        """Scan the I2C bus (bounded, mutate)."""
        return run_bounded(deps, "i2c")

    tools = [
        (subghz_tx, "subghz_tx", DESTRUCTIVE),
        (subghz_tx_from_file, "subghz_tx_from_file", DESTRUCTIVE),
        (subghz_rx, "subghz_rx", READ_ONLY),
        (subghz_rx_raw, "subghz_rx_raw", READ_ONLY),
        (subghz_decode_raw, "subghz_decode_raw", READ_ONLY),
        (subghz_rx_carrier, "subghz_rx_carrier", READ_ONLY),
        (subghz_tx_carrier, "subghz_tx_carrier", DESTRUCTIVE),
        (subghz_listen, "subghz_listen", READ_ONLY),
        (subghz_sweep, "subghz_sweep", READ_ONLY),
        (ir_tx, "ir_tx", DESTRUCTIVE),
        (ir_rx, "ir_rx", READ_ONLY),
        (ir_decode, "ir_decode", WRITES),
        (ir_universal_list, "ir_universal_list", READ_ONLY),
        (ir_universal_send, "ir_universal_send", DESTRUCTIVE),
        (rfid_read, "rfid_read", READ_ONLY),
        (rfid_emulate, "rfid_emulate", DESTRUCTIVE),
        (rfid_write, "rfid_write", WRITES),
        (ikey_read, "ikey_read", READ_ONLY),
        (ikey_emulate, "ikey_emulate", DESTRUCTIVE),
        (ikey_write, "ikey_write", DESTRUCTIVE),
        (rfid_raw_analyze, "rfid_raw_analyze", READ_ONLY),
        (rfid_raw_read, "rfid_raw_read", WRITES),
        (rfid_raw_emulate, "rfid_raw_emulate", DESTRUCTIVE),
        (nfc_field, "nfc_field", DESTRUCTIVE),
        (storage_list, "storage_list", READ_ONLY),
        (storage_read, "storage_read", READ_ONLY),
        (storage_stat, "storage_stat", READ_ONLY),
        (storage_md5, "storage_md5", READ_ONLY),
        (storage_mkdir, "storage_mkdir", WRITES),
        (storage_remove, "storage_remove", DESTRUCTIVE),
        (storage_rename, "storage_rename", WRITES),
        (storage_copy, "storage_copy", WRITES),
        (storage_write, "storage_write", WRITES),
        (led, "led", WRITES),
        (vibro, "vibro", WRITES),
        (power_5v, "power_5v", WRITES),
        (power_3v3, "power_3v3", WRITES),
        (gpio_mode, "gpio_mode", WRITES),
        (input_send, "input_send", WRITES),
        (sysctl_debug, "sysctl_debug", WRITES),
        (gpio_set, "gpio_set", WRITES),
        (gpio_read, "gpio_read", READ_ONLY),
        (power_off, "power_off", DESTRUCTIVE),
        (log, "log", READ_ONLY),
        (input_dump, "input_dump", READ_ONLY),
        (top, "top", READ_ONLY),
        (onewire_search, "onewire_search", READ_ONLY),
        (i2c, "i2c", WRITES),
        (loader_list, "loader_list", READ_ONLY),
        (loader_open, "loader_open", DESTRUCTIVE),
        (loader_info, "loader_info", READ_ONLY),
        (loader_close, "loader_close", WRITES),
    ]
    return tools


def register(server, deps) -> None:
    for fn, name, annotations in build_tools(deps):
        server.add_tool(fn, name=name, description=fn.__doc__, annotations=annotations)


__all__ = ["build_tools", "register"]
