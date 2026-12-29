import math
import os
import sys
import json
import logging
import time
from pathlib import Path
from typing import Optional, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.resources.types import FunctionResource
from mcp.types import CallToolResult, TextContent, ToolAnnotations

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

from config import (
    BLOCKED_BANDS,
    BLOCKED_EMIT,
    DEFAULT_PORT,
    REGIONAL_ISM,
    RESTRICTED_OBSERVE,
    SENSITIVE_OBSERVE,
    VALID_REGIONS,
    load_config,
)
from capture import classify_capture, is_streaming, is_terminal
from envelope import CONFIRM_PHRASE, refusal, refusal_for_code
from flipper_manager import MAX_STREAM_DURATION_S, FlipperZeroManager
from instructions import instructions_for
from safety import (
    GATED_TIERS,
    band_status,
    batch_gate,
    check_command,
    check_syntax,
    classify,
    effect_for,
    is_safety_active,
)
try:
    # Batch-10 contract: one resolver consumed by validate and the manager.
    # Older deployments do not export it yet; the fallback stays honest.
    from safety import resolve_authorization
except ImportError:  # pragma: no cover - depends on the safety.py revision
    resolve_authorization = None
from tiers import TIER_ORDER, TIERS
from tools import Deps, register as register_typed_tools

logger = logging.getLogger("mcp_flipper")
logger.setLevel(logging.INFO)
if not logger.handlers:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
    logger.addHandler(handler)


CLI_DOCS_PATH = os.path.join(SCRIPT_DIR, "cli_docs.txt")

# One config read at startup: the manager's safety gate and the
# `flipper://safety-policy` mirror must describe the same policy.
CONFIG = load_config()
flipper_port = (CONFIG.get("flipper") or {}).get("port", DEFAULT_PORT)

SHIM_MODE = os.environ.get("AGENTFLIPPER_MCP_SHIM") == "1"
if SHIM_MODE:
    import daemon_client
    manager = daemon_client.DaemonManager()
else:
    manager = FlipperZeroManager(port=flipper_port, config=CONFIG)


def _load_cli_docs() -> str:
    path = Path(CLI_DOCS_PATH)
    if not path.exists():
        raise FileNotFoundError(f"CLI docs not found at {CLI_DOCS_PATH}")
    return path.read_text()


def _json_result(payload: dict, is_error: bool = False) -> CallToolResult:
    return CallToolResult(
        is_error=is_error,
        content=[TextContent(type="text", text=json.dumps(payload, indent=2))],
        structured_content=payload,
    )


def _not_connected(command: str) -> CallToolResult:
    """§14.5 envelope so a caller sees the same shape as a manager refusal."""
    return _json_result(
        refusal_for_code(
            command,
            "not_connected",
            message="Device not connected. Use reconnect.",
        ),
        is_error=True,
    )


def _manager_failed(result: dict) -> bool:
    """Manager results are best-effort dicts: only explicit failures fail."""
    if result.get("success") is False:
        return True
    if result.get("status") in ("refused_input", "not_connected", "error"):
        return True
    if result.get("command_ok") is False:
        return True
    if result.get("transport_ok") is False:
        return True
    return False


READ_ONLY = ToolAnnotations(read_only_hint=True)
DESTRUCTIVE = ToolAnnotations(read_only_hint=False, destructive_hint=True)
WRITES = ToolAnnotations(read_only_hint=False)


def _safety_policy() -> dict:
    # `TIERS` is typed as a Mapping so the table cannot be mutated; the
    # resource is serialized, so materialize a plain dict here.
    tiers: dict = {}
    for prefix, tier in dict(TIERS).items():
        tiers.setdefault(tier, []).append(prefix)
    _safety = CONFIG.get("safety") or {}
    _approval = _safety.get("approval") or {}
    return {
        "tiers": tiers,
        "tier_order": list(TIER_ORDER),
        "gated_tiers": sorted(GATED_TIERS),
        "confirm_phrase": CONFIRM_PHRASE,
        # `blocked_bands` stays for compatibility with older clients; the
        # split names are the 2026-12-25 observe/emit policy.
        "blocked_bands": [
            {"range_hz": [low, high], "label": _band_label(low, high), "reason": reason}
            for low, high, reason in BLOCKED_BANDS
        ],
        "blocked_emit": [
            {"range_hz": [low, high], "label": _band_label(low, high), "reason": reason}
            for low, high, reason in BLOCKED_EMIT
        ],
        "restricted_observe": [
            {"range_hz": [low, high], "label": _band_label(low, high), "reason": reason}
            for low, high, reason in RESTRICTED_OBSERVE
        ],
        "sensitive_observe": [
            {"range_hz": [low, high], "label": _band_label(low, high), "reason": reason}
            for low, high, reason in SENSITIVE_OBSERVE
        ],
        "regional_ism": {region: list(bands) for region, bands in REGIONAL_ISM.items()},
        "valid_regions": list(VALID_REGIONS),
        "active": {
            "region": _safety.get("region"),
            "read_only": _safety.get("read_only"),
            "safety_active": is_safety_active(),
            "allowed_tx_bands": _safety.get("allowed_tx_bands", []),
            # The gate consults these two lists; a mirror that hides them would
            # leave the model unable to see what is already granted (D4-17).
            "human_authorized": _safety.get("human_authorized", []),
            "blocked_band_overrides": _safety.get("blocked_band_overrides", []),
            # Expanded rather than echoed whole: the operator needs to see the
            # effective mode and flags the gate is actually applying.
            "approval": {
                "mode": _approval.get("mode", "manual"),
                "one_time_allowed": _approval.get("one_time_allowed"),
                "require_confirm_phrase": _approval.get("require_confirm_phrase"),
            },
        },
    }


def _band_label(low: int, high: int) -> str:
    return f"{low / 1_000_000:g}-{high / 1_000_000:g} MHz"


def raw_command(
    commands: list[str],
    allow_transmit: bool = False,
    confirm: Optional[str] = None,
) -> CallToolResult:
    logger.info(f"raw_command (allow_transmit={allow_transmit}): {commands}")
    if not commands:
        return _json_result(
            refusal_for_code(
                "",
                "invalid_parameter",
                message="'commands' is required and must be a non-empty list.",
            ),
            is_error=True,
        )
    # Routing guard for the passthrough: a streaming or interactive command
    # cannot complete a request/response round-trip, so name the tool that can
    # run it instead of letting it time out (D7-34).
    for command in commands:
        model = classify_capture(command)
        if model == "streaming":
            return _json_result(
                refusal_for_code(
                    command,
                    "invalid_parameter",
                    message=(
                        "This is a streaming command; use scan_start (or a typed "
                        "streaming tool such as subghz_rx/rfid_read) and then "
                        "scan_status/scan_stop."
                    ),
                ),
                is_error=True,
            )
        if model == "interactive":
            return _json_result(
                refusal_for_code(
                    command,
                    "invalid_parameter",
                    message=(
                        "This command needs stdin mid-session; use the typed tool "
                        "for it (e.g. storage_write) or capture for a bounded window."
                    ),
                ),
                is_error=True,
            )
        if model == "terminal" and command.split()[0].lower() in (
            "exit",
            "start_rpc_session",
            "subshell_demo",
        ):
            return _json_result(
                refusal_for_code(
                    command,
                    "invalid_parameter",
                    message=(
                        "This command changes the CLI session. Use reconnect to "
                        "recover the shell; it is not run through raw_command."
                    ),
                ),
                is_error=True,
            )
    if not manager.is_connected():
        return _not_connected(commands[0])
    results = manager.execute_commands(
        commands, allow_transmit=allow_transmit, confirm=confirm
    )
    overall = bool(results) and not any(_manager_failed(r) for r in results)
    if not results:
        return _json_result(
            refusal_for_code(
                "",
                "invalid_parameter",
                message="No non-empty commands to execute.",
            ),
            is_error=True,
        )
    # A batch-level refusal is one entry with `command: None`; hoist it so the
    # top level carries `code`/`status` like every other refusal (D4-18).
    if len(results) == 1 and results[0].get("command", "x") is None:
        return _json_result(results[0], is_error=True)
    return _json_result({"success": overall, "results": results}, is_error=not overall)


def device_info(refresh: bool = False) -> CallToolResult:
    logger.info(f"device_info refresh={refresh}")
    info = manager.device_info(refresh=refresh)
    is_error = _manager_failed(info)
    if is_error:
        return _json_result(info, is_error=True)
    return _json_result({"success": True, "device": info})


def reboot(
    mode: Literal["normal", "dfu"] = "normal",
    allow_transmit: bool = False,
    confirm: Optional[str] = None,
) -> CallToolResult:
    logger.info(f"reboot mode={mode}")
    if not manager.is_connected():
        return _not_connected(f"reboot {mode}")
    result = manager.reboot(
        mode=mode, allow_transmit=allow_transmit, confirm=confirm
    )
    return _json_result(result, is_error=not result.get("success", False))


def reconnect() -> CallToolResult:
    logger.info("reconnect")
    result = manager.reconnect()
    return _json_result(result, is_error=not result.get("success", False))


def _authorization(command: str, allow_transmit: bool, confirm: Optional[str]):
    """Call the batch-10 resolver when it exists; otherwise return None."""
    if resolve_authorization is None:
        return None
    try:
        return resolve_authorization(command, CONFIG, allow_transmit, confirm)
    except Exception:  # pragma: no cover - defensive during the contract merge
        logger.exception("resolve_authorization failed; using check_command")
        return None


def validate(
    commands: list[str],
    allow_transmit: bool = False,
    confirm: Optional[str] = None,
) -> CallToolResult:
    """Pure dry run: syntax/effect/band/authorization, never the device.

    `validate` reports the manual batch rule as information; it never refuses
    itself for a batch that would need splitting at execution time.
    """
    logger.info(f"validate: {commands}")
    if not isinstance(commands, list) or not commands:
        return _json_result(
            refusal_for_code(
                "",
                "invalid_parameter",
                message="'commands' is required and must be a non-empty list.",
            ),
            is_error=True,
        )
    results = []
    for command in commands:
        text = command.strip() if isinstance(command, str) else ""
        tier = classify(text) if text else None
        syntax = check_syntax(text) if text else {
            "known_command": False,
            "syntax_valid": False,
            "missing_args": [],
            "invalid_args": [],
            "expected_spelling": None,
            "requires_debug": False,
        }
        resolution = (
            _authorization(text, allow_transmit, confirm) if text else None
        )
        if resolution is not None:
            gate = resolution.get("refusal")
            row_tier = resolution.get("tier", tier)
            allowed = resolution.get("allowed", gate is None)
            approval = resolution.get("approval")
            grant = resolution.get("grant")
            effect = resolution.get("effect") or (effect_for(text) if text else None)
            band = resolution.get("band_status") or (
                band_status(resolution.get("frequency_hz"), effect) if text else None
            )
            freq = resolution.get("frequency_hz")
        else:
            gate = check_command(
                text,
                config=CONFIG,
                allow_transmit=allow_transmit,
                confirm=confirm,
            )
            row_tier = tier
            allowed = gate is None
            approval = None
            grant = None
            effect = effect_for(text) if text else None
            freq = None
            band = band_status(freq, effect) if effect else None

        if syntax["syntax_valid"] is False and allowed:
            detail = []
            if syntax["missing_args"]:
                detail.append("missing " + ", ".join(syntax["missing_args"]))
            if syntax["invalid_args"]:
                detail.append("invalid " + ", ".join(syntax["invalid_args"]))
            if syntax["expected_spelling"]:
                detail.append(f"use {syntax['expected_spelling']}")
            gate = refusal(
                text,
                "refused_input",
                "syntax_invalid",
                row_tier,
                freq,
                "Command syntax is not valid for this firmware"
                + (f": {'; '.join(detail)}" if detail else "."),
            )
            allowed = False

        results.append(
            {
                "command": command,
                "tier": row_tier,
                "effect": effect,
                "band_status": band,
                "capture_model": (
                    classify_capture(text) if text else None
                ),
                "known_command": syntax["known_command"],
                "syntax_valid": syntax["syntax_valid"],
                "missing_args": syntax["missing_args"],
                "invalid_args": syntax["invalid_args"],
                "expected_spelling": syntax["expected_spelling"],
                "requires_debug": syntax["requires_debug"],
                "allowed": allowed,
                "would_refuse": gate is not None,
                "refusal": gate,
                "approval": approval,
                "grant": grant,
            }
        )
    non_empty = [c for c in commands if isinstance(c, str) and c.strip()]
    return _json_result(
        {
            "results": results,
            "batch_would_refuse": batch_gate(non_empty, CONFIG),
        }
    )


def scan_start(
    command: str,
    allow_transmit: bool = False,
    confirm: Optional[str] = None,
    max_duration_s: Optional[float] = None,
) -> CallToolResult:
    logger.info(
        "scan_start (allow_transmit=%s, max_duration_s=%s): %s",
        allow_transmit,
        max_duration_s,
        command,
    )
    if not manager.is_connected():
        return _not_connected(command)
    if not is_streaming(command):
        return _json_result(
            refusal_for_code(
                command,
                "invalid_parameter",
                message=(
                    "scan_start is for streaming commands (e.g. 'subghz rx', "
                    "'ir rx', 'rfid emulate'). Use raw_command for a bounded "
                    "command, or capture for a bounded window."
                ),
            ),
            is_error=True,
        )
    result = manager.start_task(
        command,
        allow_transmit=allow_transmit,
        confirm=confirm,
        max_duration_s=max_duration_s,
    )
    return _json_result(result, is_error=_manager_failed(result))


def scan_status(task_id: str) -> CallToolResult:
    logger.info(f"scan_status: {task_id}")
    result = manager.task_status(task_id)
    return _json_result(result, is_error=_manager_failed(result))


def scan_stop(task_id: str) -> CallToolResult:
    logger.info(f"scan_stop: {task_id}")
    result = manager.stop_task(task_id)
    return _json_result(result, is_error=_manager_failed(result))


def status(probe: bool = False) -> CallToolResult:
    logger.info(f"status probe={probe}")
    connected = manager.is_connected(probe=probe)
    # Read the task id unconditionally: `connected` already narrowed truthiness,
    # and a task that is winding down still deserves a reportable id.
    active_task = None
    task_id = getattr(manager, "active_task_id", None)
    if callable(task_id):
        active_task = task_id()
    cached = getattr(manager, "_info_cache", None)
    if not isinstance(cached, dict):
        cached = {}
    return _json_result(
        {
            "connected": connected,
            "active_task": active_task,
            "probe": probe,
            "safety_active": is_safety_active(),
            "firmware": cached.get("firmware_version"),
            "debug": cached.get("system_debug"),
        }
    )


_CAPABILITIES_CACHE: Optional[tuple[tuple[object, object], dict]] = None

_CAPABILITY_NAMESPACES = (
    "help",
    "subghz",
    "bt",
    "nfc",
    "rfid",
    "ir",
    "ikey",
    "gpio",
    "storage",
    "loader",
    "sysctl",
    "power",
    "onewire",
    "i2c",
    "crypto",
    "update",
)


def _capabilities_payload() -> dict:
    """Read the current debug-off usage text; never toggle debug."""
    global _CAPABILITIES_CACHE
    if not manager.is_connected():
        return refusal_for_code(
            "capabilities",
            "not_connected",
            message="Device not connected. Use reconnect.",
        )
    active = manager.active_task_id()
    if active:
        return refusal_for_code(
            "capabilities",
            "task_already_running",
            message=f"Task {active} is running; stop it before capabilities.",
        )
    info = manager.device_info()
    if not isinstance(info, dict) or _manager_failed(info):
        return info if isinstance(info, dict) else {"success": False, "error": info}
    key = (info.get("firmware_version"), info.get("system_debug"))
    if _CAPABILITIES_CACHE is not None and _CAPABILITIES_CACHE[0] == key:
        return dict(_CAPABILITIES_CACHE[1])
    entries = manager.execute_commands(list(_CAPABILITY_NAMESPACES))
    usage = {}
    for entry in entries:
        command = entry.get("command")
        if command:
            usage[command] = {
                "response": entry.get("response", ""),
                "command_ok": entry.get("command_ok"),
                "firmware_error": entry.get("firmware_error"),
            }
    payload = {
        "success": True,
        "source": "runtime_usage_debug_off",
        "firmware": info,
        "debug": info.get("system_debug"),
        "note": (
            "Debug-gated commands are hidden until an explicit sysctl_debug(on=True); "
            "this probe never enables debug. Runtime usage is authoritative."
        ),
        "usage": usage,
    }
    _CAPABILITIES_CACHE = (key, payload)
    return dict(payload)


def capabilities() -> CallToolResult:
    payload = _capabilities_payload()
    return _json_result(payload, is_error=_manager_failed(payload))


def flipper_capabilities() -> str:
    payload = _capabilities_payload()
    return json.dumps(payload, indent=2)


def flipper_cli_docs() -> str:
    return _load_cli_docs()


def flipper_safety_policy() -> str:
    return json.dumps(_safety_policy(), indent=2)


def _capture_max_duration_s() -> float:
    """Upper bound for a blocking capture window (config, default 60 s)."""
    config = CONFIG.get("capture") or {}
    value = config.get("max_duration_s", 60)
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        return 60.0
    return float(value)


def capture(
    command: str,
    duration_s: float,
    allow_transmit: bool = False,
    confirm: Optional[str] = None,
) -> CallToolResult:
    """Run one raw command for at most duration_s and return what it printed.

    A bounded command may finish sooner; a streaming command is stopped with
    Ctrl-C at the window's end. Interactive commands (storage write, echo,
    subghz chat) are refused: use storage_write. Terminal commands (power
    off/reboot, factory reset, update install) are refused: use reboot.
    `duration_s` is capped by `capture.max_duration_s` (default 60 s), so a
    long call cannot outlive the host's tool timeout; use scan_start for
    longer windows. This blocks the call for up to duration_s.
    """
    logger.info("capture duration_s=%s: %s", duration_s, command)
    capture_model = classify_capture(command) if command and command.strip() else None

    def _refuse(code: str, message: str) -> CallToolResult:
        body = refusal_for_code(command or "", code, message=message)
        if capture_model is not None:
            body["capture_model"] = capture_model
        return _json_result(body, is_error=True)

    if not command or not command.strip():
        return _refuse("invalid_parameter", "command is required.")
    if (
        isinstance(duration_s, bool)
        or not isinstance(duration_s, (int, float))
        or not math.isfinite(duration_s)
        or duration_s <= 0
        or duration_s > MAX_STREAM_DURATION_S
    ):
        return _refuse(
            "invalid_parameter",
            "duration_s must be finite, positive, and at most "
            f"{MAX_STREAM_DURATION_S} seconds.",
        )
    max_duration = _capture_max_duration_s()
    if duration_s > max_duration:
        return _refuse(
            "invalid_parameter",
            f"duration_s {duration_s:g}s exceeds capture.max_duration_s "
            f"({max_duration:g}s). Use scan_start for a longer window or raise "
            "capture.max_duration_s in config.yaml.",
        )
    if capture_model == "interactive":
        return _refuse(
            "invalid_parameter",
            "capture cannot run an interactive command that needs stdin; use "
            "storage_write (for storage write/echo/subghz chat) instead.",
        )
    if is_terminal(command):
        return _refuse(
            "invalid_parameter",
            "capture cannot run a terminal command; use reboot for power "
            "off/reboot.",
        )
    if not manager.is_connected():
        body = refusal_for_code(
            command,
            "not_connected",
            message="Device not connected. Use reconnect.",
        )
        body["capture_model"] = capture_model
        return _json_result(body, is_error=True)
    result = manager.start_task(
        command,
        allow_transmit=allow_transmit,
        confirm=confirm,
        max_duration_s=duration_s,
    )
    if result.get("success") is False or result.get("status") != "running":
        result["capture_model"] = capture_model
        return _json_result(result, is_error=_manager_failed(result))
    task_id = result["task_id"]
    # Leave a small grace window for the cap's Ctrl-C drain.
    deadline = time.monotonic() + float(duration_s) + 5.0
    stop_failure = None
    try:
        status = manager.task_status(task_id)
        while status.get("status") == "running" and time.monotonic() < deadline:
            time.sleep(0.05)
            status = manager.task_status(task_id)
        if status.get("status") == "running":
            stopped = manager.stop_task(task_id) or {}
            status = manager.task_status(task_id)
            if stopped.get("success") is False or status.get("status") == "running":
                stop_failure = stopped
    finally:
        # Never leave a stream running if the wait raises or is cancelled.
        try:
            if manager.task_status(task_id).get("status") == "running":
                manager.stop_task(task_id)
        except Exception:
            logger.exception("capture cleanup failed for %s", task_id)
    status = manager.task_status(task_id)
    if stop_failure is not None or status.get("status") == "running":
        still_running = status.get("status") == "running"
        body = refusal(
            command,
            "internal_error",
            "task_still_running" if still_running else "stop_failed",
            tier=classify(command),
            message=(
                "capture stop_failed: the task is still running; the connection "
                "was left as-is. Reconnect or stop it with scan_stop."
                if still_running
                else "capture stop_failed: stop_task reported an error."
            ),
        )
        body["capture_model"] = capture_model
        body["stop_failed"] = True
        if stop_failure:
            body["stop_result"] = stop_failure
        return _json_result(body, is_error=True)
    status["capture_model"] = capture_model
    return _json_result(status, is_error=status.get("status") == "error")


def register_tools(server: MCPServer, config: dict) -> None:
    """Attach every tool and resource to `server`.

    Called once, after the server exists (S5: the old code mutated the registry
    before constructing it and crashed under `read_only`). Read-only is enforced
    by the manager's gate at call time, so no tool is hidden (D4-16).
    """
    server.add_tool(
        raw_command,
        name="raw_command",
        description=(
            "Execute one or more CLI commands on the Flipper Zero. Pass a single-element "
            "list for one command, multiple elements for a sequential batch "
            "(e.g. ['led bl 255', 'led bl 0']).\n\n"
            "Common commands:\n"
            "- led <r|g|b|bl> <0-255> — set LED channel or backlight (e.g. 'led bl 255')\n"
            "- vibro <0|1> — vibration motor off/on\n"
            "- gpio mode <pin> <0|1> / gpio set <pin> <0|1> / gpio read <pin>\n"
            "- info device | info power — device / power info\n"
            "- storage list /ext | storage read /ext/f.txt | storage info /ext\n"
            "- ir rx | ir tx <protocol> <addr> <cmd> — receive / transmit infrared\n"
            "- subghz rx <freq_hz> <0|1> | subghz tx <key_hex> <freq_hz> ... — sub-GHz\n"
            "- rfid read | nfc field — RFID / NFC (NFC needs 'sysctl debug 1' first)\n"
            "- power off | power reboot\n"
            "- loader list | loader open <app>\n\n"
            "Transmit/emulate/destroy commands are refused unless allow_transmit=true "
            f"and (when the config requires it) confirm='{CONFIRM_PHRASE}'. In "
            "`manual` approval mode a batch may contain at most one gated command "
            "(transmit/spoof/destroy); set `safety.approval.mode: auto` to allow "
            "bundling. CLI prose reference: flipper://cli-docs (runtime usage authoritative)."
        ),
        annotations=DESTRUCTIVE,
    )
    server.add_tool(
        device_info,
        name="device_info",
        description=(
            "Get structured device information including firmware version, radio "
            "stack, storage, and battery level. `refresh=true` bypasses the "
            "short-lived cache."
        ),
        annotations=READ_ONLY,
    )
    server.add_tool(
        reboot,
        name="reboot",
        description=(
            "Reboot the Flipper Zero device with graceful disconnect and reconnect. "
            "Destroy tier: requires allow_transmit=true and, when "
            "safety.approval.require_confirm_phrase is enabled, "
            "confirm='TRANSMIT'; refuses in read-only mode."
        ),
        annotations=DESTRUCTIVE,
    )
    server.add_tool(
        reconnect,
        name="reconnect",
        description=(
            "Reconnect to the Flipper Zero after a disconnection. Call this when any "
            "tool returns 'Device not connected'."
        ),
        annotations=WRITES,
    )
    server.add_tool(
        validate,
        name="validate",
        description=(
            "Pure dry run: report known_command, syntax_valid, missing/invalid args, "
            "expected spelling, requires_debug, effect, band_status, allowed, "
            "would_refuse, and batch_would_refuse. It never touches the device and "
            "never refuses itself for the execution batch rule."
        ),
        annotations=READ_ONLY,
    )
    server.add_tool(
        scan_start,
        name="scan_start",
        description=(
            "Start a long-running streaming command, e.g. 'subghz rx 433920000 0', "
            "'rfid emulate ...', 'nfc field', 'input dump'. Returns a task_id; poll "
            "with scan_status and end with scan_stop.\n\n"
            "The command is classified and gated before it starts. Gated streams "
            "(spoof/transmit/destroy) need allow_transmit=true and, when the config "
            "requires it, confirm='TRANSMIT'; a refusal writes nothing and creates no "
            "task. A one-time human-approved start has no standing default. A "
            "standing_tx-authorized stream uses gated_stream_standing_max_s as a "
            "default; pass max_duration_s to extend it — only an operator ceiling is a "
            "hard limit. Debug-only carriers (e.g. 'subghz tx_carrier') require "
            "sysctl_debug(true) first. The response reports max_duration_s and cap_source. Every gated start and terminal "
            "state is audited."
        ),
        annotations=WRITES,
    )
    server.add_tool(
        scan_status,
        name="scan_status",
        description=(
            "Poll a scan task started with scan_start. Returns status, "
            "buffered data lines and elapsed time."
        ),
        annotations=READ_ONLY,
    )
    server.add_tool(
        scan_stop,
        name="scan_stop",
        description="Stop a scan task started with scan_start.",
        annotations=WRITES,
    )
    server.add_tool(
        capture,
        name="capture",
        description=(
            "Run ONE raw command for at most duration_s and return its output. "
            "Bounded commands may finish sooner; streaming commands are stopped "
            "with Ctrl-C at the window's end. Interactive commands (storage "
            "write, echo, subghz chat) are refused; use storage_write. Terminal "
            "commands (power off/reboot, factory reset, update install) are "
            "refused; use reboot. duration_s is capped by "
            "capture.max_duration_s (default 60 s); use scan_start for a longer "
            "window. Requires allow_transmit/confirm for gated commands. Blocks "
            "for up to duration_s; use scan_start for longer windows."
        ),
        annotations=WRITES,
    )
    server.add_tool(
        status,
        name="status",
        description=(
            "Connection state: {connected, active_task, probe, safety_active}. "
            "`probe=true` performs a live round-trip instead of trusting the cached flag."
        ),
        annotations=READ_ONLY,
    )
    server.add_tool(
        capabilities,
        name="capabilities",
        description=(
            "Read the current firmware/debug state and debug-off namespace usage. "
            "Lazy; does not enable debug or change the device. Runtime usage is "
            "authoritative; hidden commands may be debug-gated."
        ),
        annotations=READ_ONLY,
    )
    server.add_resource(
        FunctionResource(
            uri="flipper://cli-docs",
            name="Flipper CLI Documentation",
            description=(
                "Scraped Flipper Zero CLI prose; firmware-dependent. Runtime usage "
                "and flipper://capabilities are authoritative."
            ),
            mime_type="text/plain",
            fn=flipper_cli_docs,
        )
    )
    server.add_resource(
        FunctionResource(
            uri="flipper://capabilities/current",
            name="Current Flipper capabilities",
            description=(
                "Runtime debug-off namespace usage and firmware/debug state. "
                "Lazy; debug-gated commands are not visible until debug is enabled."
            ),
            mime_type="application/json",
            fn=flipper_capabilities,
        )
    )
    register_typed_tools(server, Deps(manager=manager, config=config))
    # MCP 2.4 can derive per-return-type schemas only from typed returns. Our
    # tools return CallToolResult so they can carry isError; publish an honest
    # generic object schema so hosts see that structured_content is available.
    try:
        for tool in server._tool_manager.list_tools():
            tool.output_schema = {"type": "object", "additionalProperties": True}
    except Exception:
        logger.exception("could not publish generic tool output schemas")

    server.add_resource(
        FunctionResource(
            uri="flipper://safety-policy",
            name="Flipper Safety Policy",
            description=(
                "Read-only mirror of the command tier table, safety-of-life blocked "
                "bands, regional ISM defaults, and the active grants "
                "(human_authorized, blocked_band_overrides). Complements, never "
                "replaces, the runtime gate."
            ),
            mime_type="application/json",
            fn=flipper_safety_policy,
        )
    )


INSTRUCTIONS = instructions_for(CONFIG)

server = MCPServer(
    name="flipper",
    title="AgentFlipper MCP Server",
    description="Control a Flipper Zero device via natural language through any MCP-compatible host.",
    instructions=INSTRUCTIONS,
)

register_tools(server, CONFIG)


def main():
    if not SHIM_MODE:
        logger.error(
            "Direct MCP server mode was removed. Run `flipper-mcp` instead; "
            "it starts the flipperd supervisor and worker."
        )
        raise SystemExit(1)
    manager.ensure_daemon()
    try:
        server.run(transport="stdio")
    finally:
        manager.shutdown()


if __name__ == "__main__":
    main()
