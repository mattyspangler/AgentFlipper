"""Hardware integration test for the AgentFlipper MCP server.

Requires a physical Flipper Zero on the port configured in
`mcp_flipper/config.yaml` (see `DEFAULT_PORT` in `config.py`).

Run: python3 mcp_flipper/integration_test.py

The suite is ordered and fail-fast only where the next check needs the same
resource (connection, running scan). Every check prints PASS/FAIL, the scan
section always stops its task in a `finally`, and the process exits non-zero
if any check failed.
"""

import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import DEFAULT_PORT, load_config
from envelope import CONFIRM_PHRASE
from flipper_manager import FlipperZeroManager

SCAN_COMMAND = "subghz rx 433920000 0"
SCAN_SETTLE_S = 3.0
BLOCKED_TX = "subghz tx 00 406000000 100 1 0"
UNAPPROVED_TX = "subghz tx 00 433920000 100 1 0"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def brief(value, limit=300):
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


class Suite:
    def __init__(self):
        self.results = []

    def record(self, name, ok, detail=""):
        ok = bool(ok)
        self.results.append((name, ok, detail))
        marker = "PASS" if ok else "FAIL"
        line = f"[{marker}] {name}"
        if detail:
            line += f" -- {detail}"
        print(line, flush=True)
        return ok

    def run(self, name, fn):
        try:
            detail = fn()
        except AssertionError as exc:
            return self.record(name, False, str(exc))
        except Exception as exc:  # noqa: BLE001 - a check must never abort the suite
            return self.record(name, False, f"{type(exc).__name__}: {exc}")
        return self.record(name, True, detail or "")


def check_connect(manager):
    require(manager.connect() is True, "connect() returned False")
    require(manager.is_connected() is True, "is_connected() is False after connect")
    return "connected"


def check_probe(manager):
    require(
        manager.is_connected(probe=True) is True,
        "active health probe got no reply from the device",
    )
    return "active round trip ok"


def check_device_info(manager):
    info = manager.device_info()
    if info.get("success") is False:
        raise AssertionError(
            f"device_info refused: code={info.get('code')!r} "
            f"message={info.get('message')!r}"
        )

    name = info.get("name")
    require(
        isinstance(name, str) and name.strip() != "",
        f"name is empty: {name!r}",
    )

    firmware = info.get("firmware_version")
    require(
        isinstance(firmware, str) and re.match(r"^\d+\.\d+", firmware) is not None,
        f"firmware_version is malformed: {firmware!r}",
    )

    radio = info.get("radio_stack_version")
    require(
        isinstance(radio, str) and len(radio.split(".")) == 3,
        f"radio_stack_version is not three parts: {radio!r}",
    )

    battery = info.get("battery_level_pct")
    require(
        isinstance(battery, int) and 0 <= battery <= 100,
        f"battery_level_pct is out of 0..100: {battery!r}",
    )

    total = info.get("storage_total_bytes")
    require(
        isinstance(total, int) and total > 0,
        f"storage_total_bytes is not positive: {total!r}",
    )

    return (
        f"name={name} firmware={firmware} radio={radio} "
        f"battery={battery}% storage_total={total}"
    )


def check_single_command(manager):
    on = manager.execute_commands(["led bl 255"])
    require(len(on) == 1, f"expected 1 envelope, got {len(on)}: {brief(on)}")
    require(
        on[0].get("command") == "led bl 255",
        f"wrong command echo: {on[0].get('command')!r}",
    )
    require(on[0].get("success") is True, f"led bl 255 failed: {brief(on[0])}")

    off = manager.execute_commands(["led bl 0"])
    require(len(off) == 1, f"expected 1 envelope, got {len(off)}: {brief(off)}")
    require(off[0].get("success") is True, f"led bl 0 failed: {brief(off[0])}")
    return "led bl 255 -> OK; led bl 0 -> OK"


def check_batch(manager):
    results = manager.execute_commands(["led bl 0", "date"])
    require(
        len(results) == 2,
        f"expected 2 envelopes, got {len(results)}: {brief(results)}",
    )
    for envelope in results:
        require(
            envelope.get("success") is True,
            f"{envelope.get('command')!r} failed: {brief(envelope)}",
        )
    return f"2/2 ok; date={results[1].get('response')!r}"


def check_blocked_band(manager):
    result = manager.send_command(
        BLOCKED_TX, allow_transmit=True, confirm=CONFIRM_PHRASE
    )
    require(
        result.get("success") is False,
        f"blocked-band transmit was not refused: {brief(result)}",
    )
    require(
        result.get("code") == "safety_blocked_band",
        f"expected safety_blocked_band, got {result.get('code')!r}: "
        f"{brief(result)}",
    )
    return f"code={result.get('code')}"


def check_approval_required(manager):
    result = manager.send_command(UNAPPROVED_TX)
    require(
        result.get("success") is False,
        f"unapproved transmit was not refused: {brief(result)}",
    )
    require(
        result.get("code") == "safety_approval_required",
        f"expected safety_approval_required, got {result.get('code')!r}: "
        f"{brief(result)}",
    )
    return f"code={result.get('code')}"


def _verify_idle(manager, suite):
    """Prove the port survived the scan, then recover for later checks."""
    try:
        probe = manager.is_connected(probe=True)
        led = manager.execute_commands(["led bl 0"]) if probe else []
        led_ok = bool(led) and led[0].get("success") is True
        detail = f"probe={probe} led={'OK' if led_ok else brief(led)}"
        suite.record("scan: device idle and healthy after stop", probe and led_ok, detail)
        if probe and led_ok:
            return
    except Exception as exc:  # noqa: BLE001 - report, then try to recover
        suite.record(
            "scan: device idle and healthy after stop",
            False,
            f"{type(exc).__name__}: {exc}",
        )

    # Best-effort recovery so reboot/reconnect checks can still run. Closing
    # and reopening the CLI session is the only portable way to leave a device
    # that is still streaming a scan back at its prompt.
    try:
        manager.reconnect()
        if not manager.is_connected(probe=True):
            with manager._write_lock:
                manager._device.write(b"\x03")
            time.sleep(0.2)
            manager._buffer.clear()
    except Exception:
        pass


def run_scan_suite(manager, suite):
    started = manager.start_task(SCAN_COMMAND)
    task_id = started.get("task_id")
    if started.get("success") is False or not task_id:
        suite.record(
            "scan: start",
            False,
            f"start_task refused: {brief(started)}",
        )
        for name in (
            "scan: status is running",
            "scan: command refused while running",
            "scan: status exposes data",
            "scan: stop -> cancelled",
            "scan: device idle and healthy after stop",
        ):
            suite.record(name, False, "skipped: scan did not start")
        return

    suite.record(
        "scan: start",
        started.get("status") == "running",
        f"task_id={task_id} status={started.get('status')!r}",
    )

    try:
        status = manager.task_status(task_id)
        suite.record(
            "scan: status is running",
            status.get("status") == "running",
            f"status={status.get('status')!r}",
        )

        time.sleep(1.0)

        # D3-14: one consumer per buffer, so a plain command must be refused
        # with the active task id while the scan owns the port. Report the
        # task state seen just before the attempt, so an early self-completion
        # is visible in the failure instead of looking like a refusal bug.
        before = manager.task_status(task_id)
        refusal = manager.send_command("led bl 255")
        suite.record(
            "scan: command refused while running",
            refusal.get("success") is False
            and refusal.get("code") == "task_already_running"
            and refusal.get("task_id") == task_id,
            f"task_status={before.get('status')!r} "
            f"elapsed_s={before.get('elapsed_s')!r} "
            f"code={refusal.get('code')!r} "
            f"task_id={refusal.get('task_id')!r}",
        )

        remaining = SCAN_SETTLE_S - 1.0
        if remaining > 0:
            time.sleep(remaining)

        status = manager.task_status(task_id)
        data = status.get("data")
        preview = data[:3] if isinstance(data, list) else None
        suite.record(
            "scan: status exposes data",
            isinstance(data, list),
            f"status={status.get('status')!r} "
            f"elapsed_s={status.get('elapsed_s')!r} "
            f"lines={len(data) if isinstance(data, list) else 'n/a'} "
            f"preview={brief(preview)}",
        )
    finally:
        try:
            stopped = manager.stop_task(task_id)
        except Exception as exc:  # noqa: BLE001 - never skip the health check
            suite.record(
                "scan: stop -> cancelled",
                False,
                f"{type(exc).__name__}: {exc}",
            )
        else:
            suite.record(
                "scan: stop -> cancelled",
                stopped.get("status") == "cancelled",
                f"status={stopped.get('status')!r} code={stopped.get('code')!r}",
            )
        _verify_idle(manager, suite)


def check_reboot(manager, phrase_required):
    confirm = CONFIRM_PHRASE if phrase_required else None
    result = manager.reboot(mode="normal", allow_transmit=True, confirm=confirm)
    require(result.get("success") is True, f"reboot failed: {brief(result)}")
    require(
        manager.is_connected() is True,
        "is_connected() is False after reboot",
    )
    return (
        f"mode=normal confirm={'yes' if confirm else 'not required'} "
        f"boot_time_ms={result.get('boot_time_ms')}"
    )


def check_reconnect(manager):
    manager.disconnect()
    require(
        manager.is_connected() is False,
        "is_connected() is still True after disconnect",
    )
    result = manager.reconnect()
    require(result.get("success") is True, f"reconnect failed: {brief(result)}")
    require(
        manager.is_connected() is True,
        "is_connected() is False after reconnect",
    )
    return "disconnected -> reconnected"


def cleanup(manager):
    try:
        active = manager.active_task_id()
        if active is not None:
            manager.stop_task(active)
    except Exception:
        pass
    try:
        if manager.is_connected():
            manager.disconnect()
    except Exception:
        pass


def finish(suite):
    total = len(suite.results)
    passed = sum(1 for _, ok, _ in suite.results if ok)
    failed = total - passed
    print("\n" + "=" * 68)
    print("SUMMARY")
    print("=" * 68)
    for name, ok, detail in suite.results:
        marker = "PASS" if ok else "FAIL"
        line = f"  [{marker}] {name}"
        if not ok and detail:
            line += f" -- {detail}"
        print(line)
    print(f"\n{passed}/{total} checks passed, {failed} failed")
    return 0 if failed == 0 else 1


def main():
    config = load_config()
    port = (config.get("flipper") or {}).get("port") or DEFAULT_PORT
    approval = (config.get("safety") or {}).get("approval") or {}
    phrase_required = bool(approval.get("require_confirm_phrase"))

    print("AgentFlipper MCP server -- hardware integration test")
    print(f"Port: {port}")
    print(f"Confirm phrase required: {phrase_required}")
    print("=" * 68)

    if port != "auto" and not os.path.exists(port):
        print(f"FAIL: port {port} does not exist. Is the Flipper Zero connected?")
        return 1

    manager = FlipperZeroManager(port=port, config=config)
    suite = Suite()

    try:
        if not suite.run("connect", lambda: check_connect(manager)):
            print("\nCannot continue: the device did not connect.")
            return finish(suite)

        suite.run("health probe", lambda: check_probe(manager))
        suite.run("device info", lambda: check_device_info(manager))
        suite.run("single command", lambda: check_single_command(manager))
        suite.run("batch commands", lambda: check_batch(manager))
        suite.run("safety: blocked band refused", lambda: check_blocked_band(manager))
        suite.run(
            "safety: approval required",
            lambda: check_approval_required(manager),
        )
        run_scan_suite(manager, suite)
        suite.run("reboot", lambda: check_reboot(manager, phrase_required))
        suite.run("reconnect", lambda: check_reconnect(manager))
    finally:
        cleanup(manager)

    return finish(suite)


if __name__ == "__main__":
    sys.exit(main())
